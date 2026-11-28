// SPDX-License-Identifier: GPL-3.0
#include "output.h"
#include "stream.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(expr)                                                                                \
  do {                                                                                             \
    if (!(expr)) {                                                                                 \
      fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #expr);                     \
      exit(EXIT_FAILURE);                                                                          \
    }                                                                                              \
  } while (0)

// Question example. A CNAME compressed to it and an IPv4 answer with a high TTL.
static const uint8_t reply[] = {
    0x12, 0x34, 0x81, 0x80, 0, 1, 0,    2,    0,    0,    0,    0, 7, 'e', 'x', 'a', 'm', 'p', 'l',
    'e',  0,    0,    1,    0, 1, 0xc0, 12,   0,    5,    0,    1, 0, 0,   1,   0,   0,   2,   0xc0,
    12,   0xc0, 12,   0,    1, 0, 1,    0xff, 0xff, 0xff, 0xff, 0, 4, 192, 0,   2,   42};

static void test_dns(void) {
  struct dns_message message;
  struct dns_question question;
  struct dns_answer answer;
  struct dns_reader reader = {.data = reply, .size = sizeof(reply)};
  CHECK(dns_read_header(&reader, &message) && message.id == 0x1234 && message.answers == 2);
  CHECK(dns_read_question(&reader, &question) && strcmp(question.name, "example") == 0);
  CHECK(question.type == 1 && question.class == 1);
  CHECK(dns_read_answer(&reader, &answer) && answer.type == 5 && answer.ttl == 256);
  CHECK(strcmp(answer.name, "example") == 0 && strcmp(answer.value, "example") == 0);
  CHECK(dns_read_answer(&reader, &answer) && answer.type == 1 && answer.ttl == UINT32_MAX);
  CHECK(strcmp(answer.value, "192.0.2.42") == 0 && reader.offset == sizeof(reply));
  CHECK(!dns_read_answer(&reader, &answer));

  for (size_t length = 0; length < sizeof(reply); length++) {
    reader.size = length;
    CHECK(!(dns_read_header(&reader, &message) && dns_read_question(&reader, &question) &&
            dns_read_answer(&reader, &answer) && dns_read_answer(&reader, &answer)));
  }

  uint8_t broken[sizeof(reply)];
  memcpy(broken, reply, sizeof(reply));
  reader = (struct dns_reader){.data = broken, .size = sizeof(broken)};
  broken[38] = 37; // CNAME self-pointer; previously could hang.
  CHECK(dns_read_header(&reader, &message) && dns_read_question(&reader, &question));
  CHECK(!dns_read_answer(&reader, &answer));
  broken[38] = 12;
  broken[36] = 1; // Pointer's second byte is outside CNAME RDATA.
  CHECK(dns_read_header(&reader, &message) && dns_read_question(&reader, &question));
  CHECK(!dns_read_answer(&reader, &answer));

  const uint8_t special[] = {0, 0,   0, 0,   0,    1,    0, 0, 0,  0, 0, 0,
                             5, 'a', 0, '.', '\n', 0xff, 0, 0, 28, 0, 1};
  reader = (struct dns_reader){.data = special, .size = sizeof(special)};
  CHECK(dns_read_header(&reader, &message) && dns_read_question(&reader, &question));
  CHECK(strcmp(question.name, "a\\000\\046\\010\\255") == 0 && question.type == 28);

  const uint8_t root[] = {0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1};
  reader = (struct dns_reader){.data = root, .size = sizeof(root)};
  CHECK(dns_read_header(&reader, &message) && dns_read_question(&reader, &question));
  CHECK(strcmp(question.name, ".") == 0);

  const uint8_t ipv6_answer[] = {0, 0, 0x80, 0, 0, 0, 0, 1, 0, 0, 0,  0,
                                 0, 0, 28,   0, 1, 0, 0, 0, 1, 0, 16, [38] = 1};
  reader = (struct dns_reader){.data = ipv6_answer, .size = sizeof(ipv6_answer)};
  CHECK(dns_read_header(&reader, &message) && dns_read_answer(&reader, &answer));
  CHECK(answer.type == 28 && strcmp(answer.value, "::1") == 0);

  uint8_t long_name[12 + 256 + 4] = {0};
  for (size_t i = 0; i < 4; i++) {
    long_name[12 + i * 64] = i != 3 ? 63 : 61;
    memset(long_name + 13 + i * 64, 'x', long_name[12 + i * 64]);
  }
  reader = (struct dns_reader){.data = long_name, .size = sizeof(long_name)};
  CHECK(dns_read_header(&reader, &message) && dns_read_question(&reader, &question));
  CHECK(strlen(question.name) == 253);
  long_name[204] = 62;
  CHECK(dns_read_header(&reader, &message) && !dns_read_question(&reader, &question));
}

static void test_packets(void) {
  uint8_t v4[14 + 24 + 8 + 12] = {[12] = 8,   [14] = 0x46, [17] = 44,   [23] = 17, [26] = 127,
                                  [30] = 192, [38] = 0x12, [39] = 0x34, [41] = 53, [43] = 20};
  struct dns_packet packet;
  CHECK(dns_parse_packet(v4, sizeof(v4), &packet));
  CHECK(packet.flow.family == DNS_IPV4 && packet.flow.sport == 0x1234 && packet.flow.dport == 53);
  CHECK(packet.payload == v4 + 46 && packet.size == DNS_HEADER_SIZE);
  for (size_t length = 0; length < sizeof(v4); length++) {
    CHECK(!dns_parse_packet(v4, length, &packet));
  }
  v4[20] = 0x20; // More fragments.
  CHECK(!dns_parse_packet(v4, sizeof(v4), &packet));
  v4[20] = 0x40; // Don't fragment.
  v4[43] = 21;
  CHECK(!dns_parse_packet(v4, sizeof(v4), &packet));
  v4[43] = 20;
  v4[41] = 54;
  CHECK(!dns_parse_packet(v4, sizeof(v4), &packet));

  uint8_t v6[18 + 40 + 8 + 20 + 1] = {
      [12] = 0x81, [16] = 0x86, [17] = 0xdd, [18] = 0x60, [23] = 29,      [24] = 60,  [58] = 6,
      [67] = 53,   [69] = 1,    [71] = 0xab, [78] = 0x50, [79] = TCP_ACK, [86] = 0x42};
  CHECK(dns_parse_packet(v6, sizeof(v6), &packet));
  CHECK(packet.flow.family == DNS_IPV6 && packet.flow.sport == 53 && packet.flow.dport == 1);
  CHECK(packet.flow.protocol == DNS_TCP && packet.size == 1 && packet.payload[0] == 0x42);
  CHECK(packet.seq == UINT32_C(0x00ab0000) && packet.tcp_flags == TCP_ACK);
  v6[24] = 44; // IPv6 fragment header.
  CHECK(!dns_parse_packet(v6, sizeof(v6), &packet));
  v6[24] = 60;
  v6[78] = 0x40;
  CHECK(!dns_parse_packet(v6, sizeof(v6), &packet));
}

struct emitted {
  unsigned int count;
  uint16_t id;
  size_t size;
};

static void collect(void *context, const uint8_t *data, size_t size) {
  struct emitted *messages = context;
  CHECK(size >= DNS_HEADER_SIZE);
  messages->count++;
  messages->id = dns_read_u16(data);
  messages->size = size;
}

static bool feed(struct dns_stream_table *table, struct emitted *messages, uint32_t seq,
                 uint8_t flags, const uint8_t *data, size_t size, uint64_t time) {
  const struct dns_packet packet = {
      .flow = {.sport = 40000, .dport = 53, .family = DNS_IPV4, .protocol = DNS_TCP},
      .payload = data,
      .size = size,
      .seq = seq,
      .tcp_flags = flags};
  return dns_stream_feed(table, &packet, time, collect, messages);
}

static void test_streams(void) {
  struct dns_stream_table *table = dns_stream_new();
  CHECK(table != NULL);
  struct emitted seen = {0};
  const uint8_t frame[] = {0, 12, 0xab, 0xcd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
  uint8_t pair[sizeof(frame) * 2];
  memcpy(pair, frame, sizeof(frame));
  memcpy(pair + sizeof(frame), frame, sizeof(frame));
  CHECK(!feed(table, &seen, 100, TCP_ACK, frame, sizeof(frame), 1) && seen.count == 0);
  CHECK(feed(table, &seen, 100, TCP_SYN, NULL, 0, 2));
  CHECK(feed(table, &seen, 106, TCP_ACK, frame + 5, sizeof(frame) - 5, 3));
  CHECK(feed(table, &seen, 106, TCP_ACK, frame + 5, sizeof(frame) - 5, 4));
  CHECK(feed(table, &seen, 101, TCP_ACK, frame, 1, 5));
  CHECK(feed(table, &seen, 101, TCP_ACK, frame, 5, 6));
  CHECK(seen.count == 1 && seen.id == 0xabcd);
  CHECK(feed(table, &seen, 115, TCP_ACK, pair, sizeof(pair), 7) && seen.count == 3);
  CHECK(feed(table, &seen, 115, TCP_ACK, pair, sizeof(pair), 8) && seen.count == 3);
  CHECK(feed(table, &seen, 143, TCP_FIN, NULL, 0, 9));
  CHECK(feed(table, &seen, 144, TCP_ACK, frame, sizeof(frame), 10) && seen.count == 3);

  // Sequence arithmetic wraps, including SYN and overlapping retransmissions.
  CHECK(feed(table, &seen, UINT32_MAX - 3, TCP_SYN, frame, 5, 11));
  CHECK(feed(table, &seen, UINT32_MAX - 1, TCP_ACK, frame + 1, sizeof(frame) - 1, 12));
  CHECK(seen.count == 4);
  CHECK(feed(table, &seen, 11, TCP_RST, NULL, 0, 13));
  CHECK(feed(table, &seen, 11, TCP_ACK, frame, sizeof(frame), 14) && seen.count == 4);

  CHECK(feed(table, &seen, 200, TCP_SYN, NULL, 0, 15));
  CHECK(feed(table, &seen, 201, TCP_ACK, frame, 1, 16));
  CHECK(!feed(table, &seen, 202, TCP_ACK, frame, 1, 16)); // Length < 12.
  CHECK(feed(table, &seen, 203, TCP_ACK, frame, sizeof(frame), 17) && seen.count == 4);
  CHECK(feed(table, &seen, 300, TCP_SYN, NULL, 0, 18));
  CHECK(!feed(table, &seen, 70000, TCP_ACK, frame, sizeof(frame), 19));
  CHECK(feed(table, &seen, 400, TCP_SYN, NULL, 0, 20));
  CHECK(!feed(table, &seen, 401, TCP_ACK, frame, sizeof(frame), UINT64_C(61000000000)));
  CHECK(seen.count == 4);

  uint8_t *large = calloc(DNS_MAX_MESSAGE + 2, 1);
  CHECK(large != NULL);
  large[0] = 255;
  large[1] = 255;
  CHECK(feed(table, &seen, 1000, TCP_SYN, NULL, 0, UINT64_C(61000000001)));
  CHECK(feed(table, &seen, 1001, TCP_ACK, large, 60000, UINT64_C(61000000002)));
  CHECK(feed(table, &seen, 61001, TCP_ACK, large + 60000, DNS_MAX_MESSAGE + 2 - 60000,
             UINT64_C(61000000003)));
  CHECK(seen.count == 5 && seen.size == DNS_MAX_MESSAGE);
  free(large);
  dns_stream_free(table);
}

int main(int argc, char **argv) {
  if (argc == 2 && strcmp(argv[1], "json") == 0) {
    const struct dns_flow flow = {.src = {127, 0, 0, 1},
                                  .dst = {127, 0, 0, 1},
                                  .sport = 53,
                                  .dport = 40000,
                                  .family = DNS_IPV4,
                                  .protocol = DNS_UDP};
    const struct dns_owner owner = {.pid = 42, .tid = 43, .comm = "x\"\\\n\200"};
    const struct dns_capture capture = {
        .flow = &flow, .owner = &owner, .seconds = 10, .nanoseconds = 123, .json = true};
    CHECK(dns_print_message(&capture, reply, sizeof(reply)));
    CHECK(!dns_print_message(&capture, reply, sizeof(reply) - 1));
    return EXIT_SUCCESS;
  }
  test_dns();
  test_packets();
  test_streams();
  puts("DNS parser, packet parser, and TCP reassembly tests passed");
  return EXIT_SUCCESS;
}
