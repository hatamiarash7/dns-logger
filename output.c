// SPDX-License-Identifier: GPL-3.0
#include "output.h"

#include <arpa/inet.h>
#include <inttypes.h>
#include <stdio.h>
#include <time.h>

#define MAX_PRINTED_QUESTIONS 64
#define MAX_PRINTED_ANSWERS 64

static const char *type_name(uint16_t type) {
  switch (type) {
  case 1:
    return "A";
  case 2:
    return "NS";
  case 5:
    return "CNAME";
  case 6:
    return "SOA";
  case 12:
    return "PTR";
  case 15:
    return "MX";
  case 16:
    return "TXT";
  case 28:
    return "AAAA";
  case 33:
    return "SRV";
  case 41:
    return "OPT";
  case 43:
    return "DS";
  case 46:
    return "RRSIG";
  case 48:
    return "DNSKEY";
  case 64:
    return "SVCB";
  case 65:
    return "HTTPS";
  case 252:
    return "AXFR";
  case 255:
    return "ANY";
  default:
    return "TYPE";
  }
}

static const char *rcode_name(unsigned int code) {
  static const char *const names[] = {"NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN",
                                      "NOTIMP",  "REFUSED", "YXDOMAIN", "YXRRSET",
                                      "NXRRSET", "NOTAUTH", "NOTZONE"};
  return code < sizeof(names) / sizeof(names[0]) ? names[code] : "UNKNOWN";
}

static void print_string(const char *text, size_t max, bool json) {
  if (json) {
    putchar('"');
  }
  for (size_t i = 0; i < max && text[i] != '\0'; i++) {
    unsigned int c = (unsigned char)text[i];
    if (json && (c == '"' || c == '\\')) {
      putchar('\\');
      putchar((int)c);
    } else if (c < 32 || c > 126) {
      printf(json ? "\\u%04x" : "\\x%02x", c);
    } else {
      putchar((int)c);
    }
  }
  if (json) {
    putchar('"');
  }
}

static void print_header(const struct dns_capture *capture, const struct dns_message *msg) {
  const struct dns_flow *flow = capture->flow;
  int af = flow->family == DNS_IPV6 ? AF_INET6 : AF_INET;
  char src[INET6_ADDRSTRLEN] = "?";
  char dst[INET6_ADDRSTRLEN] = "?";
  (void)inet_ntop(af, flow->src, src, sizeof(src));
  (void)inet_ntop(af, flow->dst, dst, sizeof(dst));
  const char *transport = flow->protocol == DNS_TCP ? "TCP" : "UDP";
  const char *direction = capture->outgoing ? "OUT" : "IN";
  bool response = (msg->flags & 0x8000) != 0;
  unsigned int opcode = (msg->flags >> 11) & 15;
  unsigned int rcode = msg->flags & 15;
  if (capture->json) {
    printf("{\"timestamp\":%" PRIu32 ".%09" PRIu32 ",\"interface_index\":%u,\"direction\":\"%s\","
           "\"transport\":\"%s\",\"family\":%u,\"source\":\"%s\",\"source_port\":%u,"
           "\"destination\":\"%s\",\"destination_port\":%u,\"id\":%u,\"response\":%s,"
           "\"flags\":%u,\"opcode\":%u,\"rcode\":%u,\"question_count\":%u,\"answer_count\":%u,"
           "\"authority_count\":%u,\"additional_count\":%u,\"process\":",
           capture->seconds, capture->nanoseconds, capture->ifindex, direction, transport,
           flow->family, src, flow->sport, dst, flow->dport, msg->id, response ? "true" : "false",
           msg->flags, opcode, rcode, msg->questions, msg->answers, msg->authority,
           msg->additional);
    if (capture->owner) {
      printf("{\"pid\":%u,\"tid\":%u,\"comm\":", capture->owner->pid, capture->owner->tid);
      print_string(capture->owner->comm, DNS_COMM_LEN, true);
      putchar('}');
    } else {
      fputs("null", stdout);
    }
    return;
  }

  time_t sec = capture->seconds;
  struct tm tm;
  char time[32] = "?";
  if (localtime_r(&sec, &tm)) {
    (void)strftime(time, sizeof(time), "%Y-%m-%d %H:%M:%S", &tm);
  }
  printf("%s.%06" PRIu32 "  %s %s %s if#%u  [%s]:%u -> [%s]:%u\n", time,
         capture->nanoseconds / 1000, direction, transport, response ? "RESPONSE" : "QUERY",
         capture->ifindex, src, flow->sport, dst, flow->dport);
  if (capture->owner) {
    printf("  PID: %u  TID: %u  Comm: ", capture->owner->pid, capture->owner->tid);
    print_string(capture->owner->comm, DNS_COMM_LEN, false);
    putchar('\n');
  } else {
    puts("  Process: unknown");
  }
  printf("  TxnID: 0x%04x  Opcode: %u  RCODE: %s (%u)\n"
         "  Flags: AA=%u TC=%u RD=%u RA=%u AD=%u CD=%u\n"
         "  Counts: QD=%u AN=%u NS=%u AR=%u\n",
         msg->id, opcode, rcode_name(rcode), rcode, (msg->flags >> 10) & 1U, (msg->flags >> 9) & 1U,
         (msg->flags >> 8) & 1U, (msg->flags >> 7) & 1U, (msg->flags >> 5) & 1U,
         (msg->flags >> 4) & 1U, msg->questions, msg->answers, msg->authority, msg->additional);
}

static void print_question(const struct dns_question *question, bool json, unsigned int index) {
  if (json) {
    fputs(index == 0 ? "{\"name\":" : ",{\"name\":", stdout);
    print_string(question->name, sizeof(question->name), true);
    printf(",\"type\":%u,\"class\":%u}", question->type, question->class);
  } else {
    printf("  Query: %s  %s(%u) class=%u\n", question->name, type_name(question->type),
           question->type, question->class);
  }
}

static void print_answer(const struct dns_answer *answer, bool json, unsigned int index) {
  if (json) {
    fputs(index == 0 ? "{\"name\":" : ",{\"name\":", stdout);
    print_string(answer->name, sizeof(answer->name), true);
    printf(",\"type\":%u,\"class\":%u,\"ttl\":%" PRIu32 ",\"rdlength\":%u,\"value\":", answer->type,
           answer->class, answer->ttl, answer->size);
    if (answer->value[0] != '\0') {
      print_string(answer->value, sizeof(answer->value), true);
    } else {
      fputs("null", stdout);
    }
    putchar('}');
  } else {
    printf("    Answer: %s %s(%u) %s TTL=%" PRIu32 " rdlength=%u\n", answer->name,
           type_name(answer->type), answer->type, answer->value, answer->ttl, answer->size);
  }
}

bool dns_print_message(const struct dns_capture *capture, const uint8_t *data, size_t size) {
  struct dns_reader reader = {.data = data, .size = size};
  struct dns_message msg;
  if (!dns_read_header(&reader, &msg)) {
    return false;
  }
  bool malformed = false;
  bool limited = msg.questions > MAX_PRINTED_QUESTIONS || msg.answers > MAX_PRINTED_ANSWERS;
  print_header(capture, &msg);
  if (capture->json) {
    fputs(",\"questions\":[", stdout);
  }
  for (unsigned int i = 0; i < msg.questions && i < MAX_PRINTED_QUESTIONS; i++) {
    struct dns_question question;
    if (!dns_read_question(&reader, &question)) {
      malformed = true;
      break;
    }
    print_question(&question, capture->json, i);
  }
  if (capture->json) {
    fputs("],\"answers\":[", stdout);
  }
  if (!malformed && msg.questions <= MAX_PRINTED_QUESTIONS) {
    for (unsigned int i = 0; i < msg.answers && i < MAX_PRINTED_ANSWERS; i++) {
      struct dns_answer answer;
      if (!dns_read_answer(&reader, &answer)) {
        malformed = true;
        break;
      }
      print_answer(&answer, capture->json, i);
    }
  }
  if (capture->json) {
    printf("],\"malformed\":%s,\"record_limit_reached\":%s}\n", malformed ? "true" : "false",
           limited ? "true" : "false");
  } else if (malformed || limited) {
    puts(malformed ? "  Malformed DNS record" : "  Record display limit reached");
  }
  return !malformed;
}
