// SPDX-License-Identifier: GPL-3.0
#include "wire.h"

#include <arpa/inet.h>
#include <string.h>

uint16_t dns_read_u16(const uint8_t *data) {
  return (uint16_t)((uint16_t)data[0] << 8 | data[1]);
}

static uint32_t read_u32(const uint8_t *data) {
  return (uint32_t)dns_read_u16(data) << 16 | dns_read_u16(data + 2);
}

uint64_t dns_flow_hash(const struct dns_flow *flow) {
  const unsigned char *data = (const unsigned char *)flow;
  uint64_t hash = UINT64_C(14695981039346656037);
  for (size_t i = 0; i < sizeof(*flow); i++) {
    hash = (hash ^ data[i]) * UINT64_C(1099511628211);
  }
  return hash;
}

bool dns_parse_packet(const uint8_t *data, size_t size, struct dns_packet *packet) {
  if (size < 14) {
    return false;
  }
  *packet = (struct dns_packet){0};
  size_t offset = 14;
  uint16_t ether = dns_read_u16(data + 12);
  for (unsigned int i = 0; i < 2 && (ether == 0x8100 || ether == 0x88a8); i++) {
    if (size - offset < 4) {
      return false;
    }
    ether = dns_read_u16(data + offset + 2);
    offset += 4;
  }

  const uint8_t *ip = data + offset;
  size_t remain = size - offset;
  size_t header;
  uint8_t protocol;
  if (ether == 0x0800) {
    if (remain < 20 || ip[0] >> 4 != DNS_IPV4 || (dns_read_u16(ip + 6) & 0x3fff) != 0) {
      return false;
    }
    header = (size_t)(ip[0] & 15) * 4;
    if (header < 20) {
      return false;
    }
    size_t ip_size = dns_read_u16(ip + 2);
    if (ip_size > remain || ip_size < header) {
      return false;
    }
    remain = ip_size - header;
    protocol = ip[9];
    packet->flow.family = DNS_IPV4;
    memcpy(packet->flow.src, ip + 12, 4);
    memcpy(packet->flow.dst, ip + 16, 4);
  } else if (ether == 0x86dd) {
    if (remain < 40 || ip[0] >> 4 != DNS_IPV6 || dns_read_u16(ip + 4) > remain - 40) {
      return false;
    }
    header = 40;
    remain = dns_read_u16(ip + 4);
    protocol = ip[6];
    packet->flow.family = DNS_IPV6;
    memcpy(packet->flow.src, ip + 8, 16);
    memcpy(packet->flow.dst, ip + 24, 16);
    for (unsigned int i = 0;
         i < 4 && (protocol == 0 || protocol == 43 || protocol == 60 || protocol == 51); i++) {
      if (remain < 2) {
        return false;
      }
      const uint8_t *ex = ip + header;
      size_t ex_size = protocol == 51 ? ((size_t)ex[1] + 2) * 4 : ((size_t)ex[1] + 1) * 8;
      if (ex_size > remain) {
        return false;
      }
      protocol = ex[0];
      header += ex_size;
      remain -= ex_size;
    }
  } else {
    return false;
  }

  const uint8_t *transport = ip + header;
  if (protocol == DNS_UDP && remain >= 8) {
    size_t udp_size = dns_read_u16(transport + 4);
    if (udp_size < 8 + DNS_HEADER_SIZE || udp_size > remain) {
      return false;
    }
    packet->payload = transport + 8;
    packet->size = udp_size - 8;
  } else if (protocol == DNS_TCP && remain >= 20) {
    size_t tcp_header = (size_t)(transport[12] >> 4) * 4;
    if (tcp_header < 20 || tcp_header > remain) {
      return false;
    }
    packet->payload = transport + tcp_header;
    packet->size = remain - tcp_header;
    packet->seq = read_u32(transport + 4);
    packet->tcp_flags = transport[13];
  } else {
    return false;
  }

  packet->flow.protocol = protocol;
  packet->flow.sport = dns_read_u16(transport);
  packet->flow.dport = dns_read_u16(transport + 2);
  return packet->flow.sport == DNS_PORT || packet->flow.dport == DNS_PORT;
}

// Compression pointers must point backward. A jump budget also bounds malformed
// chains whose labels lead back to an earlier pointer. The original field's
// bounds apply until the first jump (especially for CNAME RDLENGTH).
static bool read_name(struct dns_reader *reader, size_t end, char *out) {
  size_t pos = reader->offset;
  size_t written = 0;
  size_t wire_size = 1;
  unsigned int jumps = 0;
  while (pos < end) {
    uint8_t label = reader->data[pos++];
    if (label == 0) {
      if (jumps == 0) {
        reader->offset = pos;
      }
      if (written == 0) {
        out[written++] = '.';
      }
      out[written] = '\0';
      return true;
    }
    if ((label & 0xc0) == 0xc0) {
      if (pos == end || jumps == 32) {
        return false;
      }
      size_t target = (size_t)(label & 0x3f) * 256 + reader->data[pos];
      if (target < DNS_HEADER_SIZE || target >= pos - 1) {
        return false;
      }
      if (jumps++ == 0) {
        reader->offset = pos + 1;
      }
      end = pos - 1;
      pos = target;
      continue;
    }
    if (label > 63 || label > end - pos || wire_size + 1 + label > 255) {
      return false;
    }
    wire_size += 1 + label;
    if (written != 0) {
      out[written++] = '.';
    }
    for (unsigned int i = 0; i < label; i++) {
      uint8_t byte = reader->data[pos++];
      if (byte < 33 || byte > 126 || byte == '.' || byte == '\\') {
        // A legal DNS label can contain any byte. Escape log control characters.
        out[written++] = '\\';
        out[written++] = (char)('0' + byte / 100);
        out[written++] = (char)('0' + byte / 10 % 10);
        out[written++] = (char)('0' + byte % 10);
      } else {
        out[written++] = (char)byte;
      }
    }
  }
  return false;
}

bool dns_read_header(struct dns_reader *reader, struct dns_message *message) {
  if (reader->size < DNS_HEADER_SIZE) {
    return false;
  }
  const uint8_t *data = reader->data;
  *message = (struct dns_message){.id = dns_read_u16(data),
                                  .flags = dns_read_u16(data + 2),
                                  .questions = dns_read_u16(data + 4),
                                  .answers = dns_read_u16(data + 6),
                                  .authority = dns_read_u16(data + 8),
                                  .additional = dns_read_u16(data + 10)};
  reader->offset = DNS_HEADER_SIZE;
  return true;
}

bool dns_read_question(struct dns_reader *reader, struct dns_question *question) {
  if (!read_name(reader, reader->size, question->name) || reader->size - reader->offset < 4) {
    return false;
  }
  question->type = dns_read_u16(reader->data + reader->offset);
  question->class = dns_read_u16(reader->data + reader->offset + 2);
  reader->offset += 4;
  return true;
}

bool dns_read_answer(struct dns_reader *reader, struct dns_answer *answer) {
  if (!read_name(reader, reader->size, answer->name) || reader->size - reader->offset < 10) {
    return false;
  }
  const uint8_t *fields = reader->data + reader->offset;
  answer->type = dns_read_u16(fields);
  answer->class = dns_read_u16(fields + 2);
  answer->ttl = read_u32(fields + 4);
  answer->size = dns_read_u16(fields + 8);
  reader->offset += 10;
  if (answer->size > reader->size - reader->offset) {
    return false;
  }
  size_t end = reader->offset + answer->size;
  answer->value[0] = '\0';
  if (answer->type == 1 && answer->class == 1 && answer->size == 4) {
    if (!inet_ntop(AF_INET, reader->data + reader->offset, answer->value, sizeof(answer->value))) {
      return false;
    }
  } else if (answer->type == 28 && answer->class == 1 && answer->size == 16) {
    if (!inet_ntop(AF_INET6, reader->data + reader->offset, answer->value, sizeof(answer->value))) {
      return false;
    }
  } else if (answer->type == 5 &&
             (!read_name(reader, end, answer->value) || reader->offset != end)) {
    return false;
  }
  reader->offset = end;
  return true;
}
