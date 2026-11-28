// SPDX-License-Identifier: GPL-3.0
#ifndef DNS_LOGGER_WIRE_H
#define DNS_LOGGER_WIRE_H

#include <linux/types.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "event.h"

#define DNS_HEADER_SIZE 12
#define DNS_NAME_TEXT_SIZE 1024
#define DNS_MAX_MESSAGE 65535
#define TCP_FIN 0x01
#define TCP_SYN 0x02
#define TCP_RST 0x04
#define TCP_ACK 0x10

struct dns_packet {
  struct dns_flow flow;
  const uint8_t *payload;
  size_t size;
  uint32_t seq;
  uint8_t tcp_flags;
};

struct dns_message {
  uint16_t id;
  uint16_t flags;
  uint16_t questions;
  uint16_t answers;
  uint16_t authority;
  uint16_t additional;
};

struct dns_question {
  char name[DNS_NAME_TEXT_SIZE];
  uint16_t type;
  uint16_t class;
};

struct dns_answer {
  char name[DNS_NAME_TEXT_SIZE];
  char value[DNS_NAME_TEXT_SIZE];
  uint32_t ttl;
  uint16_t type;
  uint16_t class;
  uint16_t size;
};

struct dns_reader {
  const uint8_t *data;
  size_t size;
  size_t offset;
};

bool dns_parse_packet(const uint8_t *data, size_t size, struct dns_packet *packet);
bool dns_read_header(struct dns_reader *reader, struct dns_message *message);
bool dns_read_question(struct dns_reader *reader, struct dns_question *question);
bool dns_read_answer(struct dns_reader *reader, struct dns_answer *answer);
uint16_t dns_read_u16(const uint8_t *data);
uint64_t dns_flow_hash(const struct dns_flow *flow);

#endif
