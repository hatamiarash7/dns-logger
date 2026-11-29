// SPDX-License-Identifier: GPL-3.0
#ifndef DNS_LOGGER_FORWARD_H
#define DNS_LOGGER_FORWARD_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

struct dns_forward_config {
  char host[256];
  char service[6];
  bool tcp;
  size_t buffer_bytes;
  size_t udp_max_bytes;
  unsigned int drain_ms;
};

enum dns_forward_drop {
  DNS_FORWARD_QUEUE,
  DNS_FORWARD_OVERSIZE,
  DNS_FORWARD_SERIALIZE,
  DNS_FORWARD_SEND,
  DNS_FORWARD_SHUTDOWN,
  DNS_FORWARD_DROP_COUNT
};

struct dns_forward_stats {
  uint64_t offered;
  uint64_t socket_records;
  uint64_t socket_bytes;
  uint64_t connection_attempts;
  uint64_t connection_failures;
  uint64_t resolution_failures;
  uint64_t send_errors;
  uint64_t drops[DNS_FORWARD_DROP_COUNT];
};

struct dns_forward;

void dns_forward_defaults(struct dns_forward_config *config);
bool dns_forward_endpoint(struct dns_forward_config *config, const char *url);
bool dns_forward_number(const char *text, uint64_t min, uint64_t max, uint64_t *value);
struct dns_forward *dns_forward_start(const struct dns_forward_config *config);
// Takes ownership of a whole serialized record. NULL records count serialization failure.
void dns_forward_submit(struct dns_forward *forward, char *text, size_t length);
void dns_forward_snapshot(struct dns_forward *forward, struct dns_forward_stats *stats);
// Stops the sender, drains within the configured deadline, and releases all queue state.
void dns_forward_stop(struct dns_forward *forward, struct dns_forward_stats *stats);
void dns_forward_print_stats(FILE *file, const struct dns_forward_stats *stats);

#endif
