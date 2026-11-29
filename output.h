// SPDX-License-Identifier: GPL-3.0
#ifndef DNS_LOGGER_OUTPUT_H
#define DNS_LOGGER_OUTPUT_H

#include "wire.h"
#include <stdio.h>

struct dns_capture {
  const struct dns_flow *flow;
  const struct dns_owner *owner;
  uint32_t seconds;
  uint32_t nanoseconds;
  unsigned int ifindex;
  bool outgoing;
  bool json;
};

bool dns_print_message(const struct dns_capture *capture, const uint8_t *data, size_t size);
// Return value describes DNS parsing; callers check ferror separately for output failures.
bool dns_write_message(FILE *file, const struct dns_capture *capture, const uint8_t *data,
                       size_t size);
// Caller owns *text. A short DNS header produces no record. Output errors return -1.
int dns_json_message(const struct dns_capture *capture, const uint8_t *data, size_t size,
                     char **text, size_t *length, bool *valid);
#endif
