// SPDX-License-Identifier: GPL-3.0
#ifndef DNS_LOGGER_OUTPUT_H
#define DNS_LOGGER_OUTPUT_H

#include "wire.h"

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
#endif
