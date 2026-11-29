// SPDX-License-Identifier: GPL-3.0
#ifndef DNS_LOGGER_OPTIONS_H
#define DNS_LOGGER_OPTIONS_H

#include "forward.h"

struct dns_options {
  struct dns_forward_config forward;
  const char *interface;
  bool forwarding;
  bool local;
  bool json;
};

// 0: run, 1: help printed, -1: invalid arguments.
int dns_options_parse(int argc, char **argv, struct dns_options *options);

#endif
