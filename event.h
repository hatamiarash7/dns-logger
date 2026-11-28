// SPDX-License-Identifier: GPL-3.0
#ifndef DNS_LOGGER_EVENT_H
#define DNS_LOGGER_EVENT_H

// Include vmlinux.h (BPF) or linux/types.h (userspace) first.
#define DNS_PORT 53
#define DNS_IPV4 4
#define DNS_IPV6 6
#define DNS_TCP 6
#define DNS_UDP 17
#define DNS_COMM_LEN 16

struct dns_flow {
  __u8 src[16];
  __u8 dst[16];
  __u16 sport;
  __u16 dport;
  __u8 family;
  __u8 protocol;
  __u8 reserved[2];
};

struct dns_owner {
  struct dns_flow flow;
  __u64 timestamp_ns;
  __u32 pid;
  __u32 tid;
  char comm[DNS_COMM_LEN];
  __u32 netns;
  __u32 reserved;
};

_Static_assert(sizeof(struct dns_flow) == 40, "unexpected flow layout");
_Static_assert(sizeof(struct dns_owner) == 80, "unexpected owner layout");
#endif
