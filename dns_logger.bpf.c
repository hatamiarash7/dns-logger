// SPDX-License-Identifier: GPL-3.0
#include "vmlinux.h" // Keep first: libbpf and event.h use its kernel types.

#include "event.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define ETH_IPV4 0x0800
#define ETH_IPV6 0x86dd
#define VLAN_8021Q 0x8100
#define VLAN_8021AD 0x88a8
#define AF_INET_VALUE 2
#define AF_INET6_VALUE 10

// Socket filters on Linux 5.8 cannot use direct data/data_end access or
// bpf_skb_load_bytes. These classic packet loads work on nonlinear SKBs, too.
__u64 load_byte(void *skb, __u64 off) __asm__("llvm.bpf.load.byte");
__u64 load_half(void *skb, __u64 off) __asm__("llvm.bpf.load.half");
__u64 load_word(void *skb, __u64 off) __asm__("llvm.bpf.load.word");

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 1 << 20);
} owners SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
} owner_drops SEC(".maps");

const volatile __u32 capture_netns;

static __always_inline void publish_owner(struct dns_owner *owner, struct sock *sk) {
  if (bpf_core_field_exists(sk->__sk_common.skc_net.net)) {
    owner->netns = BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);
  }
  if (!capture_netns || owner->netns != capture_netns) {
    return;
  }
  struct task_struct *task = (void *)bpf_get_current_task();
  if (!BPF_CORE_READ(task, mm)) {
    return;
  }
  __u64 id = bpf_get_current_pid_tgid();
  owner->timestamp_ns = bpf_ktime_get_ns();
  owner->pid = id >> 32;
  owner->tid = (__u32)id;
  bpf_get_current_comm(owner->comm, sizeof(owner->comm));
  if (bpf_ringbuf_output(&owners, owner, sizeof(*owner), 0) != 0) {
    __u32 zero = 0;
    __u64 *drops = bpf_map_lookup_elem(&owner_drops, &zero);
    if (drops) {
      __sync_fetch_and_add(drops, 1);
    }
  }
}

// UDP's sendmsg entry may precede autobind/routing and may have no peer for
// sendto(). Use the headers prepared by the IP stack instead.
static __always_inline int udp_owner(struct sk_buff *skb, __u8 family) {
  struct sock *sk = BPF_CORE_READ(skb, sk);
  if (!sk || BPF_CORE_READ_BITFIELD_PROBED(sk, sk_protocol) != DNS_UDP) {
    return 0;
  }

  unsigned char *head = BPF_CORE_READ(skb, head);
  __u16 network = BPF_CORE_READ(skb, network_header);
  __u16 transport = BPF_CORE_READ(skb, transport_header);
  __be16 ports[2] = {};
  if (bpf_probe_read_kernel(ports, sizeof(ports), head + transport) != 0) {
    return 0;
  }

  struct dns_owner owner = {};
  owner.flow.sport = bpf_ntohs(ports[0]);
  owner.flow.dport = bpf_ntohs(ports[1]);
  if (owner.flow.sport != DNS_PORT && owner.flow.dport != DNS_PORT) {
    return 0;
  }
  owner.flow.family = family;
  owner.flow.protocol = DNS_UDP;
  if (family == DNS_IPV4) {
    if (bpf_probe_read_kernel(owner.flow.src, 4, head + network + 12) != 0 ||
        bpf_probe_read_kernel(owner.flow.dst, 4, head + network + 16) != 0) {
      return 0;
    }
  } else {
    if (bpf_probe_read_kernel(owner.flow.src, 16, head + network + 8) != 0 ||
        bpf_probe_read_kernel(owner.flow.dst, 16, head + network + 24) != 0) {
      return 0;
    }
  }
  publish_owner(&owner, sk);
  return 0;
}

SEC("kprobe/ip_send_skb")
int BPF_KPROBE(trace_ipv4_send, struct net *net, struct sk_buff *skb) {
  (void)ctx;
  (void)net;
  return udp_owner(skb, DNS_IPV4);
}

SEC("kprobe/ip6_send_skb")
int BPF_KPROBE(trace_ipv6_send, struct sk_buff *skb) {
  (void)ctx;
  return udp_owner(skb, DNS_IPV6);
}

SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(trace_tcp_send, struct sock *sk) {
  (void)ctx;
  struct dns_owner owner = {};
  owner.flow.sport = BPF_CORE_READ(sk, __sk_common.skc_num);
  owner.flow.dport = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
  if (owner.flow.sport != DNS_PORT && owner.flow.dport != DNS_PORT) {
    return 0;
  }
  owner.flow.protocol = DNS_TCP;
  __u16 family = BPF_CORE_READ(sk, __sk_common.skc_family);
  if (family == AF_INET_VALUE) {
    owner.flow.family = DNS_IPV4;
    if (BPF_CORE_READ_INTO((__be32 *)owner.flow.src, sk, __sk_common.skc_rcv_saddr) != 0 ||
        BPF_CORE_READ_INTO((__be32 *)owner.flow.dst, sk, __sk_common.skc_daddr) != 0) {
      return 0;
    }
  } else if (family == AF_INET6_VALUE && bpf_core_field_exists(sk->__sk_common.skc_v6_daddr) &&
             bpf_core_field_exists(sk->__sk_common.skc_v6_rcv_saddr)) {
    owner.flow.family = DNS_IPV6;
    if (BPF_CORE_READ_INTO((struct in6_addr *)owner.flow.src, sk, __sk_common.skc_v6_rcv_saddr) !=
            0 ||
        BPF_CORE_READ_INTO((struct in6_addr *)owner.flow.dst, sk, __sk_common.skc_v6_daddr) != 0) {
      return 0;
    }
    // Native IPv6 sockets can hold sentinel values in skc_daddr. Check the
    // actual peer address before treating a dual-stack socket as IPv4.
    if (owner.flow.dst[0] == 0 && owner.flow.dst[1] == 0 && owner.flow.dst[2] == 0 &&
        owner.flow.dst[3] == 0 && owner.flow.dst[4] == 0 && owner.flow.dst[5] == 0 &&
        owner.flow.dst[6] == 0 && owner.flow.dst[7] == 0 && owner.flow.dst[8] == 0 &&
        owner.flow.dst[9] == 0 && owner.flow.dst[10] == 0xff && owner.flow.dst[11] == 0xff) {
      owner.flow.family = DNS_IPV4;
      __builtin_memcpy(owner.flow.src, owner.flow.src + 12, 4);
      __builtin_memcpy(owner.flow.dst, owner.flow.dst + 12, 4);
      __builtin_memset(owner.flow.src + 4, 0, 12);
      __builtin_memset(owner.flow.dst + 4, 0, 12);
    }
  } else {
    return 0;
  }
  publish_owner(&owner, sk);
  return 0;
}

static __always_inline int is_vlan(__u32 protocol) {
  return protocol == VLAN_8021Q || protocol == VLAN_8021AD;
}

SEC("socket")
int dns_socket_filter(struct __sk_buff *skb) {
  // Use absolute loads for the ordinary Ethernet case, including loopback.
  __u32 protocol = load_half(skb, 12);
  __u32 l4;
  if (protocol == ETH_IPV4) {
    __u32 version_and_ihl = load_byte(skb, 14);
    __u32 ihl = (version_and_ihl & 15) * 4;
    if ((version_and_ihl & 0xf0) != 0x40 || ihl < 20 || (load_half(skb, 20) & 0x3fff) != 0) {
      return 0;
    }
    protocol = load_byte(skb, 23);
    if (protocol != DNS_UDP && protocol != DNS_TCP) {
      return 0;
    }
    l4 = 14 + ihl;
  } else if (protocol == ETH_IPV6) {
    protocol = load_byte(skb, 20);
    l4 = 54;
  } else {
    __u32 l3 = 14;
#pragma unroll
    for (int i = 0; i < 2; i++) {
      if (!is_vlan(protocol)) {
        break;
      }
      protocol = load_half(skb, l3 + 2);
      l3 += 4;
    }
    if (l3 == 14) {
      return 0;
    }
    if (protocol == ETH_IPV4) {
      __u32 ihl = (load_byte(skb, l3) & 15) * 4;
      if (ihl < 20 || (load_half(skb, l3 + 6) & 0x3fff) != 0) {
        return 0;
      }
      protocol = load_byte(skb, l3 + 9);
      if (protocol != DNS_UDP && protocol != DNS_TCP) {
        return 0;
      }
      l4 = l3 + ihl;
    } else if (protocol == ETH_IPV6) {
      protocol = load_byte(skb, l3 + 6);
      l4 = l3 + 40;
    } else {
      return 0;
    }
  }

  // Bounded walk of Hop-by-Hop, Routing, Destination Options and AH. For IPv4
  // only UDP and TCP are valid here; the userspace parser enforces that too.
#pragma unroll
  for (int i = 0; i < 4; i++) {
    if (protocol != 0 && protocol != 43 && protocol != 60 && protocol != 51) {
      break;
    }
    __u32 units = load_byte(skb, l4 + 1);
    __u32 size = protocol == 51 ? (units + 2) * 4 : (units + 1) * 8;
    protocol = load_byte(skb, l4);
    l4 += size;
  }
  if (protocol != DNS_UDP && protocol != DNS_TCP) {
    return 0;
  }
  __u32 ports = load_word(skb, l4);
  if (ports >> 16 != DNS_PORT && (ports & 0xffff) != DNS_PORT) {
    return 0;
  }
  return (int)skb->len;
}

// NOLINTNEXTLINE(readability-identifier-naming)
char LICENSE[] SEC("license") = "GPL";
