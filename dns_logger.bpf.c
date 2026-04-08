// SPDX-License-Identifier: GPL-3.0
// DNS Logger - eBPF kernel-side program (Kernel 6.x CO-RE)
//
// Hooks:
//   1. kprobe/udp_sendmsg  - captures PID/comm for outgoing DNS
//   2. kprobe/udp_recvmsg  - captures PID/comm for incoming DNS
//   3. socket filter        - parses DNS from all packets on the wire

#include "vmlinux.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

#define ETH_P_IP 0x0800
#define IPPROTO_UDP 17
#define DNS_PORT 53
#define MAX_DNS_NAME 128
#define MAX_DNS_PAYLOAD 512
#define TASK_COMM_LEN 16

enum dns_direction {
  DNS_DIR_OUTGOING = 0,
  DNS_DIR_INCOMING = 1,
};

struct dns_event {
  __u64 timestamp_ns;
  __u32 pid;
  __u32 tid;
  char comm[TASK_COMM_LEN];

  __u32 saddr;
  __u32 daddr;
  __u16 sport;
  __u16 dport;

  __u16 txn_id;
  __u8 qr;
  __u8 opcode;
  __u8 aa;
  __u8 tc;
  __u8 rd;
  __u8 ra;
  __u8 ad;
  __u8 cd;
  __u8 rcode;
  __u8 _pad1;
  __u16 qdcount;
  __u16 ancount;
  __u16 nscount;
  __u16 arcount;

  __u8 direction;
  __u8 _pad2;

  __u16 qname_len;
  __u8 qname[MAX_DNS_NAME];
  __u16 qtype;
  __u16 qclass;

  __u16 dns_payload_len;
  __u8 dns_payload[MAX_DNS_PAYLOAD];
};

struct {
  __uint(type, BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 1 << 24);
} dns_events SEC(".maps");

struct flow_key {
  __u32 saddr;
  __u32 daddr;
  __u16 sport;
  __u16 dport;
};

struct pid_info {
  __u32 pid;
  __u32 tid;
  char comm[TASK_COMM_LEN];
};

struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 8192);
  __type(key, struct flow_key);
  __type(value, struct pid_info);
} pid_map SEC(".maps");

// ----- kprobe hooks to capture PID/comm for DNS sockets -----

SEC("kprobe/udp_sendmsg")
int kprobe_udp_sendmsg(struct pt_regs *ctx) {
  struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);

  __u16 dport = 0;
  BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
  dport = bpf_ntohs(dport);

  __u16 sport = 0;
  BPF_CORE_READ_INTO(&sport, sk, __sk_common.skc_num);

  if (dport != DNS_PORT && sport != DNS_PORT) {
    return 0;
  }

  struct flow_key fk = {};
  BPF_CORE_READ_INTO(&fk.saddr, sk, __sk_common.skc_rcv_saddr);
  BPF_CORE_READ_INTO(&fk.daddr, sk, __sk_common.skc_daddr);
  fk.sport = sport;
  fk.dport = dport;

  __u64 pid_tgid = bpf_get_current_pid_tgid();
  struct pid_info info = {};
  info.pid = pid_tgid >> 32;
  info.tid = (__u32)pid_tgid;
  bpf_get_current_comm(&info.comm, sizeof(info.comm));

  bpf_map_update_elem(&pid_map, &fk, &info, BPF_ANY);
  return 0;
}

SEC("kprobe/udp_recvmsg")
int kprobe_udp_recvmsg(struct pt_regs *ctx) {
  struct sock *sk = (struct sock *)PT_REGS_PARM1(ctx);

  __u16 sport = 0;
  BPF_CORE_READ_INTO(&sport, sk, __sk_common.skc_num);
  __u16 dport = 0;
  BPF_CORE_READ_INTO(&dport, sk, __sk_common.skc_dport);
  dport = bpf_ntohs(dport);

  if (dport != DNS_PORT && sport != DNS_PORT) {
    return 0;
  }

  // For recvmsg, the local side is (rcv_saddr, num) and remote is (daddr,
  // dport) The packet on the wire has remote->local, so we key by the packet's
  // perspective
  struct flow_key fk = {};
  BPF_CORE_READ_INTO(&fk.daddr, sk, __sk_common.skc_rcv_saddr);
  BPF_CORE_READ_INTO(&fk.saddr, sk, __sk_common.skc_daddr);
  fk.dport = sport;
  fk.sport = dport;

  __u64 pid_tgid = bpf_get_current_pid_tgid();
  struct pid_info info = {};
  info.pid = pid_tgid >> 32;
  info.tid = (__u32)pid_tgid;
  bpf_get_current_comm(&info.comm, sizeof(info.comm));

  bpf_map_update_elem(&pid_map, &fk, &info, BPF_ANY);
  return 0;
}

// ----- Socket filter to parse DNS from all packets -----

SEC("socket")
int dns_socket_filter(struct __sk_buff *skb) {
  if (skb->len < 54) {
    return 0;
  }

  __u16 eth_proto;
  bpf_skb_load_bytes(skb, 12, &eth_proto, 2);
  if (bpf_ntohs(eth_proto) != ETH_P_IP) {
    return 0;
  }

  __u8 ip_ver_ihl;
  bpf_skb_load_bytes(skb, 14, &ip_ver_ihl, 1);
  __u8 ip_proto;
  bpf_skb_load_bytes(skb, 23, &ip_proto, 1);
  if (ip_proto != IPPROTO_UDP) {
    return 0;
  }

  __u32 ip_hdr_len = (ip_ver_ihl & 0x0F) * 4;
  if (ip_hdr_len < 20 || ip_hdr_len > 60) {
    return 0;
  }

  __u32 udp_off = 14 + ip_hdr_len;

  __u16 udp_sport_raw, udp_dport_raw, udp_len_raw;
  bpf_skb_load_bytes(skb, udp_off, &udp_sport_raw, 2);
  bpf_skb_load_bytes(skb, udp_off + 2, &udp_dport_raw, 2);
  bpf_skb_load_bytes(skb, udp_off + 4, &udp_len_raw, 2);
  __u32 udp_sport = bpf_ntohs(udp_sport_raw);
  __u32 udp_dport = bpf_ntohs(udp_dport_raw);
  __u32 udp_len = bpf_ntohs(udp_len_raw);

  if (udp_sport != DNS_PORT && udp_dport != DNS_PORT) {
    return 0;
  }

  if (udp_len <= 20) { // 8 (UDP hdr) + 12 (DNS hdr min)
    return 0;
  }

  __u32 dns_off = udp_off + 8;
  __u32 dns_len = udp_len - 8;
  if (dns_len < 12) {
    return 0;
  }

  struct dns_event *event = bpf_ringbuf_reserve(&dns_events, sizeof(*event), 0);
  if (!event) {
    return 0;
  }

  __builtin_memset(event, 0, sizeof(*event));

  event->timestamp_ns = bpf_ktime_get_ns();
  event->direction = (skb->pkt_type == 4) ? DNS_DIR_OUTGOING : DNS_DIR_INCOMING;

  // IP addresses
  bpf_skb_load_bytes(skb, 26, &event->saddr, 4);
  bpf_skb_load_bytes(skb, 30, &event->daddr, 4);
  event->sport = (__u16)udp_sport;
  event->dport = (__u16)udp_dport;

  // Read DNS header (12 bytes)
  __u8 dns_hdr[12];
  if (bpf_skb_load_bytes(skb, dns_off, dns_hdr, 12) < 0) {
    bpf_ringbuf_discard(event, 0);
    return 0;
  }

  event->txn_id = (__u16)(dns_hdr[0] << 8 | dns_hdr[1]);
  __u16 flags = (__u16)(dns_hdr[2] << 8 | dns_hdr[3]);
  event->qr = (flags >> 15) & 0x1;
  event->opcode = (flags >> 11) & 0xF;
  event->aa = (flags >> 10) & 0x1;
  event->tc = (flags >> 9) & 0x1;
  event->rd = (flags >> 8) & 0x1;
  event->ra = (flags >> 7) & 0x1;
  event->ad = (flags >> 5) & 0x1;
  event->cd = (flags >> 4) & 0x1;
  event->rcode = flags & 0xF;
  event->qdcount = (__u16)(dns_hdr[4] << 8 | dns_hdr[5]);
  event->ancount = (__u16)(dns_hdr[6] << 8 | dns_hdr[7]);
  event->nscount = (__u16)(dns_hdr[8] << 8 | dns_hdr[9]);
  event->arcount = (__u16)(dns_hdr[10] << 8 | dns_hdr[11]);

  // Copy raw DNS payload using cascading constant-size reads
  // The verifier requires constant size for bpf_skb_load_bytes
  __u16 copy_len = 0;
  if (dns_len >= MAX_DNS_PAYLOAD &&
      bpf_skb_load_bytes(skb, dns_off, event->dns_payload, MAX_DNS_PAYLOAD) == 0) {
    copy_len = MAX_DNS_PAYLOAD;
  } else if (dns_len >= 256 && bpf_skb_load_bytes(skb, dns_off, event->dns_payload, 256) == 0) {
    copy_len = 256;
  } else if (dns_len >= 128 && bpf_skb_load_bytes(skb, dns_off, event->dns_payload, 128) == 0) {
    copy_len = 128;
  } else if (dns_len >= 96 && bpf_skb_load_bytes(skb, dns_off, event->dns_payload, 96) == 0) {
    copy_len = 96;
  } else if (dns_len >= 64 && bpf_skb_load_bytes(skb, dns_off, event->dns_payload, 64) == 0) {
    copy_len = 64;
  } else if (dns_len >= 48 && bpf_skb_load_bytes(skb, dns_off, event->dns_payload, 48) == 0) {
    copy_len = 48;
  } else if (dns_len >= 32 && bpf_skb_load_bytes(skb, dns_off, event->dns_payload, 32) == 0) {
    copy_len = 32;
  } else if (dns_len >= 24 && bpf_skb_load_bytes(skb, dns_off, event->dns_payload, 24) == 0) {
    copy_len = 24;
  } else if (dns_len >= 16 && bpf_skb_load_bytes(skb, dns_off, event->dns_payload, 16) == 0) {
    copy_len = 16;
  } else if (bpf_skb_load_bytes(skb, dns_off, event->dns_payload, 12) == 0) {
    copy_len = 12;
  }
  event->dns_payload_len = copy_len;

  // Read question section (QNAME + QTYPE/QCLASS) directly from SKB
  // This is independent of the dns_payload buffer to avoid copy_len truncation
  __u16 qname_len = 0;
  if (dns_len > 12) {
    __u8 q_buf[128];
    __u32 q_off = dns_off + 12;
    __u32 q_avail = dns_len - 12;
    int q_got = 0;

    if (q_avail >= 128 && bpf_skb_load_bytes(skb, q_off, q_buf, 128) == 0) {
      q_got = 128;
    } else if (q_avail >= 96 && bpf_skb_load_bytes(skb, q_off, q_buf, 96) == 0) {
      q_got = 96;
    } else if (q_avail >= 64 && bpf_skb_load_bytes(skb, q_off, q_buf, 64) == 0) {
      q_got = 64;
    } else if (q_avail >= 48 && bpf_skb_load_bytes(skb, q_off, q_buf, 48) == 0) {
      q_got = 48;
    } else if (q_avail >= 32 && bpf_skb_load_bytes(skb, q_off, q_buf, 32) == 0) {
      q_got = 32;
    } else if (q_avail >= 16 && bpf_skb_load_bytes(skb, q_off, q_buf, 16) == 0) {
      q_got = 16;
    } else if (q_avail >= 8 && bpf_skb_load_bytes(skb, q_off, q_buf, 8) == 0) {
      q_got = 8;
    } else if (q_avail >= 4 && bpf_skb_load_bytes(skb, q_off, q_buf, 4) == 0) {
      q_got = 4;
    }

    if (q_got > 0) {
      // Scan for QNAME end (null or compression pointer)
      for (int i = 0; i < 124; i++) {
        if (i >= q_got) {
          break;
        }
        if (i < MAX_DNS_NAME) {
          event->qname[i] = q_buf[i];
        }
        if (q_buf[i] == 0) {
          qname_len = i + 1;
          break;
        }
        if ((q_buf[i] & 0xC0) == 0xC0) {
          if (i + 1 < 124 && i + 1 < MAX_DNS_NAME && i + 1 < q_got) {
            event->qname[i + 1] = q_buf[i + 1];
          }
          qname_len = i + 2;
          break;
        }
      }
      event->qname_len = qname_len;

      // Read QTYPE/QCLASS from the same buffer if available
      if (qname_len > 0 && (__u32)(qname_len + 3) < (__u32)q_got) {
        event->qtype = (__u16)(q_buf[qname_len] << 8 | q_buf[qname_len + 1]);
        event->qclass = (__u16)(q_buf[qname_len + 2] << 8 | q_buf[qname_len + 3]);
      }
    }

    // If QNAME extends beyond cascade bucket, scan remaining bytes from SKB
    if (qname_len == 0 && q_got > 0) {
      for (int i = 0; i < 32; i++) {
        __u32 idx = (__u32)q_got + (__u32)i;
        if (idx >= q_avail || idx >= MAX_DNS_NAME) {
          break;
        }
        __u8 b;
        if (bpf_skb_load_bytes(skb, q_off + idx, &b, 1) < 0) {
          break;
        }
        event->qname[idx] = b;
        if (b == 0) {
          qname_len = (__u16)(idx + 1);
          event->qname_len = qname_len;
          break;
        }
        if ((b & 0xC0) == 0xC0) {
          if (idx + 1 < MAX_DNS_NAME) {
            __u8 b2;
            if (bpf_skb_load_bytes(skb, q_off + idx + 1, &b2, 1) == 0) {
              event->qname[idx + 1] = b2;
            }
          }
          qname_len = (__u16)(idx + 2);
          event->qname_len = qname_len;
          break;
        }
      }
    }
  }

  // Fallback: if QTYPE not captured, read directly from SKB
  if (qname_len > 0 && event->qtype == 0) {
    __u32 qt_skb_off = dns_off + 12 + (__u32)qname_len;
    __u8 qt_buf[4];
    if (bpf_skb_load_bytes(skb, qt_skb_off, qt_buf, 4) == 0) {
      event->qtype = (__u16)(qt_buf[0] << 8 | qt_buf[1]);
      event->qclass = (__u16)(qt_buf[2] << 8 | qt_buf[3]);
    }
  }

  // Look up PID info via flow key
  struct flow_key fk = {};
  fk.saddr = event->saddr;
  fk.daddr = event->daddr;
  fk.sport = event->sport;
  fk.dport = event->dport;
  struct pid_info *pinfo = bpf_map_lookup_elem(&pid_map, &fk);
  if (pinfo) {
    event->pid = pinfo->pid;
    event->tid = pinfo->tid;
    __builtin_memcpy(event->comm, pinfo->comm, TASK_COMM_LEN);
  }

  bpf_ringbuf_submit(event, 0);
  return 0;
}

// NOLINTNEXTLINE(readability-identifier-naming)
char LICENSE[] SEC("license") = "GPL";
