// SPDX-License-Identifier: GPL-2.0
// DNS Logger - User-space loader and event printer

#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#include "dns_logger.skel.h"
#include <bpf/libbpf.h>

#define MAX_DNS_NAME 128
#define MAX_DNS_PAYLOAD 512
#define TASK_COMM_LEN 16

// Must match the kernel-side struct exactly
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

static volatile sig_atomic_t exiting = 0;

static void sig_handler(int sig) {
  (void)sig;
  exiting = 1;
}

static const char *rcode_str(__u8 rcode) {
  switch (rcode) {
  case 0:
    return "NOERROR";
  case 1:
    return "FORMERR";
  case 2:
    return "SERVFAIL";
  case 3:
    return "NXDOMAIN";
  case 4:
    return "NOTIMP";
  case 5:
    return "REFUSED";
  case 6:
    return "YXDOMAIN";
  case 7:
    return "YXRRSET";
  case 8:
    return "NXRRSET";
  case 9:
    return "NOTAUTH";
  case 10:
    return "NOTZONE";
  default:
    return "UNKNOWN";
  }
}

static const char *opcode_str(__u8 opcode) {
  switch (opcode) {
  case 0:
    return "QUERY";
  case 1:
    return "IQUERY";
  case 2:
    return "STATUS";
  case 4:
    return "NOTIFY";
  case 5:
    return "UPDATE";
  default:
    return "UNKNOWN";
  }
}

static const char *qtype_str(__u16 qtype) {
  switch (qtype) {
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
  case 35:
    return "NAPTR";
  case 43:
    return "DS";
  case 46:
    return "RRSIG";
  case 47:
    return "NSEC";
  case 48:
    return "DNSKEY";
  case 50:
    return "NSEC3";
  case 65:
    return "HTTPS";
  case 252:
    return "AXFR";
  case 255:
    return "ANY";
  default:
    return "OTHER";
  }
}

static const char *qclass_str(__u16 qclass) {
  switch (qclass) {
  case 1:
    return "IN";
  case 3:
    return "CH";
  case 4:
    return "HS";
  case 255:
    return "ANY";
  default:
    return "??";
  }
}

// Decode DNS wire-format QNAME into dotted notation
static void decode_qname(const __u8 *qname, __u16 qname_len, char *out, size_t out_sz) {
  size_t pos = 0;
  size_t out_pos = 0;

  while (pos < qname_len && out_pos < out_sz - 1) {
    __u8 label_len = qname[pos];
    if (label_len == 0) {
      break;
    }
    if ((label_len & 0xC0) == 0xC0) {
      // Compression pointer
      if (out_pos > 0 && out_pos < out_sz - 1) {
        out[out_pos++] = '.';
      }
      (void)snprintf(out + out_pos, out_sz - out_pos, "<ptr>");
      return;
    }
    if (label_len > 63) {
      break;
    }
    pos++;
    if (out_pos > 0 && out_pos < out_sz - 1) {
      out[out_pos++] = '.';
    }
    for (__u8 i = 0; i < label_len && pos < qname_len && out_pos < out_sz - 1; i++, pos++) {
      out[out_pos++] = (char)qname[pos];
    }
  }
  out[out_pos] = '\0';
  if (out_pos == 0) {
    (void)snprintf(out, out_sz, ".");
  }
}

// Parse and print answer records from raw DNS payload
static void print_answers(const __u8 *payload, __u16 payload_len, __u16 qdcount, __u16 ancount) {
  if (payload_len < 12 || ancount == 0) {
    return;
  }

  size_t off = 12;

  // Skip question section
  for (int q = 0; q < qdcount && off < payload_len; q++) {
    while (off < payload_len) {
      __u8 len = payload[off];
      if (len == 0) {
        off++;
        break;
      }
      if ((len & 0xC0) == 0xC0) {
        off += 2;
        goto skip_qt;
      }
      off += 1 + len;
    }
  skip_qt:
    off += 4; // QTYPE + QCLASS
  }

  for (int a = 0; a < ancount && off + 10 < payload_len; a++) {
    // Skip NAME
    while (off < payload_len) {
      __u8 len = payload[off];
      if (len == 0) {
        off++;
        break;
      }
      if ((len & 0xC0) == 0xC0) {
        off += 2;
        break;
      }
      off += 1 + len;
    }

    if (off + 10 > payload_len) {
      break;
    }

    __u16 rtype = (__u16)(payload[off] << 8 | payload[off + 1]);
    __u32 ttl = (__u32)(payload[off + 4] << 24 | payload[off + 5] << 16 | payload[off + 6] << 8 |
                        payload[off + 7]);
    __u16 rdlen = (__u16)(payload[off + 8] << 8 | payload[off + 9]);
    off += 10;

    if (off + rdlen > payload_len) {
      break;
    }

    if (rtype == 1 && rdlen == 4) {
      char ip[INET_ADDRSTRLEN];
      struct in_addr addr;
      memcpy(&addr, payload + off, 4);
      inet_ntop(AF_INET, &addr, ip, sizeof(ip));
      (void)printf("    Answer: A %s (TTL %u)\n", ip, ttl);
    } else if (rtype == 28 && rdlen == 16) {
      char ip6[INET6_ADDRSTRLEN];
      struct in6_addr addr6;
      memcpy(&addr6, payload + off, 16);
      inet_ntop(AF_INET6, &addr6, ip6, sizeof(ip6));
      (void)printf("    Answer: AAAA %s (TTL %u)\n", ip6, ttl);
    } else if (rtype == 5) {
      // CNAME - simple decode with pointer following
      char cname[256] = {};
      size_t cpos = off;
      size_t cout = 0;
      while (cpos < (size_t)(off + rdlen) && cout < sizeof(cname) - 1) {
        __u8 ll = payload[cpos];
        if (ll == 0) {
          break;
        }
        if ((ll & 0xC0) == 0xC0) {
          if (cpos + 1 >= payload_len) {
            break;
          }
          size_t ptr_off = ((__u16)(ll & 0x3F) << 8) | payload[cpos + 1];
          if (ptr_off >= payload_len) {
            break;
          }
          cpos = ptr_off;
          continue;
        }
        cpos++;
        if (cout > 0) {
          cname[cout++] = '.';
        }
        for (__u8 k = 0; k < ll && cpos < payload_len && cout < sizeof(cname) - 1; k++, cpos++) {
          cname[cout++] = (char)payload[cpos];
        }
      }
      cname[cout] = '\0';
      (void)printf("    Answer: CNAME %s (TTL %u)\n", cname, ttl);
    } else {
      (void)printf("    Answer: type=%s(%u) rdlen=%u (TTL %u)\n", qtype_str(rtype), rtype, rdlen,
                   ttl);
    }
    off += rdlen;
  }
}

static int handle_event(void *ctx, void *data, size_t data_sz) {
  (void)ctx;
  if (data_sz < sizeof(struct dns_event)) {
    return 0;
  }

  const struct dns_event *e = data;

  // Convert BPF monotonic timestamp to wall clock
  struct timespec ts, mono;
  (void)clock_gettime(CLOCK_REALTIME, &ts);
  (void)clock_gettime(CLOCK_MONOTONIC, &mono);
  __u64 mono_ns = (__u64)mono.tv_sec * 1000000000ULL + mono.tv_nsec;
  __s64 delta = (__s64)mono_ns - (__s64)e->timestamp_ns;

  time_t wall_sec = ts.tv_sec - (delta / 1000000000LL);
  long wall_nsec = ts.tv_nsec - (delta % 1000000000LL);
  if (wall_nsec < 0) {
    wall_sec--;
    wall_nsec += 1000000000L;
  }

  struct tm tm;
  (void)localtime_r(&wall_sec, &tm);
  char time_buf[64];
  (void)strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", &tm);

  char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];
  struct in_addr sa = {.s_addr = e->saddr};
  struct in_addr da = {.s_addr = e->daddr};
  inet_ntop(AF_INET, &sa, src_ip, sizeof(src_ip));
  inet_ntop(AF_INET, &da, dst_ip, sizeof(dst_ip));

  char qname_str[512] = ".";
  if (e->qname_len > 0) {
    decode_qname(e->qname, e->qname_len, qname_str, sizeof(qname_str));
  }

  const char *dir_str = e->direction == 0 ? "OUT" : "IN";
  const char *qr_str = e->qr ? "RESPONSE" : "QUERY";

  (void)printf("──────────────────────────────────────────────────────────\n");
  (void)printf("  Time:      %s.%06ld\n", time_buf, wall_nsec / 1000);
  (void)printf("  Direction: %-4s |  %s\n", dir_str, qr_str);
  (void)printf("  PID:       %-8u  TID: %-8u  Comm: %.16s\n", e->pid, e->tid, e->comm);
  (void)printf("  %s:%u -> %s:%u  (UDP)\n", src_ip, e->sport, dst_ip, e->dport);
  (void)printf("  TxnID:     0x%04x\n", e->txn_id);
  (void)printf("  Opcode:    %s (%u)    RCODE: %s (%u)\n", opcode_str(e->opcode), e->opcode,
               rcode_str(e->rcode), e->rcode);
  (void)printf("  Flags:     AA=%u TC=%u RD=%u RA=%u AD=%u CD=%u\n", e->aa, e->tc, e->rd, e->ra,
               e->ad, e->cd);
  (void)printf("  Counts:    QD=%u AN=%u NS=%u AR=%u\n", e->qdcount, e->ancount, e->nscount,
               e->arcount);
  (void)printf("  Query:     %s  %s %s\n", qname_str, qtype_str(e->qtype), qclass_str(e->qclass));

  if (e->qr && e->ancount > 0 && e->dns_payload_len > 0) {
    print_answers(e->dns_payload, e->dns_payload_len, e->qdcount, e->ancount);
  }

  return 0;
}

int main(int argc, char **argv) {
  struct dns_logger_bpf *skel;
  struct ring_buffer *rb = NULL;
  int err;

  (void)signal(SIGINT, sig_handler);
  (void)signal(SIGTERM, sig_handler);

  // Open and load BPF skeleton
  skel = dns_logger_bpf__open();
  if (!skel) {
    (void)fprintf(stderr, "ERROR: Failed to open BPF skeleton: %s\n", strerror(errno));
    return 1;
  }

  err = dns_logger_bpf__load(skel);
  if (err) {
    (void)fprintf(stderr, "ERROR: Failed to load BPF program: %s\n", strerror(errno));
    goto cleanup;
  }

  // Attach kprobes
  err = dns_logger_bpf__attach(skel);
  if (err) {
    (void)fprintf(stderr, "ERROR: Failed to attach BPF programs: %s\n", strerror(errno));
    goto cleanup;
  }

  // Create raw socket to capture all packets
  int sock = socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
  if (sock < 0) {
    (void)fprintf(stderr, "ERROR: Failed to create raw socket: %s\n", strerror(errno));
    (void)fprintf(stderr, "  (hint: run as root or with CAP_NET_RAW)\n");
    goto cleanup;
  }

  // Optionally bind to specific interface
  const char *ifname = "any";
  if (argc > 1) {
    ifname = argv[1];
  }

  if (strcmp(ifname, "any") != 0) {
    unsigned int ifindex = if_nametoindex(ifname);
    if (ifindex == 0) {
      (void)fprintf(stderr, "ERROR: Interface '%s' not found\n", ifname);
      close(sock);
      goto cleanup;
    }
    struct sockaddr_ll sll = {
        .sll_family = AF_PACKET,
        .sll_protocol = htons(ETH_P_ALL),
        .sll_ifindex = (int)ifindex,
    };
    if (bind(sock, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
      (void)fprintf(stderr, "ERROR: Failed to bind to %s: %s\n", ifname, strerror(errno));
      close(sock);
      goto cleanup;
    }
  }

  int prog_fd = bpf_program__fd(skel->progs.dns_socket_filter);
  if (setsockopt(sock, SOL_SOCKET, SO_ATTACH_BPF, &prog_fd, sizeof(prog_fd)) < 0) {
    (void)fprintf(stderr, "ERROR: Failed to attach BPF to socket: %s\n", strerror(errno));
    close(sock);
    goto cleanup;
  }

  // Set up ring buffer polling
  rb = ring_buffer__new(bpf_map__fd(skel->maps.dns_events), handle_event, NULL, NULL);
  if (!rb) {
    (void)fprintf(stderr, "ERROR: Failed to create ring buffer: %s\n", strerror(errno));
    close(sock);
    goto cleanup;
  }

  (void)printf("DNS Logger started. Listening on '%s'. Press Ctrl-C to stop.\n\n", ifname);

  while (!exiting) {
    err = ring_buffer__poll(rb, 100);
    if (err == -EINTR) {
      break;
    }
    if (err < 0) {
      (void)fprintf(stderr, "ERROR: ring_buffer__poll: %s\n", strerror(-err));
      break;
    }
  }

  (void)printf("\nDNS Logger stopped.\n");
  close(sock);

cleanup:
  ring_buffer__free(rb);
  dns_logger_bpf__destroy(skel);
  return err < 0 ? 1 : 0;
}
