// SPDX-License-Identifier: GPL-3.0
#include "options.h"
#include "output.h"
#include "stream.h"

#include <arpa/inet.h>
#include <bpf/bpf.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <net/if_arp.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "dns_logger.skel.h" // Generated from the BPF object.

#define PACKET_BLOCK_SIZE (1U << 20)
#define PACKET_BLOCKS 16U
#define PACKET_FRAME_SIZE 2048U
#define PACKET_RING_SIZE ((size_t)PACKET_BLOCK_SIZE * PACKET_BLOCKS)
#define OWNER_SETS 2048
#define OWNER_WAYS 4
#define OWNER_TTL_NS UINT64_C(5000000000)
#define NSEC_PER_SEC INT64_C(1000000000)

struct owner_slot {
  struct dns_owner newest;
  struct dns_owner previous;
};

struct logger {
  struct owner_slot owners[OWNER_SETS][OWNER_WAYS];
  struct dns_stream_table *streams;
  struct ring_buffer *owner_ring;
  unsigned char *packets;
  unsigned int block;
  uint32_t netns;
  bool json;
  bool local;
  struct dns_forward *forward;
  uint64_t malformed;
  uint64_t stream_drops;
  uint64_t bad_frames;
};

struct message_context {
  struct dns_capture capture;
  struct logger *logger;
};

static volatile sig_atomic_t exiting;

static void stop_logger(int signum) {
  (void)signum;
  exiting = 1;
}

static int64_t to_ns(struct timespec time) {
  return (int64_t)time.tv_sec * NSEC_PER_SEC + time.tv_nsec;
}

static int remember_owner(void *context, void *data, size_t size) {
  struct logger *logger = context;
  const struct dns_owner *event = data;
  if (size != sizeof(*event) || !logger->netns || event->netns != logger->netns) {
    return 0;
  }
  struct owner_slot *set = logger->owners[dns_flow_hash(&event->flow) % OWNER_SETS];
  struct owner_slot *slot = set;
  for (size_t i = 0; i < OWNER_WAYS; i++) {
    if (memcmp(&set[i].newest.flow, &event->flow, sizeof(event->flow)) == 0) {
      if (event->timestamp_ns >= set[i].newest.timestamp_ns) {
        set[i].previous = set[i].newest;
        set[i].newest = *event;
      } else if (event->timestamp_ns > set[i].previous.timestamp_ns) {
        set[i].previous = *event;
      }
      return 0;
    }
    if (set[i].newest.timestamp_ns < slot->newest.timestamp_ns) {
      slot = &set[i];
    }
  }
  *slot = (struct owner_slot){.newest = *event};
  return 0;
}

static bool timely_owner(const struct dns_owner *owner, uint64_t now) {
  return owner->timestamp_ns != 0 && now >= owner->timestamp_ns &&
         now - owner->timestamp_ns <= OWNER_TTL_NS;
}

static const struct dns_owner *find_owner(const struct logger *logger, const struct dns_flow *flow,
                                          uint64_t now) {
  const struct owner_slot *set = logger->owners[dns_flow_hash(flow) % OWNER_SETS];
  for (size_t i = 0; i < OWNER_WAYS; i++) {
    if (memcmp(&set[i].newest.flow, flow, sizeof(*flow)) == 0) {
      if (timely_owner(&set[i].newest, now)) {
        return &set[i].newest;
      }
      if (timely_owner(&set[i].previous, now)) {
        return &set[i].previous;
      }
      break;
    }
  }
  return NULL;
}

static void log_message(void *context, const uint8_t *data, size_t size) {
  struct message_context *message = context;
  struct logger *logger = message->logger;
  bool valid = true;
  if (logger->forward) {
    char *text;
    size_t length;
    int result = dns_json_message(&message->capture, data, size, &text, &length, &valid);
    if (result < 0) {
      dns_forward_submit(logger->forward, NULL, 0);
      // A serialization failure does not establish that the DNS message is malformed.
      valid = true;
    } else if (length) {
      if (logger->local && logger->json) {
        (void)fwrite(text, 1, length, stdout);
      }
      dns_forward_submit(logger->forward, text, length);
    } else {
      free(text);
    }
    if (logger->local && (!logger->json || result < 0)) {
      valid = dns_print_message(&message->capture, data, size);
    }
  } else {
    valid = dns_print_message(&message->capture, data, size);
  }
  if (!valid) {
    message->logger->malformed++;
  }
}

static void process_frame(struct logger *logger, const struct tpacket3_hdr *hdr,
                          const struct sockaddr_ll *address, int64_t clock_offset) {
  bool outgoing = address->sll_pkttype == PACKET_OUTGOING;
  if (address->sll_hatype == ARPHRD_LOOPBACK && !outgoing) {
    return;
  }
  const unsigned char *frame = (const unsigned char *)hdr + hdr->tp_mac;
  struct dns_packet packet;
  if (!dns_parse_packet(frame, hdr->tp_snaplen, &packet)) {
    logger->bad_frames++;
    return;
  }
  if (packet.flow.protocol == DNS_TCP && packet.size == 0 &&
      (packet.tcp_flags & (TCP_SYN | TCP_FIN | TCP_RST)) == 0) {
    return;
  }
  int64_t now = (int64_t)hdr->tp_sec * NSEC_PER_SEC + hdr->tp_nsec - clock_offset;
  uint64_t monotonic = now > 0 ? (uint64_t)now : 0;
  struct message_context message = {
      .capture = {.flow = &packet.flow,
                  .owner = outgoing ? find_owner(logger, &packet.flow, monotonic) : NULL,
                  .seconds = hdr->tp_sec,
                  .nanoseconds = hdr->tp_nsec,
                  .ifindex = (unsigned int)address->sll_ifindex,
                  .outgoing = outgoing,
                  .json = logger->json},
      .logger = logger};
  if (packet.flow.protocol == DNS_UDP) {
    log_message(&message, packet.payload, packet.size);
  } else if (!dns_stream_feed(logger->streams, &packet, monotonic, log_message, &message)) {
    logger->stream_drops++;
  }
}

static void process_block(struct logger *logger, const struct tpacket_block_desc *block,
                          int64_t clock_offset) {
  const struct tpacket_hdr_v1 *header = &block->hdr.bh1;
  size_t offset = header->offset_to_first_pkt;
  size_t end = header->blk_len;
  size_t address_offset = TPACKET_ALIGN(sizeof(struct tpacket3_hdr));
  size_t min_header = address_offset + sizeof(struct sockaddr_ll);
  if (end > PACKET_BLOCK_SIZE || offset < sizeof(*block) || offset > end) {
    logger->bad_frames++;
    return;
  }
  const unsigned char *base = (const unsigned char *)block;
  for (unsigned int i = 0; i < header->num_pkts; i++) {
    if (end - offset < min_header || offset % _Alignof(struct tpacket3_hdr) != 0) {
      logger->bad_frames++;
      return;
    }
    const struct tpacket3_hdr *hdr = (const void *)(base + offset);
    size_t record = i + 1 == header->num_pkts ? end - offset : hdr->tp_next_offset;
    if (record < min_header || record > end - offset || hdr->tp_mac < min_header ||
        hdr->tp_mac > record || hdr->tp_snaplen > record - hdr->tp_mac) {
      logger->bad_frames++;
      return;
    }
    const struct sockaddr_ll *address = (const void *)(base + offset + address_offset);
    process_frame(logger, hdr, address, clock_offset);
    offset += record;
  }
}

static int capture_loop(struct logger *logger, int socket_fd) {
  struct pollfd fds[] = {{.fd = socket_fd, .events = POLLIN},
                         {.fd = ring_buffer__epoll_fd(logger->owner_ring), .events = POLLIN}};
  while (!exiting) {
    int result = ring_buffer__consume(logger->owner_ring);
    if (result < 0) {
      return result;
    }
    struct tpacket_block_desc *block =
        (void *)(logger->packets + (size_t)logger->block * PACKET_BLOCK_SIZE);
    if ((__atomic_load_n(&block->hdr.bh1.block_status, __ATOMIC_ACQUIRE) & TP_STATUS_USER) != 0) {
      struct timespec realtime, monotonic;
      if (clock_gettime(CLOCK_REALTIME, &realtime) < 0 ||
          clock_gettime(CLOCK_MONOTONIC, &monotonic) < 0) {
        return -errno;
      }
      process_block(logger, block, to_ns(realtime) - to_ns(monotonic));
      __atomic_store_n(&block->hdr.bh1.block_status, TP_STATUS_KERNEL, __ATOMIC_RELEASE);
      logger->block = (logger->block + 1) % PACKET_BLOCKS;
      if (logger->local && (fflush(stdout) == EOF || ferror(stdout))) {
        return errno ? -errno : -EIO;
      }
    } else {
      result = poll(fds, sizeof(fds) / sizeof(fds[0]), 100);
      if (result < 0 && errno != EINTR) {
        return -errno;
      }
      if (result > 0 && ((fds[0].revents | fds[1].revents) & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
        return -EIO;
      }
      // Clear the inner epoll ready list, not just its ring data.
      if (result > 0 && (fds[1].revents & POLLIN) != 0) {
        result = ring_buffer__poll(logger->owner_ring, 0);
        if (result < 0 && result != -EINTR) {
          return result;
        }
      }
    }
  }
  return 0;
}

static int configure_socket(int fd, int program_fd, int ifindex, struct logger *logger) {
  int version = TPACKET_V3;
  struct tpacket_req3 options = {.tp_block_size = PACKET_BLOCK_SIZE,
                                 .tp_block_nr = PACKET_BLOCKS,
                                 .tp_frame_size = PACKET_FRAME_SIZE,
                                 .tp_frame_nr =
                                     PACKET_BLOCKS * (PACKET_BLOCK_SIZE / PACKET_FRAME_SIZE),
                                 .tp_retire_blk_tov = 32};
  if (setsockopt(fd, SOL_PACKET, PACKET_VERSION, &version, sizeof(version)) < 0 ||
      setsockopt(fd, SOL_PACKET, PACKET_RX_RING, &options, sizeof(options)) < 0 ||
      setsockopt(fd, SOL_SOCKET, SO_ATTACH_BPF, &program_fd, sizeof(program_fd)) < 0) {
    return -errno;
  }
  void *mapping = mmap(NULL, PACKET_RING_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  if (mapping == MAP_FAILED) {
    return -errno;
  }
  logger->packets = mapping;
  struct sockaddr_ll address = {
      .sll_family = AF_PACKET, .sll_protocol = htons(ETH_P_ALL), .sll_ifindex = ifindex};
  return bind(fd, (const struct sockaddr *)&address, sizeof(address)) < 0 ? -errno : 0;
}

static void print_stats(int fd, int drops_fd, const struct logger *logger) {
  struct tpacket_stats_v3 stats;
  socklen_t length = sizeof(stats);
  bool have_stats = getsockopt(fd, SOL_PACKET, PACKET_STATISTICS, &stats, &length) == 0;
  uint32_t key = 0;
  uint64_t drops;
  bool have_drops = bpf_map_lookup_elem(drops_fd, &key, &drops) == 0;
  fputs("Stopped: packet_ring_drops=", stderr);
  if (have_stats) {
    fprintf(stderr, "%u", stats.tp_drops);
  } else {
    fputs("unknown", stderr);
  }
  if (have_drops) {
    fprintf(stderr, " owner_ring_drops=%" PRIu64, drops);
  } else {
    fputs(" owner_ring_drops=unknown", stderr);
  }
  fprintf(stderr,
          " tcp_limit_drops=%" PRIu64 " invalid_frames=%" PRIu64 " malformed_dns=%" PRIu64 "\n",
          logger->stream_drops, logger->bad_frames, logger->malformed);
}

static void attach_probe(struct bpf_program *program, struct bpf_link **link) {
  *link = bpf_program__attach(program);
  if (!*link) {
    fprintf(stderr, "Warning: cannot attach %s (%s); attribution may be unavailable\n",
            bpf_program__name(program), strerror(errno));
  }
}

static int run_logger(const struct dns_options *options, int ifindex, const char *ifname) {
  int rc = EXIT_FAILURE;
  struct logger *logger = calloc(1, sizeof(*logger));
  if (!logger) {
    perror("Allocate capture state");
    return rc;
  }
  struct dns_logger_bpf *skel = NULL;
  int fd = -1;
  logger->json = options->json;
  logger->local = options->local;
  logger->streams = dns_stream_new();
  if (!logger->streams) {
    perror("Allocate TCP state");
    goto cleanup;
  }
  struct stat ns;
  if (stat("/proc/self/ns/net", &ns) == 0 && ns.st_ino <= UINT32_MAX) {
    logger->netns = (uint32_t)ns.st_ino;
  }
  if (!logger->netns) {
    fputs("Warning: cannot identify network namespace; attribution disabled\n", stderr);
  }

  skel = dns_logger_bpf__open();
  if (!skel) {
    perror("Open BPF object");
    goto cleanup;
  }
  skel->rodata->capture_netns = logger->netns;
  int err = dns_logger_bpf__load(skel);
  if (err < 0) {
    fprintf(stderr, "Load BPF programs: %s (check privileges, BTF and kernel support)\n",
            strerror(-err));
    goto cleanup;
  }
  logger->owner_ring =
      ring_buffer__new(bpf_map__fd(skel->maps.owners), remember_owner, logger, NULL);
  if (!logger->owner_ring) {
    perror("Open process attribution ring");
    goto cleanup;
  }
  if (logger->netns) {
    attach_probe(skel->progs.trace_ipv4_send, &skel->links.trace_ipv4_send);
    attach_probe(skel->progs.trace_ipv6_send, &skel->links.trace_ipv6_send);
    attach_probe(skel->progs.trace_tcp_send, &skel->links.trace_tcp_send);
  }
  // Start receiving only after the filter and mmap ring are ready.
  fd = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, 0);
  if (fd < 0) {
    perror("Open packet capture socket");
    goto cleanup;
  }
  err = configure_socket(fd, bpf_program__fd(skel->progs.dns_socket_filter), ifindex, logger);
  if (err < 0) {
    fprintf(stderr, "Configure capture on %s: %s\n", ifname, strerror(-err));
    goto cleanup;
  }

  if (options->forwarding) {
    logger->forward = dns_forward_start(&options->forward);
    if (!logger->forward) {
      perror("Start JSON forwarding");
      goto cleanup;
    }
  }
  fprintf(stderr, "Listening for UDP and TCP DNS on %s (Ctrl-C to stop)\n", ifname);
  err = capture_loop(logger, fd);
  if (err < 0) {
    fprintf(stderr, "Capture failed: %s\n", strerror(-err));
  } else {
    rc = EXIT_SUCCESS;
  }
  print_stats(fd, bpf_map__fd(skel->maps.owner_drops), logger);

cleanup:
  if (logger->forward) {
    struct dns_forward_stats stats;
    dns_forward_stop(logger->forward, &stats);
    dns_forward_print_stats(stderr, &stats);
  }
  if (logger->packets) {
    (void)munmap(logger->packets, PACKET_RING_SIZE);
  }
  if (fd >= 0) {
    (void)close(fd);
  }
  ring_buffer__free(logger->owner_ring);
  dns_logger_bpf__destroy(skel);
  dns_stream_free(logger->streams);
  free(logger);
  return rc;
}

int main(int argc, char **argv) {
  struct dns_options options;
  int parsed = dns_options_parse(argc, argv, &options);
  if (parsed != 0) {
    return parsed > 0 ? EXIT_SUCCESS : EXIT_FAILURE;
  }
  const char *ifname = options.interface;
  unsigned int ifindex = strcmp(ifname, "any") == 0 ? 0 : if_nametoindex(ifname);
  if (ifindex > INT_MAX || (ifindex == 0 && strcmp(ifname, "any") != 0)) {
    fprintf(stderr, "Unknown interface: %s\n", ifname);
    return EXIT_FAILURE;
  }
  struct sigaction stop = {.sa_handler = stop_logger};
  struct sigaction ignore = {.sa_handler = SIG_IGN};
  if (sigemptyset(&stop.sa_mask) < 0 || sigemptyset(&ignore.sa_mask) < 0 ||
      sigaction(SIGINT, &stop, NULL) < 0 || sigaction(SIGTERM, &stop, NULL) < 0 ||
      sigaction(SIGPIPE, &ignore, NULL) < 0) {
    perror("Configure signal handlers");
    return EXIT_FAILURE;
  }
  return run_logger(&options, (int)ifindex, ifname);
}
