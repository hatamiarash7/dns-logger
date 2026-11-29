// SPDX-License-Identifier: GPL-3.0
#include "forward.h"

#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <netdb.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define MAX_QUEUE_RECORDS 4096U
#define WAIT_MS 50
#define CONNECT_MS 5000
#define STALL_MS 30000

struct record {
  struct record *next;
  char *text;
  size_t length;
};

struct dns_forward {
  struct dns_forward_config config;
  pthread_t thread;
  pthread_mutex_t mutex;
  pthread_cond_t changed;
  struct record *head;
  struct record *tail;
  size_t bytes;
  size_t records;
  bool stopping;
  int64_t deadline;
  struct dns_forward_stats stats;
};

// A resolver owns its inputs independently of the sender. getaddrinfo may block
// inside NSS indefinitely; shutdown abandons this one bounded job rather than
// joining it or cancelling arbitrary libc code. The resolver frees itself later.
struct resolution {
  pthread_mutex_t mutex;
  struct dns_forward_config config;
  struct addrinfo *addresses;
  bool done;
  bool abandoned;
};

static int64_t now_ms(void) {
  struct timespec now;
  (void)clock_gettime(CLOCK_MONOTONIC, &now);
  return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

void dns_forward_defaults(struct dns_forward_config *config) {
  *config = (struct dns_forward_config){
      .buffer_bytes = (size_t)8 * 1024 * 1024, .udp_max_bytes = 60000, .drain_ms = 2000};
}

bool dns_forward_number(const char *text, uint64_t min, uint64_t max, uint64_t *value) {
  if (!text || !*text) {
    return false;
  }
  uint64_t result = 0;
  for (const char *p = text; *p; p++) {
    if (*p < '0' || *p > '9' || result > max / 10 ||
        (result == max / 10 && (uint64_t)(*p - '0') > max % 10)) {
      return false;
    }
    result = result * 10 + (unsigned int)(*p - '0');
  }
  if (result < min) {
    return false;
  }
  *value = result;
  return true;
}

bool dns_forward_endpoint(struct dns_forward_config *config, const char *url) {
  bool tcp = strncmp(url, "tcp://", 6) == 0;
  if (!tcp && strncmp(url, "udp://", 6) != 0) {
    return false;
  }
  const char *host = url + 6;
  const char *end;
  const char *port;
  bool ipv6 = *host == '[';
  if (ipv6) {
    host++;
    end = strchr(host, ']');
    if (!end || end[1] != ':') {
      return false;
    }
    port = end + 2;
  } else {
    end = strchr(host, ':');
    if (!end) {
      return false;
    }
    port = end + 1;
  }
  size_t length = (size_t)(end - host);
  uint64_t number;
  if (!length || length >= sizeof(config->host) || !dns_forward_number(port, 1, 65535, &number) ||
      number == 53) {
    return false;
  }
  char name[sizeof(config->host)];
  memcpy(name, host, length);
  name[length] = '\0';
  if (ipv6) {
    struct in6_addr address;
    if (inet_pton(AF_INET6, name, &address) != 1) {
      return false;
    }
  } else {
    size_t label = 0;
    for (size_t i = 0; i < length; i++) {
      char c = name[i];
      if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '.')) {
        return false;
      }
      if (c == '.') {
        if (!label || name[i - 1] == '-') {
          return false;
        }
        label = 0;
      } else {
        if ((!label && c == '-') || label >= 63) {
          return false;
        }
        label++;
      }
    }
    if (length > 253 || name[length - 1] == '-') {
      return false;
    }
  }
  memcpy(config->host, name, length + 1);
  (void)snprintf(config->service, sizeof(config->service), "%u", (unsigned int)number);
  config->tcp = tcp;
  return true;
}

static void free_resolution(struct resolution *job) {
  if (job->addresses) {
    freeaddrinfo(job->addresses);
  }
  (void)pthread_mutex_destroy(&job->mutex);
  free(job);
}

static void *resolve_address(void *context) {
  struct resolution *job = context;
  struct addrinfo hints = {.ai_family = AF_UNSPEC,
                           .ai_socktype = job->config.tcp ? SOCK_STREAM : SOCK_DGRAM,
                           .ai_flags = AI_NUMERICSERV};
  struct addrinfo *addresses = NULL;
  if (getaddrinfo(job->config.host, job->config.service, &hints, &addresses) != 0) {
    addresses = NULL;
  }
  (void)pthread_mutex_lock(&job->mutex);
  job->addresses = addresses;
  job->done = true;
  bool abandoned = job->abandoned;
  (void)pthread_mutex_unlock(&job->mutex);
  if (abandoned) {
    free_resolution(job);
  }
  return NULL;
}

static bool expired(struct dns_forward *forward) {
  (void)pthread_mutex_lock(&forward->mutex);
  bool result = forward->stopping && (forward->records == 0 || now_ms() >= forward->deadline);
  (void)pthread_mutex_unlock(&forward->mutex);
  return result;
}

static void pause_sender(struct dns_forward *forward, int milliseconds) {
  int64_t until = now_ms() + milliseconds;
  (void)pthread_mutex_lock(&forward->mutex);
  if (forward->stopping && until > forward->deadline) {
    until = forward->deadline;
  }
  struct timespec time = {.tv_sec = (time_t)(until / 1000),
                          .tv_nsec = (long)(until % 1000) * 1000000};
  (void)pthread_cond_timedwait(&forward->changed, &forward->mutex, &time);
  (void)pthread_mutex_unlock(&forward->mutex);
}

static struct addrinfo *resolve(struct dns_forward *forward) {
  struct resolution *job = calloc(1, sizeof(*job));
  if (!job) {
    return NULL;
  }
  job->config = forward->config;
  if (pthread_mutex_init(&job->mutex, NULL) != 0) {
    free(job);
    return NULL;
  }
  pthread_t thread;
  int err = pthread_create(&thread, NULL, resolve_address, job);
  if (err) {
    free_resolution(job);
    return NULL;
  }
  (void)pthread_detach(thread);
  for (;;) {
    (void)pthread_mutex_lock(&job->mutex);
    if (job->done) {
      struct addrinfo *addresses = job->addresses;
      job->addresses = NULL;
      (void)pthread_mutex_unlock(&job->mutex);
      free_resolution(job);
      return addresses;
    }
    if (expired(forward)) {
      job->abandoned = true;
      (void)pthread_mutex_unlock(&job->mutex);
      return NULL;
    }
    (void)pthread_mutex_unlock(&job->mutex);
    pause_sender(forward, WAIT_MS);
  }
}

static int connect_receiver(struct dns_forward *forward) {
  struct addrinfo *addresses = resolve(forward);
  if (!addresses) {
    if (!expired(forward)) {
      (void)pthread_mutex_lock(&forward->mutex);
      forward->stats.resolution_failures++;
      (void)pthread_mutex_unlock(&forward->mutex);
    }
    return -1;
  }
  int fd = -1;
  for (const struct addrinfo *address = addresses; address && !expired(forward);
       address = address->ai_next) {
    (void)pthread_mutex_lock(&forward->mutex);
    forward->stats.connection_attempts++;
    (void)pthread_mutex_unlock(&forward->mutex);
    fd = socket(address->ai_family, address->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC,
                address->ai_protocol);
    bool connected = false;
    if (fd >= 0) {
      int result = connect(fd, address->ai_addr, address->ai_addrlen);
      connected = result == 0;
      if (result < 0 && errno == EINPROGRESS) {
        int64_t deadline = now_ms() + CONNECT_MS;
        while (!expired(forward) && now_ms() < deadline) {
          struct pollfd pollfd = {.fd = fd, .events = POLLOUT};
          result = poll(&pollfd, 1, WAIT_MS);
          if (result > 0) {
            int error = 0;
            socklen_t size = sizeof(error);
            connected = getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) == 0 && error == 0;
            break;
          }
          if (result < 0 && errno != EINTR) {
            break;
          }
        }
      }
    }
    if (connected) {
      break;
    }
    if (fd >= 0) {
      (void)close(fd);
      fd = -1;
    }
    (void)pthread_mutex_lock(&forward->mutex);
    forward->stats.connection_failures++;
    (void)pthread_mutex_unlock(&forward->mutex);
  }
  freeaddrinfo(addresses);
  return fd;
}

static struct record *take_record(struct dns_forward *forward) {
  (void)pthread_mutex_lock(&forward->mutex);
  struct record *record = forward->head;
  if (record) {
    forward->head = record->next;
    if (!forward->head) {
      forward->tail = NULL;
    }
  }
  // Bytes and records remain charged while the sender owns this in-flight record.
  (void)pthread_mutex_unlock(&forward->mutex);
  return record;
}

static void release_record(struct dns_forward *forward, struct record *record, int reason) {
  forward->bytes -= record->length;
  forward->records--;
  if (reason >= 0) {
    forward->stats.drops[reason]++;
  }
  free(record->text);
  free(record);
}

// Returns -1 for a failed connection, 0 for a complete send, 1 at shutdown.
static int send_record(struct dns_forward *forward, int fd, const struct record *record) {
  size_t offset = 0;
  int64_t progress = now_ms();
  while (offset < record->length && !expired(forward)) {
    ssize_t sent = send(fd, record->text + offset, record->length - offset, MSG_NOSIGNAL);
    if (sent > 0) {
      offset += (size_t)sent;
      progress = now_ms();
      (void)pthread_mutex_lock(&forward->mutex);
      forward->stats.socket_bytes += (uint64_t)sent;
      (void)pthread_mutex_unlock(&forward->mutex);
      if (!forward->config.tcp && offset != record->length) {
        return -1;
      }
      continue;
    }
    if (sent < 0 && errno == EINTR) {
      continue;
    }
    if (forward->config.tcp && sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK) &&
        now_ms() - progress < STALL_MS) {
      struct pollfd pollfd = {.fd = fd, .events = POLLOUT};
      int result = poll(&pollfd, 1, WAIT_MS);
      if ((result < 0 && errno != EINTR) ||
          (result > 0 && (pollfd.revents & (POLLERR | POLLHUP | POLLNVAL)))) {
        return -1;
      }
      continue;
    }
    return -1;
  }
  return offset == record->length ? 0 : 1;
}

static void warn_failures(struct dns_forward *forward, int64_t *last, uint64_t *previous) {
  struct dns_forward_stats stats;
  dns_forward_snapshot(forward, &stats);
  uint64_t failures = stats.connection_failures + stats.resolution_failures + stats.send_errors;
  uint64_t drops = 0;
  for (size_t i = 0; i < DNS_FORWARD_DROP_COUNT; i++) {
    drops += stats.drops[i];
  }
  failures += drops;
  if (failures != *previous && now_ms() - *last >= 5000) {
    fprintf(stderr, "Warning: forwarding failures=%" PRIu64 " dropped_records=%" PRIu64 "\n",
            failures, drops);
    *last = now_ms();
    *previous = failures;
  }
}

static void *sender(void *context) {
  struct dns_forward *forward = context;
  int fd = -1;
  int backoff = 1000;
  int64_t retry = 0, last_warning = -5000;
  uint64_t previous_failures = 0;
  while (!expired(forward)) {
    warn_failures(forward, &last_warning, &previous_failures);
    if (fd < 0) {
      if (now_ms() < retry) {
        pause_sender(forward, WAIT_MS);
        continue;
      }
      fd = connect_receiver(forward);
      if (fd < 0) {
        retry = now_ms() + backoff;
        backoff = backoff < 15000 ? backoff * 2 : 30000;
        continue;
      }
    }
    struct record *record = take_record(forward);
    if (!record) {
      pause_sender(forward, WAIT_MS);
      continue;
    }
    int result = send_record(forward, fd, record);
    (void)pthread_mutex_lock(&forward->mutex);
    if (result == 0) {
      forward->stats.socket_records++;
      backoff = 1000;
    } else if (result < 0) {
      forward->stats.send_errors++;
    }
    release_record(forward, record,
                   result == 0  ? -1
                   : result < 0 ? DNS_FORWARD_SEND
                                : DNS_FORWARD_SHUTDOWN);
    (void)pthread_mutex_unlock(&forward->mutex);
    if (result != 0) {
      (void)close(fd);
      fd = -1;
      retry = now_ms() + backoff;
      backoff = backoff < 15000 ? backoff * 2 : 30000;
    }
  }
  if (fd >= 0) {
    (void)close(fd);
  }
  return NULL;
}

struct dns_forward *dns_forward_start(const struct dns_forward_config *config) {
  if (!config->host[0] || !config->service[0] || !config->buffer_bytes ||
      config->buffer_bytes > SIZE_MAX / 2 || config->udp_max_bytes < 512 ||
      config->udp_max_bytes > 60000) {
    errno = EINVAL;
    return NULL;
  }
  struct dns_forward *forward = calloc(1, sizeof(*forward));
  if (!forward) {
    return NULL;
  }
  forward->config = *config;
  int err = pthread_mutex_init(&forward->mutex, NULL);
  if (err) {
    free(forward);
    errno = err;
    return NULL;
  }
  pthread_condattr_t attr;
  err = pthread_condattr_init(&attr);
  if (!err) {
    err = pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    if (!err) {
      err = pthread_cond_init(&forward->changed, &attr);
    }
    (void)pthread_condattr_destroy(&attr);
  }
  if (err) {
    (void)pthread_mutex_destroy(&forward->mutex);
    free(forward);
    errno = err;
    return NULL;
  }
  err = pthread_create(&forward->thread, NULL, sender, forward);
  if (err) {
    (void)pthread_cond_destroy(&forward->changed);
    (void)pthread_mutex_destroy(&forward->mutex);
    free(forward);
    errno = err;
    return NULL;
  }
  return forward;
}

void dns_forward_submit(struct dns_forward *forward, char *text, size_t length) {
  struct record *record = text && length ? malloc(sizeof(*record)) : NULL;
  (void)pthread_mutex_lock(&forward->mutex);
  forward->stats.offered++;
  int reason = -1;
  if (!record) {
    reason = DNS_FORWARD_SERIALIZE;
  } else if (length > forward->config.buffer_bytes ||
             (!forward->config.tcp && length > forward->config.udp_max_bytes)) {
    reason = DNS_FORWARD_OVERSIZE;
  } else if (forward->stopping) {
    reason = DNS_FORWARD_SHUTDOWN;
  } else {
    while (forward->head && (length > forward->config.buffer_bytes - forward->bytes ||
                             forward->records >= MAX_QUEUE_RECORDS)) {
      struct record *old = forward->head;
      forward->head = old->next;
      if (!forward->head) {
        forward->tail = NULL;
      }
      release_record(forward, old, DNS_FORWARD_QUEUE);
    }
    if (length > forward->config.buffer_bytes - forward->bytes ||
        forward->records >= MAX_QUEUE_RECORDS) {
      reason = DNS_FORWARD_QUEUE;
    }
  }
  if (reason >= 0) {
    forward->stats.drops[reason]++;
    free(record);
    free(text);
  } else {
    *record = (struct record){.text = text, .length = length};
    if (forward->tail) {
      forward->tail->next = record;
    } else {
      forward->head = record;
    }
    forward->tail = record;
    forward->bytes += length;
    forward->records++;
  }
  (void)pthread_cond_signal(&forward->changed);
  (void)pthread_mutex_unlock(&forward->mutex);
}

void dns_forward_snapshot(struct dns_forward *forward, struct dns_forward_stats *stats) {
  (void)pthread_mutex_lock(&forward->mutex);
  *stats = forward->stats;
  (void)pthread_mutex_unlock(&forward->mutex);
}

void dns_forward_stop(struct dns_forward *forward, struct dns_forward_stats *stats) {
  (void)pthread_mutex_lock(&forward->mutex);
  forward->stopping = true;
  forward->deadline = now_ms() + forward->config.drain_ms;
  (void)pthread_cond_signal(&forward->changed);
  (void)pthread_mutex_unlock(&forward->mutex);
  (void)pthread_join(forward->thread, NULL);
  while (forward->head) {
    struct record *record = forward->head;
    forward->head = record->next;
    release_record(forward, record, DNS_FORWARD_SHUTDOWN);
  }
  *stats = forward->stats;
  (void)pthread_cond_destroy(&forward->changed);
  (void)pthread_mutex_destroy(&forward->mutex);
  free(forward);
}

void dns_forward_print_stats(FILE *file, const struct dns_forward_stats *stats) {
  fprintf(file,
          "Forwarding: offered=%" PRIu64 " socket_accepted_records=%" PRIu64
          " socket_accepted_bytes=%" PRIu64 " connection_attempts=%" PRIu64
          " connection_failures=%" PRIu64 " resolution_failures=%" PRIu64 " send_errors=%" PRIu64
          " queue_drops=%" PRIu64 " oversize_drops=%" PRIu64 " serialization_drops=%" PRIu64
          " send_drops=%" PRIu64 " shutdown_drops=%" PRIu64 "\n",
          stats->offered, stats->socket_records, stats->socket_bytes, stats->connection_attempts,
          stats->connection_failures, stats->resolution_failures, stats->send_errors,
          stats->drops[DNS_FORWARD_QUEUE], stats->drops[DNS_FORWARD_OVERSIZE],
          stats->drops[DNS_FORWARD_SERIALIZE], stats->drops[DNS_FORWARD_SEND],
          stats->drops[DNS_FORWARD_SHUTDOWN]);
}
