// SPDX-License-Identifier: GPL-3.0
#include "forward.h"
#include "options.h"
#include "output.h"

#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define CHECK(expr) check((expr), #expr, __LINE__)

static void check(bool passed, const char *expression, int line) {
  if (!passed) {
    fprintf(stderr, "%s:%d: check failed: %s (errno=%d)\n", __FILE__, line, expression, errno);
    exit(EXIT_FAILURE);
  }
}

// Link-time adapters exercise partial writes and slow NSS without timing races
// or privileged network configuration. Ordinary cases use real loopback sockets.
static atomic_int send_mode;
static atomic_int send_calls;
static atomic_bool block_resolution;
static atomic_bool resolver_entered;
static atomic_bool resolver_left;

// GNU ld --wrap requires these exact external symbol names.
// NOLINTBEGIN(readability-identifier-naming)
ssize_t __real_send(int fd, const void *buffer, size_t size, int flags);
int __real_getaddrinfo(const char *node, const char *service, const struct addrinfo *hints,
                       struct addrinfo **result);
ssize_t __wrap_send(int fd, const void *buffer, size_t size, int flags);
int __wrap_getaddrinfo(const char *node, const char *service, const struct addrinfo *hints,
                       struct addrinfo **result);
// NOLINTEND(readability-identifier-naming)

static void delay(void) {
  struct timespec pause = {.tv_nsec = 1000000};
  (void)nanosleep(&pause, NULL);
}

static int64_t milliseconds(void) {
  struct timespec now;
  CHECK(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
  return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

ssize_t __wrap_send(int fd, const void *buffer, size_t size, int flags) {
  int mode = atomic_load(&send_mode);
  int call = atomic_fetch_add(&send_calls, 1);
  if (mode == 2 && call == 1) {
    errno = EPIPE;
    return -1;
  }
  if (mode == 3) {
    errno = EAGAIN;
    return -1;
  }
  if ((mode == 1 || mode == 2) && size > 7) {
    size = 7;
  }
  return __real_send(fd, buffer, size, flags);
}

int __wrap_getaddrinfo(const char *node, const char *service, const struct addrinfo *hints,
                       struct addrinfo **result) {
  atomic_store(&resolver_entered, true);
  while (atomic_load(&block_resolution)) {
    delay();
  }
  int rc = __real_getaddrinfo(node, service, hints, result);
  atomic_store(&resolver_left, true);
  return rc;
}

static void wait_flag(atomic_bool *flag) {
  int64_t deadline = milliseconds() + 3000;
  while (!atomic_load(flag) && milliseconds() < deadline) {
    delay();
  }
  CHECK(atomic_load(flag));
}

static int receiver(int family, bool tcp, struct dns_forward_config *config) {
  int fd = socket(family, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
  CHECK(fd >= 0);
  struct sockaddr_storage storage = {0};
  socklen_t length;
  if (family == AF_INET) {
    struct sockaddr_in *address = (void *)&storage;
    address->sin_family = AF_INET;
    address->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    length = sizeof(*address);
  } else {
    struct sockaddr_in6 *address = (void *)&storage;
    address->sin6_family = AF_INET6;
    address->sin6_addr = in6addr_loopback;
    length = sizeof(*address);
  }
  CHECK(bind(fd, (void *)&storage, length) == 0);
  CHECK(getsockname(fd, (void *)&storage, &length) == 0);
  unsigned int port = family == AF_INET ? ntohs(((struct sockaddr_in *)&storage)->sin_port)
                                        : ntohs(((struct sockaddr_in6 *)&storage)->sin6_port);
  char url[128];
  (void)snprintf(url, sizeof(url), "%s://%s:%u", tcp ? "tcp" : "udp",
                 family == AF_INET ? "127.0.0.1" : "[::1]", port);
  dns_forward_defaults(config);
  CHECK(dns_forward_endpoint(config, url));
  if (tcp) {
    CHECK(listen(fd, 4) == 0);
  }
  return fd;
}

static void readable(int fd) {
  struct pollfd descriptor = {.fd = fd, .events = POLLIN};
  CHECK(poll(&descriptor, 1, 4000) == 1);
}

static void receive_bytes(int fd, char *buffer, size_t length, bool tcp) {
  size_t used = 0;
  do {
    readable(fd);
    ssize_t count = recv(fd, buffer + used, length - used, 0);
    CHECK(count > 0);
    used += (size_t)count;
    if (!tcp) {
      CHECK(used == length);
    }
  } while (used < length);
}

static void submit(struct dns_forward *forward, const char *text) {
  char *owned = strdup(text);
  CHECK(owned != NULL);
  dns_forward_submit(forward, owned, strlen(text));
}

static void wait_sent(struct dns_forward *forward, uint64_t records) {
  int64_t deadline = milliseconds() + 4000;
  struct dns_forward_stats stats;
  do {
    dns_forward_snapshot(forward, &stats);
    if (stats.socket_records >= records) {
      return;
    }
    delay();
  } while (milliseconds() < deadline);
  CHECK(stats.socket_records >= records);
}

static void test_options(void) {
  struct dns_forward_config config;
  dns_forward_defaults(&config);
  CHECK(dns_forward_endpoint(&config, "udp://collector.example:5170"));
  CHECK(!config.tcp && strcmp(config.host, "collector.example") == 0);
  CHECK(dns_forward_endpoint(&config, "tcp://[::1]:65535"));
  CHECK(config.tcp && strcmp(config.service, "65535") == 0);
  const char *invalid[] = {
      "http://host:80",      "tcp://host",          "udp://:123",
      "udp://host:0",        "udp://host:53",       "tcp://host:65536",
      "udp://::1:123",       "tcp://[::1]123",      "tcp://[host]:123",
      "tcp://host:123/path", "tcp://user@host:123", "tcp://host:9999999999999999999999",
      "udp://host:-1",       "tcp://host:123?x",    "udp://host: 123"};
  for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
    CHECK(!dns_forward_endpoint(&config, invalid[i]));
  }
  uint64_t number;
  CHECK(!dns_forward_number("18446744073709551616", 0, UINT64_MAX, &number));
  CHECK(dns_forward_number("18446744073709551615", 0, UINT64_MAX, &number));
  CHECK(number == UINT64_MAX);
  struct dns_options options;
  char *ordinary[] = {"logger", "--json", "lo", NULL};
  CHECK(dns_options_parse(3, ordinary, &options) == 0);
  CHECK(options.local && options.json && !options.forwarding);
  char *remote[] = {"logger", "--forward", "tcp://localhost:5170", NULL};
  CHECK(dns_options_parse(3, remote, &options) == 0);
  CHECK(options.forwarding && !options.local && options.forward.tcp);
  char *both[] = {"logger",
                  "--stdout",
                  "--json",
                  "--forward",
                  "udp://127.0.0.1:5170",
                  "--forward-buffer-bytes",
                  "1024",
                  "--forward-drain-ms",
                  "0",
                  NULL};
  CHECK(dns_options_parse(9, both, &options) == 0);
  CHECK(options.local && options.json && options.forward.buffer_bytes == 1024 &&
        options.forward.drain_ms == 0);

  // Expected CLI errors are noisy; preserve stderr for assertion diagnostics.
  FILE *errors = tmpfile();
  CHECK(errors != NULL);
  int saved = dup(STDERR_FILENO);
  CHECK(saved >= 0 && dup2(fileno(errors), STDERR_FILENO) >= 0);
  char *bad[][8] = {
      {"logger", "--forward-buffer-bytes", "1024", NULL},
      {"logger", "--forward", "tcp://host:5170", "--forward-udp-max-bytes", "512", NULL},
      {"logger", "--forward", "udp://host:5170", "--forward", "udp://host:5171", NULL},
      {"logger", "--forward", "udp://host:5170", "--forward-buffer-bytes", "0", NULL},
      {"logger", "--forward", "udp://host:5170", "--forward-udp-max-bytes", "60001", NULL},
      {"logger", "--forward", "udp://host:5170", "--forward-drain-ms", "-1", NULL},
      {"logger", "--unknown", NULL},
      {"logger", "lo", "any", NULL}};
  bool rejected = true;
  for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
    int argc = 0;
    while (bad[i][argc]) {
      argc++;
    }
    rejected = dns_options_parse(argc, bad[i], &options) < 0 && rejected;
  }
  CHECK(fflush(stderr) == 0);
  CHECK(dup2(saved, STDERR_FILENO) >= 0);
  (void)close(saved);
  (void)fclose(errors);
  CHECK(rejected);
}

static void test_serialization(void) {
  struct dns_flow flow = {.family = DNS_IPV4, .protocol = DNS_UDP};
  struct dns_capture capture = {.flow = &flow};
  uint8_t message[12] = {0};
  char *text;
  size_t length;
  bool valid;
  CHECK(dns_json_message(&capture, message, 11, &text, &length, &valid) == 0);
  CHECK(text == NULL && length == 0 && !valid);
  CHECK(dns_json_message(&capture, message, 12, &text, &length, &valid) == 0);
  CHECK(valid && length == strlen(text) && text[length - 1] == '\n');
  CHECK(strstr(text, "\"malformed\":false") != NULL);
  free(text);
  message[5] = 1;
  CHECK(dns_json_message(&capture, message, 12, &text, &length, &valid) == 0);
  CHECK(!valid && strstr(text, "\"malformed\":true") != NULL);
  free(text);
}

static void test_loopback(int family, bool tcp) {
  struct dns_forward_config config;
  int server = receiver(family, tcp, &config);
  // Cover hostname resolution as well as numeric endpoints.
  if (family == AF_INET && tcp) {
    (void)snprintf(config.host, sizeof(config.host), "localhost");
  }
  struct dns_forward *forward = dns_forward_start(&config);
  CHECK(forward != NULL);
  const char first[] = "{\"id\":1,\"transport\":\"UDP\"}\n";
  const char second[] = "{\"id\":2}\n";
  submit(forward, first);
  submit(forward, second);
  int client = server;
  if (tcp) {
    readable(server);
    client = accept(server, NULL, NULL);
    CHECK(client >= 0);
  }
  char buffer[128] = {0};
  receive_bytes(client, buffer, sizeof(first) - 1, tcp);
  CHECK(memcmp(buffer, first, sizeof(first) - 1) == 0);
  receive_bytes(client, buffer, sizeof(second) - 1, tcp);
  CHECK(memcmp(buffer, second, sizeof(second) - 1) == 0);
  wait_sent(forward, 2);
  struct dns_forward_stats stats;
  dns_forward_stop(forward, &stats);
  CHECK(stats.offered == 2 && stats.socket_records == 2);
  CHECK(stats.socket_bytes == sizeof(first) + sizeof(second) - 2);
  if (tcp) {
    (void)close(client);
  }
  (void)close(server);
}

static void test_queue_and_udp_limit(void) {
  struct dns_forward_config config;
  int server = receiver(AF_INET, false, &config);
  config.buffer_bytes = 16;
  atomic_store(&block_resolution, true);
  atomic_store(&resolver_entered, false);
  struct dns_forward *forward = dns_forward_start(&config);
  CHECK(forward != NULL);
  wait_flag(&resolver_entered);
  submit(forward, "{\"i\":1}\n");
  submit(forward, "{\"i\":2}\n");
  submit(forward, "{\"i\":3}\n");
  dns_forward_submit(forward, NULL, 0);
  struct dns_forward_stats stats;
  dns_forward_snapshot(forward, &stats);
  CHECK(stats.drops[DNS_FORWARD_QUEUE] == 1 && stats.drops[DNS_FORWARD_SERIALIZE] == 1);
  atomic_store(&block_resolution, false);
  char buffer[16];
  receive_bytes(server, buffer, 8, false);
  CHECK(memcmp(buffer, "{\"i\":2}\n", 8) == 0);
  receive_bytes(server, buffer, 8, false);
  CHECK(memcmp(buffer, "{\"i\":3}\n", 8) == 0);
  wait_sent(forward, 2);
  dns_forward_stop(forward, &stats);
  CHECK(stats.offered == 4 && stats.socket_records == 2);

  config.buffer_bytes = 8192;
  config.udp_max_bytes = 512;
  forward = dns_forward_start(&config);
  CHECK(forward != NULL);
  char *large = malloc(514);
  CHECK(large != NULL);
  memset(large, ' ', 513);
  memcpy(large, "{}", 2);
  large[512] = '\n';
  large[513] = '\0';
  dns_forward_submit(forward, large, 513);
  char *limit = malloc(512);
  CHECK(limit != NULL);
  memset(limit, ' ', 512);
  limit[0] = '{';
  limit[1] = '}';
  limit[511] = '\n';
  dns_forward_submit(forward, limit, 512);
  char received[513];
  readable(server);
  CHECK(recv(server, received, sizeof(received), 0) == 512);
  CHECK(received[0] == '{' && received[511] == '\n');
  wait_sent(forward, 1);
  dns_forward_stop(forward, &stats);
  CHECK(stats.offered == 2 && stats.socket_records == 1 && stats.drops[DNS_FORWARD_OVERSIZE] == 1);
  (void)close(server);
}

static void test_partial_reconnect(void) {
  struct dns_forward_config config;
  int server = receiver(AF_INET, true, &config);
  atomic_store(&send_calls, 0);
  atomic_store(&send_mode, 2);
  struct dns_forward *forward = dns_forward_start(&config);
  CHECK(forward != NULL);
  submit(forward, "{\"uncertain\":true}\n");
  submit(forward, "{\"next\":true}\n");
  readable(server);
  int first = accept(server, NULL, NULL);
  CHECK(first >= 0);
  char buffer[64];
  receive_bytes(first, buffer, 7, true);
  CHECK(memcmp(buffer, "{\"uncer", 7) == 0);
  readable(first);
  CHECK(recv(first, buffer, sizeof(buffer), 0) == 0);
  readable(server);
  int second = accept(server, NULL, NULL);
  CHECK(second >= 0);
  receive_bytes(second, buffer, 14, true);
  CHECK(memcmp(buffer, "{\"next\":true}\n", 14) == 0);
  wait_sent(forward, 1);
  struct dns_forward_stats stats;
  dns_forward_stop(forward, &stats);
  CHECK(stats.socket_records == 1 && stats.socket_bytes == 21);
  CHECK(stats.send_errors == 1 && stats.drops[DNS_FORWARD_SEND] == 1);
  CHECK(stats.connection_attempts == 2);
  atomic_store(&send_mode, 0);
  (void)close(first);
  (void)close(second);
  (void)close(server);
}

static void test_shutdown(void) {
  struct dns_forward_config config;
  int server = receiver(AF_INET, true, &config);
  config.buffer_bytes = 8;
  config.drain_ms = 30;
  atomic_store(&send_mode, 3);
  atomic_store(&send_calls, 0);
  struct dns_forward *forward = dns_forward_start(&config);
  CHECK(forward != NULL);
  submit(forward, "{\"i\":1}\n");
  int64_t until = milliseconds() + 3000;
  while (!atomic_load(&send_calls) && milliseconds() < until) {
    delay();
  }
  CHECK(atomic_load(&send_calls) > 0);
  submit(forward, "{\"i\":2}\n"); // The in-flight record cannot be evicted.
  struct dns_forward_stats stats;
  int64_t start = milliseconds();
  dns_forward_stop(forward, &stats);
  CHECK(milliseconds() - start < 500);
  CHECK(stats.socket_records == 0 && stats.drops[DNS_FORWARD_QUEUE] == 1 &&
        stats.drops[DNS_FORWARD_SHUTDOWN] == 1);
  atomic_store(&send_mode, 0);
  (void)close(server);

  // An unavailable receiver preserves records until the bounded drain expires.
  server = receiver(AF_INET, true, &config);
  (void)close(server);
  config.drain_ms = 20;
  forward = dns_forward_start(&config);
  CHECK(forward != NULL);
  submit(forward, "{}\n");
  start = milliseconds();
  dns_forward_stop(forward, &stats);
  CHECK(milliseconds() - start < 500 && stats.drops[DNS_FORWARD_SHUTDOWN] == 1);

  // A blocked NSS resolver must not hold shutdown hostage or access freed state.
  atomic_store(&block_resolution, true);
  atomic_store(&resolver_entered, false);
  atomic_store(&resolver_left, false);
  config.drain_ms = 0;
  forward = dns_forward_start(&config);
  CHECK(forward != NULL);
  wait_flag(&resolver_entered);
  submit(forward, "{}\n");
  start = milliseconds();
  dns_forward_stop(forward, &stats);
  CHECK(milliseconds() - start < 500 && stats.drops[DNS_FORWARD_SHUTDOWN] == 1);
  atomic_store(&block_resolution, false);
  wait_flag(&resolver_left);
  // Allow the detached resolver to release its independent job before sanitizer exit.
  for (int i = 0; i < 100; i++) {
    delay();
  }
}

static void test_receiver_recovers(void) {
  // Reserve a TCP endpoint without listening, then bring it online after refusal.
  int server = socket(AF_INET, SOCK_STREAM, 0);
  CHECK(server >= 0);
  struct sockaddr_in address = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
  CHECK(bind(server, (void *)&address, sizeof(address)) == 0);
  socklen_t size = sizeof(address);
  CHECK(getsockname(server, (void *)&address, &size) == 0);
  char url[64];
  (void)snprintf(url, sizeof(url), "tcp://127.0.0.1:%u", ntohs(address.sin_port));
  struct dns_forward_config config;
  dns_forward_defaults(&config);
  CHECK(dns_forward_endpoint(&config, url));
  struct dns_forward *forward = dns_forward_start(&config);
  CHECK(forward != NULL);
  submit(forward, "{\"queued\":true}\n");
  int64_t deadline = milliseconds() + 3000;
  struct dns_forward_stats stats;
  do {
    dns_forward_snapshot(forward, &stats);
    if (stats.connection_failures) {
      break;
    }
    delay();
  } while (milliseconds() < deadline);
  CHECK(stats.connection_failures > 0 && stats.socket_records == 0);
  CHECK(listen(server, 1) == 0);
  readable(server);
  int client = accept(server, NULL, NULL);
  CHECK(client >= 0);
  char buffer[16];
  receive_bytes(client, buffer, sizeof(buffer), true);
  CHECK(memcmp(buffer, "{\"queued\":true}\n", sizeof(buffer)) == 0);
  wait_sent(forward, 1);
  dns_forward_stop(forward, &stats);
  CHECK(stats.offered == 1 && stats.socket_records == 1);
  for (size_t i = 0; i < DNS_FORWARD_DROP_COUNT; i++) {
    CHECK(stats.drops[i] == 0);
  }
  (void)close(client);
  (void)close(server);
}

int main(void) {
  test_options();
  test_serialization();
  test_loopback(AF_INET, false);
  test_loopback(AF_INET6, false);
  atomic_store(&send_mode, 1);
  test_loopback(AF_INET, true);
  test_loopback(AF_INET6, true);
  atomic_store(&send_mode, 0);
  test_queue_and_udp_limit();
  test_partial_reconnect();
  test_receiver_recovers();
  test_shutdown();
  puts("Forwarding CLI, JSON, IPv4/IPv6, queue, reconnect and shutdown tests passed");
  return EXIT_SUCCESS;
}
