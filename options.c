// SPDX-License-Identifier: GPL-3.0
#include "options.h"

#include <getopt.h>
#include <limits.h>
#include <string.h>

enum { OPT_FORWARD = 256, OPT_STDOUT, OPT_BUFFER, OPT_UDP_MAX, OPT_DRAIN };

static void usage(FILE *file, const char *name) {
  fprintf(file,
          "Usage: %s [options] [interface|any]\n"
          "  -j, --json                      JSON local output (default: text)\n"
          "      --forward udp://HOST:PORT    Forward JSON to one UDP receiver\n"
          "      --forward tcp://HOST:PORT    Forward JSON to one TCP receiver\n"
          "      --stdout                    Also emit local output when forwarding\n"
          "      --forward-buffer-bytes N    Payload queue budget (default: 8388608)\n"
          "      --forward-udp-max-bytes N   Datagram limit, 512..60000 (default: 60000)\n"
          "      --forward-drain-ms N        Shutdown drain deadline (default: 2000)\n"
          "  -h, --help                      Show help\n"
          "Use brackets for IPv6 hosts; explicit port required, port 53 prohibited.\n"
          "Forwarding is best effort; diagnostics and drop counters stay on stderr.\n",
          name);
}

int dns_options_parse(int argc, char **argv, struct dns_options *options) {
  static const struct option arguments[] = {
      {"json", no_argument, NULL, 'j'},
      {"help", no_argument, NULL, 'h'},
      {"forward", required_argument, NULL, OPT_FORWARD},
      {"stdout", no_argument, NULL, OPT_STDOUT},
      {"forward-buffer-bytes", required_argument, NULL, OPT_BUFFER},
      {"forward-udp-max-bytes", required_argument, NULL, OPT_UDP_MAX},
      {"forward-drain-ms", required_argument, NULL, OPT_DRAIN},
      {0}};
  *options = (struct dns_options){.interface = "any"};
  dns_forward_defaults(&options->forward);
  bool tuned = false, udp_tuned = false;
  int opt;
  optind = 0;
  opterr = 0;
  while ((opt = getopt_long(argc, argv, "jh", arguments, NULL)) != -1) {
    uint64_t value;
    switch (opt) {
    case 'h':
      usage(stdout, argv[0]);
      return 1;
    case 'j':
      options->json = true;
      break;
    case OPT_STDOUT:
      options->local = true;
      break;
    case OPT_FORWARD:
      if (options->forwarding || !dns_forward_endpoint(&options->forward, optarg)) {
        goto invalid;
      }
      options->forwarding = true;
      break;
    case OPT_BUFFER:
      if (!dns_forward_number(optarg, 1, SIZE_MAX / 2, &value)) {
        goto invalid;
      }
      options->forward.buffer_bytes = (size_t)value;
      tuned = true;
      break;
    case OPT_UDP_MAX:
      if (!dns_forward_number(optarg, 512, 60000, &value)) {
        goto invalid;
      }
      options->forward.udp_max_bytes = (size_t)value;
      tuned = udp_tuned = true;
      break;
    case OPT_DRAIN:
      if (!dns_forward_number(optarg, 0, UINT_MAX, &value)) {
        goto invalid;
      }
      options->forward.drain_ms = (unsigned int)value;
      tuned = true;
      break;
    default:
      goto invalid;
    }
  }
  if (argc - optind > 1 || (tuned && !options->forwarding) || (udp_tuned && options->forward.tcp)) {
    goto invalid;
  }
  if (optind < argc) {
    options->interface = argv[optind];
  }
  options->local = options->local || !options->forwarding;
  return 0;

invalid:
  fputs("Invalid forwarding configuration or command-line arguments.\n", stderr);
  usage(stderr, argv[0]);
  return -1;
}
