// SPDX-License-Identifier: GPL-3.0
#ifndef DNS_LOGGER_STREAM_H
#define DNS_LOGGER_STREAM_H

#include "wire.h"

struct dns_stream_table;
typedef void (*dns_stream_message)(void *context, const uint8_t *data, size_t size);

struct dns_stream_table *dns_stream_new(void);
void dns_stream_free(struct dns_stream_table *table);
// False means capture, allocation, or framing limits caused a stream to be lost.
bool dns_stream_feed(struct dns_stream_table *table, const struct dns_packet *packet,
                     uint64_t now_ns, dns_stream_message emit, void *context);

#endif
