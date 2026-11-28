// SPDX-License-Identifier: GPL-3.0
#include "stream.h"

#include <stdlib.h>
#include <string.h>

#define STREAM_SETS 256
#define STREAM_WAYS 4
#define STREAM_IDLE_NS UINT64_C(60000000000)
#define STREAM_PENDING 4
#define STREAM_WINDOW 65536
#define STREAM_PENDING_BYTES 16384
#define SEQ_HALF UINT32_C(0x80000000)

struct piece {
  uint8_t *data;
  size_t size;
  uint32_t seq;
  bool fin;
};

struct stream {
  struct dns_flow flow;
  uint64_t seen;
  uint32_t syn;
  uint32_t next;
  uint8_t prefix[2];
  uint8_t *message;
  size_t prefix_len;
  size_t length;
  size_t filled;
  struct piece pending[STREAM_PENDING];
  bool active;
  bool closed;
};

struct dns_stream_table {
  struct stream sets[STREAM_SETS][STREAM_WAYS];
};

struct dns_stream_table *dns_stream_new(void) {
  return calloc(1, sizeof(struct dns_stream_table));
}

static void close_stream(struct stream *stream) {
  free(stream->message);
  stream->message = NULL;
  for (size_t i = 0; i < STREAM_PENDING; i++) {
    free(stream->pending[i].data);
    stream->pending[i] = (struct piece){0};
  }
  stream->closed = true;
}

void dns_stream_free(struct dns_stream_table *table) {
  if (table) {
    for (size_t i = 0; i < STREAM_SETS; i++) {
      for (size_t j = 0; j < STREAM_WAYS; j++) {
        close_stream(&table->sets[i][j]);
      }
    }
    free(table);
  }
}

static struct stream *find_stream(struct dns_stream_table *table, const struct dns_flow *flow,
                                  uint64_t now, struct stream **victim) {
  struct stream *set = table->sets[dns_flow_hash(flow) % STREAM_SETS];
  *victim = set;
  for (size_t i = 0; i < STREAM_WAYS; i++) {
    struct stream *stream = &set[i];
    if (stream->active && now >= stream->seen && now - stream->seen > STREAM_IDLE_NS) {
      close_stream(stream);
      stream->active = false;
    }
    if (stream->active && memcmp(&stream->flow, flow, sizeof(*flow)) == 0) {
      return stream;
    }
    if (!stream->active || ((*victim)->active && stream->seen < (*victim)->seen)) {
      *victim = stream;
    }
  }
  return NULL;
}

static bool consume_bytes(struct stream *stream, const uint8_t *data, size_t size,
                          dns_stream_message emit, void *context) {
  while (size != 0) {
    if (stream->prefix_len < 2) {
      stream->prefix[stream->prefix_len++] = *data++;
      size--;
      if (stream->prefix_len != 2) {
        continue;
      }
      stream->length = dns_read_u16(stream->prefix);
      if (stream->length < DNS_HEADER_SIZE) {
        return false;
      }
    }
    if (stream->filled == 0 && size >= stream->length) {
      emit(context, data, stream->length);
      data += stream->length;
      size -= stream->length;
      stream->prefix_len = 0;
      continue;
    }
    if (size == 0) {
      break;
    }
    if (!stream->message) {
      stream->message = malloc(stream->length);
      if (!stream->message) {
        return false;
      }
    }
    size_t needed = stream->length - stream->filled;
    size_t count = size < needed ? size : needed;
    memcpy(stream->message + stream->filled, data, count);
    data += count;
    size -= count;
    stream->filled += count;
    if (stream->filled == stream->length) {
      emit(context, stream->message, stream->length);
      free(stream->message);
      stream->message = NULL;
      stream->filled = 0;
      stream->prefix_len = 0;
    }
  }
  return true;
}

static bool consume_piece(struct stream *stream, const struct piece *piece, dns_stream_message emit,
                          void *context) {
  uint32_t skip = stream->next - piece->seq;
  if (skip < piece->size) {
    if (!piece->data ||
        !consume_bytes(stream, piece->data + skip, piece->size - skip, emit, context)) {
      return false;
    }
    stream->next = piece->seq + (uint32_t)piece->size;
  }
  if (piece->fin && stream->next == piece->seq + (uint32_t)piece->size) {
    bool complete = stream->prefix_len == 0;
    close_stream(stream);
    return complete;
  }
  return true;
}

static bool queue_piece(struct stream *stream, const struct dns_packet *packet, uint32_t seq) {
  if (seq - stream->next > STREAM_WINDOW || packet->size > STREAM_WINDOW - (seq - stream->next)) {
    return false;
  }
  struct piece *slot = NULL;
  size_t queued = 0;
  bool fin = (packet->tcp_flags & TCP_FIN) != 0;
  for (size_t i = 0; i < STREAM_PENDING; i++) {
    struct piece *piece = &stream->pending[i];
    if (!piece->data && !piece->fin) {
      slot = piece;
    } else if (piece->seq == seq && piece->size == packet->size && piece->fin == fin) {
      return true;
    } else {
      queued += piece->size;
    }
  }
  if (!slot || packet->size > STREAM_PENDING_BYTES - queued) {
    return false;
  }
  if (packet->size != 0) {
    slot->data = malloc(packet->size);
    if (!slot->data) {
      return false;
    }
    memcpy(slot->data, packet->payload, packet->size);
  }
  slot->seq = seq;
  slot->size = packet->size;
  slot->fin = fin;
  return true;
}

static bool drain_pending(struct stream *stream, dns_stream_message emit, void *context) {
  for (size_t pass = 0; pass < STREAM_PENDING && !stream->closed; pass++) {
    size_t i = 0;
    while (i < STREAM_PENDING) {
      const struct piece *piece = &stream->pending[i];
      if ((piece->data || piece->fin) && stream->next - piece->seq < SEQ_HALF) {
        break;
      }
      i++;
    }
    if (i == STREAM_PENDING) {
      break;
    }
    struct piece piece = stream->pending[i];
    stream->pending[i] = (struct piece){0};
    bool ok = consume_piece(stream, &piece, emit, context);
    free(piece.data);
    if (!ok) {
      return false;
    }
  }
  return true;
}

static void close_reverse(struct dns_stream_table *table, const struct dns_flow *flow,
                          uint64_t now) {
  struct dns_flow reverse = *flow;
  memcpy(reverse.src, flow->dst, sizeof(reverse.src));
  memcpy(reverse.dst, flow->src, sizeof(reverse.dst));
  reverse.sport = flow->dport;
  reverse.dport = flow->sport;
  struct stream *victim = NULL;
  struct stream *other = find_stream(table, &reverse, now, &victim);
  if (other) {
    close_stream(other);
  }
}

bool dns_stream_feed(struct dns_stream_table *table, const struct dns_packet *packet,
                     uint64_t now_ns, dns_stream_message emit, void *context) {
  if (packet->size != 0 && !packet->payload) {
    return false;
  }
  struct stream *victim = NULL;
  struct stream *stream = find_stream(table, &packet->flow, now_ns, &victim);
  if ((packet->tcp_flags & TCP_RST) != 0) {
    bool dropped = stream && !stream->closed && stream->prefix_len != 0;
    if (stream) {
      close_stream(stream);
    }
    close_reverse(table, &packet->flow, now_ns);
    return !dropped;
  }
  bool syn = (packet->tcp_flags & TCP_SYN) != 0;
  bool evicted = false;
  if (syn && (!stream || stream->syn != packet->seq)) {
    if ((packet->tcp_flags & TCP_ACK) == 0) {
      close_reverse(table, &packet->flow, now_ns);
    }
    if (!stream) {
      stream = victim;
      evicted = stream->active && !stream->closed;
    }
    close_stream(stream);
    *stream = (struct stream){.flow = packet->flow,
                              .seen = now_ns,
                              .syn = packet->seq,
                              .next = packet->seq + 1,
                              .active = true};
  }
  if (!stream) {
    return packet->size == 0;
  }
  if (stream->closed) {
    return true;
  }
  stream->seen = now_ns;
  bool fin = (packet->tcp_flags & TCP_FIN) != 0;
  if (packet->size == 0 && !fin) {
    return !evicted;
  }
  uint32_t seq = packet->seq + (uint32_t)syn;
  bool ok;
  if (seq != stream->next && seq - stream->next < SEQ_HALF) {
    ok = queue_piece(stream, packet, seq);
  } else {
    struct piece piece = {
        .data = (uint8_t *)packet->payload, .size = packet->size, .seq = seq, .fin = fin};
    ok = consume_piece(stream, &piece, emit, context) && drain_pending(stream, emit, context);
  }
  if (!ok) {
    close_stream(stream);
  }
  return ok && !evicted;
}
