#ifndef FP_TCP_STREAM_H
#define FP_TCP_STREAM_H
#include "platform.h"
#include <stdbool.h>

/* Packets over a TCP connection to a peer, for networks that stop UDP. Each
 * has its size in front, in two bytes. It neither knows nor protects what is
 * in them.
 *
 * What waits to be sent waits here or with the sender, and as little as
 * possible in the system: a packet that is late there delays all others. */
#define FP_STREAM_PACKET 1500 /* largest one */
typedef struct fp_stream fp_stream;

/* Takes a connected socket that does not block. early: what was read from it
 * before, less than FP_STREAM_EARLY. NULL: no memory, and fd is closed. */
#define FP_STREAM_EARLY 8192
fp_stream *fp_stream_new(op_socket fd, const void *early, size_t size);
/* What was sent last still leaves if the system takes it. */
void fp_stream_free(fp_stream *);
op_socket fp_stream_socket(const fp_stream *);

/* 0 taken, 1 no room now, 2 too large. Leaves with fp_stream_flush(). */
int fp_stream_send(fp_stream *, const uint8_t *packet, size_t size);
/* 0 all is gone, 1 call it again when the socket can be written, -1 the
 * connection is over. */
int fp_stream_flush(fp_stream *, uint64_t now);
/* The size of the next packet, which stays until the next call. 0: none yet.
 * -1: the connection is over, or the peer sends something else. */
int fp_stream_read(fp_stream *, const uint8_t **packet);
#endif
