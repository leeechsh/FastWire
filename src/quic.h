#include "platform.h"
#ifndef FASTP2P_QUIC_H
#define FASTP2P_QUIC_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <openssl/evp.h>

typedef struct opq opq;

/* One QUIC connection. The first byte of a datagram is 0x10 to 0x1f: a service
 * of the link has two of them, and 0x1f only measures the path. */
#define OPQ_DG_WHOLE 0x10
#define OPQ_DG_HALF 0x11
int opq_step(opq *q);
size_t opq_max_datagram(const opq *q);
int opq_has_more_tx(const opq *q);
uint64_t opq_expiry(const opq *q);
int opq_ready(const opq *q);
const char *opq_error(const opq *q);

/* Streams and datagrams. Each reliable direction is one unidirectional stream.
 * All callbacks run on the owner thread, inside opq_path_receive or opq_step,
 * and must not call back into the same opq. */
#define OPQ_UNI_WINDOW (1024u * 1024u)
#define OPQ_UNI_STREAMS 256u
#define OPQ_ITEM_VECS 8
typedef struct {
    int datagram;     /* 1: vec[0] is one whole datagram */
    int64_t sid;
    int fin;          /* the vectors end the stream */
    unsigned count;
    struct { const uint8_t *data; size_t size; } vec[OPQ_ITEM_VECS];
    void *context;
} opq_item;
typedef struct {
    int (*opened)(void *user, int64_t sid, void **stream);
    int (*data)(void *user, void *stream, const uint8_t *data, size_t size, int fin);
    void (*acked)(void *user, void *stream, uint64_t end);
    void (*writable)(void *user, void *stream);
    /* The last use of stream. Its unacknowledged data may be freed now. */
    void (*closed)(void *user, void *stream);
    void (*datagram)(void *user, const uint8_t *data, size_t size);
    /* Next item to send, or 0. It stays valid until sent() reports it. */
    int (*pick)(void *user, opq_item *item, size_t datagram_max);
    /* accepted: stream bytes taken, 1 for a datagram, or -1 for not sent.
     * blocked: the stream has no flow control credit until writable(). */
    void (*sent)(void *user, const opq_item *item, op_ssize accepted, int blocked);
} opq_session_ops;
/* Attach once the peer is authenticated: this grants its first streams. */
int opq_session_attach(opq *q, const opq_session_ops *ops, void *user);
void opq_session_detach(opq *q);
/* The peer has granted its first streams. */
bool opq_session_open(const opq *q);
int opq_open_stream(opq *q, void *stream, int64_t *sid);
void opq_stream_credit(opq *q, int64_t sid, uint64_t bytes);
/* Reset a stream we send, or ask the peer to stop one we receive. */
void opq_stream_abort(opq *q, int64_t sid);
typedef struct {
    uint64_t rtt_ns, rtt_min_ns, rtt_var_ns, sent, lost, bytes_sent, bytes_received;
    /* Over the last second: bits the peer confirmed, and the share of time
     * data waited for the congestion window or the interface. */
    uint64_t delivery_bps;
    unsigned waiting_percent;
} opq_stats;
int opq_get_stats(const opq *q, opq_stats *out);
/* The round trip, 0 if unknown, and how many bytes may be under way. */
void opq_get_pace(const opq *q, uint64_t *rtt_ns, uint64_t *window);
/* TLS exporter value, equal on both ends of this connection only. */
int opq_export(const opq *q, const char *label, uint8_t *out, size_t size);
/* A connection runs over several opaque packet paths, with no socket of its own.
 * The owner moves packets and names each use of a path with an id. Only the
 * client picks ids, and a move must use a higher one than every move before,
 * also when it goes back to the same place: ngtcp2 does not validate a path
 * that it remembers, so an old id could move onto a dead path. */
typedef struct {
    uint32_t id; /* not 0 */
    size_t mtu;  /* largest packet it carries, at least 1200 */
    /* 0 sent or lost, 1 busy (offered again), 2 larger than the path allows.
     * Runs inside opq_step and must not call back into the same opq. */
    int (*send)(void *user, uint32_t id, const uint8_t *packet, size_t length);
    void *user;
} opq_path;
/* Both ends name the handshake path with the same id. key is the Ed25519 key of
 * this device, peer_key the public one of the peer: the handshake succeeds only
 * between the two. A client is ready one way before the server has checked it. */
opq *opq_new(const opq_path *first, int server, EVP_PKEY *key, const uint8_t peer_key[32]);
/* Why a connection failed: we got another key than peer_key, or the peer did
 * not accept ours. 0 for all other reasons. */
enum { OPQ_PEER_REFUSED = 1, OPQ_REFUSED_BY_PEER = 2 };
int opq_refused(const opq *q);
/* 1 if the packet is new and from the peer, 0 if ignored, -1 if the connection
 * ended. That 1 does not prove that our own packets arrive. A server learns a
 * path from the first such packet, and later answers through it. An id stays
 * with the user it was first seen with. */
int opq_path_receive(opq *q, const opq_path *from, const uint8_t *packet, size_t length);
/* Client only. Traffic moves once the new path has answered, or at once if
 * immediate. Use that when the current path is dead: the server cannot answer
 * a challenge while lost packets fill its congestion window, and only a normal
 * packet on the new path makes it start afresh. Each move uses a connection
 * ID, so first make sure by other means that the path answers. -1 means that
 * nothing changed and the same id may be tried again later. */
int opq_path_migrate(opq *q, const opq_path *path, int immediate);
/* Of the latest move only: 0 pending, 1 validated, -1 failed. */
int opq_path_result(const opq *q, uint32_t id);
/* The path in use. Its user is NULL once that was removed. */
const opq_path *opq_path_current(const opq *q);
/* The carrier that user stands for is gone: no path with it is used again. */
void opq_path_remove(opq *q, const void *user);
void opq_free(opq *q);
#endif
