#ifndef FP_LINK_H
#define FP_LINK_H
#include "fastp2p_session.h"
#include "quic.h"
#include <stdbool.h>

/* The one connection to a peer carries several services: sessions, forwards,
 * later the mesh. This is all they share. It hands each stream and datagram to
 * the service it names, and decides who sends next. A service knows neither
 * the others nor how the peer is reached.
 *
 * Everything belongs to the owner thread. Times are monotonic ns. */
typedef struct fp_link fp_link;

/* What goes first. Out of 20 packets one goes to the lowest that waits. */
typedef enum { FP_LEVEL_REALTIME, FP_LEVEL_MEDIA, FP_LEVEL_NETWORK, FP_LEVEL_BULK, FP_LEVELS } fp_level;

/* Relays, as one service sees them for one peer. */
enum {
    FP_RELAY_ALLOWED = 1, /* somebody would use one */
    FP_RELAY_WAITS = 2,   /* somebody who must not waits */
    FP_RELAY_FORBIDDEN = 4 /* somebody who must not is connected */
};
/* Those who wait for a peer whose key is now known. */
enum { FP_KEY_REFUSED = 1, FP_KEY_WAITS = 2 };

/* Kept: nothing goes over it now, but it must stay open for later. */
typedef enum { FP_USE_NONE, FP_USE_KEPT, FP_USE_ACTIVE } fp_use;

/* user: the service. part: what attach() returned for one link. The functions
 * from opened() on run inside QUIC and must not call it, see opq_session_ops. */
typedef struct {
    char magic[2];   /* its streams begin with this */
    uint8_t tag;     /* its datagrams begin with this or the next number. Even */

    /* Next peer after *cursor that it waits for and has no link to. */
    bool (*wanted)(void *user, unsigned *cursor, char peer[32]);
    unsigned (*relay)(void *user, const char *peer);
    unsigned (*known)(void *user, const char *peer, const uint8_t key[32]);
    /* Everybody who waits for this peer gives up. */
    void (*fail)(void *user, const char *peer, int code, const char *reason);

    void *(*attach)(void *user, fp_link *, unsigned index); /* NULL: no memory */
    /* The link failed and detach() follows. What the peer cannot have seen may
     * wait for the next link. */
    void (*requeue)(void *part);
    void (*detach)(void *part, int code, const char *reason);
    /* In use, and how long a silence the users want to outlive. */
    fp_use (*busy)(void *part, uint64_t *grace, uint64_t now);
    void (*recover)(void *part, bool recovering, uint64_t silent, uint64_t now);
    /* Once per step, before QUIC sends. */
    void (*service)(void *part, uint64_t now);

    int (*opened)(void *part, int64_t sid, void **stream);
    int (*data)(void *part, void *stream, const uint8_t *data, size_t size, int fin);
    void (*acked)(void *part, void *stream, uint64_t end);
    void (*writable)(void *part, void *stream);
    void (*closed)(void *part, void *stream);
    void (*datagram)(void *part, const uint8_t *data, size_t size);
    /* Next item of this level, or 0. It stays valid until sent(). */
    int (*pick)(void *part, fp_level, opq_item *item, size_t datagram_max);
    void (*sent)(void *part, const opq_item *item, op_ssize accepted, int blocked);
} fp_service;

/* The services of this device. They outlive every link. */
#define FP_SERVICES 3
typedef struct {
    struct { const fp_service *ops; void *user; } list[FP_SERVICES];
    unsigned count;
} fp_services;
void fp_services_add(fp_services *, const fp_service *, void *user);
/* The same peer may be named several times. */
bool fp_services_wanted(const fp_services *, unsigned *cursor, char peer[32]);
bool fp_services_wait(const fp_services *, const char *peer);
/* 1 or 0, or -1 if nobody has anything to do with this peer. One who must not
 * use a relay and is connected decides for all. One that waits does so only
 * if it is alone. */
int fp_services_relay(const fp_services *, const char *peer);
/* The gateway says that this peer has this key. Those that wait for it but
 * expect another give up. True: there were such, and nobody else waits. */
bool fp_services_known(const fp_services *, const char *peer, const uint8_t key[32]);
void fp_services_fail(const fp_services *, const char *peer, int code, const char *reason);

/* key is the peer's, proven by the handshake. Free the link before q. */
fp_link *fp_link_new(const fp_services *, opq *, const char *self, const char *peer, const uint8_t key[32], bool server);
void fp_link_requeue(fp_link *);
void fp_link_free(fp_link *, int code, const char *reason);
fp_use fp_link_busy(fp_link *, uint64_t *grace, uint64_t now);
void fp_link_recover(fp_link *, bool recovering, uint64_t silent, uint64_t now);
/* stream: TCP between the two. route: changes whenever traffic moves to
 * another way of the same kind. */
void fp_link_moved(fp_link *, fastp2p_path_kind path, bool stream, uint32_t route);
void fp_link_service(fp_link *, uint64_t now);

/* For the services. */
opq *fp_link_quic(const fp_link *);
const char *fp_link_self(const fp_link *);
const char *fp_link_peer(const fp_link *);
const uint8_t *fp_link_key(const fp_link *);
bool fp_link_server(const fp_link *);
fastp2p_path_kind fp_link_path(const fp_link *, uint32_t *route);
bool fp_link_stream(const fp_link *);
/* Not from inside QUIC. index: as given to attach(). -1: not now. */
int fp_link_open(fp_link *, unsigned index, void *stream, int64_t *sid);

/* Stream bytes on their way out. They stay until the peer has them. */
typedef struct fp_chunk fp_chunk;
typedef struct {
    fp_chunk *head, *tail, *cursor;
    uint64_t end, acked; /* offsets in the stream */
} fp_out;
int fp_out_put(fp_out *, const void *, size_t);
static inline bool fp_out_waiting(const fp_out *o) { return o->cursor != NULL; }
static inline size_t fp_out_held(const fp_out *o) { return (size_t)(o->end - o->acked); }
/* True: the item holds all that is left. */
bool fp_out_pick(const fp_out *, opq_item *);
void fp_out_sent(fp_out *, op_ssize taken);
void fp_out_acked(fp_out *, uint64_t end);
void fp_out_rewind(fp_out *); /* send it all again, on another stream. Nothing may be acked */
void fp_out_free(fp_out *);
#endif
