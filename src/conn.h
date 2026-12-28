#ifndef FP_CONN_H
#define FP_CONN_H
#include "link.h"
#include <openssl/evp.h>

/* The one connection to a peer. It owns the QUIC connection, chooses among
 * the carriers its owner finds, and serves the link. A carrier may die and
 * another take over: the connection and all its services stay.
 *
 * It opens no sockets and knows nothing about how a carrier was found. All
 * functions belong to the owner thread. None may be called from inside a
 * carrier's functions. Times are monotonic ns. */
typedef struct fp_conn fp_conn;

#define FP_CONN_HEAD 4 /* in front of every QUIC packet */
#define FP_CONN_KEY 32
#define FP_CONN_SECRET 32

/* One working way to the peer, such as a punched socket. */
typedef struct {
    fastp2p_path_kind kind;
    bool stream; /* TCP between the two: a lost packet delays all that follow */
    size_t mtu; /* largest packet, at least 1200 + FP_CONN_HEAD */
    /* 0 sent or lost, 1 busy (offered again), 2 larger than the path allows. */
    int (*send)(void *user, const uint8_t *packet, size_t size);
    /* The connection is done with it. Exactly once for every carrier taken. */
    void (*closed)(void *user);
    void *user;
} fp_carrier;

typedef struct {
    const fp_services *services;
    const char *self, *peer; /* node names as the gateway knows them */
    /* The Ed25519 key of this device, and the public one that the peer must
     * have. The handshake proves both, and no service is reached before. */
    EVP_PKEY *key;
    const uint8_t *peer_key;
    /* Both ends have the same. It only names the connection, see fp_conn_id().
     * Never use one for two connections. */
    const uint8_t *secret;
    bool client;
    fp_carrier first;
    uint64_t rtt; /* of the round trip that proved the first carrier */
} fp_conn_options;

fp_conn *fp_conn_new(const fp_conn_options *, uint64_t now);
/* Tells the peer, unless the connection has ended already. */
void fp_conn_free(fp_conn *);
/* Equal on both ends, never 0. Whoever finds a new carrier names the
 * connection it belongs to, and 0 if it has none. */
uint64_t fp_conn_id(const fp_conn *);
const uint8_t *fp_conn_peer_key(const fp_conn *);

/* A carrier that just made a round trip to this peer. peer_id is what the
 * peer named. If that is another connection, the peer has restarted or let
 * go of this one, which ends here. 0: not taken. */
uint32_t fp_conn_carrier_up(fp_conn *, const fp_carrier *, uint64_t peer_id, uint64_t rtt, uint64_t now);
void fp_conn_carrier_down(fp_conn *, uint32_t carrier, uint64_t now);
uint32_t fp_conn_first(const fp_conn *);
void fp_conn_receive(fp_conn *, uint32_t carrier, const uint8_t *packet, size_t size, uint64_t now);

/* After every packet, wake-up and deadline. -1: it has ended, free it. */
int fp_conn_service(fp_conn *, uint64_t now);
uint64_t fp_conn_deadline(fp_conn *, uint64_t now);
/* More to send than one call may: service it again at once. */
bool fp_conn_more(const fp_conn *);
/* The carrier in use, 0: not known yet. */
uint32_t fp_conn_current(const fp_conn *);
/* End it now, for example because the peer is no longer allowed. */
void fp_conn_end(fp_conn *, int code, const char *reason, uint64_t now);

typedef struct {
    bool open;       /* the peer is proven, services are reached. A server may still refuse us */
    bool suspect;    /* no carrier answers: check the gateway connection too */
    bool seek;       /* find a new carrier, keep the old ones */
    bool recovering;
    bool relayed;    /* open, over a relay site now */
    bool stream;     /* open, over a carrier that is a stream */
    bool ended;
    int code;        /* once ended. 0: idle, or closed by the peer */
    const char *reason;
} fp_conn_status;
fp_conn_status fp_conn_get(const fp_conn *, uint64_t now);
#endif
