#include "peers.h"
#include "proof.h"
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MS UINT64_C(1000000)
#define RESEND (50 * MS)
/* After the first success: time for the other ways, and for the client's
 * first packet, which chooses the way to set up a connection on. */
#define LINGER (1000 * MS)
#define CHOICE_WAIT (10000 * MS)
#define WAYS_MAX 8 /* per attempt */
#define BURST 128  /* packets from one socket per step */
#define BLOCKED_WAIT (5 * MS)
#define CARRIER_MTU (1380 + FP_CONN_HEAD) /* what quic.c uses on a wide path */
#define CARRIER_DATA 0x20

typedef struct peer {
    struct peer *next;
    char name[32];
    fp_conn *conn;
    unsigned attempts;
} peer;
/* First part of an attempt, then a carrier, then dead until the next sweep. */
typedef struct way {
    struct way *next;
    fp_peers *owner;
    peer *peer;
    fp_attempt *attempt; /* NULL once that is over */
    uint32_t id, carrier;
    op_socket fd; /* -1: the shared one */
    int family;
    op_addr to;
    bool lan, dead, blocked;
    uint64_t next_send;
    fp_proof proof; /* kept: the peer may still wait for the last answer */
} way;
struct fp_attempt {
    fp_attempt *next;
    fp_peers *owner;
    peer *peer;
    fp_proof proof; /* to recognize packets, never sent */
    uint8_t secret[FP_CONN_SECRET], key[FP_CONN_KEY];
    uint64_t began, until; /* until: 0 while its owner holds it */
    uint64_t connection;   /* the one that its ways carry, 0: a new one, not made yet */
    uint64_t claimed; /* what we name to the peer */
    bool agreed, won, failed;
};
struct fp_peers {
    fp_peers_options o;
    EVP_PKEY *key;
    peer *peers;
    way *ways;
    fp_attempt *attempts;
    uint32_t last_way;
    bool more;
};

static bool same_address(const op_addr *a, const op_addr *b) {
    return op_address_equal(&a->u.sa, a->len, &b->u.sa, b->len);
}

/* ---- peers ---- */
static peer *peer_find(const fp_peers *p, const char *name) {
    peer *e = p->peers;
    while (e && strcmp(e->name, name))
        e = e->next;
    return e;
}
static peer *peer_get(fp_peers *p, const char *name) {
    peer *e = peer_find(p, name);
    if (e || !*name || strlen(name) >= sizeof(e->name) || !(e = calloc(1, sizeof(*e))))
        return e;
    strcpy(e->name, name);
    e->next = p->peers;
    return p->peers = e;
}
static fp_conn *live(const peer *e, uint64_t now) {
    return e && e->conn && !fp_conn_get(e->conn, now).ended ? e->conn : NULL;
}
static void note(const fp_attempt *a, const char *text, uint64_t now) {
    char line[160];
    snprintf(line, sizeof(line), "%s after %u ms (peer %s)", text, (unsigned)((now - a->began) / MS), a->peer->name);
    if (a->owner->o.note)
        a->owner->o.note(a->owner->o.user, a->proof.id, line);
}

/* ---- ways ---- */
static op_socket socket_of(const way *w) {
    return w->fd >= 0 ? w->fd : w->owner->o.listeners[w->family];
}
static bool unreachable(int error) {
    return error == ECONNREFUSED || error == ECONNRESET || error == EHOSTUNREACH || error == ENETUNREACH;
}
/* Anything but a full queue or a size limit counts as lost. The heartbeats
 * find out whether the way still works. */
static int way_send(void *user, const uint8_t *data, size_t size) {
    way *w = user;
    op_socket fd = socket_of(w);
    /* The first error can belong to an earlier packet. */
    for (int tries = 0; fd >= 0 && tries < 3; ++tries) {
        if (op_underlay_sendto(fd, data, size, MSG_DONTWAIT, &w->to.u.sa, w->to.len) >= 0)
            return 0;
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS) {
            w->blocked = true;
            return 1;
        }
        if (errno == EMSGSIZE)
            return 2;
        if (errno != EINTR && !unreachable(errno))
            return 0;
    }
    return 0;
}
static void way_closed(void *user) {
    way *w = user;
    w->carrier = 0;
    w->dead = true;
}
static fp_carrier carrier_of(way *w) {
    return (fp_carrier){w->lan ? FASTP2P_PATH_LAN : FASTP2P_PATH_DIRECT, CARRIER_MTU, way_send, way_closed, w};
}
static void prove(way *w, uint64_t now) {
    uint8_t packet[FP_PROOF_SIZE];
    fp_proof_write(&w->proof, packet, now);
    (void)way_send(w, packet, sizeof(packet));
    w->blocked = false; /* lost is as good as late */
    w->next_send = now + RESEND;
}
static way *way_new(fp_attempt *a, op_socket fd, int family, const op_addr *to, bool lan) {
    unsigned count = 0;
    for (way *w = a->owner->ways; w; w = w->next)
        count += w->attempt == a && !w->dead;
    way *w = count < WAYS_MAX ? calloc(1, sizeof(*w)) : NULL;
    if (!w)
        return NULL;
    *w = (way){.next = a->owner->ways, .owner = a->owner, .peer = a->peer, .attempt = a, .fd = fd,
               .family = family, .lan = lan};
    w->id = ++a->owner->last_way ? a->owner->last_way : ++a->owner->last_way;
    op_addr_copy(&w->to, to);
    fp_proof_init(&w->proof, a->secret, a->proof.id, a->proof.initiator);
    return a->owner->ways = w;
}
static way *way_find(const fp_attempt *a, uint32_t id) {
    way *w = a->owner->ways;
    while (w && (w->id != id || w->attempt != a || w->dead))
        w = w->next;
    return w;
}
static void sweep(fp_peers *p) {
    for (way **at = &p->ways; *at;) {
        way *w = *at;
        if (!w->dead) {
            at = &w->next;
            continue;
        }
        *at = w->next;
        if (w->fd >= 0)
            op_close(w->fd);
        OPENSSL_cleanse(&w->proof, sizeof(w->proof));
        free(w);
    }
    for (peer **at = &p->peers; *at;) {
        peer *e = *at;
        if (e->conn || e->attempts) {
            at = &e->next;
            continue;
        }
        *at = e->next;
        free(e);
    }
}

/* ---- using what is proven ---- */
/* The first carrier of a new connection. */
static bool set_up(fp_attempt *a, way *w, uint64_t now) {
    peer *e = a->peer;
    if (e->conn) {
        fp_conn_end(e->conn, FASTP2P_EUNREACH, "the peer made a new connection", now);
        fp_conn_free(e->conn);
    }
    fp_conn_options o = {.hub = a->owner->o.hub, .self = a->owner->o.self, .peer = e->name,
                         .key = a->owner->key, .peer_key = a->key, .secret = a->secret,
                         .client = a->proof.initiator, .first = carrier_of(w), .rtt = w->proof.rtt};
    if (!(e->conn = fp_conn_new(&o, now))) {
        a->failed = true;
        return false;
    }
    w->carrier = fp_conn_first(e->conn);
    a->connection = fp_conn_id(e->conn);
    a->won = true;
    note(a, w->lan ? "connecting inside the shared network" : "connecting directly", now);
    return true;
}
static void use(fp_attempt *a, way *w, uint64_t now) {
    if (!a->agreed || a->failed || !w->proof.done || w->carrier || w->dead)
        return;
    if (!a->connection) {
        /* The client's first packet shows the server which way it chose. */
        if (a->proof.initiator)
            (void)set_up(a, w, now);
        else
            a->won = true;
        return;
    }
    fp_conn *c = live(a->peer, now);
    fp_carrier k = carrier_of(w);
    if (!c || fp_conn_id(c) != a->connection)
        a->failed = !a->won; /* it ended in the meantime: the next punch makes a new one */
    else if (!(w->carrier = fp_conn_carrier_up(c, &k, a->connection, w->proof.rtt, now)))
        w->dead = true;
    else {
        a->won = true;
        note(a, w->lan ? "another path inside the shared network" : "another direct path", now);
    }
}
static void receive(way *w, const op_addr *from, const uint8_t *data, size_t size, uint64_t now) {
    if (fp_proof_id(data, size)) {
        /* A router may show another address than the one we were told. */
        bool known = w->proof.done || w->carrier;
        if (known && !same_address(from, &w->to))
            return;
        int rc = fp_proof_read(&w->proof, data, size, now);
        if (rc < 0)
            return;
        if (!known)
            op_addr_copy(&w->to, from);
        if (rc > 0)
            prove(w, now);
        if (!known && w->attempt)
            use(w->attempt, w, now);
        return;
    }
    if (!same_address(from, &w->to))
        return;
    fp_attempt *a = w->attempt;
    if (!w->carrier && a && a->agreed && !a->failed && !a->connection && !a->proof.initiator && w->proof.seen &&
        size > FP_CONN_HEAD && data[0] == CARRIER_DATA)
        (void)set_up(a, w, now);
    if (w->carrier && w->peer->conn)
        fp_conn_receive(w->peer->conn, w->carrier, data, size, now);
}

/* ---- attempts ---- */
fp_attempt *fp_attempt_new(fp_peers *p, const char *name, const uint8_t key[FP_CONN_KEY], uint64_t punch,
                           const uint8_t secret[FP_CONN_SECRET], bool initiator, uint64_t now) {
    if (!p || !punch)
        return NULL;
    for (fp_attempt *a = p->attempts; a; a = a->next)
        if (a->proof.id == punch)
            return NULL;
    peer *e = peer_get(p, name);
    fp_attempt *a = e ? calloc(1, sizeof(*a)) : NULL;
    if (!a)
        return NULL;
    if (live(e, now) && memcmp(fp_conn_peer_key(e->conn), key, FP_CONN_KEY))
        fp_conn_end(e->conn, FASTP2P_EUNREACH, "another device has the name of the peer now", now);
    *a = (fp_attempt){.next = p->attempts, .owner = p, .peer = e, .began = now,
                        .claimed = live(e, now) ? fp_conn_id(e->conn) : 0};
    memcpy(a->secret, secret, sizeof(a->secret));
    memcpy(a->key, key, sizeof(a->key));
    fp_proof_init(&a->proof, secret, punch, initiator);
    ++e->attempts;
    return p->attempts = a;
}
uint64_t fp_attempt_connection(const fp_attempt *a) { return a->claimed; }
void fp_attempt_agree(fp_attempt *a, uint64_t connection, uint64_t now) {
    if (a->agreed)
        return;
    a->agreed = true;
    /* Both ends compare the same two numbers, so they always decide alike. */
    if (connection == a->claimed)
        a->connection = connection;
    else if (live(a->peer, now))
        fp_conn_end(a->peer->conn, FASTP2P_EUNREACH, "the peer has restarted or closed the connection", now);
    for (way *w = a->owner->ways; w; w = w->next)
        if (w->attempt == a)
            use(a, w, now);
}
uint32_t fp_attempt_dial(fp_attempt *a, op_socket fd, int family, const op_addr *to, bool lan, uint64_t now) {
    /* Not pinned to a network: each packet chooses, so a change of the default
     * network does not strand it, and it can become the shared socket. */
    way *w = way_new(a, fd, family, to, lan);
    if (!w) {
        if (fd >= 0)
            op_close(fd);
        return 0;
    }
    prove(w, now);
    return w->id;
}
op_socket fp_attempt_undial(fp_attempt *a, uint32_t id) {
    way *w = way_find(a, id);
    if (!w || w->carrier || w->proof.done)
        return -1;
    op_socket fd = w->fd;
    w->fd = -1;
    w->dead = true;
    return fd;
}
bool fp_attempt_match(const fp_attempt *a, const uint8_t *data, size_t size) {
    return fp_proof_valid(&a->proof, data, size);
}
void fp_attempt_packet(fp_attempt *a, uint32_t id, const op_addr *from, const uint8_t *data, size_t size, uint64_t now) {
    way *w = way_find(a, id);
    if (w)
        receive(w, from, data, size, now);
}
int fp_attempt_result(const fp_attempt *a) { return a->won ? 1 : a->failed ? -1 : 0; }
op_socket fp_attempt_leave(fp_attempt *a, uint16_t port, int family, uint64_t now) {
    op_socket shared = -1;
    for (way *w = a->owner->ways; port && w; w = w->next) {
        op_addr bound;
        if (w->attempt != a || w->dead || w->fd < 0 || w->family != family || op_addr_socketname(w->fd, &bound) ||
            op_addr_port(&bound) != port)
            continue;
        shared = w->fd;
        w->fd = -1;
        break;
    }
    a->until = now + (a->connection ? LINGER : CHOICE_WAIT);
    return shared;
}
void fp_attempt_free(fp_attempt *a) {
    if (!a)
        return;
    for (way *w = a->owner->ways; w; w = w->next)
        if (w->attempt == a) {
            w->attempt = NULL;
            w->dead |= !w->carrier;
        }
    fp_attempt **at = &a->owner->attempts;
    while (*at != a)
        at = &(*at)->next;
    *at = a->next;
    --a->peer->attempts;
    OPENSSL_cleanse(a, sizeof(*a));
    free(a);
}

/* ---- all of them ---- */
fp_peers *fp_peers_new(const fp_peers_options *o) {
    fp_peers *p = calloc(1, sizeof(*p));
    if (p)
        p->o = *o;
    return p;
}
void fp_peers_end(fp_peers *p, int code, const char *reason, uint64_t now) {
    if (!p)
        return;
    for (peer *e = p->peers; e; e = e->next)
        if (e->conn) {
            fp_conn_end(e->conn, code, reason, now);
            fp_conn_free(e->conn);
            e->conn = NULL;
        }
    while (p->attempts)
        fp_attempt_free(p->attempts);
    sweep(p);
}
void fp_peers_free(fp_peers *p) {
    fp_peers_end(p, FASTP2P_ECLOSED, "engine stopped", op_monotonic_ns());
    if (p)
        EVP_PKEY_free(p->key);
    free(p);
}
int fp_peers_set_key(fp_peers *p, EVP_PKEY *key) {
    if (!key || EVP_PKEY_up_ref(key) != 1)
        return -1;
    EVP_PKEY_free(p->key);
    p->key = key;
    return 0;
}
bool fp_peers_connected(const fp_peers *p, const char *name, uint64_t now) {
    return p && live(peer_find(p, name), now);
}
bool fp_peers_cut(const fp_peers *p, uint64_t now) {
    for (const peer *e = p ? p->peers : NULL; e; e = e->next)
        if (live(e, now) && fp_conn_get(e->conn, now).suspect)
            return true;
    return false;
}
static bool seeks(const peer *e, uint64_t now) { return live(e, now) && fp_conn_get(e->conn, now).seek; }
bool fp_peers_seeks(const fp_peers *p, const char *name, uint64_t now) { return p && seeks(peer_find(p, name), now); }
bool fp_peers_next_seek(const fp_peers *p, unsigned *cursor, char name[32], uint64_t now) {
    unsigned i = 0;
    for (const peer *e = p ? p->peers : NULL; e; e = e->next)
        if (i++ >= *cursor && seeks(e, now)) {
            *cursor = i;
            strcpy(name, e->name);
            return true;
        }
    return false;
}
bool fp_peers_packet(fp_peers *p, int family, const op_addr *from, const uint8_t *data, size_t size, uint64_t now) {
    if (!p || size < FP_CONN_HEAD || (data[0] & 0xf8) != 0x20 || data[1] != 1 || !(data[2] & 0x80))
        return false;
    uint64_t punch = fp_proof_id(data, size);
    way *w = p->ways; /* newest first */
    while (w && (w->dead || w->fd >= 0 || w->family != family || !same_address(&w->to, from) ||
                 (punch && w->proof.id != punch)))
        w = w->next;
    if (!w && punch) {
        /* Its key identifies the peer, wherever it comes from. */
        fp_attempt *a = p->attempts;
        while (a && !fp_attempt_match(a, data, size))
            a = a->next;
        w = a ? way_new(a, -1, family, from, op_addr_private(from)) : NULL;
    }
    if (w)
        receive(w, from, data, size, now);
    return true;
}
static void read_socket(way *w, uint64_t now) {
    uint8_t data[2048];
    int errors = 0;
    for (int n = 0; n < BURST && !w->dead; ++n) {
        op_addr from = {0};
        from.len = (op_socklen)sizeof(from.u.storage);
        op_ssize size = op_recvfrom(w->fd, data, sizeof(data), MSG_DONTWAIT, &from.u.sa, &from.len);
        if (size < 0) {
            if ((errno == EINTR || unreachable(errno)) && ++errors < 16)
                continue;
            return;
        }
        op_addr_normalize(&from);
        if (size)
            receive(w, &from, data, (size_t)size, now);
    }
    w->owner->more = true;
}
void fp_peers_service(fp_peers *p, uint64_t now) {
    if (!p)
        return;
    p->more = false;
    for (way *w = p->ways; w; w = w->next) {
        w->blocked = false;
        if (w->fd >= 0 && !w->dead)
            read_socket(w, now);
    }
    for (way *w = p->ways; w; w = w->next)
        if (!w->dead && w->attempt && !w->proof.done && now >= w->next_send)
            prove(w, now);
    for (fp_attempt *a = p->attempts, *next; a; a = next) {
        next = a->next;
        if (a->until && a->connection && a->until > now + LINGER)
            a->until = now + LINGER; /* the client has chosen */
        if (a->until && (now >= a->until || a->failed))
            fp_attempt_free(a);
    }
    for (peer *e = p->peers; e; e = e->next)
        if (e->conn && fp_conn_service(e->conn, now)) {
            fp_conn_free(e->conn);
            e->conn = NULL;
        }
    sweep(p);
}
uint64_t fp_peers_deadline(fp_peers *p, uint64_t now) {
    uint64_t at = UINT64_MAX, next;
    if (!p)
        return at;
    if (p->more)
        return 0;
    for (peer *e = p->peers; e; e = e->next) {
        bool blocked = false;
        for (way *w = p->ways; w; w = w->next)
            blocked |= w->peer == e && w->blocked;
        if (!e->conn)
            continue;
        if (!blocked && fp_conn_more(e->conn))
            return 0;
        next = blocked ? now + BLOCKED_WAIT : fp_conn_deadline(e->conn, now);
        at = next < at ? next : at;
    }
    for (way *w = p->ways; w; w = w->next)
        if (!w->dead && w->attempt && !w->proof.done && w->next_send < at)
            at = w->next_send;
    for (fp_attempt *a = p->attempts; a; a = a->next)
        if (a->until && a->until < at)
            at = a->until;
    return at;
}
unsigned fp_peers_waits(const fp_peers *p, fp_peers_wait *out, unsigned capacity) {
    unsigned count = 0;
    for (way *w = p ? p->ways : NULL; w && count < capacity; w = w->next)
        if (!w->dead && socket_of(w) >= 0 && (w->fd >= 0 || w->blocked))
            out[count++] = (fp_peers_wait){socket_of(w), w->fd >= 0, w->blocked};
    return count;
}
bool fp_peers_uses_listener(const fp_peers *p, int family) {
    for (way *w = p ? p->ways : NULL; w; w = w->next)
        if (!w->dead && w->fd < 0 && w->family == family)
            return true;
    return false;
}
bool fp_peers_uses_port(const fp_peers *p, uint16_t port) {
    for (way *w = p ? p->ways : NULL; w; w = w->next) {
        op_addr bound;
        if (!w->dead && w->fd >= 0 && !op_addr_socketname(w->fd, &bound) && op_addr_port(&bound) == port)
            return true;
    }
    return false;
}
