#include "peers.h"
#include "proof.h"
#include "tcp_stream.h"
#include <openssl/crypto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MS UINT64_C(1000000)
#define SECOND (1000 * MS)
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
#define SETTLE (10000 * MS) /* until a new direct path is in use */
#define RELAY_RESEND (200 * MS)
#define RELAY_LATER (1000 * MS)   /* the peer does not answer: it may have another punch in mind */
#define KEEP (15000 * MS)         /* relays after the last punch or connection */
#define PUNCH_WAITED (5000 * MS)
#define STREAM_TIME (3000 * MS)   /* for a TCP connection to prove itself */
#define STREAM_SETTLE (60000 * MS) /* on TCP, until UDP is tried again. Longer with every try */
#define STREAM_SETTLES 5
#define UDP_TRIES 2                /* in vain, before one with TCP */
#define REMEMBER (600000 * MS)     /* what was tried */
#define PERMIT_AGAIN (15000 * MS) /* the gateway does not answer while the peer is away */

struct way;
typedef struct {
    fp_peers *owner;
    char url[FP_RELAY_URL];
    uint8_t permit[FP_PERMIT_SIZE];
    fp_channel *channel;
    struct way *way; /* while the peer is there too */
} relay;
typedef struct peer {
    struct peer *next;
    char name[32];
    fp_conn *conn;
    unsigned attempts;
    /* The punch that made the connection, or will. Relays prove themselves
     * with it as long as the connection lives. */
    struct {
        uint64_t id;
        uint8_t secret[FP_CONN_SECRET], key[FP_CONN_KEY];
        uint64_t began;
        bool initiator, agreed, used; /* used: it has made one */
    } meeting;
    uint64_t until; /* kept that long without a connection or attempt */
    uint64_t direct_only; /* the meeting for which nobody wanted a relay */
    relay relays[FP_PEER_SITES];
    unsigned relay_count;
    uint64_t permitted, renew_at, renewed_at;
    unsigned punches; /* in vain, since a direct path worked */
    uint64_t punch_at;
    unsigned udp_failed; /* punches, since one with TCP */
    bool udp_tried;      /* in vain, also inside a shared network */
    uint64_t remember;
    bool no_udp; /* it says so */
} peer;
/* First part of an attempt, then a carrier, then dead until the next sweep. */
typedef struct way {
    struct way *next;
    fp_peers *owner;
    peer *peer;
    fp_attempt *attempt; /* NULL once that is over */
    uint32_t id, carrier;
    op_socket fd; /* -1: the shared one */
    fp_stream *stream; /* TCP: owns fd */
    int family;
    op_addr to;
    bool lan, dead, blocked;
    relay *relay; /* instead of a socket and an address */
    uint64_t next_send, began;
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
    uint64_t claimed;      /* what we name to the peer */
    bool agreed, won, failed;
    bool tcp, local;
};
struct fp_peers {
    fp_peers_options o;
    EVP_PKEY *key;
    fp_relays *relays;
    peer *peers;
    way *ways;
    fp_attempt *attempts;
    uint32_t last_way;
    bool more, no_udp;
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
static bool relayed(const peer *e, uint64_t now) { return live(e, now) && fp_conn_get(e->conn, now).relayed; }
static bool streamed(const peer *e, uint64_t now) { return live(e, now) && fp_conn_get(e->conn, now).stream; }
/* There may be a better path than the one in use. */
static bool improvable(const fp_peers *p, const peer *e, uint64_t now) {
    return relayed(e, now) || (streamed(e, now) && !p->no_udp && !e->no_udp);
}
/* The next connection can be made from this punch. */
static bool pending(const peer *e, uint64_t now) {
    return e->meeting.agreed && !e->meeting.used && !live(e, now);
}
static void meet(peer *e, const fp_attempt *a, bool agreed) {
    e->meeting.id = a->proof.id;
    memcpy(e->meeting.secret, a->secret, sizeof(a->secret));
    memcpy(e->meeting.key, a->key, sizeof(a->key));
    e->meeting.began = a->began;
    e->meeting.initiator = a->proof.initiator;
    e->meeting.agreed = agreed;
    e->meeting.used = false;
}
static void note(const way *w, uint64_t began, const char *text, uint64_t now) {
    char line[160];
    snprintf(line, sizeof(line), "%s after %u ms (peer %s)", text, (unsigned)((now - began) / MS), w->peer->name);
    if (w->owner->o.note)
        w->owner->o.note(w->owner->o.user, w->proof.id, line);
}

/* ---- ways ---- */
static op_socket socket_of(const way *w) {
    return w->relay ? -1 : w->fd >= 0 ? w->fd : w->owner->o.listeners[w->family];
}
static bool unreachable(int error) {
    return error == ECONNREFUSED || error == ECONNRESET || error == EHOSTUNREACH || error == ENETUNREACH;
}
/* Anything but a full queue or a size limit counts as lost. The heartbeats
 * find out whether the way still works. */
static int way_send(void *user, const uint8_t *data, size_t size) {
    way *w = user;
    if (w->relay) {
        int rc = w->relay->channel ? fp_channel_send(w->relay->channel, data, size) : 0;
        w->blocked |= rc == 1;
        return rc;
    }
    if (w->stream) {
        int rc = fp_stream_send(w->stream, data, size);
        w->blocked |= rc == 1;
        return rc;
    }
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
static void lose_way(way *w) {
    if (w->relay)
        w->relay->way = NULL;
    w->relay = NULL;
    w->dead = true;
}
static void way_closed(void *user) {
    way *w = user;
    w->carrier = 0;
    lose_way(w);
}
static fp_carrier carrier_of(way *w) {
    return (fp_carrier){.kind = w->relay ? FASTP2P_PATH_SITE_RELAY : w->lan ? FASTP2P_PATH_LAN : FASTP2P_PATH_DIRECT,
                        .stream = w->stream != NULL, .mtu = CARRIER_MTU, .send = way_send, .closed = way_closed, .user = w};
}
static void prove(way *w, uint64_t now) {
    uint8_t packet[FP_PROOF_SIZE];
    fp_proof_write(&w->proof, packet, now);
    (void)way_send(w, packet, sizeof(packet));
    w->blocked = false; /* lost is as good as late */
    w->next_send = now + (!w->relay && !w->stream ? RESEND : now - w->began < SECOND ? RELAY_RESEND : RELAY_LATER);
}
static way *way_link(fp_peers *p, const way *from) {
    way *w = calloc(1, sizeof(*w));
    if (!w)
        return NULL;
    *w = *from;
    w->next = p->ways;
    w->id = ++p->last_way ? p->last_way : ++p->last_way;
    return p->ways = w;
}
static way *way_new(fp_attempt *a, op_socket fd, int family, const op_addr *to, bool lan) {
    unsigned count = 0;
    for (way *w = a->owner->ways; w; w = w->next)
        count += w->attempt == a && !w->dead;
    way w = {.owner = a->owner, .peer = a->peer, .attempt = a, .fd = fd, .family = family, .lan = lan};
    op_addr_copy(&w.to, to);
    fp_proof_init(&w.proof, a->secret, a->proof.id, a->proof.initiator);
    way *made = count < WAYS_MAX ? way_link(a->owner, &w) : NULL;
    OPENSSL_cleanse(&w.proof, sizeof(w.proof));
    return made;
}
static way *way_find(const fp_attempt *a, uint32_t id) {
    way *w = a->owner->ways;
    while (w && (w->id != id || w->attempt != a || w->dead))
        w = w->next;
    return w;
}
static void relay_close(relay *r, uint64_t now) {
    way *w = r->way;
    if (w && w->carrier && w->peer->conn)
        fp_conn_carrier_down(w->peer->conn, w->carrier, now);
    if (r->way)
        lose_way(r->way);
    if (r->channel)
        fp_channel_close(r->channel);
    r->channel = NULL;
}
static void sweep(fp_peers *p, uint64_t now) {
    for (peer **at = &p->peers; *at;) {
        peer *e = *at;
        if (e->conn || e->attempts || now < e->until || now < e->remember) {
            at = &e->next;
            continue;
        }
        *at = e->next;
        for (unsigned i = 0; i < e->relay_count; ++i)
            relay_close(&e->relays[i], now);
        OPENSSL_cleanse(e, sizeof(*e));
        free(e);
    }
    for (way **at = &p->ways; *at;) {
        way *w = *at;
        if (!w->dead) {
            at = &w->next;
            continue;
        }
        *at = w->next;
        if (w->stream)
            fp_stream_free(w->stream);
        else if (w->fd >= 0)
            op_close(w->fd);
        OPENSSL_cleanse(&w->proof, sizeof(w->proof));
        free(w);
    }
}

/* ---- using what is proven ---- */
static void use(way *w, uint64_t now);
/* A punch found a path that is in use now. */
static void won(way *w, uint64_t now) {
    peer *e = w->peer;
    w->attempt->won = true;
    e->punches = 0;
    e->punch_at = now + (w->stream ? STREAM_SETTLE : SETTLE);
    e->udp_failed = w->stream ? UDP_TRIES : 0; /* so the same comes first next time */
}
static const char *how(const way *w, const char *relay, const char *lan, const char *direct, const char *tcp) {
    return w->relay ? relay : w->stream ? tcp : w->lan ? lan : direct;
}
/* The first carrier of a new connection. */
static void set_up(way *w, uint64_t now) {
    fp_peers *p = w->owner;
    peer *e = w->peer;
    if (e->conn) {
        fp_conn_end(e->conn, FASTP2P_EUNREACH, "the peer made a new connection", now);
        fp_conn_free(e->conn);
    }
    e->meeting.used = true;
    fp_conn_options o = {.services = p->o.services, .self = p->o.self, .peer = e->name, .key = p->key,
                         .peer_key = e->meeting.key, .secret = e->meeting.secret, .client = e->meeting.initiator,
                         .first = carrier_of(w), .rtt = w->proof.rtt};
    e->conn = fp_conn_new(&o, now);
    for (fp_attempt *a = p->attempts; a; a = a->next)
        if (a->proof.id == e->meeting.id) {
            a->connection = e->conn ? fp_conn_id(e->conn) : 0;
            a->failed |= !e->conn;
        }
    if (!e->conn)
        return;
    w->carrier = fp_conn_first(e->conn);
    note(w, e->meeting.began, how(w, "connecting through a relay site", "connecting inside the shared network",
                                  "connecting directly", "connecting directly over TCP"), now);
    if (!w->relay)
        won(w, now);
    /* Others may have been ready before the choice was known. */
    for (way *o = p->ways; o; o = o->next)
        if (o->peer == e)
            use(o, now);
}
static void use(way *w, uint64_t now) {
    fp_attempt *a = w->attempt;
    peer *e = w->peer;
    if (w->dead || w->carrier || !w->proof.done || (!w->relay && (!a || !a->agreed || a->failed)))
        return;
    fp_conn *c = live(e, now);
    if (w->relay ? !c : !a->connection) {
        if (!pending(e, now) || e->meeting.id != w->proof.id)
            return;
        /* The client's first packet shows the server which way it chose. */
        if (e->meeting.initiator)
            set_up(w, now);
        else if (a)
            a->won = true;
        return;
    }
    if (w->relay ? w->proof.id != e->meeting.id : !c || fp_conn_id(c) != a->connection) {
        if (a)
            a->failed = !a->won; /* it ended in the meantime: the next punch makes a new one */
        return;
    }
    fp_carrier k = carrier_of(w);
    if (!(w->carrier = fp_conn_carrier_up(c, &k, fp_conn_id(c), w->proof.rtt, now))) {
        lose_way(w);
        return;
    }
    note(w, a ? a->began : w->began, how(w, "a relay site is ready", "another path inside the shared network",
                                         "another direct path", "a direct path over TCP"), now);
    if (!w->relay)
        won(w, now);
}
static void receive(way *w, const op_addr *from, const uint8_t *data, size_t size, uint64_t now) {
    if (fp_proof_id(data, size)) {
        /* A router may show another address than the one we were told. */
        bool known = w->proof.done || w->carrier;
        if (from && known && !same_address(from, &w->to))
            return;
        int rc = fp_proof_read(&w->proof, data, size, now);
        if (rc < 0)
            return;
        if (from && !known)
            op_addr_copy(&w->to, from);
        if (rc > 0)
            prove(w, now);
        if (!known)
            use(w, now);
        return;
    }
    if (from && !same_address(from, &w->to))
        return;
    if (!w->carrier && (w->relay || (w->attempt && !w->attempt->failed)) && w->proof.seen && size > FP_CONN_HEAD &&
        data[0] == CARRIER_DATA && !w->peer->meeting.initiator && w->proof.id == w->peer->meeting.id &&
        pending(w->peer, now))
        set_up(w, now);
    if (w->carrier && w->peer->conn)
        fp_conn_receive(w->peer->conn, w->carrier, data, size, now);
}
static void read_stream(way *w, uint64_t now) {
    const uint8_t *data;
    for (int n = 0; n < BURST && !w->dead; ++n) {
        int size = fp_stream_read(w->stream, &data);
        if (!size)
            return;
        if (size > 0) {
            receive(w, NULL, data, (size_t)size, now);
            continue;
        }
        if (w->carrier && w->peer->conn)
            fp_conn_carrier_down(w->peer->conn, w->carrier, now);
        if (!w->dead)
            lose_way(w);
        w->owner->more = true; /* the connection has to choose another */
        return;
    }
    w->owner->more = true;
}

/* ---- attempts ---- */
fp_attempt *fp_attempt_new(fp_peers *p, const fp_punch *o, uint64_t now) {
    if (!p || !o->id)
        return NULL;
    for (fp_attempt *a = p->attempts; a; a = a->next)
        if (a->proof.id == o->id)
            return NULL;
    peer *e = peer_get(p, o->peer);
    fp_attempt *a = e ? calloc(1, sizeof(*a)) : NULL;
    if (!a)
        return NULL;
    if (live(e, now) && memcmp(fp_conn_peer_key(e->conn), o->key, FP_CONN_KEY))
        fp_conn_end(e->conn, FASTP2P_EUNREACH, "another device has the name of the peer now", now);
    *a = (fp_attempt){.next = p->attempts, .owner = p, .peer = e, .began = now, .tcp = o->tcp,
                      .claimed = live(e, now) ? fp_conn_id(e->conn) : 0};
    memcpy(a->secret, o->secret, sizeof(a->secret));
    memcpy(a->key, o->key, sizeof(a->key));
    fp_proof_init(&a->proof, o->secret, o->id, o->initiator);
    e->no_udp = o->peer_no_udp;
    if (!live(e, now))
        meet(e, a, false);
    ++e->attempts;
    return p->attempts = a;
}
void fp_attempt_local(fp_attempt *a) { a->local = true; }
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
    if (!a->connection)
        meet(a->peer, a, true);
    for (way *w = a->owner->ways; w; w = w->next)
        if (w->peer == a->peer)
            use(w, now);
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
uint32_t fp_attempt_stream(fp_attempt *a, op_socket fd, const void *early, size_t size, uint64_t now) {
    op_addr to = {0};
    int family = op_addr_peername(fd, &to) ? -1 : op_family_index(op_addr_family(&to));
    fp_stream *s = fp_stream_new(fd, early, size);
    if (!s)
        return 0;
    op_addr_normalize(&to);
    way *w = family < 0 ? NULL : way_new(a, fd, family, &to, op_addr_private(&to));
    if (!w) {
        fp_stream_free(s);
        return 0;
    }
    w->stream = s;
    w->began = now;
    uint32_t id = w->id;
    prove(w, now);
    if (size)
        read_stream(w, now);
    return id;
}
bool fp_attempt_waits(const fp_attempt *a, uint32_t id) {
    const way *w = id ? way_find(a, id) : NULL;
    return w && !w->dead && !w->carrier;
}
op_socket fp_attempt_undial(fp_attempt *a, uint32_t id) {
    way *w = way_find(a, id);
    if (!w || w->carrier || w->proof.done || w->stream)
        return -1;
    op_socket fd = w->fd;
    w->fd = -1;
    lose_way(w);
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
        if (w->attempt != a || w->dead || w->fd < 0 || w->stream || w->family != family || op_addr_socketname(w->fd, &bound) ||
            op_addr_port(&bound) != port)
            continue;
        shared = w->fd;
        w->fd = -1;
        break;
    }
    a->until = now + (a->connection ? LINGER : CHOICE_WAIT);
    return shared;
}
/* Seconds before the next punch for a connection that works over a relay. */
static uint64_t punch_pause(unsigned punches) {
    static const unsigned seconds[] = {0, 2, 5, 10, 20, 40, 80, 160, 300};
    unsigned last = sizeof(seconds) / sizeof(*seconds) - 1;
    return seconds[punches < last ? punches : last] * SECOND;
}
void fp_attempt_free(fp_attempt *a) {
    if (!a)
        return;
    uint64_t now = op_monotonic_ns();
    peer *e = a->peer;
    e->until = now + KEEP;
    if (!a->won) {
        uint64_t pause = punch_pause(++e->punches);
        if (streamed(e, now)) /* it works, so there is no hurry */
            pause = (e->punches < STREAM_SETTLES ? e->punches + 1 : STREAM_SETTLES) * STREAM_SETTLE;
        e->punch_at = now + pause;
        e->udp_tried |= !a->tcp;
        if (!a->local)
            e->udp_failed = a->tcp ? 0 : e->udp_failed + 1;
        e->remember = now + REMEMBER;
    }
    for (way *w = a->owner->ways; w; w = w->next)
        if (w->attempt == a) {
            w->attempt = NULL;
            w->dead |= !w->carrier;
        }
    fp_attempt **at = &a->owner->attempts;
    while (*at != a)
        at = &(*at)->next;
    *at = a->next;
    --e->attempts;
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
    sweep(p, UINT64_MAX);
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
static bool seeks(const fp_peers *p, const peer *e, uint64_t now) {
    if (!live(e, now))
        return false;
    fp_conn_status s = fp_conn_get(e->conn, now);
    return s.seek || (improvable(p, e, now) && !e->attempts && now >= e->punch_at);
}
bool fp_peers_improvable(const fp_peers *p, const char *name, uint64_t now) {
    const peer *e = p ? peer_find(p, name) : NULL;
    return e && improvable(p, e, now);
}
void fp_peers_set_udp(fp_peers *p, bool works) {
    if (p)
        p->no_udp = !works;
}
bool fp_peers_tcp(const fp_peers *p, const char *name, uint64_t now) {
    const peer *e = p ? peer_find(p, name) : NULL;
    if (!e)
        return false;
    if (p->no_udp || e->no_udp) /* the gateway knows, and whether they may share a network, where UDP may work */
        return e->udp_tried;
    bool in_use = streamed(e, now) && !fp_conn_get(e->conn, now).seek; /* then it is UDP that we look for */
    return e->udp_failed >= UDP_TRIES && !in_use;
}
bool fp_peers_address(const fp_peers *p, const char *name, fp_peers_direct *out) {
    const peer *e = p ? peer_find(p, name) : NULL;
    uint32_t at = e && e->conn ? fp_conn_current(e->conn) : 0;
    for (const way *w = at ? p->ways : NULL; w; w = w->next)
        if (w->peer == e && w->carrier == at && !w->dead && !w->relay) {
            *out = (fp_peers_direct){socket_of(w), w->to, w->stream != NULL};
            return true;
        }
    return false;
}
const char *fp_peers_site_url(const fp_peers *p, const char *name) {
    const peer *e = p ? peer_find(p, name) : NULL;
    uint32_t at = e && e->conn ? fp_conn_current(e->conn) : 0;
    for (const way *w = at ? p->ways : NULL; w; w = w->next)
        if (w->peer == e && w->carrier == at && !w->dead && w->relay)
            return w->relay->url;
    return NULL;
}
bool fp_peers_internet(const fp_peers *p, uint64_t now) {
    for (const way *w = p ? p->ways : NULL; w; w = w->next)
        if (w->carrier && !w->dead && !w->relay && !w->lan && live(w->peer, now) &&
            fp_conn_current(w->peer->conn) == w->carrier && !fp_conn_get(w->peer->conn, now).suspect)
            return true;
    return false;
}
void fp_peers_moved(fp_peers *p) {
    for (peer *e = p ? p->peers : NULL; e; e = e->next)
        e->punches = 0, e->punch_at = 0, e->udp_failed = 0, e->udp_tried = false;
}
bool fp_peers_seeks(const fp_peers *p, const char *name, uint64_t now) { return p && seeks(p, peer_find(p, name), now); }
bool fp_peers_next_seek(const fp_peers *p, unsigned *cursor, char name[32], uint64_t now) {
    unsigned i = 0;
    for (const peer *e = p ? p->peers : NULL; e; e = e->next)
        if (i++ >= *cursor && seeks(p, e, now)) {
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
    while (w && (w->dead || w->relay || w->fd >= 0 || w->family != family || !same_address(&w->to, from) ||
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
/* ---- relays ---- */
void fp_peers_set_relays(fp_peers *p, fp_relays *r) {
    if (p)
        p->relays = r;
}
void fp_peers_permit(fp_peers *p, const char *name, const fp_peers_site *sites, unsigned count, uint64_t lifetime,
                     uint64_t now) {
    peer *e = p ? peer_find(p, name) : NULL;
    if (!e)
        return;
    count = count < FP_PEER_SITES ? count : FP_PEER_SITES;
    /* A channel points at its place in the list, so each site keeps that. */
    bool taken[FP_PEER_SITES] = {false}, placed[FP_PEER_SITES] = {false};
    for (unsigned i = 0; i < count; ++i)
        for (unsigned k = 0; k < e->relay_count; ++k)
            if (!taken[k] && !strcmp(e->relays[k].url, sites[i].url)) {
                taken[k] = placed[i] = true;
                memcpy(e->relays[k].permit, sites[i].permit, FP_PERMIT_SIZE);
                if (e->relays[k].channel)
                    fp_channel_renew(e->relays[k].channel, sites[i].permit, now + lifetime);
                break;
            }
    for (unsigned k = 0; k < e->relay_count; ++k)
        if (!taken[k]) {
            relay_close(&e->relays[k], now);
            e->relays[k] = (relay){0};
        }
    for (unsigned i = 0, k = 0; i < count; ++i) {
        if (placed[i] || strlen(sites[i].url) >= FP_RELAY_URL)
            continue;
        while (taken[k])
            ++k;
        taken[k] = true;
        e->relays[k].owner = p;
        strcpy(e->relays[k].url, sites[i].url);
        memcpy(e->relays[k].permit, sites[i].permit, FP_PERMIT_SIZE);
    }
    e->relay_count = count ? FP_PEER_SITES : 0;
    e->permitted = now + lifetime;
    e->renew_at = now + lifetime / 2;
    e->renewed_at = now;
}
/* Whether relays are of use. */
static bool relays_wanted(const fp_peers *p, peer *e, uint64_t now) {
    if (!e->relay_count || !(live(e, now) || e->attempts || now < e->until))
        return false;
    int allowed = fp_services_relay(p->o.services, e->name);
    if (allowed >= 0)
        e->direct_only = allowed ? 0 : e->meeting.id;
    /* What is left of the meeting when they have given up is no use to anybody. */
    return allowed && !(allowed < 0 && e->direct_only && e->direct_only == e->meeting.id);
}
bool fp_peers_next_permit(fp_peers *p, unsigned *cursor, char name[32], uint64_t now) {
    unsigned i = 0;
    for (peer *e = p ? p->peers : NULL; e; e = e->next)
        if (i++ >= *cursor && e->relay_count && now >= e->renew_at) {
            *cursor = i;
            e->renewed_at = now;
            e->renew_at = now + PERMIT_AGAIN;
            if (!relays_wanted(p, e, now))
                continue;
            strcpy(name, e->name);
            return true;
        }
    return false;
}
static void relay_packet(void *user, const uint8_t *data, size_t size, uint64_t now) {
    relay *r = user;
    if (r->way)
        receive(r->way, NULL, data, size, now);
}
static void relays_service(fp_peers *p, peer *e, uint64_t now) {
    if (!e->relay_count)
        return;
    /* Somebody who may not use the relay waits for a direct path. */
    if (relayed(e, now) && !e->attempts && e->punch_at > now + PUNCH_WAITED && fp_services_wait(p->o.services, e->name))
        e->punch_at = now + PUNCH_WAITED;
    bool wanted = relays_wanted(p, e, now) && now < e->permitted;
    /* Without a connection the way can be proven before the ends agree. */
    bool usable = live(e, now) || (e->meeting.id && !e->meeting.used);
    for (unsigned i = 0; i < e->relay_count; ++i) {
        relay *r = &e->relays[i];
        if (!wanted || !*r->url) {
            relay_close(r, now);
            continue;
        }
        if (!r->channel &&
            !(r->channel = fp_channel_open(p->relays, r->url, r->permit, e->permitted, relay_packet, r)))
            continue;
        fp_channel_state state = fp_channel_get(r->channel);
        if (state == FP_CHANNEL_REFUSED && e->renew_at > e->renewed_at + PERMIT_AGAIN)
            e->renew_at = e->renewed_at + PERMIT_AGAIN;
        way *w = r->way;
        if (w && (state != FP_CHANNEL_PRESENT || !usable || w->proof.id != e->meeting.id)) {
            if (w->carrier && e->conn)
                fp_conn_carrier_down(e->conn, w->carrier, now);
            if (r->way)
                lose_way(r->way);
        }
        if (r->way || state != FP_CHANNEL_PRESENT || !usable)
            continue;
        way made = {.owner = p, .peer = e, .fd = -1, .relay = r, .began = now};
        fp_proof_init(&made.proof, e->meeting.secret, e->meeting.id, e->meeting.initiator);
        if ((r->way = way_link(p, &made)))
            prove(r->way, now);
        OPENSSL_cleanse(&made.proof, sizeof(made.proof));
    }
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
void fp_peers_receive(fp_peers *p, uint64_t now) {
    if (!p)
        return;
    p->more = false;
    for (way *w = p->ways; w; w = w->next) {
        w->blocked = false;
        if (w->stream && !w->dead)
            read_stream(w, now);
        else if (w->fd >= 0 && !w->dead)
            read_socket(w, now);
    }
}
void fp_peers_service(fp_peers *p, uint64_t now) {
    if (!p)
        return;
    for (peer *e = p->peers; e; e = e->next)
        relays_service(p, e, now);
    for (way *w = p->ways; w; w = w->next) {
        if (w->dead || (!w->attempt && !w->relay) || w->proof.done)
            continue;
        if (w->stream && now - w->began >= STREAM_TIME)
            lose_way(w); /* somebody else is there */
        else if (now >= w->next_send)
            prove(w, now);
    }
    for (fp_attempt *a = p->attempts, *next; a; a = next) {
        next = a->next;
        if (a->connection && !a->won && (!live(a->peer, now) || fp_conn_id(a->peer->conn) != a->connection))
            a->failed = true;
        if (a->until && a->connection && a->until > now + LINGER)
            a->until = now + LINGER; /* the client has chosen */
        if (a->until && (now >= a->until || a->failed))
            fp_attempt_free(a);
    }
    for (peer *e = p->peers; e; e = e->next)
        if (e->conn && fp_conn_service(e->conn, now)) {
            fp_conn_free(e->conn);
            e->conn = NULL;
            e->until = now + KEEP;
        }
    for (way *w = p->ways; w; w = w->next)
        if (w->stream && !w->dead) {
            int rc = fp_stream_flush(w->stream, now);
            w->blocked |= rc > 0;
            p->more |= rc < 0; /* reading finds the end */
        }
    sweep(p, now);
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
#define SOONER(t) do { next = (t); at = next < at ? next : at; } while (0)
        if (e->relay_count && e->renew_at > now) /* else the gateway is away */
            SOONER(e->renew_at);
        if (!e->conn && !e->attempts)
            SOONER(e->until > now ? e->until : e->remember);
        if (improvable(p, e, now) && !e->attempts && e->punch_at > now)
            SOONER(e->punch_at);
#undef SOONER
        if (!e->conn)
            continue;
        if (!blocked && fp_conn_more(e->conn))
            return 0;
        next = blocked ? now + BLOCKED_WAIT : fp_conn_deadline(e->conn, now);
        at = next < at ? next : at;
    }
    for (way *w = p->ways; w; w = w->next)
        if (!w->dead && (w->attempt || w->relay) && !w->proof.done && w->next_send < at)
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
        if (!w->dead && !w->relay && w->fd < 0 && w->family == family)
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
