#include "conn.h"
#include "fp_pathset.h"
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Every packet on a carrier starts with its type, the version, and the path
 * id with the top bit set. No other packet on a shared socket looks like it. */
enum { DATA = 0x20, PING = 0x21, PONG = 0x22, BYE = 0x25, VERSION = 1 };
#define ID_BITS 0x7fffu
/* Ids only grow. The wire has their low 15 bits. Starting at the end of that
 * range makes every connection pass the wrap at its first move. */
#define FIRST_ID ID_BITS
#define SIGNAL_VALUE 8
#define SIGNAL_MAC 16
#define SIGNAL_SIZE (FP_CONN_HEAD + SIGNAL_VALUE + SIGNAL_MAC)
#define PROOF_VERSION 1
#define PROOF_SIZE 33
#define PACKET_MAX 1500
#define SECOND UINT64_C(1000000000)
#define SETUP_TIME (10 * SECOND)
#ifndef IDLE_TIME
#define IDLE_TIME (30 * SECOND)
#endif
/* The client leaves first, so that one of the two hears a goodbye. */
#define IDLE_SERVER (IDLE_TIME + IDLE_TIME / 3)

typedef struct {
    fp_conn *conn;
    uint32_t handle; /* 0: free */
    fp_carrier carrier;
} slot;

struct fp_conn {
    opq *q;
    fp_session_hub *hub;
    fp_session_link *link; /* once the peer is proven */
    fp_pathset paths;
    slot slots[FP_PATHSET_MAX];
    bool client, ready, ended;
    char self[32], peer[32];
    uint8_t secret[FP_CONN_SECRET], tx_key[32], rx_key[32];
    uint64_t id, setup_by, idle_since;
    uint32_t first, last_id; /* highest path id in use */
    uint32_t moving;         /* path id whose outcome is open */
    uint32_t moving_to, route;
    bool moving_now;
    fastp2p_path_kind kind;
    int code;
    char reason[FASTP2P_REASON_MAX];
};

static slot *find(fp_conn *c, uint32_t handle) {
    for (unsigned i = 0; handle && i < FP_PATHSET_MAX; ++i)
        if (c->slots[i].handle == handle)
            return &c->slots[i];
    return NULL;
}
static int rank(fastp2p_path_kind kind) {
    return kind == FASTP2P_PATH_LAN ? 3 : kind == FASTP2P_PATH_DIRECT ? 2 : kind == FASTP2P_PATH_NODE_RELAY ? 1 : 0;
}
static bool usable(const fp_carrier *k) {
    return k && k->send && k->mtu >= 1200 + FP_CONN_HEAD;
}
static bool mac(const uint8_t key[32], const void *data, size_t size, uint8_t out[32]) {
    unsigned n = 0;
    return HMAC(EVP_sha256(), key, 32, data, size, out, &n) && n == 32;
}

/* ---- packets ---- */
static void head(uint8_t *p, uint8_t type, uint32_t id) {
    p[0] = type;
    p[1] = VERSION;
    p[2] = (uint8_t)(0x80 | (id >> 8 & 0x7f));
    p[3] = (uint8_t)id;
}
/* The id nearest to the highest one so far. */
static uint32_t whole_id(const fp_conn *c, const uint8_t *p) {
    uint32_t low = (uint32_t)(p[2] & 0x7f) << 8 | p[3];
    uint32_t ahead = (low - c->last_id) & ID_BITS;
    return ahead <= ID_BITS / 2 ? c->last_id + ahead : c->last_id + ahead - (ID_BITS + 1);
}
static int send_packet(void *user, uint32_t id, const uint8_t *data, size_t size) {
    slot *s = user;
    uint8_t p[PACKET_MAX];
    if (size + FP_CONN_HEAD > sizeof(p) || size + FP_CONN_HEAD > s->carrier.mtu)
        return 2;
    head(p, DATA, id);
    memcpy(p + FP_CONN_HEAD, data, size);
    return s->carrier.send(s->carrier.user, p, size + FP_CONN_HEAD);
}
static opq_path path_of(slot *s, uint32_t id) {
    size_t mtu = s->carrier.mtu < PACKET_MAX ? s->carrier.mtu : PACKET_MAX;
    return (opq_path){id, mtu - FP_CONN_HEAD, send_packet, s};
}
/* Heartbeats and the goodbye stay outside QUIC: they cost no window and name
 * the carrier they took. The keys come from its handshake. */
static void send_signal(const fp_conn *c, slot *s, uint8_t type, uint64_t value) {
    uint8_t p[SIGNAL_SIZE], tag[32];
    head(p, type, 0);
    for (int i = 0; i < SIGNAL_VALUE; ++i)
        p[FP_CONN_HEAD + i] = (uint8_t)(value >> (56 - 8 * i));
    if (!mac(c->tx_key, p, FP_CONN_HEAD + SIGNAL_VALUE, tag))
        return;
    memcpy(p + FP_CONN_HEAD + SIGNAL_VALUE, tag, SIGNAL_MAC);
    (void)s->carrier.send(s->carrier.user, p, sizeof(p));
}

/* ---- end ---- */
static void release(fp_conn *c, slot *s) {
    fp_carrier k = s->carrier;
    opq_path_remove(c->q, s);
    *s = (slot){0};
    if (k.closed)
        k.closed(k.user);
}
static void finish(fp_conn *c, int code, const char *reason, bool tell) {
    if (c->ended)
        return;
    c->ended = true;
    c->code = code;
    snprintf(c->reason, sizeof(c->reason), "%s", reason);
    if (c->link) {
        /* A request that nobody saw yet can still go over the next connection. */
        if (code == 0 || code == FASTP2P_EUNREACH)
            fp_link_requeue(c->link);
        fp_link_free(c->link, code ? code : FASTP2P_ECLOSED, c->reason);
        c->link = NULL;
    }
    if (tell && c->ready)
        for (unsigned n = 0; n < 3; ++n)
            for (unsigned i = 0; i < FP_PATHSET_MAX; ++i)
                if (c->slots[i].handle)
                    send_signal(c, &c->slots[i], BYE, (uint32_t)code);
    for (unsigned i = 0; i < FP_PATHSET_MAX; ++i)
        if (c->slots[i].handle)
            release(c, &c->slots[i]);
    OPENSSL_cleanse(c->secret, sizeof(c->secret));
    OPENSSL_cleanse(c->tx_key, sizeof(c->tx_key));
    OPENSSL_cleanse(c->rx_key, sizeof(c->rx_key));
}
void fp_conn_end(fp_conn *c, int code, const char *reason, uint64_t now) {
    (void)now;
    if (c)
        finish(c, code, reason, true);
}
void fp_conn_free(fp_conn *c) {
    if (!c)
        return;
    finish(c, FASTP2P_ECLOSED, "engine stopped", true);
    opq_free(c->q);
    free(c);
}

/* Another attempt would end the same way, so waiting sessions end too. */
static int unproven(fp_conn *c, const char *reason, bool tell) {
    fp_hub_fail(c->hub, c->peer, FASTP2P_EKEY, reason);
    finish(c, FASTP2P_EKEY, reason, tell);
    return -1;
}

/* ---- identity ---- */
/* The TLS certificates prove nothing. This ties the shared secret to this one
 * handshake, so that nobody can sit between two connections. */
static bool proof(const fp_conn *c, bool from_client, uint8_t out[PROOF_SIZE]) {
    static const char label[] = "FastWire identity";
    uint8_t in[sizeof(label) + 1 + 32 + 64] = {0};
    memcpy(in, label, sizeof(label));
    uint8_t *p = in + sizeof(label);
    *p++ = from_client;
    if (opq_export(c->q, "EXPORTER-FastWire-identity", p, 32))
        return false;
    memcpy(p + 32, c->client ? c->self : c->peer, 32);
    memcpy(p + 64, c->client ? c->peer : c->self, 32);
    out[0] = PROOF_VERSION;
    return mac(c->secret, in, sizeof(in), out + 1);
}
static bool start(fp_conn *c) {
    uint8_t keys[64], own[PROOF_SIZE];
    if (opq_export(c->q, "EXPORTER-FastWire-heartbeat", keys, sizeof(keys)) || !proof(c, c->client, own) ||
        opq_write(c->q, own, sizeof(own)))
        return false;
    memcpy(c->tx_key, keys + (c->client ? 0 : 32), 32);
    memcpy(c->rx_key, keys + (c->client ? 32 : 0), 32);
    OPENSSL_cleanse(keys, sizeof(keys));
    c->ready = true;
    return true;
}
/* 1 proven, 0 not here yet, -1 refused */
static int check(fp_conn *c) {
    uint8_t theirs[PROOF_SIZE], expected[PROOF_SIZE];
    if (!opq_read_whole(c->q, theirs, sizeof(theirs)))
        return 0;
    return proof(c, !c->client, expected) && !CRYPTO_memcmp(theirs, expected, sizeof(expected)) ? 1 : -1;
}

/* ---- carriers ---- */
static uint32_t take(fp_conn *c, const fp_carrier *k, uint64_t rtt, uint64_t now) {
    for (unsigned i = 0; i < FP_PATHSET_MAX; ++i) {
        slot *s = &c->slots[i];
        if (s->handle)
            continue;
        uint32_t handle = fp_pathset_add(&c->paths, rank(k->kind), rtt, now);
        if (handle)
            *s = (slot){c, handle, *k};
        return handle;
    }
    return 0;
}
fp_conn *fp_conn_new(const fp_conn_options *o, uint64_t now) {
    if (!o || !o->hub || !o->secret || !o->self || !o->peer || strlen(o->self) >= 32 || strlen(o->peer) >= 32 ||
        !usable(&o->first))
        return NULL;
    static const char label[] = "FastWire connection id";
    uint8_t id[32];
    fp_conn *c = calloc(1, sizeof(*c));
    if (!c || !mac(o->secret, label, sizeof(label), id)) {
        free(c);
        return NULL;
    }
    for (unsigned i = 0; i < 8; ++i)
        c->id = c->id << 8 | id[i];
    c->id += !c->id;
    c->hub = o->hub;
    c->client = o->client;
    strcpy(c->self, o->self);
    strcpy(c->peer, o->peer);
    memcpy(c->secret, o->secret, sizeof(c->secret));
    c->setup_by = now + SETUP_TIME;
    c->idle_since = now;
    c->last_id = FIRST_ID;
    fp_pathset_init(&c->paths, c->client, 0);
    c->first = c->route = take(c, &o->first, o->rtt, now);
    c->kind = o->first.kind;
    opq_path first = path_of(find(c, c->first), c->last_id);
    if (!(c->q = opq_new_routed(&first, !c->client, NULL))) {
        OPENSSL_cleanse(c->secret, sizeof(c->secret));
        free(c);
        return NULL;
    }
    return c;
}
uint64_t fp_conn_id(const fp_conn *c) { return c->id; }
uint32_t fp_conn_first(const fp_conn *c) { return c->first; }

uint32_t fp_conn_carrier_up(fp_conn *c, const fp_carrier *k, uint64_t peer_id, uint64_t rtt, uint64_t now) {
    if (c->ended || !usable(k))
        return 0;
    if (peer_id != c->id) {
        finish(c, FASTP2P_EUNREACH, "the peer has restarted or closed the connection", false);
        return 0;
    }
    return take(c, k, rtt, now);
}
void fp_conn_carrier_down(fp_conn *c, uint32_t carrier, uint64_t now) {
    slot *s = find(c, carrier);
    if (!s)
        return;
    fp_pathset_remove(&c->paths, carrier, now);
    if (c->moving_to == carrier)
        c->moving = 0;
    release(c, s);
    /* The handshake cannot move. */
    if (!c->link && carrier == c->first)
        finish(c, FASTP2P_EUNREACH, "the path closed before the connection was set up", true);
}

/* ---- receiving ---- */
static void got_data(fp_conn *c, slot *s, const uint8_t *p, size_t size, uint64_t now) {
    uint32_t id = whole_id(c, p);
    opq_path from = path_of(s, id);
    /* A failure shows up in the next step. */
    if (opq_path_receive(c->q, &from, p + FP_CONN_HEAD, size - FP_CONN_HEAD) <= 0 || c->client)
        return;
    if (id > c->last_id)
        c->last_id = id;
    const opq_path *at = opq_path_current(c->q);
    if (at && at->user)
        fp_pathset_follow(&c->paths, ((slot *)at->user)->handle, now);
}
static void got_signal(fp_conn *c, slot *s, const uint8_t *p, uint64_t now) {
    uint8_t tag[32];
    if (!c->ready || !mac(c->rx_key, p, FP_CONN_HEAD + SIGNAL_VALUE, tag) ||
        CRYPTO_memcmp(tag, p + FP_CONN_HEAD + SIGNAL_VALUE, SIGNAL_MAC))
        return;
    uint64_t value = 0;
    for (int i = 0; i < SIGNAL_VALUE; ++i)
        value = value << 8 | p[FP_CONN_HEAD + i];
    if (p[0] == PING)
        send_signal(c, s, PONG, value);
    else if (p[0] == PONG)
        (void)fp_pathset_answer(&c->paths, s->handle, value, now);
    else if (!c->link && value == (uint32_t)FASTP2P_EKEY)
        (void)unproven(c, "this device could not prove to the peer who it is", false);
    else
        finish(c, 0, "the peer closed the connection", false);
}
void fp_conn_receive(fp_conn *c, uint32_t carrier, const uint8_t *p, size_t size, uint64_t now) {
    slot *s = c->ended ? NULL : find(c, carrier);
    if (!s || size <= FP_CONN_HEAD || p[1] != VERSION || !(p[2] & 0x80))
        return;
    if (p[0] == DATA)
        got_data(c, s, p, size, now);
    else if ((p[0] == PING || p[0] == PONG || p[0] == BYE) && size == SIGNAL_SIZE)
        got_signal(c, s, p, now);
}

/* ---- service ---- */
static void move(fp_conn *c, const fp_pathset_action *a, uint64_t now) {
    slot *s = find(c, a->carrier);
    opq_path to = s ? path_of(s, c->last_id + 1) : (opq_path){0};
    if (!s || opq_path_migrate(c->q, &to, a->now)) {
        fp_pathset_moved(&c->paths, false, now);
        return;
    }
    c->moving = ++c->last_id;
    c->moving_to = a->carrier;
    c->moving_now = a->now;
    if (a->now)
        fp_pathset_moved(&c->paths, true, now);
}
static void act(fp_conn *c, uint64_t now) {
    int result = c->moving ? opq_path_result(c->q, c->moving) : 0;
    if (result) {
        c->moving = 0;
        if (!c->moving_now)
            fp_pathset_moved(&c->paths, result > 0, now);
        else if (result < 0) /* probes pass there, full-sized packets do not */
            fp_pathset_reject(&c->paths, c->moving_to, now);
    }
    for (fp_pathset_action a; fp_pathset_next(&c->paths, now, &a);) {
        slot *s = find(c, a.carrier);
        if (a.what == FP_PATHSET_MOVE)
            move(c, &a, now);
        else if (s && a.what == FP_PATHSET_PROBE)
            send_signal(c, s, PING, a.token);
        else if (s && a.what == FP_PATHSET_DROP)
            release(c, s);
    }
}
static int ended(fp_conn *c, int code, const char *reason) {
    finish(c, code, reason, true);
    return -1;
}
int fp_conn_service(fp_conn *c, uint64_t now) {
    if (c->ended)
        return -1;
    if (opq_step(c->q))
        return ended(c, FASTP2P_EUNREACH, opq_error(c->q));
    if (!c->ready && opq_ready(c->q) && !start(c))
        return ended(c, FASTP2P_EIO, "could not prove this device");
    if (!c->link) {
        int known = c->ready ? check(c) : 0;
        if (known < 0)
            return unproven(c, "the peer could not prove who it is", true);
        if (known && !(c->link = fp_link_new(c->hub, c->q, c->self, c->peer, !c->client)))
            return ended(c, FASTP2P_ENOMEM, "out of memory");
        if (known)
            OPENSSL_cleanse(c->secret, sizeof(c->secret));
        else if (now >= c->setup_by)
            return ended(c, FASTP2P_EUNREACH, "the connection was not set up in time");
    }
    if (c->link) {
        bool busy = fp_link_busy(c->link);
        if (busy)
            c->idle_since = now;
        else if (now - c->idle_since >= (c->client ? IDLE_TIME : IDLE_SERVER))
            return ended(c, 0, "idle");
        if (busy != c->paths.busy)
            fp_pathset_busy(&c->paths, busy, now);
        fp_pathset_grace(&c->paths, fp_link_grace(c->link));
        act(c, now);
        const opq_path *at = opq_path_current(c->q);
        if (at && at->user) {
            const slot *s = at->user;
            c->kind = s->carrier.kind;
            c->route = s->handle;
        }
        fp_pathset_status st = fp_pathset_get(&c->paths, now);
        fp_link_recover(c->link, st.state != FP_PATHSET_UP, st.silent);
        if (st.state == FP_PATHSET_LOST)
            return ended(c, FASTP2P_EUNREACH, "the connection was lost");
        fp_link_service(c->link, c->kind, c->route, now);
    }
    return opq_flush_tx(c->q) < 0 ? ended(c, FASTP2P_EUNREACH, opq_error(c->q)) : 0;
}
uint64_t fp_conn_deadline(fp_conn *c, uint64_t now) {
    if (c->ended)
        return now;
    uint64_t at = opq_expiry(c->q);
    uint64_t other = !c->link ? c->setup_by
                   : c->paths.busy ? fp_pathset_deadline(&c->paths, now)
                                   : c->idle_since + (c->client ? IDLE_TIME : IDLE_SERVER);
    return at < other ? at : other;
}
bool fp_conn_more(const fp_conn *c) { return !c->ended && opq_has_more_tx(c->q); }
fp_conn_status fp_conn_get(const fp_conn *c, uint64_t now) {
    fp_conn_status s = {.open = c->link != NULL, .ended = c->ended, .code = c->code, .reason = c->reason};
    if (!c->link)
        return s;
    fp_pathset_status p = fp_pathset_get(&c->paths, now);
    s.suspect = p.suspect;
    s.seek = p.seek;
    s.recovering = p.state != FP_PATHSET_UP;
    return s;
}
