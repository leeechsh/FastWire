#include "link.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LOW_SHARE 20

/* A stream as QUIC knows it. Whose it is shows in the first two bytes. */
typedef struct stream stream;
struct stream {
    stream *next, *prev;
    int owner; /* index of the service, -1 not known yet */
    void *context;
    int64_t sid;
    uint8_t first;
    bool have, refused, stopped;
};
struct fp_link {
    const fp_services *services;
    void *part[FP_SERVICES];
    opq *q;
    bool server;
    char self[32], peer[32];
    uint8_t key[32];
    stream *streams;
    fastp2p_path_kind path;
    bool stream;
    uint32_t route;
    unsigned picks, turn[FP_LEVELS];
    int picked;     /* whose item QUIC has now */
    int last_low;   /* the level that last went first though it is low */
};

/* ---- all services ---- */
void fp_services_add(fp_services *s, const fp_service *ops, void *user) {
    if (s->count < FP_SERVICES) {
        s->list[s->count].ops = ops;
        s->list[s->count++].user = user;
    }
}
#define EACH(s, i) for (unsigned i = 0; i < (s)->count; ++i)
#define CALL(s, i, f, ...) (s)->list[i].ops->f((s)->list[i].user, __VA_ARGS__)
/* The cursor counts within one service. The top bits say which. */
#define CURSOR_BITS 24
bool fp_services_wanted(const fp_services *s, unsigned *cursor, char peer[32]) {
    for (unsigned i = *cursor >> CURSOR_BITS; i < s->count; ++i) {
        unsigned at = i == *cursor >> CURSOR_BITS ? *cursor & ((1u << CURSOR_BITS) - 1) : 0;
        if (CALL(s, i, wanted, &at, peer)) {
            *cursor = i << CURSOR_BITS | at;
            return true;
        }
    }
    return false;
}
bool fp_services_wait(const fp_services *s, const char *peer) {
    char name[32];
    for (unsigned cursor = 0; fp_services_wanted(s, &cursor, name);)
        if (!strcmp(name, peer))
            return true;
    return false;
}
int fp_services_relay(const fp_services *s, const char *peer) {
    unsigned all = 0;
    EACH(s, i)
        all |= CALL(s, i, relay, peer);
    return all & FP_RELAY_FORBIDDEN ? 0 : all & FP_RELAY_ALLOWED ? 1 : all ? 0 : -1;
}
bool fp_services_known(const fp_services *s, const char *peer, const uint8_t key[32]) {
    unsigned all = 0;
    EACH(s, i)
        all |= CALL(s, i, known, peer, key);
    return all == FP_KEY_REFUSED;
}
void fp_services_fail(const fp_services *s, const char *peer, int code, const char *reason) {
    EACH(s, i)
        CALL(s, i, fail, peer, code, reason);
}

/* ---- bytes on their way out ---- */
struct fp_chunk {
    fp_chunk *next;
    uint64_t start;
    size_t size, taken;
    uint8_t data[];
};
int fp_out_put(fp_out *o, const void *data, size_t size) {
    fp_chunk *c = size ? malloc(sizeof(*c) + size) : NULL;
    if (!c)
        return size ? -1 : 0;
    *c = (fp_chunk){.start = o->end, .size = size};
    memcpy(c->data, data, size);
    if (o->tail)
        o->tail->next = c;
    else
        o->head = c;
    o->tail = c;
    if (!o->cursor)
        o->cursor = c;
    o->end += size;
    return 0;
}
bool fp_out_pick(const fp_out *o, opq_item *item) {
    size_t total = 0;
    fp_chunk *c = o->cursor;
    for (; c && item->count < OPQ_ITEM_VECS && total < 1400; c = c->next) {
        item->vec[item->count].data = c->data + c->taken;
        item->vec[item->count++].size = c->size - c->taken;
        total += c->size - c->taken;
    }
    return !c;
}
void fp_out_sent(fp_out *o, op_ssize taken) {
    for (size_t left = taken > 0 ? (size_t)taken : 0; left && o->cursor;) {
        fp_chunk *c = o->cursor;
        size_t n = c->size - c->taken < left ? c->size - c->taken : left;
        c->taken += n;
        left -= n;
        if (c->taken == c->size)
            o->cursor = c->next;
    }
}
void fp_out_acked(fp_out *o, uint64_t end) {
    o->acked = end;
    while (o->head && o->head->start + o->head->size <= end) {
        fp_chunk *c = o->head;
        o->head = c->next;
        if (!o->head)
            o->tail = NULL;
        if (o->cursor == c)
            o->cursor = c->next;
        free(c);
    }
}
void fp_out_rewind(fp_out *o) {
    for (fp_chunk *c = o->head; c; c = c->next)
        c->taken = 0;
    o->cursor = o->head;
}
void fp_out_free(fp_out *o) {
    while (o->head) {
        fp_chunk *c = o->head;
        o->head = c->next;
        free(c);
    }
    *o = (fp_out){0};
}

/* ---- one link ---- */
#define PART(l, i, f, ...) (l)->services->list[i].ops->f((l)->part[i], __VA_ARGS__)

static stream *stream_new(fp_link *l, int owner, void *context) {
    stream *t = calloc(1, sizeof(*t));
    if (!t)
        return NULL;
    t->owner = owner;
    t->context = context;
    t->sid = -1;
    if ((t->next = l->streams))
        t->next->prev = t;
    return l->streams = t;
}
static void stream_free(fp_link *l, stream *t) {
    if (t->prev)
        t->prev->next = t->next;
    else
        l->streams = t->next;
    if (t->next)
        t->next->prev = t->prev;
    free(t);
}

static int on_opened(void *user, int64_t sid, void **out) {
    stream *t = stream_new(user, -1, NULL);
    if (t)
        t->sid = sid;
    *out = t;
    return t ? 0 : -1;
}
static int on_data(void *user, void *ctx, const uint8_t *data, size_t size, int fin) {
    fp_link *l = user;
    stream *t = ctx;
    if (t->owner < 0) {
        if (t->refused)
            return 0;
        if (size + t->have < 2) {
            if (size) {
                t->first = *data;
                t->have = true;
            }
            t->refused = fin;
            return 0;
        }
        uint8_t magic[2] = {t->have ? t->first : data[0], data[t->have ? 0 : 1]};
        EACH(l->services, i)
            if (!memcmp(l->services->list[i].ops->magic, magic, 2))
                t->owner = (int)i;
        if (t->owner < 0) {
            t->refused = true;
            return 0;
        }
        if (PART(l, t->owner, opened, t->sid, &t->context) ||
            (t->have && PART(l, t->owner, data, t->context, &t->first, 1, 0)))
            return -1;
    }
    return PART(l, t->owner, data, t->context, data, size, fin);
}
static void on_acked(void *user, void *ctx, uint64_t end) {
    fp_link *l = user;
    stream *t = ctx;
    if (t->owner >= 0)
        PART(l, t->owner, acked, t->context, end);
}
static void on_writable(void *user, void *ctx) {
    fp_link *l = user;
    stream *t = ctx;
    if (t->owner >= 0)
        PART(l, t->owner, writable, t->context);
}
static void on_closed(void *user, void *ctx) {
    fp_link *l = user;
    stream *t = ctx;
    if (t->owner >= 0)
        PART(l, t->owner, closed, t->context);
    stream_free(l, t);
}
static void on_datagram(void *user, const uint8_t *data, size_t size) {
    fp_link *l = user;
    EACH(l->services, i)
        if (size && (data[0] & 0xfe) == l->services->list[i].ops->tag)
            PART(l, i, datagram, data, size);
}
static bool pick_level(fp_link *l, fp_level level, opq_item *item, size_t max) {
    unsigned n = l->services->count;
    for (unsigned k = 0; k < n; ++k) {
        unsigned i = (l->turn[level] + k) % n;
        if (!PART(l, i, pick, level, item, max))
            continue;
        l->turn[level] = i + 1;
        l->picked = (int)i;
        return true;
    }
    return false;
}
static int on_pick(void *user, opq_item *item, size_t max) {
    fp_link *l = user;
    if (++l->picks % LOW_SHARE == 0) {
        /* From the bottom, but not twice the same one while another waits. */
        for (int again = 0; again < 2; ++again)
            for (int level = FP_LEVELS - 1; level > 0; --level)
                if ((level == l->last_low) == again && pick_level(l, (fp_level)level, item, max)) {
                    l->last_low = level;
                    return 1;
                }
    }
    for (int level = 0; level < FP_LEVELS; ++level)
        if (pick_level(l, (fp_level)level, item, max))
            return 1;
    return 0;
}
static void on_sent(void *user, const opq_item *item, op_ssize accepted, int blocked) {
    fp_link *l = user;
    PART(l, l->picked, sent, item, accepted, blocked);
}
static const opq_session_ops link_ops = {
    on_opened, on_data, on_acked, on_writable, on_closed, on_datagram, on_pick, on_sent,
};

fp_link *fp_link_new(const fp_services *services, opq *q, const char *self, const char *peer, const uint8_t key[32],
                     bool server) {
    fp_link *l = calloc(1, sizeof(*l));
    if (!l)
        return NULL;
    l->services = services;
    l->q = q;
    l->server = server;
    snprintf(l->self, sizeof(l->self), "%s", self);
    snprintf(l->peer, sizeof(l->peer), "%s", peer);
    memcpy(l->key, key, sizeof(l->key));
    unsigned made = 0;
    while (made < services->count &&
           (l->part[made] = services->list[made].ops->attach(services->list[made].user, l, made)))
        ++made;
    if (made == services->count && !opq_session_attach(q, &link_ops, l))
        return l;
    while (made--)
        PART(l, made, detach, FASTP2P_ENOMEM, "out of memory");
    free(l);
    return NULL;
}
void fp_link_requeue(fp_link *l) {
    if (l)
        EACH(l->services, i)
            l->services->list[i].ops->requeue(l->part[i]);
}
void fp_link_free(fp_link *l, int code, const char *reason) {
    if (!l)
        return;
    opq_session_detach(l->q);
    EACH(l->services, i)
        PART(l, i, detach, code, reason ? reason : "connection closed");
    while (l->streams)
        stream_free(l, l->streams);
    free(l);
}
fp_use fp_link_busy(fp_link *l, uint64_t *grace, uint64_t now) {
    fp_use most = FP_USE_NONE;
    uint64_t longest = 0;
    EACH(l->services, i) {
        uint64_t one = 0;
        fp_use use = PART(l, i, busy, &one, now);
        if (use) {
            most = use > most ? use : most;
            longest = one > longest ? one : longest;
        }
    }
    *grace = longest;
    return most;
}
void fp_link_recover(fp_link *l, bool recovering, uint64_t silent, uint64_t now) {
    EACH(l->services, i)
        PART(l, i, recover, recovering, silent, now);
}
void fp_link_moved(fp_link *l, fastp2p_path_kind path, bool stream, uint32_t route) {
    l->path = path;
    l->stream = stream;
    l->route = route;
}
void fp_link_service(fp_link *l, uint64_t now) {
    EACH(l->services, i)
        PART(l, i, service, now);
    /* It closes the stream, but never from inside. */
    for (stream *t = l->streams, *next; t; t = next) {
        next = t->next;
        if (t->refused && !t->stopped) {
            t->stopped = true;
            opq_stream_abort(l->q, t->sid);
        }
    }
}
opq *fp_link_quic(const fp_link *l) { return l->q; }
const char *fp_link_self(const fp_link *l) { return l->self; }
const char *fp_link_peer(const fp_link *l) { return l->peer; }
const uint8_t *fp_link_key(const fp_link *l) { return l->key; }
bool fp_link_server(const fp_link *l) { return l->server; }
fastp2p_path_kind fp_link_path(const fp_link *l, uint32_t *route) {
    if (route)
        *route = l->route;
    return l->path;
}
bool fp_link_stream(const fp_link *l) { return l->stream; }
int fp_link_open(fp_link *l, unsigned index, void *context, int64_t *sid) {
    stream *t = stream_new(l, (int)index, context);
    if (!t)
        return -1;
    if (opq_open_stream(l->q, t, sid)) {
        stream_free(l, t);
        return -1;
    }
    t->sid = *sid;
    return 0;
}
