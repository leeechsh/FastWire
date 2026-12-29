#include "forward.h"
#include "socks.h"
#include "wire.h"
#include "secure.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/crypto.h>

#define MS 1000000ull
#define NS 1000000000ull
/* Stream bytes that wait for the peer, per flow. It hands them on as fast as
 * its program reads, so a slow one stops only its own sender. Both ends allow
 * more where so much is under way: the sender as the congestion window grows,
 * the receiver when a program reads half a window in two round trips. */
#define HOLD_MAX (1024u * 1024u)
#define WIDE_MAX (4u * 1024u * 1024u)
#define HOLD_ALL (64u * 1024u * 1024u) /* beyond, every flow gets HOLD_MIN, and no window grows */
#define HOLD_MIN (64u * 1024u)
#define CREDIT_STEP (128u * 1024u)
#define READ_SIZE 16384u
#define DATAGRAM_MAX 8192u
#define QUEUE_BYTES (256u * 1024u)
#define QUEUE_AGE (500 * MS)
#define EARLY_BYTES (64u * 1024u)
#define EARLY_COUNT 64u
#define EARLY_AGE NS
#define PIECES 8u
#define PARTIALS 4u
#define SOCKS_FLOWS 32u
#define SOCKS_LIMIT (10 * NS)
#define WAIT_LIMIT (20 * NS)
#define ANSWER_LIMIT (15 * NS)
#define CONNECT_LIMIT (10 * NS)
#define IDLE_LIMIT (300 * NS)
#ifndef LINGER /* tests shorten it */
#define LINGER (120 * NS)
#endif
#define LINGER_GRACE (15 * NS)
#define GRACE (45 * NS)
#define OFFLINE_PAUSE NS

/* On the wire. docs/forward.zh-CN.md has the format. */
#define VERSION 1
enum { KIND_OPEN = 1, KIND_ANSWER = 2, KIND_CONTROL = 3 };
#define ANSWER_SIZE 32u
#define HEAD_MAX (7u + 255u)
enum { CTL_OPEN = 1, CTL_END = 2, CTL_OPENED = 3 };
#define CTL_MAX 512u
#define DG_WHOLE 0x12
#define DG_PIECE 0x13
#define DG_HEAD 5u
#define DG_PIECE_HEAD 9u
/* SOCKS5 reply numbers, also between the peers. */
enum { OK = 0, FAILED = 1, REFUSED = 2, UNREACHABLE = 4, NO_ANSWER = 5 };

typedef struct rule rule;
typedef struct peer peer;
typedef struct part part;
typedef struct flow flow;
typedef struct strm strm;

struct rule {
    rule *next;
    uint64_t id;
    fp_forward_kind kind;
    char name[64], peer[32], configured[32], host[256], bind_ip[OP_ADDR_TEXT], relay_node[32];
    char user[256], password[256];
    uint16_t port, target;
    bool direct_only, profile, ready;
    op_socket fd;
    uint64_t paused, quiet;
};
/* A device that flows wait for or use. */
struct peer {
    peer *next;
    char name[32];
    unsigned refs, waiting, waiting_direct, open, open_direct;
    uint64_t failed_until;
    unsigned status;
};
/* What waits to be sent over one link. */
typedef struct ready {
    struct ready *next, *prev;
    bool queued, udp;
} ready;
typedef struct dgram {
    struct dgram *next;
    uint64_t at;
    size_t size;
    uint8_t data[];
} dgram;
typedef struct {
    dgram *head, *tail;
    size_t bytes;
    unsigned count;
} dqueue;
struct strm {
    ready ready; /* first */
    strm *next, *prev;
    flow *flow; /* NULL once that has finished with it */
    int64_t sid;
    bool incoming, control, fin, fin_sent, blocked, abort, aborted;
    fp_out out;
    uint64_t sent, head_end; /* sending: bytes taken, and how many are not payload */
    uint8_t head[CTL_MAX];   /* receiving: header or message */
    size_t have, credit;
    size_t window, eaten; /* receiving: what the peer may send ahead */
    uint64_t eaten_since;
    uint8_t kind;
};
struct part {
    part *next;
    fp_forwards *f;
    fp_link *link;
    unsigned index;
    peer *peer;
    strm *streams, *control;
    ready *first, *last;
    flow *ids[64];
    uint32_t next_id;
    dqueue early;
    uint64_t used, rtt, window; /* of the connection */
    bool again, recovering, relay_ok;
    uint8_t frame[1500];
};
typedef struct {
    bool used;
    uint16_t seq;
    uint8_t count, have;
    uint64_t at;
    dgram *piece[PIECES];
} partial;
enum { SOCKS_HELLO, SOCKS_UDP, WAITING, OPENING, LOOKUP, CONNECTING, RUNNING, SAYING_NO };
struct flow {
    ready ready; /* first. Datagrams */
    flow *next, *prev;
    int state;
    bool udp, socks, exit, direct_only;
    bool broken, leave; /* ends in the next step, with or without an error */
    unsigned status;    /* exit: why there is no connection */
    rule *rule;
    flow *owner; /* the SOCKS connection of this UDP flow */
    peer *peer;
    part *part;
    op_socket fd;
    bool can_read, can_write;
    char host[256];
    uint16_t port;
    uint64_t deadline, give_up, activity;
    fp_lookup *lookup;

    /* TCP */
    strm *out, *in;
    op_buffer tx;    /* for the local program */
    size_t own;      /* of those, our SOCKS answers */
    size_t credit;
    uint64_t answers; /* exit: the stream of the opener */
    bool read_eof, in_fin, shut, write_dead, out_dead;
    op_socks hello;
    op_buffer hello_rx;
    op_socket udp_fd;
    bool udp_ready;
    unsigned udp_flows;

    /* UDP */
    op_addr local, remote; /* its program here, its target as the exit knows it */
    uint32_t id;
    flow *by_id, *by_source;
    unsigned slot; /* of by_source */
    dqueue queue;
    uint16_t seq;
    unsigned piece, pieces;
    size_t piece_size;
    partial *partials;
};
struct fp_forwards {
    rule *rules;
    peer *peers;
    part *parts;
    flow *flows, *sources[256];
    unsigned flow_count;
    size_t held, widened;
    bool serve, stopping;
    fp_lookup_fn resolve;
    void (*note)(void *, uint64_t, int, const char *);
    void *user;
    uint8_t scratch[READ_SIZE];
    void *waits[FP_FORWARD_WAITS];
};

static uint64_t mono(void) { return op_monotonic_ns(); }
/* The time of a step is older than what happens in it. */
static uint64_t since(uint64_t then, uint64_t now) { return now > then ? now - then : 0; }
static bool again(void) { return errno == EAGAIN || errno == EWOULDBLOCK; }

/* ---- sockets ---- */
static op_socket socket_open(bool udp, const op_addr *at, bool listener) {
    op_socket fd = op_socket_open(op_addr_family(at), udp ? SOCK_DGRAM : SOCK_STREAM, 0);
    if (fd < 0)
        return -1;
    int one = 1;
    if (op_addr_family(at) == AF_INET6)
        op_setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one));
    if (listener) {
        /* A new start may use the port again although old connections rest in
         * TIME_WAIT. Never share a live port. */
#ifdef _WIN32
        int option = SO_EXCLUSIVEADDRUSE;
#else
        int option = udp ? 0 : SO_REUSEADDR;
#endif
        if ((option && op_setsockopt(fd, SOL_SOCKET, option, &one, sizeof(one))) || op_bind(fd, &at->u.sa, at->len) ||
            (!udp && op_listen(fd, 128))) {
            int error = errno;
            op_close(fd);
            errno = error;
            return -1;
        }
    }
    if (udp) {
        int size = 1024 * 1024;
        op_setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
        op_setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
    }
    return fd;
}
static void tcp_options(op_socket fd) {
    int one = 1;
    op_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    op_setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
}
static op_socket listener_open(bool udp, const char *ip, uint16_t port) {
    op_addr at = {0};
    if (op_addr_from_text(&at, ip && *ip ? ip : "0.0.0.0", port)) {
        errno = EINVAL;
        return -1;
    }
    return socket_open(udp, &at, true);
}
bool fp_forwards_can_listen(bool udp, const char *ip, uint16_t port) {
    op_socket fd = listener_open(udp, ip, port);
    if (fd >= 0)
        op_close(fd);
    return fd >= 0;
}
/* 1 connected, 0 not yet, -1 failed. */
static int connected(op_socket fd) {
    op_pollfd p = {.fd = fd, .events = POLLOUT};
    int n = op_poll(&p, 1, 0), error = 0;
    op_socklen size = sizeof(error);
    if (n <= 0)
        return n;
    op_addr peer;
    return op_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) || error || (p.revents & (POLLERR | POLLHUP)) ||
           op_addr_peername(fd, &peer) ? -1 : 1;
}

/* ---- small parts ---- */
static void note(fp_forwards *f, rule *r, int code, const char *text) {
    uint64_t now = mono();
    if (!f->note || (r && now < r->quiet))
        return;
    if (r)
        r->quiet = now + 10 * NS;
    f->note(f->user, r ? r->id : 0, code, text);
}
static void dq_push(dqueue *q, dgram *d) {
    d->next = NULL;
    if (q->tail)
        q->tail->next = d;
    else
        q->head = d;
    q->tail = d;
    q->bytes += d->size;
    ++q->count;
}
static dgram *dq_pop(dqueue *q) {
    dgram *d = q->head;
    if (d) {
        q->head = d->next;
        if (!q->head)
            q->tail = NULL;
        q->bytes -= d->size;
        --q->count;
    }
    return d;
}
static void dq_clear(dqueue *q) {
    while (q->head)
        free(dq_pop(q));
}
static dgram *dgram_new(const uint8_t *data, size_t size) {
    dgram *d = malloc(sizeof(*d) + size);
    if (d) {
        d->at = mono();
        d->size = size;
        if (size)
            memcpy(d->data, data, size);
    }
    return d;
}

static peer *peer_get(fp_forwards *f, const char *name) {
    peer *p = f->peers;
    while (p && strcmp(p->name, name))
        p = p->next;
    if (!p && (p = calloc(1, sizeof(*p)))) {
        snprintf(p->name, sizeof(p->name), "%s", name);
        p->next = f->peers;
        f->peers = p;
    }
    if (p)
        ++p->refs;
    return p;
}
static void peers_sweep(fp_forwards *f, uint64_t now) {
    for (peer **at = &f->peers; *at;) {
        peer *p = *at;
        if (p->refs || now < p->failed_until) {
            at = &p->next;
            continue;
        }
        *at = p->next;
        free(p);
    }
}

static void ready_add(part *p, ready *r, bool front) {
    if (r->queued)
        return;
    r->queued = true;
    r->prev = front ? NULL : p->last;
    r->next = front ? p->first : NULL;
    *(r->prev ? &r->prev->next : &p->first) = r;
    *(r->next ? &r->next->prev : &p->last) = r;
}
static void ready_remove(part *p, ready *r) {
    if (!r->queued)
        return;
    *(r->prev ? &r->prev->next : &p->first) = r->next;
    *(r->next ? &r->next->prev : &p->last) = r->prev;
    r->queued = false;
    r->next = r->prev = NULL;
}

/* ---- streams ---- */
static strm *strm_new(flow *fl, bool incoming) {
    strm *t = calloc(1, sizeof(*t));
    if (t) {
        t->sid = -1;
        t->flow = fl;
        t->incoming = incoming;
    }
    return t;
}
static void strm_link(part *p, strm *t) {
    t->prev = NULL;
    if ((t->next = p->streams))
        t->next->prev = t;
    p->streams = t;
}
static void strm_free(part *p, strm *t) {
    if (p) {
        ready_remove(p, &t->ready);
        *(t->prev ? &t->prev->next : &p->streams) = t->next;
        if (t->next)
            t->next->prev = t->prev;
    }
    fp_out_free(&t->out);
    free(t);
}
static bool strm_waiting(const strm *t) {
    return t->sid >= 0 && !t->abort && !t->blocked && (fp_out_waiting(&t->out) || (t->fin && !t->fin_sent));
}
static void strm_ready(part *p, strm *t) {
    if (p && strm_waiting(t))
        ready_add(p, &t->ready, t->control);
}
/* Opens it on the link if it can. False: try again in the next step. */
static bool strm_open(part *p, strm *t) {
    if (t->sid < 0 && fp_link_open(p->link, p->index, t, &t->sid)) {
        t->sid = -1;
        return false;
    }
    strm_ready(p, t);
    return true;
}
static void control_put(part *p, uint8_t type, const uint8_t *body, size_t size) {
    static const uint8_t head[4] = {'F', 'T', VERSION, KIND_CONTROL};
    if (!p->control) {
        if (!(p->control = strm_new(NULL, false)))
            return;
        p->control->control = true;
        strm_link(p, p->control);
        (void)fp_out_put(&p->control->out, head, sizeof(head));
    }
    uint8_t message[CTL_MAX];
    message[0] = type;
    op_put16(message + 1, (uint16_t)size);
    memcpy(message + 3, body, size);
    (void)fp_out_put(&p->control->out, message, size + 3);
    strm_ready(p, p->control);
}
static void control_end(part *p, uint32_t id, unsigned status) {
    uint8_t body[5];
    op_put32(body, id);
    body[4] = (uint8_t)status;
    control_put(p, CTL_END, body, sizeof(body));
}
static size_t address_put(uint8_t out[19], const op_addr *a) {
    memset(out, 0, 19);
    int family = a ? op_addr_family(a) : AF_UNSPEC;
    out[0] = family == AF_INET6 ? 6 : family == AF_INET ? 4 : 0;
    if (family == AF_INET6)
        memcpy(out + 1, &a->u.in6.sin6_addr, 16);
    else if (family == AF_INET)
        memcpy(out + 1, &a->u.in.sin_addr, 4);
    if (out[0])
        op_put16(out + 17, op_addr_port(a));
    return 19;
}
static void address_get(const uint8_t in[19], op_addr *a) {
    char text[OP_ADDR_TEXT];
    memset(a, 0, sizeof(*a));
    if ((in[0] == 4 || in[0] == 6) && inet_ntop(in[0] == 6 ? AF_INET6 : AF_INET, in + 1, text, sizeof(text)))
        (void)op_addr_from_text(a, text, op_u16(in + 17));
}
static strm *answer_new(flow *fl, uint64_t to, unsigned status, const op_addr *bound) {
    strm *t = strm_new(fl, false);
    uint8_t head[ANSWER_SIZE] = {'F', 'T', VERSION, KIND_ANSWER};
    op_put64(head + 4, to);
    head[12] = (uint8_t)status;
    address_put(head + 13, bound);
    if (t && fp_out_put(&t->out, head, sizeof(head))) {
        strm_free(NULL, t);
        return NULL;
    }
    if (t)
        t->head_end = sizeof(head);
    return t;
}
static void answer_no(part *p, int64_t to, unsigned status) {
    strm *t = answer_new(NULL, (uint64_t)to, status, NULL);
    if (t) {
        t->fin = true;
        strm_link(p, t);
    }
}

/* ---- flows ---- */
static void flow_count(flow *fl, int by) {
    peer *p = fl->peer;
    if (!p)
        return;
    if (fl->part) {
        p->open += (unsigned)by;
        p->open_direct += fl->direct_only ? (unsigned)by : 0;
    } else if (fl->state == WAITING) {
        p->waiting += (unsigned)by;
        p->waiting_direct += fl->direct_only ? (unsigned)by : 0;
    }
}
static void flow_place(flow *fl, int state, part *p) {
    flow_count(fl, -1);
    fl->state = state;
    fl->part = p;
    flow_count(fl, 1);
    if (p) {
        p->used = mono();
        p->relay_ok |= !fl->direct_only;
    }
}
static unsigned source_hash(const rule *r, const flow *owner, const op_addr *from, uint16_t port) {
    unsigned h = owner ? port : op_addr_port(from);
    return (h * 31u + (unsigned)(((uintptr_t)r) >> 6)) & 255u;
}
static void flow_unbind(flow *fl) { /* from the ids of its link */
    if (!fl->part || !fl->udp)
        return;
    for (flow **at = &fl->part->ids[fl->id & 63]; *at; at = &(*at)->by_id)
        if (*at == fl) {
            *at = fl->by_id;
            break;
        }
    ready_remove(fl->part, &fl->ready);
}
static void streams_leave(flow *fl, bool abort) {
    if (fl->in) {
        fl->in->abort = true; /* nobody reads it any more */
        fl->in->flow = NULL;
    }
    if (fl->out && fl->out->sid < 0) {
        /* Nothing of it is on the link. */
        strm_free(fl->part && (fl->state == RUNNING || fl->state == OPENING) ? fl->part : NULL, fl->out);
    } else if (fl->out) {
        fl->out->abort |= abort;
        fl->out->flow = NULL;
        if (abort)
            ready_remove(fl->part, &fl->out->ready);
    }
    fl->in = fl->out = NULL;
}
static void partials_free(flow *fl) {
    for (unsigned i = 0; fl->partials && i < PARTIALS; ++i)
        for (unsigned k = 0; k < PIECES; ++k)
            free(fl->partials[i].piece[k]);
    free(fl->partials);
    fl->partials = NULL;
}
static void flow_free(fp_forwards *f, flow *fl, bool reset) {
    if (fl->state == SOCKS_UDP)
        for (flow *o = f->flows; o; o = o->next)
            if (o->owner == fl)
                o->leave = true, o->owner = NULL;
    if (fl->udp && !fl->exit)
        for (flow **at = &f->sources[fl->slot]; *at; at = &(*at)->by_source)
            if (*at == fl) {
                *at = fl->by_source;
                break;
            }
    if (fl->owner)
        --fl->owner->udp_flows;
    if (fl->udp && fl->part && !fl->broken)
        control_end(fl->part, fl->id, OK);
    flow_unbind(fl);
    streams_leave(fl, reset);
    flow_count(fl, -1);
    if (fl->part)
        fl->part->used = mono();
    if (fl->peer)
        --fl->peer->refs;
    if (fl->lookup)
        fp_lookup_release(fl->lookup);
    if (fl->fd >= 0 && (!fl->udp || fl->exit)) {
        if (reset && !fl->udp)
            op_close_reset(fl->fd);
        else
            op_close(fl->fd);
    }
    if (fl->udp_fd >= 0)
        op_close(fl->udp_fd);
    op_buffer_clear(&fl->tx);
    op_buffer_clear(&fl->hello_rx);
    dq_clear(&fl->queue);
    partials_free(fl);
    *(fl->prev ? &fl->prev->next : &f->flows) = fl->next;
    if (fl->next)
        fl->next->prev = fl->prev;
    --f->flow_count;
    free(fl);
}
static flow *flow_new(fp_forwards *f, uint64_t now, bool walking) {
    if (f->flow_count >= FP_FORWARD_FLOWS) {
        /* The UDP flow that rests for longest makes room, or will in the
         * next step while someone is walking along the list. */
        flow *old = NULL;
        for (flow *fl = f->flows; fl; fl = fl->next)
            if (fl->udp && !fl->broken && !fl->leave && since(fl->activity, now) > NS && (!old || fl->activity < old->activity))
                old = fl;
        if (!old || f->flow_count >= FP_FORWARD_FLOWS + FP_FORWARD_SPARE)
            return NULL;
        if (walking)
            old->leave = true;
        else
            flow_free(f, old, false);
    }
    flow *fl = calloc(1, sizeof(*fl));
    if (!fl)
        return NULL;
    fl->fd = fl->udp_fd = -1;
    fl->activity = now;
    fl->ready.udp = true;
    if ((fl->next = f->flows))
        fl->next->prev = fl;
    f->flows = fl;
    ++f->flow_count;
    return fl;
}
/* A flow of ours starts to wait for its peer. False: it cannot. */
static bool flow_ask(fp_forwards *f, flow *fl, const char *host, uint16_t port, uint64_t now) {
    rule *r = fl->rule;
    snprintf(fl->host, sizeof(fl->host), "%s", host);
    fl->port = port;
    fl->direct_only = r->direct_only;
    if (!(fl->peer = peer_get(f, r->peer)))
        return false;
    if (!fl->udp) {
        size_t n = strlen(host);
        uint8_t head[HEAD_MAX] = {'F', 'T', VERSION, KIND_OPEN};
        if (!n || n > 255 || !(fl->out = strm_new(fl, false)))
            return false;
        op_put16(head + 4, port);
        head[6] = (uint8_t)n;
        memcpy(head + 7, host, n);
        fl->out->head_end = 7 + n;
        if (fp_out_put(&fl->out->out, head, 7 + n))
            return false;
    }
    fl->give_up = fl->deadline = now + WAIT_LIMIT;
    flow_place(fl, WAITING, NULL);
    return true;
}
static unsigned status_of(int code) {
    return code == FASTP2P_EUNREACH || code == FASTP2P_ETIMEDOUT ? UNREACHABLE
           : code == FASTP2P_EKEY || code == FASTP2P_EDENIED     ? REFUSED
                                                                 : FAILED;
}
/* Says no to the program and ends the flow, now or once that is written. */
static void flow_fail(fp_forwards *f, flow *fl, unsigned status, const char *reason) {
    if (fl->rule && reason && *reason) {
        char text[200];
        snprintf(text, sizeof(text), "forward %s to %s: %s", fl->rule->name, fl->rule->peer, reason);
        note(f, fl->rule, FASTP2P_EIO, text);
    }
    if (!fl->socks || fl->udp || fl->exit || fl->state == RUNNING) {
        flow_free(f, fl, true);
        return;
    }
    uint8_t reply[OP_SOCKS_MAX_REPLY];
    size_t n = op_socks_reply(reply, status, NULL);
    streams_leave(fl, true);
    flow_place(fl, SAYING_NO, NULL);
    fl->deadline = mono() + NS;
    if (op_buffer_add(&fl->tx, reply, n, HOLD_MAX))
        fl->broken = true;
    fl->can_write = true;
}

/* ---- the peer's side of UDP ---- */
static flow *by_id(part *p, uint32_t id) {
    flow *fl = p->ids[id & 63];
    while (fl && fl->id != id)
        fl = fl->by_id;
    return fl;
}
static void bind_id(part *p, flow *fl, uint32_t id) {
    fl->id = id;
    fl->by_id = p->ids[id & 63];
    p->ids[id & 63] = fl;
}
static void hand_over(flow *fl, const uint8_t *data, size_t size) {
    fl->activity = mono();
    if (fl->exit) {
        if (fl->state == RUNNING) {
            (void)op_send(fl->fd, data, size, MSG_DONTWAIT | MSG_NOSIGNAL);
        } else if (fl->queue.bytes + size <= EARLY_BYTES && fl->queue.count < EARLY_COUNT) {
            dgram *d = dgram_new(data, size);
            if (d)
                dq_push(&fl->queue, d);
        }
        return;
    }
    if (!fl->owner) {
        if (fl->rule && fl->rule->fd >= 0)
            (void)op_sendto(fl->rule->fd, data, size, MSG_DONTWAIT, &fl->local.u.sa, fl->local.len);
        return;
    }
    uint8_t packet[262 + DATAGRAM_MAX];
    size_t head;
    if (fl->remote.len) {
        head = op_socks_reply(packet, 0, &fl->remote);
        packet[0] = 0;
    } else {
        /* The exit has not told the address yet. */
        size_t n = strlen(fl->host);
        memset(packet, 0, 3);
        packet[3] = 3;
        packet[4] = (uint8_t)n;
        memcpy(packet + 5, fl->host, n);
        packet[5 + n] = (uint8_t)(fl->port >> 8);
        packet[6 + n] = (uint8_t)fl->port;
        head = 7 + n;
    }
    memcpy(packet + head, data, size);
    const op_addr *to = &fl->owner->local;
    if (op_addr_port(to))
        (void)op_sendto(fl->owner->udp_fd, packet, head + size, MSG_DONTWAIT, &to->u.sa, to->len);
}
static void piece_received(flow *fl, const uint8_t *data, size_t size) {
    uint16_t seq = op_u16(data + 5);
    unsigned index = data[7], count = data[8];
    uint64_t now = mono();
    if (count < 2 || count > PIECES || index >= count)
        return;
    if (!fl->partials && !(fl->partials = calloc(PARTIALS, sizeof(*fl->partials))))
        return;
    partial *w = NULL, *oldest = &fl->partials[0];
    for (unsigned i = 0; i < PARTIALS && !w; ++i) {
        partial *x = &fl->partials[i];
        if (x->used && x->seq == seq && x->count == count && since(x->at, now) < EARLY_AGE)
            w = x;
        else if (!x->used || (oldest->used && x->at < oldest->at))
            oldest = x;
    }
    if (!w) {
        w = oldest;
        for (unsigned k = 0; k < PIECES; ++k)
            free(w->piece[k]);
        *w = (partial){.used = true, .seq = seq, .count = (uint8_t)count, .at = now};
    }
    if (w->piece[index] || !(w->piece[index] = dgram_new(data + DG_PIECE_HEAD, size - DG_PIECE_HEAD)) ||
        ++w->have < count)
        return;
    uint8_t whole[DATAGRAM_MAX];
    size_t total = 0;
    bool fits = true;
    for (unsigned k = 0; k < count; ++k) {
        dgram *d = w->piece[k];
        fits = fits && total + d->size <= sizeof(whole);
        if (fits) {
            memcpy(whole + total, d->data, d->size);
            total += d->size;
        }
        free(d);
    }
    *w = (partial){0};
    if (fits)
        hand_over(fl, whole, total);
}
static void datagram_received(flow *fl, const uint8_t *data, size_t size) {
    if (data[0] == DG_WHOLE)
        hand_over(fl, data + DG_HEAD, size - DG_HEAD);
    else
        piece_received(fl, data, size);
}

/* ---- the exit ---- */
static void exit_connect(flow *fl, const op_addr *to, uint64_t now) {
    fl->remote = *to;
    fl->fd = socket_open(fl->udp, to, false);
    if (fl->fd < 0 || (op_connect(fl->fd, &to->u.sa, to->len) && errno != EINPROGRESS && !again())) {
        fl->broken = true;
        fl->status = NO_ANSWER;
        return;
    }
    if (!fl->udp) {
        tcp_options(fl->fd);
        flow_place(fl, CONNECTING, fl->part);
        fl->deadline = now + CONNECT_LIMIT;
        return;
    }
    flow_place(fl, RUNNING, fl->part);
    fl->can_read = true;
    uint8_t body[4 + 19];
    op_put32(body, fl->id);
    address_put(body + 4, to);
    control_put(fl->part, CTL_OPENED, body, sizeof(body));
    for (dgram *d; (d = dq_pop(&fl->queue)); free(d))
        hand_over(fl, d->data, d->size);
}
/* Tells the peer that there will be no connection. */
static void exit_over(fp_forwards *f, flow *fl, unsigned status) {
    part *p = fl->part;
    if (fl->udp)
        control_end(p, fl->id, status);
    else
        answer_no(p, (int64_t)fl->answers, status);
    fl->broken = true; /* that was the last word */
    flow_free(f, fl, true);
}
/* Inside QUIC. Returns the status if there is no flow. */
static unsigned exit_begin(part *p, strm *in, uint32_t id, const char *host, uint16_t port) {
    fp_forwards *f = p->f;
    uint64_t now = mono();
    if (!f->serve || f->stopping)
        return REFUSED;
    if (!port || !*host)
        return UNREACHABLE;
    flow *fl = flow_new(f, now, false);
    if (!fl)
        return FAILED;
    fl->exit = true;
    fl->udp = !in;
    snprintf(fl->host, sizeof(fl->host), "%s", host);
    fl->port = port;
    fl->peer = p->peer;
    ++fl->peer->refs;
    flow_place(fl, LOOKUP, p);
    fl->deadline = now + CONNECT_LIMIT;
    if (in) {
        fl->in = in;
        in->flow = fl;
        fl->answers = (uint64_t)in->sid;
    } else {
        bind_id(p, fl, id);
    }
    op_addr to = {0};
    if (!op_addr_from_text(&to, host, port))
        exit_connect(fl, &to, now);
    else if (!(fl->lookup = fp_lookup_start(host, port, f->resolve))) {
        fl->broken = true;
        fl->status = FAILED;
    }
    return OK;
}

/* ---- a local TCP connection ---- */
static size_t hold_limit(const fp_forwards *f, const flow *fl) {
    uint64_t wide = HOLD_MAX + (fl->part ? fl->part->window : 0);
    return f->held > HOLD_ALL ? HOLD_MIN : wide < WIDE_MAX ? (size_t)wide : WIDE_MAX;
}
static bool wants_read(const fp_forwards *f, const flow *fl) {
    if (fl->udp)
        return fl->exit && fl->state == RUNNING;
    switch (fl->state) {
    case SOCKS_HELLO:
    case SOCKS_UDP:
        return true;
    case WAITING:
    case OPENING:
    case RUNNING:
        return !fl->read_eof && !fl->out_dead && fl->out && fp_out_held(&fl->out->out) < hold_limit(f, fl);
    default:
        return false;
    }
}
static bool wants_write(const flow *fl) {
    if (fl->udp)
        return false;
    return fl->state == CONNECTING || (fl->state != LOOKUP && op_buffer_size(&fl->tx) > 0);
}
static void tcp_read(fp_forwards *f, flow *fl, uint64_t now) {
    for (int k = 0; k < 8 && fl->can_read && wants_read(f, fl); ++k) {
        op_ssize n = op_recv(fl->fd, f->scratch, READ_SIZE, MSG_DONTWAIT);
        if (n > 0) {
            if (fp_out_put(&fl->out->out, f->scratch, (size_t)n)) {
                fl->broken = true;
                return;
            }
            f->held += (size_t)n;
            fl->activity = now;
        } else if (!n) {
            fl->read_eof = true;
            fl->out->fin = true;
            fl->activity = now;
        } else if (errno == EINTR) {
            continue;
        } else if (again()) {
            fl->can_read = false;
        } else {
            fl->broken = true;
            return;
        }
        strm_ready(fl->part, fl->out);
    }
}
static void tcp_write(flow *fl, uint64_t now) {
    while (fl->can_write && op_buffer_size(&fl->tx)) {
        op_ssize n = op_send(fl->fd, fl->tx.data + fl->tx.offset, op_buffer_size(&fl->tx),
                             MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n > 0) {
            size_t own = fl->own < (size_t)n ? fl->own : (size_t)n;
            fl->own -= own;
            fl->credit += (size_t)n - own;
            op_buffer_consume(&fl->tx, (size_t)n);
            fl->activity = now;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && again()) {
            fl->can_write = false;
        } else if (fl->read_eof && fl->state == RUNNING) {
            /* It has said all and hears no more. What it said still counts. */
            fl->write_dead = true;
            op_buffer_clear(&fl->tx);
            if (fl->in) {
                fl->in->abort = true;
                fl->in->flow = NULL;
                fl->in = NULL;
            }
        } else {
            fl->broken = true;
            return;
        }
    }
    if (fl->state == RUNNING && fl->in_fin && !fl->shut && !op_buffer_size(&fl->tx)) {
        fl->shut = true;
        fl->activity = now;
        if (op_shutdown_write(fl->fd) && !fl->read_eof)
            fl->broken = true;
    }
}
static bool reply_put(flow *fl, const uint8_t *data, size_t n) {
    fl->own += n;
    fl->can_write = true;
    return !op_buffer_add(&fl->tx, data, n, HOLD_MAX);
}
/* SOCKS5 up to the request. */
static void socks_hello(fp_forwards *f, flow *fl, uint64_t now) {
    while (fl->can_read && op_buffer_size(&fl->hello_rx) < 1024) {
        uint8_t data[1024];
        op_ssize n = op_recv(fl->fd, data, sizeof(data), MSG_DONTWAIT);
        if (n > 0) {
            if (op_buffer_add(&fl->hello_rx, data, (size_t)n, 4096))
                fl->broken = true;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else if (n < 0 && again()) {
            fl->can_read = false;
        } else {
            fl->broken = true;
        }
        OPENSSL_cleanse(data, sizeof(data));
        if (fl->broken)
            return;
    }
    while (fl->state == SOCKS_HELLO) {
        uint8_t reply[OP_SOCKS_MAX_REPLY];
        size_t used, n;
        uint8_t *data = fl->hello_rx.data ? fl->hello_rx.data + fl->hello_rx.offset : NULL;
        int rv = op_socks_step(&fl->hello, data, op_buffer_size(&fl->hello_rx), &used, fl->rule->user,
                               fl->rule->password, reply, &n);
        if (used) {
            OPENSSL_cleanse(data, used);
            op_buffer_consume(&fl->hello_rx, used);
        }
        if (n && !reply_put(fl, reply, n)) {
            fl->broken = true;
            return;
        }
        if (rv < 0) {
            flow_place(fl, SAYING_NO, NULL);
            fl->deadline = now + NS;
            return;
        }
        if (!rv)
            return;
        if (rv != 2)
            continue;
        if (fl->hello.command == 1) {
            if (!flow_ask(f, fl, fl->hello.host, fl->hello.port, now) ||
                (op_buffer_size(&fl->hello_rx) &&
                 fp_out_put(&fl->out->out, fl->hello_rx.data + fl->hello_rx.offset, op_buffer_size(&fl->hello_rx))))
                fl->broken = true;
            op_buffer_clear(&fl->hello_rx);
            return;
        }
        /* UDP ASSOCIATE: only for the address that asks. */
        op_addr asked, at = {0};
        if (op_addr_from_text(&asked, fl->hello.host, 0) ||
            (!op_addr_equal(&asked, &fl->local) && strcmp(fl->hello.host, "0.0.0.0") && strcmp(fl->hello.host, "::"))) {
            flow_fail(f, fl, REFUSED, NULL);
            return;
        }
        if (!op_addr_socketname(fl->fd, &at)) {
            op_addr_normalize(&at);
            op_addr_set_port(&at, 0);
            fl->udp_fd = socket_open(true, &at, false);
        }
        if (fl->udp_fd < 0 || op_bind(fl->udp_fd, &at.u.sa, at.len) || op_addr_socketname(fl->udp_fd, &at)) {
            flow_fail(f, fl, FAILED, NULL);
            return;
        }
        op_addr_set_port(&fl->local, fl->hello.port);
        op_buffer_clear(&fl->hello_rx);
        flow_place(fl, SOCKS_UDP, NULL);
        n = op_socks_reply(reply, 0, &at);
        if (!reply_put(fl, reply, n))
            fl->broken = true;
    }
}

/* ---- local UDP ---- */
static void queue_push(flow *fl, const uint8_t *data, size_t size) {
    dgram *d = dgram_new(data, size);
    if (!d)
        return;
    size_t limit = fl->part && !fl->part->recovering ? QUEUE_BYTES : EARLY_BYTES;
    while (fl->queue.head && fl->queue.bytes + size > limit) {
        free(dq_pop(&fl->queue));
        fl->piece = fl->pieces = 0;
    }
    dq_push(&fl->queue, d);
    if (fl->part)
        ready_add(fl->part, &fl->ready, false);
}
static void udp_send(fp_forwards *f, rule *r, flow *owner, const op_addr *from, const char *host, uint16_t port,
                     const uint8_t *data, size_t size, uint64_t now) {
    unsigned slot = source_hash(r, owner, from, port);
    flow *fl = f->sources[slot];
    for (; fl; fl = fl->by_source)
        if (fl->rule == r && fl->owner == owner && !fl->broken && !fl->leave &&
            (owner ? fl->port == port && !strcmp(fl->host, host)
                   : op_addr_equal(&fl->local, from) && op_addr_port(&fl->local) == op_addr_port(from)))
            break;
    if (!fl) {
        if (owner && owner->udp_flows >= SOCKS_FLOWS)
            return;
        for (peer *p = f->peers; p; p = p->next)
            if (!strcmp(p->name, r->peer) && now < p->failed_until)
                return;
        if (!(fl = flow_new(f, now, owner != NULL)))
            return;
        fl->udp = true;
        fl->socks = owner != NULL;
        fl->rule = r;
        fl->owner = owner;
        if (owner)
            ++owner->udp_flows;
        fl->local = *from;
        fl->port = port;
        fl->slot = slot;
        fl->by_source = f->sources[slot];
        f->sources[slot] = fl;
        if (!flow_ask(f, fl, host, port, now)) {
            flow_free(f, fl, false);
            return;
        }
    }
    fl->activity = now;
    queue_push(fl, data, size);
}
static void udp_accept(fp_forwards *f, rule *r, uint64_t now) {
    uint8_t data[DATAGRAM_MAX + 1];
    for (int k = 0; k < 64 && r->ready; ++k) {
        op_addr from = {.len = sizeof(from.u.storage)};
        op_ssize n = op_recvfrom(r->fd, data, sizeof(data), MSG_DONTWAIT | OP_MSG_TRUNC, &from.u.sa, &from.len);
        if (n > (op_ssize)DATAGRAM_MAX || (n < 0 && errno == EMSGSIZE)) {
            note(f, r, FASTP2P_ELIMIT, "UDP packet over 8192 bytes dropped");
            continue;
        }
        if (n < 0) {
            r->ready = false;
            break;
        }
        op_addr_normalize(&from);
        udp_send(f, r, NULL, &from, r->host, r->target, data, (size_t)n, now);
    }
}
static void socks_udp(fp_forwards *f, flow *fl, uint64_t now) {
    uint8_t packet[262 + DATAGRAM_MAX + 1];
    for (int k = 0; k < 64 && fl->udp_ready; ++k) {
        op_addr from = {.len = sizeof(from.u.storage)};
        op_ssize n = op_recvfrom(fl->udp_fd, packet, sizeof(packet), MSG_DONTWAIT | OP_MSG_TRUNC, &from.u.sa, &from.len);
        if (n < 0) {
            fl->udp_ready = false;
            break;
        }
        if (n < 4 || n > (op_ssize)sizeof(packet) || packet[0] || packet[1] || packet[2])
            continue; /* no fragments */
        op_addr_normalize(&from);
        if (!op_addr_equal(&from, &fl->local) ||
            (op_addr_port(&fl->local) && op_addr_port(&from) != op_addr_port(&fl->local)))
            continue;
        char host[256];
        uint16_t port;
        int head = op_socks_address(packet + 3, (size_t)n - 3, host, &port);
        if (head <= 0 || !port || (size_t)(n - 3 - head) > DATAGRAM_MAX)
            continue;
        fl->local = from;
        udp_send(f, fl->rule, fl, &from, host, port, packet + 3 + head, (size_t)(n - 3 - head), now);
    }
}
static void exit_receive(fp_forwards *f, flow *fl, uint64_t now) {
    for (int k = 0; k < 64 && fl->can_read; ++k) {
        op_ssize n = op_recv(fl->fd, f->scratch, DATAGRAM_MAX + 1, MSG_DONTWAIT | OP_MSG_TRUNC);
        if (n >= 0 && n <= (op_ssize)DATAGRAM_MAX) {
            fl->activity = now;
            queue_push(fl, f->scratch, (size_t)n);
        } else if (n < 0) { /* or the target has refused an earlier one */
            fl->can_read = false;
        }
    }
}

/* ---- steps ---- */
static void tcp_accept(fp_forwards *f, rule *r, uint64_t now) {
    for (int k = 0; k < 16 && r->ready && now >= r->paused; ++k) {
        op_addr from = {.len = sizeof(from.u.storage)};
        op_socket fd = op_accept(r->fd, &from.u.sa, &from.len);
        if (fd < 0) {
            /* Without a free descriptor the program would wake us for ever. */
            if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM)
                r->paused = now + NS;
            else
                r->ready = false;
            break;
        }
        tcp_options(fd);
        flow *fl = flow_new(f, now, false);
        if (!fl) {
            op_close_reset(fd);
            note(f, r, FASTP2P_ELIMIT, "too many forwarded connections");
            continue;
        }
        fl->fd = fd;
        fl->rule = r;
        fl->can_read = fl->can_write = true;
        if (r->kind == FP_FORWARD_SOCKS) {
            op_addr_normalize(&from);
            fl->local = from;
            fl->socks = true;
            fl->state = SOCKS_HELLO;
            fl->hello.state = SOCKS_GREETING;
            fl->deadline = now + SOCKS_LIMIT;
        } else if (!flow_ask(f, fl, r->host, r->target, now)) {
            flow_free(f, fl, true);
        }
    }
}
/* All that a flow does outside QUIC. It may end. */
static void flow_step(fp_forwards *f, flow *fl, uint64_t now) {
    if (fl->leave) {
        flow_free(f, fl, false);
        return;
    }
    if (fl->broken) {
        if (fl->exit && fl->part && (fl->state == LOOKUP || fl->state == CONNECTING))
            exit_over(f, fl, fl->status ? fl->status : FAILED);
        else
            flow_free(f, fl, true);
        return;
    }
    if (fl->state == WAITING && fl->peer && now < fl->peer->failed_until) {
        flow_fail(f, fl, fl->peer->status, NULL);
        return;
    }
    if (fl->state == LOOKUP && fl->lookup) {
        op_addr to;
        int rv = fp_lookup_poll(fl->lookup, &to);
        if (rv) {
            fp_lookup_release(fl->lookup);
            fl->lookup = NULL;
            if (rv < 0) {
                exit_over(f, fl, UNREACHABLE);
                return;
            }
            exit_connect(fl, &to, now);
        }
    }
    if (fl->state == CONNECTING && !fl->broken) {
        fl->can_write = false;
        int rv = connected(fl->fd);
        if (rv < 0) {
            exit_over(f, fl, NO_ANSWER);
            return;
        }
        if (rv) {
            op_addr bound = {0};
            (void)op_addr_socketname(fl->fd, &bound);
            if (!(fl->out = answer_new(fl, fl->answers, OK, &bound))) {
                exit_over(f, fl, FAILED);
                return;
            }
            strm_link(fl->part, fl->out);
            flow_place(fl, RUNNING, fl->part);
            fl->can_read = fl->can_write = true;
        }
    }
    if (fl->udp) {
        if (fl->exit && fl->state == RUNNING)
            exit_receive(f, fl, now);
        if (fl->state == WAITING ? now >= fl->deadline : since(fl->activity, now) > IDLE_LIMIT) {
            flow_free(f, fl, false);
            return;
        }
        if ((fl->state == LOOKUP) && now >= fl->deadline)
            exit_over(f, fl, UNREACHABLE);
        return;
    }
    if (fl->state == SOCKS_HELLO)
        socks_hello(f, fl, now);
    else if (fl->state == SOCKS_UDP) {
        if (fl->can_read) {
            uint8_t byte;
            op_ssize n = op_recv(fl->fd, &byte, 1, MSG_DONTWAIT);
            if (n < 0 && again())
                fl->can_read = false;
            else if (n >= 0 || errno != EINTR)
                fl->broken = true;
        }
        socks_udp(f, fl, now);
    }
    if (!fl->broken && (fl->state == WAITING || fl->state == OPENING || fl->state == RUNNING))
        tcp_read(f, fl, now);
    if (!fl->broken && fl->state != LOOKUP && fl->state != CONNECTING)
        tcp_write(fl, now);
    if (fl->broken) {
        flow_step(f, fl, now);
        return;
    }
    if (fl->state == SAYING_NO) {
        if (!op_buffer_size(&fl->tx) || now >= fl->deadline)
            flow_free(f, fl, false);
        return;
    }
    if (fl->state == RUNNING) {
        bool said = fl->read_eof || fl->out_dead, heard = fl->shut || fl->write_dead;
        if (said && heard && (!fl->out || fl->out->sid >= 0))
            flow_free(f, fl, false); /* the stream finishes alone */
        else if ((said || heard) && since(fl->activity, now) > IDLE_LIMIT)
            flow_free(f, fl, true);
        return;
    }
    if (fl->state != SOCKS_UDP && now >= fl->deadline && !(fl->part && fl->part->recovering)) {
        if (fl->exit)
            exit_over(f, fl, UNREACHABLE);
        else if (fl->state == SOCKS_HELLO)
            flow_free(f, fl, true);
        else
            flow_fail(f, fl, UNREACHABLE, fl->state == WAITING ? "could not reach the peer" : "no answer from the peer");
    }
}
void fp_forwards_step(fp_forwards *f, uint64_t now) {
    f->held = f->widened = 0;
    for (part *p = f->parts; p; p = p->next)
        for (strm *t = p->streams; t; t = t->next) {
            f->held += fp_out_held(&t->out);
            f->widened += t->window > OPQ_UNI_WINDOW ? t->window - OPQ_UNI_WINDOW : 0;
        }
    for (rule *r = f->rules; r; r = r->next) {
        if (r->fd < 0)
            continue;
        if (r->kind == FP_FORWARD_UDP)
            udp_accept(f, r, now);
        else
            tcp_accept(f, r, now);
    }
    for (flow *fl = f->flows, *next; fl; fl = next) {
        next = fl->next;
        flow_step(f, fl, now);
    }
    peers_sweep(f, now);
}
uint64_t fp_forwards_deadline(fp_forwards *f, uint64_t now) {
    uint64_t due = UINT64_MAX;
#define AT(when) do { uint64_t at = (when); if (at < due) due = at; } while (0)
    for (const rule *r = f->rules; r; r = r->next)
        if (r->fd >= 0 && r->ready)
            AT(r->kind == FP_FORWARD_UDP || now >= r->paused ? now : r->paused);
    for (const flow *fl = f->flows; fl && due > now; fl = fl->next) {
        if (fl->broken || fl->leave || (fl->can_read && wants_read(f, fl)) || (fl->can_write && wants_write(fl)) || fl->udp_ready)
            return now;
        if (fl->lookup)
            AT(now + 10 * MS);
        if (fl->state == CONNECTING)
            AT(now + 200 * MS); /* WSAPoll may not tell of a refusal */
        if (fl->state != RUNNING && fl->state != SOCKS_UDP && !(fl->part && fl->part->recovering))
            AT(fl->deadline);
        if (fl->udp || fl->read_eof || fl->in_fin)
            AT(fl->activity + IDLE_LIMIT + MS);
    }
    return due < now ? now : due;
#undef AT
}
/* Entries are remembered as rules or flows, the low bit marks a UDP socket of
 * a SOCKS connection. Nothing may change in between. */
unsigned fp_forwards_waits(fp_forwards *f, struct curl_waitfd *out, unsigned max) {
    unsigned n = 0;
    if (max > FP_FORWARD_WAITS)
        max = FP_FORWARD_WAITS;
    memset(out, 0, max * sizeof(*out));
    for (rule *r = f->rules; r && n < max; r = r->next)
        if (r->fd >= 0 && !r->ready) {
            f->waits[n] = r;
            out[n++] = (struct curl_waitfd){.fd = (curl_socket_t)r->fd, .events = CURL_WAIT_POLLIN};
        }
    for (flow *fl = f->flows; fl && n + 1 < max; fl = fl->next) {
        if (fl->state == SOCKS_UDP && !fl->udp_ready) {
            f->waits[n] = (void *)((uintptr_t)fl | 1);
            out[n++] = (struct curl_waitfd){.fd = (curl_socket_t)fl->udp_fd, .events = CURL_WAIT_POLLIN};
        }
        short events = (short)((!fl->can_read && wants_read(f, fl) ? CURL_WAIT_POLLIN : 0) |
                               (!fl->can_write && wants_write(fl) ? CURL_WAIT_POLLOUT : 0));
        if (fl->fd < 0 || !events)
            continue;
        f->waits[n] = fl;
        out[n++] = (struct curl_waitfd){.fd = (curl_socket_t)fl->fd, .events = events};
    }
    return n;
}
void fp_forwards_ready(fp_forwards *f, const struct curl_waitfd *in, unsigned count) {
    unsigned listeners = 0;
    for (const rule *r = f->rules; r; r = r->next)
        listeners += r->fd >= 0 && !r->ready;
    for (unsigned i = 0; i < count; ++i) {
        if (!in[i].revents)
            continue;
        if (i < listeners) {
            ((rule *)f->waits[i])->ready = true;
        } else if ((uintptr_t)f->waits[i] & 1) {
            ((flow *)((uintptr_t)f->waits[i] & ~(uintptr_t)1))->udp_ready = true;
        } else {
            flow *fl = f->waits[i];
            /* An error shows in whatever is tried next. */
            bool other = (in[i].revents & ~(CURL_WAIT_POLLIN | CURL_WAIT_POLLOUT)) != 0;
            fl->can_read |= other || (in[i].revents & CURL_WAIT_POLLIN);
            fl->can_write |= other || (in[i].revents & CURL_WAIT_POLLOUT);
        }
    }
}

/* ---- the service ---- */
static bool on_wanted(void *user, unsigned *cursor, char name[32]) {
    unsigned i = 0;
    for (const peer *p = ((fp_forwards *)user)->peers; p; p = p->next)
        if (p->waiting && i++ >= *cursor) {
            *cursor = i;
            memcpy(name, p->name, 32);
            return true;
        }
    return false;
}
static unsigned on_relay(void *user, const char *name) {
    const fp_forwards *f = user;
    unsigned all = 0;
    for (const peer *p = f->peers; p; p = p->next)
        if (!strcmp(p->name, name))
            all |= (p->waiting > p->waiting_direct || p->open > p->open_direct ? FP_RELAY_ALLOWED : 0) |
                   (p->waiting_direct ? FP_RELAY_WAITS : 0) | (p->open_direct ? FP_RELAY_FORBIDDEN : 0);
    /* A link that rests stays where it is. */
    for (const part *p = f->parts; p && !all; p = p->next)
        if (!strcmp(p->peer->name, name) && since(p->used, mono()) < LINGER)
            all = p->relay_ok ? FP_RELAY_ALLOWED : FP_RELAY_WAITS;
    return all;
}
static unsigned on_known(void *user, const char *name, const uint8_t key[32]) {
    (void)key;
    for (const peer *p = ((fp_forwards *)user)->peers; p; p = p->next)
        if (!strcmp(p->name, name) && p->waiting)
            return FP_KEY_WAITS;
    return 0;
}
static void on_fail(void *user, const char *name, int code, const char *reason) {
    fp_forwards *f = user;
    for (peer *p = f->peers; p; p = p->next)
        if (!strcmp(p->name, name) && p->waiting) {
            /* Programs try again at once. The gateway need not hear of each. */
            p->failed_until = mono() + OFFLINE_PAUSE;
            p->status = status_of(code);
            for (flow *fl = f->flows, *next; fl; fl = next) {
                next = fl->next;
                if (fl->peer == p && fl->state == WAITING)
                    flow_fail(f, fl, p->status, reason);
            }
            return;
        }
}
static void *on_attach(void *user, fp_link *link, unsigned index) {
    fp_forwards *f = user;
    part *p = calloc(1, sizeof(*p));
    if (!p || !(p->peer = peer_get(f, fp_link_peer(link)))) {
        free(p);
        return NULL;
    }
    p->f = f;
    p->link = link;
    p->index = index;
    p->next = f->parts;
    f->parts = p;
    return p;
}
static void on_requeue(void *user) { ((part *)user)->again = true; }
static void on_detach(void *user, int code, const char *reason) {
    part *p = user;
    fp_forwards *f = p->f;
    uint64_t now = mono();
    for (flow *fl = f->flows, *next; fl; fl = next) {
        next = fl->next;
        if (fl->part != p)
            continue;
        strm *old = fl->out;
        if (p->again && fl->state == OPENING && !fl->udp && old && old->sent <= old->head_end && now < fl->give_up) {
            /* No byte of the program is on its way. The next link gets all. */
            strm *t = strm_new(fl, false);
            if (t) {
                t->out = old->out;
                t->fin = old->fin;
                t->head_end = old->head_end;
                fp_out_rewind(&t->out);
                old->out = (fp_out){0};
                old->flow = NULL;
                fl->out = t;
                fl->deadline = fl->give_up;
                flow_place(fl, WAITING, NULL);
                continue;
            }
        }
        /* The streams go with the link. */
        if (fl->in)
            fl->in->flow = NULL;
        if (old)
            old->flow = NULL;
        fl->in = fl->out = NULL;
        flow_unbind(fl);
        bool udp = fl->udp;
        flow_place(fl, udp ? RUNNING : fl->state, NULL);
        fl->broken = udp || fl->exit;
        if (udp || fl->exit)
            flow_free(f, fl, true);
        else
            flow_fail(f, fl, status_of(code), reason);
    }
    while (p->streams)
        strm_free(p, p->streams);
    dq_clear(&p->early);
    for (part **at = &f->parts; *at; at = &(*at)->next)
        if (*at == p) {
            *at = p->next;
            break;
        }
    --p->peer->refs;
    free(p);
}
static fp_use on_busy(void *user, uint64_t *grace, uint64_t now) {
    part *p = user;
    bool open = p->peer->waiting > 0; /* perhaps for a better path of this link */
    for (const flow *fl = p->f->flows; fl && !open; fl = fl->next)
        open = fl->part == p;
    /* Their flows are over, but the peer has not heard all. */
    for (const strm *t = p->streams; t && !open; t = t->next)
        open = !t->incoming && !t->control && !t->abort && t->sid >= 0;
    if (open)
        p->used = now;
    *grace = open ? GRACE : LINGER_GRACE;
    return open || (!p->recovering && since(p->used, now) < LINGER) ? FP_USE_ACTIVE : FP_USE_NONE;
}
static void on_recover(void *user, bool recovering, uint64_t silent, uint64_t now) {
    part *p = user;
    (void)silent;
    (void)now;
    p->recovering = recovering;
}
static bool usable(const part *p, bool direct_only) {
    return !p->recovering && opq_session_open(fp_link_quic(p->link)) &&
           !(direct_only && fp_link_path(p->link, NULL) == FASTP2P_PATH_SITE_RELAY);
}
/* The first in the list is the newest. */
static bool best_part(const part *p, bool direct_only) {
    const part *o = p->f->parts;
    while (o != p && !(o->peer == p->peer && usable(o, direct_only)))
        o = o->next;
    return o == p && usable(p, direct_only);
}
/* How much more the peer may send ahead, now that the program read so much. */
static size_t widen(part *p, strm *t, size_t read, uint64_t now) {
    if (!t->window)
        t->window = OPQ_UNI_WINDOW;
    t->eaten += read;
    if (t->eaten < t->window / 2)
        return 0;
    size_t more = p->rtt && now - t->eaten_since < 2 * p->rtt && t->window < WIDE_MAX && p->f->widened < HOLD_ALL
                      ? t->window : 0;
    t->window += more;
    p->f->widened += more;
    t->eaten = 0;
    t->eaten_since = now;
    return more;
}
static void on_service(void *user, uint64_t now) {
    part *p = user;
    fp_forwards *f = p->f;
    opq *q = fp_link_quic(p->link);
    for (flow *fl = f->flows, *next; fl; fl = next) {
        next = fl->next;
        if (fl->part == p) {
            /* Most of the work for these comes from the link itself. */
            if (fl->broken || fl->leave || fl->state != RUNNING || (!fl->udp && (fl->in_fin || op_buffer_size(&fl->tx))) || fl->out_dead)
                flow_step(f, fl, now);
            continue;
        }
        if (fl->state != WAITING || fl->peer != p->peer || fl->broken || !best_part(p, fl->direct_only))
            continue;
        if (fl->udp) {
            uint8_t body[6 + 255];
            size_t n = strlen(fl->host);
            uint32_t id = (++p->next_id & 0x7fffffffu) | (fp_link_server(p->link) ? 0x80000000u : 0);
            if (n > 255 || by_id(p, id))
                continue;
            op_put32(body, id);
            op_put16(body + 4, fl->port);
            memcpy(body + 6, fl->host, n);
            flow_place(fl, RUNNING, p);
            bind_id(p, fl, id);
            control_put(p, CTL_OPEN, body, 6 + n);
            for (dgram *d = fl->queue.head; d; d = d->next)
                d->at = now;
            if (fl->queue.head)
                ready_add(p, &fl->ready, false);
        } else {
            strm_link(p, fl->out);
            if (!strm_open(p, fl->out)) {
                /* Too many streams for now. */
                if (p->streams == fl->out && (p->streams = fl->out->next))
                    p->streams->prev = NULL;
                fl->out->next = NULL;
                continue;
            }
            flow_place(fl, OPENING, p);
            fl->deadline = now + ANSWER_LIMIT;
        }
    }
    opq_get_pace(q, &p->rtt, &p->window);
    for (strm *t = p->streams, *next; t; t = next) {
        next = t->next;
        if (t->sid < 0 && (t->abort || !strm_open(p, t))) {
            if (t->abort)
                strm_free(p, t);
            continue;
        }
        if (t->abort) {
            if (!t->aborted)
                opq_stream_abort(q, t->sid);
            t->aborted = true;
        } else if (t->incoming) {
            size_t due = t->credit + (t->flow ? t->flow->credit : 0);
            if (due >= CREDIT_STEP) {
                opq_stream_credit(q, t->sid, due + widen(p, t, due, now));
                t->credit = 0;
                if (t->flow)
                    t->flow->credit = 0;
            }
        }
    }
    while (p->early.head && since(p->early.head->at, now) > EARLY_AGE)
        free(dq_pop(&p->early));
}

/* The rest runs inside QUIC. */
static int on_opened(void *user, int64_t sid, void **out) {
    part *p = user;
    strm *t = strm_new(NULL, true);
    if (!t)
        return -1;
    t->sid = sid;
    strm_link(p, t);
    *out = t;
    return 0;
}
static void control_message(part *p, uint8_t type, const uint8_t *body, size_t n) {
    if (n < 4)
        return;
    uint32_t id = op_u32(body);
    flow *fl = by_id(p, id);
    if (type == CTL_OPEN) {
        if (fl || n < 7 || n > 6 + 255 || !(id >> 31) != fp_link_server(p->link))
            return;
        char host[256];
        memcpy(host, body + 6, n - 6);
        host[n - 6] = 0;
        unsigned status = strlen(host) == n - 6 ? exit_begin(p, NULL, id, host, op_u16(body + 4)) : UNREACHABLE;
        if (status) {
            control_end(p, id, status);
            return;
        }
        fl = by_id(p, id);
        dqueue early = p->early;
        p->early = (dqueue){0};
        for (dgram *d; (d = dq_pop(&early));) {
            if (op_u32(d->data + 1) != id) {
                dq_push(&p->early, d);
                continue;
            }
            datagram_received(fl, d->data, d->size);
            free(d);
        }
    } else if (type == CTL_END && fl && n >= 5) {
        if (body[4] && fl->rule) {
            char text[160];
            snprintf(text, sizeof(text), "forward %s: %s", fl->rule->name,
                     body[4] == REFUSED ? "the peer does not allow it" : "the peer could not reach the target");
            note(p->f, fl->rule, FASTP2P_EIO, text);
        }
        fl->broken = true;
    } else if (type == CTL_OPENED && fl && !fl->exit && n >= 4 + 19) {
        address_get(body + 4, &fl->remote);
    }
}
static void control_data(part *p, strm *t, const uint8_t *data, size_t size) {
    while (size) {
        size_t want = t->have < 3 ? 3 : 3u + op_u16(t->head + 1);
        if (want > sizeof(t->head)) { /* nothing we know */
            t->abort = true;
            return;
        }
        size_t n = want - t->have < size ? want - t->have : size;
        memcpy(t->head + t->have, data, n);
        t->have += n;
        data += n;
        size -= n;
        if (t->have < 3 || t->have < 3u + op_u16(t->head + 1))
            continue;
        t->have = 0;
        control_message(p, t->head[0], t->head + 3, op_u16(t->head + 1));
    }
}
/* The header is complete: whose data follows? */
static void stream_begin(part *p, strm *t) {
    if (t->kind == KIND_CONTROL) {
        t->control = true;
        t->have = 0;
        return;
    }
    if (t->kind == KIND_OPEN) {
        char host[256];
        memcpy(host, t->head + 7, t->head[6]);
        host[t->head[6]] = 0;
        unsigned status = strlen(host) == t->head[6] ? exit_begin(p, t, 0, host, op_u16(t->head + 4)) : UNREACHABLE;
        if (status) {
            answer_no(p, t->sid, status);
            t->abort = true;
        }
        return;
    }
    uint64_t to = op_u64(t->head + 4);
    unsigned status = t->head[12];
    flow *fl = NULL;
    for (strm *o = p->streams; o && !fl; o = o->next)
        if (!o->incoming && o->sid >= 0 && (uint64_t)o->sid == to)
            fl = o->flow;
    if (!fl) /* its stream may be done already */
        for (fl = p->f->flows; fl && !(fl->part == p && fl->state == OPENING && fl->answers == to);)
            fl = fl->next;
    if (!fl || fl->state != OPENING || fl->exit) {
        t->abort = true;
        return;
    }
    if (status) {
        const char *why = status == REFUSED ? "the peer does not allow it" : "the peer could not reach the target";
        flow_fail(p->f, fl, status, why);
        return;
    }
    fl->in = t;
    t->flow = fl;
    flow_place(fl, RUNNING, p);
    fl->can_write = true;
    if (fl->socks) {
        op_addr bound;
        uint8_t reply[OP_SOCKS_MAX_REPLY];
        address_get(t->head + 13, &bound);
        size_t n = op_socks_reply(reply, 0, bound.len ? &bound : NULL);
        if (!reply_put(fl, reply, n))
            fl->broken = true;
    }
}
static int on_data(void *user, void *ctx, const uint8_t *data, size_t size, int fin) {
    part *p = user;
    strm *t = ctx;
    if (t->abort)
        return 0;
    while (!t->kind || (t->kind != KIND_CONTROL && t->have != SIZE_MAX)) {
        size_t want = 4;
        if (t->have >= 4) {
            t->kind = t->head[3];
            if (t->head[2] != VERSION || t->kind < KIND_OPEN || t->kind > KIND_CONTROL) {
                t->abort = true;
                return 0;
            }
            want = t->kind == KIND_ANSWER ? ANSWER_SIZE : t->kind == KIND_CONTROL ? 4 : t->have < 7 ? 7 : 7u + t->head[6];
            if (t->have >= want) {
                t->credit += want;
                stream_begin(p, t);
                if (t->kind != KIND_CONTROL)
                    t->have = SIZE_MAX;
                break;
            }
        }
        if (!size)
            break;
        size_t n = want - t->have < size ? want - t->have : size;
        memcpy(t->head + t->have, data, n);
        t->have += n;
        data += n;
        size -= n;
    }
    if (t->abort)
        return 0;
    if (t->control) {
        t->credit += size;
        control_data(p, t, data, size);
        return 0;
    }
    flow *fl = t->flow;
    if (!fl)
        return 0;
    if (size) {
        fl->activity = mono();
        if (!fl->write_dead && op_buffer_add(&fl->tx, data, size, WIDE_MAX + HOLD_MAX))
            fl->broken = true;
    }
    if (fin)
        fl->in_fin = true;
    return 0;
}
static void on_acked(void *user, void *ctx, uint64_t end) {
    (void)user;
    fp_out_acked(&((strm *)ctx)->out, end);
}
static void on_writable(void *user, void *ctx) {
    strm *t = ctx;
    t->blocked = false;
    strm_ready(user, t);
}
static void on_closed(void *user, void *ctx) {
    part *p = user;
    strm *t = ctx;
    flow *fl = t->flow;
    if (t == p->control)
        p->control = NULL;
    if (fl && t->incoming) {
        fl->in = NULL;
        if (!fl->in_fin)
            fl->broken = true;
    } else if (fl) {
        fl->out = NULL;
        fl->answers = (uint64_t)t->sid; /* an answer may still come */
        if (!t->fin_sent || fp_out_held(&t->out)) {
            fl->out_dead = true;
            if (fl->state == OPENING)
                fl->deadline = mono() + 2 * NS;
        }
    }
    strm_free(p, t);
}
static void on_datagram(void *user, const uint8_t *data, size_t size) {
    part *p = user;
    if (size < (data[0] == DG_PIECE ? DG_PIECE_HEAD + 1 : DG_HEAD))
        return;
    uint32_t id = op_u32(data + 1);
    flow *fl = by_id(p, id);
    if (fl) {
        datagram_received(fl, data, size);
    } else if (!(id >> 31) == fp_link_server(p->link) && p->early.count < EARLY_COUNT) {
        /* The message that opens it may come later. */
        dgram *d = dgram_new(data, size);
        if (d)
            dq_push(&p->early, d);
    }
}
static bool udp_pick(part *p, flow *fl, opq_item *item, size_t max) {
    uint64_t now = mono();
    dgram *d;
    if (max > sizeof(p->frame))
        max = sizeof(p->frame);
    while ((d = fl->queue.head)) {
        bool begun = fl->pieces && fl->piece;
        if (!begun) {
            fl->piece = 0;
            fl->pieces = 1;
            if (d->size + DG_HEAD > max) {
                fl->piece_size = max - DG_PIECE_HEAD;
                fl->pieces = (unsigned)((d->size + fl->piece_size - 1) / fl->piece_size);
                ++fl->seq;
            }
        }
        /* Late, too long, or the path has become narrower in the middle. */
        if ((!begun && since(d->at, now) > QUEUE_AGE) || fl->pieces > PIECES ||
            (fl->pieces > 1 && fl->piece_size + DG_PIECE_HEAD > max)) {
            free(dq_pop(&fl->queue));
            fl->pieces = fl->piece = 0;
            continue;
        }
        size_t head = DG_HEAD, from = 0, n = d->size;
        p->frame[0] = DG_WHOLE;
        op_put32(p->frame + 1, fl->id);
        if (fl->pieces > 1) {
            head = DG_PIECE_HEAD;
            from = fl->piece * fl->piece_size;
            n = d->size - from < fl->piece_size ? d->size - from : fl->piece_size;
            p->frame[0] = DG_PIECE;
            op_put16(p->frame + 5, fl->seq);
            p->frame[7] = (uint8_t)fl->piece;
            p->frame[8] = (uint8_t)fl->pieces;
        }
        memcpy(p->frame + head, d->data + from, n);
        item->datagram = 1;
        item->count = 1;
        item->vec[0].data = p->frame;
        item->vec[0].size = head + n;
        return true;
    }
    return false;
}
static int on_pick(void *user, fp_level level, opq_item *item, size_t max) {
    part *p = user;
    if (level != FP_LEVEL_NETWORK)
        return 0;
    for (ready *r = p->first, *next; r; r = next) {
        next = r->next;
        item->context = r;
        if (r->udp) {
            if (max < DG_PIECE_HEAD + 512) /* not known yet */
                continue;
            if (udp_pick(p, (flow *)r, item, max))
                return 1;
        } else {
            strm *t = (strm *)r;
            if (strm_waiting(t)) {
                item->sid = t->sid;
                item->fin = fp_out_pick(&t->out, item) && t->fin;
                return 1;
            }
        }
        ready_remove(p, r);
    }
    return 0;
}
static void on_sent(void *user, const opq_item *item, op_ssize taken, int blocked) {
    part *p = user;
    ready *r = item->context;
    bool more;
    if (r->udp) {
        flow *fl = (flow *)r;
        if (taken <= 0)
            return;
        if (++fl->piece >= fl->pieces) {
            free(dq_pop(&fl->queue));
            fl->piece = fl->pieces = 0;
        }
        more = fl->queue.head != NULL;
    } else {
        strm *t = (strm *)r;
        size_t total = 0;
        for (unsigned i = 0; i < item->count; ++i)
            total += item->vec[i].size;
        t->blocked |= blocked != 0;
        if (taken >= 0 && item->fin && (size_t)taken == total)
            t->fin_sent = true;
        if (taken > 0) {
            t->sent += (uint64_t)taken;
            fp_out_sent(&t->out, taken);
        } else if (!blocked && !t->fin_sent) {
            return;
        }
        more = strm_waiting(t);
    }
    /* Everybody in turn. */
    ready_remove(p, r);
    if (more)
        ready_add(p, r, false);
}
static const fp_service forward_ops = {
    .magic = {'F', 'T'}, .tag = DG_WHOLE,
    .wanted = on_wanted, .relay = on_relay, .known = on_known, .fail = on_fail,
    .attach = on_attach, .requeue = on_requeue, .detach = on_detach,
    .busy = on_busy, .recover = on_recover, .service = on_service,
    .opened = on_opened, .data = on_data, .acked = on_acked, .writable = on_writable,
    .closed = on_closed, .datagram = on_datagram, .pick = on_pick, .sent = on_sent,
};
const fp_service *fp_forwards_ops(void) { return &forward_ops; }

/* ---- rules ---- */
fp_forwards *fp_forwards_new(fp_lookup_fn resolve, void (*note_fn)(void *, uint64_t, int, const char *), void *user) {
    fp_forwards *f = calloc(1, sizeof(*f));
    if (f) {
        f->serve = true;
        f->resolve = resolve;
        f->note = note_fn;
        f->user = user;
    }
    return f;
}
void fp_forwards_serve(fp_forwards *f, bool serve) { f->serve = serve; }

static void rule_flows(fp_forwards *f, const rule *r) { /* ends them */
    for (flow *fl = f->flows, *next; fl; fl = next) {
        next = fl->next;
        if (fl->rule == r && !fl->owner)
            flow_free(f, fl, true);
    }
    /* Those of SOCKS connections have lost their owner. */
    for (flow *fl = f->flows, *next; fl; fl = next) {
        next = fl->next;
        if (fl->rule == r)
            flow_free(f, fl, true);
    }
}
static void rule_free(rule *r) {
    if (!r)
        return;
    if (r->fd >= 0)
        op_close(r->fd);
    OPENSSL_cleanse(r, sizeof(*r));
    free(r);
}
static void rule_delete(fp_forwards *f, rule *r) {
    rule_flows(f, r);
    for (rule **at = &f->rules; *at; at = &(*at)->next)
        if (*at == r) {
            *at = r->next;
            break;
        }
    rule_free(r);
}
static void rule_append(fp_forwards *f, rule *r) {
    rule **at = &f->rules;
    while (*at)
        at = &(*at)->next;
    r->next = NULL;
    *at = r;
}
static bool is_udp(const rule *r) { return r->kind == FP_FORWARD_UDP; }
static rule *rule_at(const fp_forwards *f, bool udp, uint16_t port) {
    rule *r = f->rules;
    while (r && (r->port != port || is_udp(r) != udp))
        r = r->next;
    return r;
}
unsigned fp_forwards_count(const fp_forwards *f) {
    unsigned n = 0;
    for (const rule *r = f ? f->rules : NULL; r; r = r->next)
        ++n;
    return n;
}
static bool same_address(const rule *a, const rule *b) {
    op_addr x, y;
    return a->port == b->port && is_udp(a) == is_udp(b) && !op_addr_from_text(&x, a->bind_ip, a->port) &&
           !op_addr_from_text(&y, b->bind_ip, b->port) && op_addr_family(&x) == op_addr_family(&y) &&
           op_addr_equal(&x, &y);
}
/* Whether its connections may go on. The name does not matter. */
static bool same_rule(const rule *a, const rule *b) {
    return a->kind == b->kind && same_address(a, b) && a->direct_only == b->direct_only && a->target == b->target &&
           !strcmp(a->peer, b->peer) && !strcmp(a->host, b->host) && !strcmp(a->user, b->user) &&
           !strcmp(a->password, b->password);
}
static bool put(char *out, size_t size, const char *in) {
    return (size_t)snprintf(out, size, "%s", in ? in : "") < size;
}
static int rule_new(const fp_forward_rule *o, rule **out) {
    bool socks = o->kind == FP_FORWARD_SOCKS;
    const char *user = o->user ? o->user : "", *password = o->password ? o->password : "";
    rule *r = calloc(1, sizeof(*r));
    if (!r)
        return FASTP2P_ENOMEM;
    r->fd = -1;
    r->ready = true;
    r->kind = o->kind;
    r->port = o->port;
    r->target = socks ? 0 : o->target;
    r->direct_only = o->direct_only;
    op_addr at;
    if (!o->port || (!socks && (!o->target || !o->host || !*o->host)) || (!*user != !*password) ||
        !put(r->name, sizeof(r->name), o->name && *o->name ? o->name : socks ? "socks5" : "forward") ||
        !put(r->peer, sizeof(r->peer), o->peer) || !*r->peer || !put(r->host, sizeof(r->host), socks ? "" : o->host) ||
        !put(r->bind_ip, sizeof(r->bind_ip), o->bind_ip && *o->bind_ip ? o->bind_ip : "127.0.0.1") ||
        !put(r->relay_node, sizeof(r->relay_node), o->relay_node) ||
        !put(r->user, sizeof(r->user), socks ? user : "") ||
        !put(r->password, sizeof(r->password), socks ? password : "") || op_addr_from_text(&at, r->bind_ip, r->port)) {
        rule_free(r);
        return FASTP2P_EINVAL;
    }
    while (!r->id)
        fp_random(&r->id, sizeof(r->id));
    *out = r;
    return FASTP2P_OK;
}
static int rule_add(fp_forwards *f, rule *r, bool listen) {
    int rv = rule_at(f, is_udp(r), r->port)        ? FASTP2P_ESTATE
             : fp_forwards_count(f) >= FP_FORWARD_RULES ? FASTP2P_ELIMIT
                                                 : FASTP2P_OK;
    if (!rv && listen && (r->fd = listener_open(is_udp(r), r->bind_ip, r->port)) < 0)
        rv = FASTP2P_EIO;
    if (rv)
        rule_free(r);
    else
        rule_append(f, r);
    return rv;
}
int fp_forwards_add(fp_forwards *f, const fp_forward_rule *o, bool listen, uint64_t *id) {
    rule *r;
    int rv = rule_new(o, &r);
    if (rv)
        return rv;
    uint64_t own = r->id;
    rv = rule_add(f, r, listen);
    if (!rv && id)
        *id = own;
    return rv;
}
void fp_forwards_apply(fp_forwards *f, const fp_forward_rule *list, unsigned count, bool others) {
    rule *made[FP_FORWARD_RULES] = {0};
    if (count > FP_FORWARD_RULES) {
        note(f, NULL, FASTP2P_ELIMIT, "too many forwarding rules from the gateway");
        count = FP_FORWARD_RULES;
    }
    for (unsigned i = 0; i < count; ++i)
        if (rule_new(&list[i], &made[i]))
            note(f, NULL, FASTP2P_EINVAL, "invalid forwarding rule from the gateway");
    /* First all that go: a new rule may need their port. */
    for (rule *r = f->rules, *next; r; r = next) {
        next = r->next;
        bool keep = !others, listed = false;
        for (unsigned i = 0; i < count; ++i) {
            rule *m = made[i];
            if (!m || m->port != r->port || is_udp(m) != is_udp(r))
                continue;
            if (!listed && (keep = same_rule(m, r))) {
                memcpy(r->name, m->name, sizeof(r->name));
                memcpy(r->relay_node, m->relay_node, sizeof(r->relay_node));
                rule_free(m);
                made[i] = NULL;
            }
            listed = true;
        }
        if (!keep)
            rule_delete(f, r);
    }
    for (unsigned i = 0; i < count; ++i) {
        int rv = made[i] ? rule_add(f, made[i], true) : FASTP2P_OK;
        if (rv)
            note(f, NULL, rv, "could not add a forwarding rule from the gateway");
    }
}
void fp_forwards_remove(fp_forwards *f, fp_forward_kind kind, uint16_t port) {
    rule *r = rule_at(f, kind == FP_FORWARD_UDP, port);
    if (r && r->kind == kind)
        rule_delete(f, r);
}
void fp_forwards_rename(fp_forwards *f, const char *old, const char *name) {
    for (rule *r = f->rules; r; r = r->next) {
        if (!strcmp(r->peer, old))
            (void)put(r->peer, sizeof(r->peer), name);
        if (!strcmp(r->relay_node, old))
            (void)put(r->relay_node, sizeof(r->relay_node), name);
    }
}
void fp_forwards_mark_profile(fp_forwards *f) {
    for (rule *r = f->rules; r; r = r->next)
        if (!r->profile) {
            r->profile = true;
            memcpy(r->configured, r->peer, sizeof(r->configured));
        }
}

struct fp_forwards_update {
    fp_forwards *f, *next;
    unsigned scope;
    struct {
        uint64_t old;     /* id of the rule in its place, or 0 */
        bool same, borrow; /* goes on, takes over its listener */
        bool closed;      /* that listener had to go first */
    } plan[FP_FORWARD_RULES];
};
static rule *rule_by_id(const fp_forwards *f, uint64_t id) {
    rule *r = f->rules;
    while (r && r->id != id)
        r = r->next;
    return id ? r : NULL;
}
static bool in_scope(const rule *r, unsigned scope) {
    return r->profile && (scope & (r->kind == FP_FORWARD_SOCKS ? FP_FORWARDS_SOCKS : FP_FORWARDS_PORTS));
}
int fp_forwards_prepare(fp_forwards *f, fp_forwards *next, unsigned scope, const char *self, fp_forwards_update **out) {
    fp_forwards_update *u = calloc(1, sizeof(*u));
    *out = NULL;
    if (!u)
        return FASTP2P_ENOMEM;
    *u = (fp_forwards_update){.f = f, .next = next, .scope = scope};
    unsigned stay = 0, i = 0;
    int rv = FASTP2P_OK;
    for (const rule *r = f->rules; r; r = r->next)
        stay += !in_scope(r, scope);
    if (stay + fp_forwards_count(next) > FP_FORWARD_RULES)
        rv = FASTP2P_ELIMIT;
    for (rule *n = next->rules; n && !rv; n = n->next, ++i) {
        rule *old = rule_at(f, is_udp(n), n->port);
        if (old && !in_scope(old, scope)) {
            rv = FASTP2P_ESTATE;
            break;
        }
        if (old) {
            /* The gateway may have renamed the peer meanwhile. */
            if (!strcmp(old->configured, n->configured))
                memcpy(n->peer, old->peer, sizeof(n->peer));
            u->plan[i].old = old->id;
            u->plan[i].same = same_rule(old, n);
            u->plan[i].borrow = old->fd >= 0 && same_address(old, n);
        }
        if (!strcmp(n->peer, self)) {
            rv = FASTP2P_EINVAL;
            break;
        }
        if (u->plan[i].borrow || (n->fd = listener_open(is_udp(n), n->bind_ip, n->port)) >= 0)
            continue;
        if (errno == EADDRINUSE && old && old->fd >= 0) {
            op_close(old->fd);
            old->fd = -1;
            u->plan[i].closed = true;
            n->fd = listener_open(is_udp(n), n->bind_ip, n->port);
        }
        if (n->fd < 0)
            rv = FASTP2P_EIO;
    }
    if (rv) {
        fp_forwards_abort(u);
        return rv;
    }
    *out = u;
    return FASTP2P_OK;
}
void fp_forwards_commit(fp_forwards_update *u) {
    if (!u)
        return;
    fp_forwards *f = u->f;
    bool stays[FP_FORWARD_RULES] = {0};
    unsigned k = 0;
    for (rule *r = f->rules; r && k < FP_FORWARD_RULES; r = r->next, ++k) {
        stays[k] = !in_scope(r, u->scope);
        for (unsigned i = 0; i < FP_FORWARD_RULES; ++i)
            stays[k] |= u->plan[i].old == r->id && u->plan[i].same;
    }
    unsigned i = 0;
    for (rule *n = u->next->rules; n; n = n->next, ++i) {
        rule *old = rule_by_id(f, u->plan[i].old);
        if (old && u->plan[i].same) {
            memcpy(old->name, n->name, sizeof(old->name));
            memcpy(old->relay_node, n->relay_node, sizeof(old->relay_node));
            memcpy(old->configured, n->configured, sizeof(old->configured));
            if (!u->plan[i].borrow)
                old->fd = n->fd, old->ready = true;
        } else if (old && u->plan[i].borrow) {
            n->fd = old->fd;
            old->fd = -1;
        }
    }
    k = 0;
    for (rule *r = f->rules, *next; r; r = next, ++k) {
        next = r->next;
        if (k < FP_FORWARD_RULES && !stays[k])
            rule_delete(f, r);
    }
    i = 0;
    for (rule *n = u->next->rules, *next; n; n = next, ++i) {
        next = n->next;
        if (u->plan[i].same) {
            n->fd = -1; /* given away */
            rule_free(n);
        } else {
            rule_append(f, n);
        }
    }
    u->next->rules = NULL;
    free(u);
}
void fp_forwards_abort(fp_forwards_update *u) {
    if (!u)
        return;
    unsigned i = 0;
    for (rule *n = u->next->rules; n; n = n->next, ++i) {
        if (n->fd >= 0)
            op_close(n->fd);
        n->fd = -1;
        rule *old = rule_by_id(u->f, u->plan[i].old);
        if (!u->plan[i].closed || !old)
            continue;
        old->fd = listener_open(is_udp(old), old->bind_ip, old->port);
        old->ready = true;
        if (old->fd < 0)
            note(u->f, NULL, FASTP2P_EIO, "could not restore a listener after a rejected rule update");
    }
    free(u);
}

int fp_forwards_start(fp_forwards *f) {
    f->stopping = false;
    for (rule *r = f->rules; r; r = r->next)
        if (r->fd < 0) {
            r->ready = true;
            if ((r->fd = listener_open(is_udp(r), r->bind_ip, r->port)) < 0)
                return FASTP2P_EIO;
        }
    return FASTP2P_OK;
}
void fp_forwards_stop(fp_forwards *f) {
    f->stopping = true;
    while (f->flows)
        flow_free(f, f->flows, true);
    for (rule *r = f->rules; r; r = r->next) {
        if (r->fd >= 0)
            op_close(r->fd);
        r->fd = -1;
    }
    peers_sweep(f, UINT64_MAX);
}
void fp_forwards_free(fp_forwards *f) {
    if (!f)
        return;
    fp_forwards_stop(f);
    while (f->rules)
        rule_delete(f, f->rules);
    free(f);
}

static const part *part_of(const fp_forwards *f, const rule *r) {
    const part *p = f->parts;
    while (p && strcmp(p->peer->name, r->peer))
        p = p->next;
    return p && !p->recovering ? p : NULL;
}
static bool relayed(const part *p) { return fp_link_path(p->link, NULL) == FASTP2P_PATH_SITE_RELAY; }
const char *fp_forwards_state(const fp_forwards *f, bool udp, uint16_t port) {
    const rule *r = rule_at(f, udp, port);
    if (!r || r->fd < 0)
        return "stopped";
    const part *p = part_of(f, r);
    return !p ? "listening" : relayed(p) ? "relay" : "direct";
}
const char *fp_forwards_peer(const fp_forwards *f, unsigned i, const char **link, uint64_t *rtt) {
    const rule *r = f ? f->rules : NULL;
    while (r && i--)
        r = r->next;
    if (!r)
        return NULL;
    const part *p = part_of(f, r);
    opq_stats st;
    *link = !p ? NULL : relayed(p) ? "relay" : "direct";
    *rtt = p && !opq_get_stats(fp_link_quic(p->link), &st) ? st.rtt_ns : 0;
    return r->peer;
}
json_object *fp_forwards_report(const fp_forwards *f) {
    static const char *const kinds[] = {"tcp", "udp", "socks5"};
    json_object *list = json_object_new_array();
    for (const rule *r = f->rules; r; r = r->next) {
        const part *p = part_of(f, r);
        json_object *j = json_object_new_object();
        op_js(j, "appName", r->name);
        op_js(j, "protocol", kinds[r->kind]);
        op_js(j, "peerNode", r->peer);
        op_js(j, "dstHost", r->host);
        json_object_object_add(j, "dstPort", json_object_new_int(r->target));
        json_object_object_add(j, "srcPort", json_object_new_int(r->port));
        json_object_object_add(j, "enabled", json_object_new_int(1));
        /* Without use there is no connection, and that is no fault. */
        json_object_object_add(j, "onDemand", json_object_new_int(1));
        if (*r->relay_node)
            op_js(j, "relayNode", r->relay_node);
        json_object_object_add(j, "isActive", json_object_new_int(r->fd >= 0));
        json_object_object_add(j, "linkReady", json_object_new_int(p != NULL));
        if (p)
            op_js(j, "linkMode", relayed(p) ? "relay" : "direct");
        json_object_array_add(list, j);
    }
    return list;
}
