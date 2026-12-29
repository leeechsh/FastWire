#include "mesh.h"
#include <stdlib.h>
#include <string.h>

#define MS UINT64_C(1000000)
#define NS UINT64_C(1000000000)
/* A link stays that long after the last packet in either direction. */
#ifndef MESH_LINGER
#define MESH_LINGER (120 * NS)
#endif
#define NUDGE (MESH_LINGER / 3) /* so the peer keeps a link that only we need */
#define GRACE (45 * NS)         /* silence, while packets go */
#define LINGER_GRACE (15 * NS)
#define WAKE_TIME (10 * NS)
#define PAUSE_MIN NS /* after the gateway said that the peer is offline */
#define PAUSE_MAX (30 * NS)

/* Packets that wait for a link, and those that wait for their turn. */
#define HELD_BYTES (64u * 1024)
#define HELD_TIME (5 * NS)
#define QUEUE_BYTES (1024u * 1024)
#define QUEUE_TIME (2 * NS)
/* FQ-CoDel, RFC 8290. */
#define FLOWS 64u
#define QUANTUM (FP_SDWAN_MTU + 1)
#define TARGET (10 * MS)
#define INTERVAL (100 * MS)

/* WHOLE: packets, back to back, each with its length in its own header.
 * SPLIT: number 2, tail 2, then the last `tail` bytes of the packet that the
 * datagram with the number before began, then packets. The last of them may
 * lack its end. Little endian. */
enum { WHOLE = 0x14, SPLIT = 0x15, SPLIT_HEAD = 5 };
#define DATAGRAM_MAX 1500
#define TAIL_MAX 1100 /* fits every path behind SPLIT_HEAD */
#define PIECES 16     /* datagrams that may overtake each other */

typedef struct ip ip;
struct ip {
    ip *next;
    uint64_t at;
    unsigned size, epoch;
    uint8_t data[];
};
typedef struct bucket bucket;
struct bucket {
    bucket *next; /* in the list of those that wait */
    bool listed, dropping;
    int deficit;
    ip *head, *tail;
    unsigned bytes, drops, drops_before;
    uint64_t above, drop_next;
};
typedef struct { bucket *head, *tail; } turns;
typedef struct {
    bucket flows[FLOWS];
    turns fresh, old;
    unsigned bytes;
    /* Chosen for the next datagram. `done` bytes of the first one are gone. */
    ip *next, *last;
    unsigned next_bytes, done;
} queue;

typedef struct part part;
typedef struct member member;
struct member {
    member *next;
    char name[32];
    bool listed, keep;
    bool rests; /* the peer left a link that we would keep: it wants none until there is something to send */
    queue q;
    part *part;
    uint64_t retry_at, pause, wake_until;
    fp_route_stats traffic;
    const char *failure;
    uint64_t failure_at;
};
typedef struct {
    uint16_t number;
    unsigned head, tail;
    uint8_t begin[FP_SDWAN_MTU], end[FP_SDWAN_MTU];
} piece;
struct part {
    part *next;
    fp_mesh *mesh;
    fp_link *link;
    member *member; /* NULL: not one of ours */
    bool recovering;
    uint64_t opened, used, sent, nudged;
    piece *pieces;
    uint16_t number;
    /* What the last pick made. */
    uint8_t out[DATAGRAM_MAX];
    unsigned whole, begun;
};
struct fp_mesh {
    fp_mesh_host host;
    fp_sdwan *net;
    member *all, *members[FP_SDWAN_MAX_PEERS]; /* by index in net */
    part *parts;
    unsigned epoch;
    bool more;
};

static uint64_t since(uint64_t then, uint64_t now) { return now > then ? now - then : 0; }
static void put16(uint8_t *p, unsigned v) { p[0] = (uint8_t)v, p[1] = (uint8_t)(v >> 8); }
static unsigned get16(const uint8_t *p) { return p[0] | (unsigned)p[1] << 8; }
static unsigned total_of(const uint8_t *packet) { return (unsigned)packet[2] << 8 | packet[3]; }

/* ---- queue ---- */
static void turn_add(turns *t, bucket *b) {
    b->next = NULL;
    if (t->tail)
        t->tail->next = b;
    else
        t->head = b;
    t->tail = b;
}
static bucket *turn_take(turns *t) {
    bucket *b = t->head;
    if (!(t->head = b->next))
        t->tail = NULL;
    return b;
}
static ip *flow_take(queue *q, bucket *b) {
    ip *p = b->head;
    if (!p)
        return NULL;
    if (!(b->head = p->next))
        b->tail = NULL;
    b->bytes -= p->size;
    q->bytes -= p->size;
    return p;
}
static unsigned flow_of(const uint8_t *p, size_t size) {
    size_t head = (size_t)(p[0] & 15) * 4;
    uint32_t h = p[9], word;
    for (unsigned i = 12; i < 20; i += 4) {
        memcpy(&word, p + i, 4);
        h = (h ^ word) * 0x9e3779b1u;
        h ^= h >> 15;
    }
    /* Only the first fragment has ports. */
    if ((p[9] == 6 || p[9] == 17) && !((p[6] & 0x3f) | p[7]) && size >= head + 4) {
        memcpy(&word, p + head, 4);
        h = (h ^ word) * 0x9e3779b1u;
        h ^= h >> 15;
    }
    return (h * 0x85ebca6bu) >> 16 & (FLOWS - 1);
}
static unsigned queue_drop_first(queue *q) {
    bucket *most = &q->flows[0];
    for (unsigned i = 1; i < FLOWS; ++i)
        if (q->flows[i].bytes > most->bytes)
            most = &q->flows[i];
    ip *p = flow_take(q, most);
    free(p);
    return p != NULL;
}
/* How many had to go for it. */
static unsigned queue_put(queue *q, const uint8_t *data, size_t size, unsigned limit, unsigned epoch, uint64_t now) {
    ip *p = malloc(sizeof(*p) + size);
    unsigned dropped = 0;
    if (!p)
        return 1;
    *p = (ip){.at = now, .size = (unsigned)size, .epoch = epoch};
    memcpy(p->data, data, size);
    bucket *b = &q->flows[flow_of(data, size)];
    if (b->tail)
        b->tail->next = p;
    else
        b->head = p;
    b->tail = p;
    b->bytes += p->size;
    q->bytes += p->size;
    if (!b->listed) {
        b->listed = true;
        b->deficit = QUANTUM;
        turn_add(&q->fresh, b);
    }
    while (q->bytes > limit)
        dropped += queue_drop_first(q);
    return dropped;
}
static unsigned queue_clear(queue *q) {
    unsigned count = 0;
    for (unsigned i = 0; i < FLOWS; ++i)
        for (ip *p; (p = flow_take(q, &q->flows[i])); free(p))
            ++count;
    for (ip *p = q->next, *next; p; p = next, ++count) {
        next = p->next;
        free(p);
    }
    *q = (queue){0};
    return count;
}
static bool queue_empty(const queue *q) { return !q->bytes && !q->next; }

static uint64_t drop_step(unsigned count) {
    uint64_t n = (uint64_t)count << 16, root = n;
    for (uint64_t next = (n + 1) / 2; next < root; next = (root + n / root) / 2)
        root = next;
    return (INTERVAL << 8) / root;
}
/* CoDel: a flow that waited too long, and for a while, loses packets at a
 * growing rate until the sender slows down. */
static bool late(bucket *b, const ip *p, uint64_t now) {
    if (!p || since(p->at, now) < TARGET || b->bytes <= QUANTUM)
        b->above = 0;
    else if (!b->above)
        b->above = now + INTERVAL;
    else
        return now >= b->above;
    return false;
}
static ip *flow_next(queue *q, bucket *b, uint64_t opened, uint64_t now, uint64_t *dropped) {
    ip *p;
    while ((p = flow_take(q, b)) && since(p->at > opened ? p->at : opened, now) > QUEUE_TIME) {
        free(p);
        ++*dropped;
    }
    bool drop = late(b, p, now);
    if (b->dropping) {
        b->dropping = drop;
        while (b->dropping && now >= b->drop_next) {
            free(p);
            ++*dropped;
            ++b->drops;
            p = flow_take(q, b);
            if ((b->dropping = late(b, p, now)))
                b->drop_next += drop_step(b->drops);
        }
    } else if (drop) {
        free(p);
        ++*dropped;
        p = flow_take(q, b);
        (void)late(b, p, now);
        b->dropping = true;
        unsigned recent = b->drops - b->drops_before;
        b->drops = recent > 1 && since(b->drop_next, now) < 16 * INTERVAL ? recent : 1;
        b->drops_before = b->drops;
        b->drop_next = now + drop_step(b->drops);
    }
    return p;
}
static ip *queue_next(queue *q, uint64_t opened, uint64_t now, uint64_t *dropped) {
    for (turns *t; (t = q->fresh.head ? &q->fresh : &q->old)->head;) {
        bucket *b = t->head;
        if (b->deficit <= 0) {
            b->deficit += QUANTUM;
            turn_add(&q->old, turn_take(t));
            continue;
        }
        ip *p = flow_next(q, b, opened, now, dropped);
        if (p) {
            b->deficit -= (int)p->size;
            return p;
        }
        turn_take(t);
        /* One that is new again and again must not keep the others waiting. */
        if (t == &q->fresh && q->old.head)
            turn_add(&q->old, b);
        else
            b->listed = false;
    }
    return NULL;
}

/* ---- members ---- */
static member *member_find(const fp_mesh *m, const char *name) {
    member *e = m->all;
    while (e && strcmp(e->name, name))
        e = e->next;
    return e;
}
static bool strict(const fp_mesh *m) { return m->net && m->net->no_relay; }
static bool sends(const member *e, uint64_t now) { return !queue_empty(&e->q) || now < e->wake_until; }
static bool keeps(const member *e) { return e->keep && !e->rests; }
static bool wants(const member *e, uint64_t now) { return sends(e, now) || keeps(e); }
/* Something went over it lately, or is about to. */
static bool lively(const part *p, uint64_t now) {
    return (p->member && p->member->part == p && sends(p->member, now)) || since(p->used, now) < MESH_LINGER;
}
/* Its packets may go now. */
static bool allowed(const fp_mesh *m, const part *p) {
    return !(strict(m) && fp_link_path(p->link, NULL) == FASTP2P_PATH_SITE_RELAY);
}
/* It has a link that may carry its packets. */
static bool carried(const fp_mesh *m, const member *e) { return e->part && allowed(m, e->part); }
static void lost(fp_mesh *m, uint64_t count, const char *why) {
    if (!count || !m->net)
        return;
    m->net->drop_link += count;
    m->host.note(m->host.user, why);
}
static void failed(member *e, const char *what, uint64_t now) {
    e->failure = what;
    e->failure_at = now;
}
static void hand_to(fp_mesh *m, int index, const uint8_t *packet, size_t size, uint64_t now) {
    member *e = (unsigned)index < FP_SDWAN_MAX_PEERS ? m->members[index] : NULL;
    if (!e || (!e->part && now < e->retry_at)) {
        lost(m, 1, e ? "the peer is offline" : "no such peer");
        return;
    }
    bool ready = carried(m, e) && !e->part->recovering;
    lost(m, queue_put(&e->q, packet, size, ready ? QUEUE_BYTES : HELD_BYTES, m->epoch, now),
         ready ? "the connection is too slow" : "too many packets wait for a connection");
}
static int hop(const fp_mesh *m, int owner) { return fp_net_hop(owner, m->net->central, m->net->center_index); }

fp_mesh *fp_mesh_new(const fp_mesh_host *host) {
    fp_mesh *m = calloc(1, sizeof(*m));
    if (m)
        m->host = *host;
    return m;
}
void fp_mesh_apply(fp_mesh *m, fp_sdwan *net) {
    if (!m)
        return;
    m->net = net;
    ++m->epoch;
    memset(m->members, 0, sizeof(m->members));
    for (member *e = m->all; e; e = e->next)
        e->listed = e->keep = false;
    for (unsigned i = 0; net && i < net->peer_count; ++i) {
        member *e = member_find(m, net->peers[i].node);
        if (!e) {
            if (!(e = calloc(1, sizeof(*e))))
                continue;
            strcpy(e->name, net->peers[i].node);
            e->next = m->all;
            m->all = e;
            for (part *p = m->parts; p; p = p->next)
                if (!strcmp(fp_link_peer(p->link), e->name)) {
                    p->member = e;
                    e->part = e->part ? e->part : p;
                }
        }
        e->listed = true;
        m->members[i] = e;
    }
    /* A path that was hard to find is not given up. In a star only the center counts. */
    for (unsigned i = 0; net && !net->on_demand && i < net->peer_count; ++i)
        if (m->members[i] && hop(m, (int)i) == (int)i)
            m->members[i]->keep = true;
    /* Names are looked up while it is offline too: only the link can tell when
     * the system may use this server. */
    if (net && net->dns && !net->ignore_dns && !net->dns_skipped_local) {
        int owner = hop(m, fp_net_owner(&net->table, net->dns));
        if (owner >= 0 && owner < FP_SDWAN_MAX_PEERS && m->members[owner])
            m->members[owner]->keep = true;
    }
    for (member **at = &m->all; *at;) {
        member *e = *at;
        if (e->listed) {
            at = &e->next;
            continue;
        }
        *at = e->next;
        for (part *p = m->parts; p; p = p->next)
            if (p->member == e)
                p->member = NULL;
        queue_clear(&e->q);
        free(e);
    }
}
void fp_mesh_free(fp_mesh *m) {
    fp_mesh_apply(m, NULL);
    free(m);
}
void fp_mesh_send(fp_mesh *m, uint8_t *packet, size_t size, uint64_t now) {
    fp_net_packet route;
    if (!m->net)
        return;
    switch (fp_net_inspect(&m->net->table, m->net->peer_count, FP_NET_LOCAL, packet, size, &route)) {
    case FP_NET_OK:
        fp_sdwan_clamp_tcp_mss(packet, size, FP_SDWAN_MTU - 40);
        hand_to(m, hop(m, route.to), packet, size, now);
        break;
    case FP_NET_MALFORMED: ++m->net->drop_parse; break;
    case FP_NET_BAD_DEST: m->host.note(m->host.user, "no peer owns the destination"); /* fall through */
    default: ++m->net->drop_route;
    }
}
int fp_mesh_wake(fp_mesh *m, const char *peer, uint64_t now) {
    member *e = m && m->net ? member_find(m, peer) : NULL;
    if (!e)
        return -1;
    e->wake_until = now + WAKE_TIME;
    return 0;
}
void fp_mesh_online(fp_mesh *m, const char *peer) {
    member *e = m ? member_find(m, peer) : NULL;
    if (e) {
        e->retry_at = e->pause = 0;
        e->rests = false;
    }
}
void fp_mesh_step(fp_mesh *m, uint64_t now) {
    if (!m)
        return;
    m->more = false;
    for (member *e = m->all; e; e = e->next) {
        if (queue_empty(&e->q) || carried(m, e))
            continue;
        unsigned dropped = 0;
        for (unsigned i = 0; i < FLOWS; ++i)
            while (e->q.flows[i].head && since(e->q.flows[i].head->at, now) > HELD_TIME) {
                free(flow_take(&e->q, &e->q.flows[i]));
                ++dropped;
            }
        while (e->q.next && since(e->q.next->at, now) > HELD_TIME) {
            ip *p = e->q.next;
            if (!(e->q.next = p->next))
                e->q.last = NULL;
            e->q.next_bytes -= p->size;
            e->q.done = 0;
            free(p);
            ++dropped;
        }
        lost(m, dropped, "no connection to the peer");
    }
}
bool fp_mesh_more(const fp_mesh *m) { return m && m->more; }

static fp_route_kind kind_of(const part *p) {
    switch (fp_link_path(p->link, NULL)) {
    case FASTP2P_PATH_LAN:
    case FASTP2P_PATH_DIRECT: return FP_ROUTE_DIRECT;
    case FASTP2P_PATH_NODE_RELAY: return FP_ROUTE_NODE;
    case FASTP2P_PATH_SITE_RELAY: return FP_ROUTE_SITE;
    default: return FP_ROUTE_NONE;
    }
}
bool fp_mesh_get(const fp_mesh *m, unsigned peer, fp_mesh_status *s, uint64_t now) {
    const member *e = m && peer < FP_SDWAN_MAX_PEERS ? m->members[peer] : NULL;
    *s = (fp_mesh_status){0};
    if (!e)
        return false;
    s->waiting = !carried(m, e) && now >= e->retry_at && wants(e, now);
    s->kept = keeps(e);
    s->traffic = &e->traffic;
    s->failure = e->failure;
    s->failure_at = e->failure_at;
    if (carried(m, e)) {
        opq_stats stats;
        s->kind = kind_of(e->part);
        s->rtt = opq_get_stats(fp_link_quic(e->part->link), &stats) ? 0 : stats.rtt_ns;
    }
    return true;
}

/* ---- arriving ---- */
static void arrived(part *p, const uint8_t *data, size_t size, uint64_t now) {
    fp_mesh *m = p->mesh;
    fp_sdwan *net = m->net;
    uint8_t packet[FP_SDWAN_MTU];
    fp_net_packet route;
    memcpy(packet, data, size);
    fp_net_result result = fp_net_inspect(&net->table, net->peer_count, FP_NET_NATIVE, packet, size, &route);
    if (result == FP_NET_MALFORMED) {
        ++net->drop_parse;
        return;
    }
    int from = result == FP_NET_OK ? hop(m, route.from) : FP_SDWAN_NO_ROUTE;
    if ((unsigned)from >= FP_SDWAN_MAX_PEERS || m->members[from] != p->member) {
        ++net->drop_route;
        m->host.note(m->host.user, "a peer sent a packet from an address that is not its own");
        return;
    }
    ++net->rx_from_peer;
    fp_route_received(&p->member->traffic, kind_of(p), size);
    if (route.to == FP_SDWAN_LOCAL)
        m->host.deliver(m->host.user, packet, size);
    else if (fp_net_forward(&route, net->central && net->center_index == FP_SDWAN_LOCAL, packet, size)) {
        hand_to(m, route.to, packet, size, now);
        m->more = true; /* that link may have had its turn */
    } else
        ++net->drop_route;
}
static piece *piece_at(part *p, uint16_t number, bool make) {
    if (!p->pieces) {
        if (!make || !(p->pieces = calloc(PIECES, sizeof(*p->pieces))))
            return NULL;
        for (unsigned i = 0; i < PIECES; ++i)
            p->pieces[i].number = (uint16_t)(i + 1); /* belongs elsewhere: unused */
    }
    piece *e = &p->pieces[number % PIECES];
    if (e->number == number)
        return e;
    if (!make)
        return NULL;
    e->number = number;
    e->head = e->tail = 0;
    return e;
}
static void join(part *p, const uint8_t *begin, size_t head, const uint8_t *end, size_t tail, uint64_t now) {
    uint8_t packet[FP_SDWAN_MTU];
    if (head + tail > sizeof(packet) || head + tail != total_of(begin))
        return;
    memcpy(packet, begin, head);
    memcpy(packet + head, end, tail);
    arrived(p, packet, head + tail, now);
}
static void on_datagram(void *user, const uint8_t *data, size_t size) {
    part *p = user;
    if (!p->member || !p->mesh->net)
        return;
    uint64_t now = op_monotonic_ns();
    bool split = data[0] == SPLIT;
    uint16_t number = 0;
    if (size == 1) { /* the peer keeps the link. A phone does not follow */
        if (!p->mesh->net->on_demand)
            p->nudged = now;
        return;
    }
    p->used = now;
    if (split) {
        size_t tail = size >= SPLIT_HEAD ? get16(data + 3) : SIZE_MAX;
        if (tail > size - SPLIT_HEAD || tail > FP_SDWAN_MTU) {
            ++p->mesh->net->drop_parse;
            return;
        }
        number = (uint16_t)get16(data + 1);
        data += SPLIT_HEAD;
        size -= SPLIT_HEAD;
        if (tail) {
            piece *e = piece_at(p, (uint16_t)(number - 1), false);
            if (e && e->head) {
                join(p, e->begin, e->head, data, tail, now);
                e->head = 0;
            } else if ((e = piece_at(p, number, true))) {
                memcpy(e->end, data, e->tail = (unsigned)tail);
            }
            data += tail;
            size -= tail;
        }
    } else {
        ++data;
        --size;
    }
    while (size) {
        size_t total = size >= 20 ? total_of(data) : 0;
        if (total < 20 || total > FP_SDWAN_MTU || (total > size && !split)) {
            ++p->mesh->net->drop_parse;
            return;
        }
        if (total > size) {
            piece *e = piece_at(p, (uint16_t)(number + 1), false);
            if (e && e->tail) {
                join(p, data, size, e->end, e->tail, now);
                e->tail = 0;
            } else if ((e = piece_at(p, number, true))) {
                memcpy(e->begin, data, e->head = (unsigned)size);
            }
            return;
        }
        arrived(p, data, total, now);
        data += total;
        size -= total;
    }
}

/* ---- leaving ---- */
/* The configuration may have changed while it waited. */
static bool still_right(const fp_mesh *m, const member *e, const ip *p) {
    uint32_t from, to;
    if (p->epoch == m->epoch)
        return true;
    int owner = fp_sdwan_ipv4(p->data, p->size, &from, &to) ? FP_SDWAN_NO_ROUTE
                                                            : hop(m, fp_net_owner(&m->net->table, to));
    return (unsigned)owner < FP_SDWAN_MAX_PEERS && m->members[owner] == e;
}
static int on_pick(void *user, fp_level level, opq_item *item, size_t max) {
    part *p = user;
    fp_mesh *m = p->mesh;
    member *e = p->member;
    if (level != FP_LEVEL_NETWORK || !e || e->part != p || !m->net || p->recovering || !allowed(m, p) ||
        max < TAIL_MAX + SPLIT_HEAD)
        return 0;
    queue *q = &e->q;
    uint64_t now = op_monotonic_ns(), dropped = 0;
    max = max < sizeof(p->out) ? max : sizeof(p->out);
    while (q->bytes && q->next_bytes - q->done < max) {
        ip *n = queue_next(q, p->opened, now, &dropped);
        if (n && !still_right(m, e, n)) {
            free(n);
            ++dropped;
            continue;
        }
        if (!n)
            break;
        n->next = NULL;
        if (q->last)
            q->last->next = n;
        else
            q->next = n;
        q->last = n;
        q->next_bytes += n->size;
    }
    lost(m, dropped, "the connection is too slow");
    p->whole = p->begun = 0;
    size_t size = 1;
    if (!q->next) {
        if (!keeps(e) || since(p->sent, now) < NUDGE)
            return 0;
        p->out[0] = WHOLE;
    } else {
        /* A packet is cut only if no datagram of this path can hold it. */
        bool narrow = max < 1 + FP_SDWAN_MTU, split = narrow || q->done;
        const ip *n = q->next;
        size = split ? SPLIT_HEAD : 1;
        p->out[0] = split ? SPLIT : WHOLE;
        if (split) {
            put16(p->out + 1, p->number);
            put16(p->out + 3, q->done ? n->size - q->done : 0);
        }
        for (unsigned done = q->done; n; n = n->next, done = 0) {
            unsigned left = n->size - done, room = (unsigned)(max - size);
            if (left > room) {
                if (!narrow || left < max - SPLIT_HEAD || room < 40 || left - room > TAIL_MAX)
                    break;
                memcpy(p->out + size, n->data, p->begun = room);
                size += room;
                break;
            }
            memcpy(p->out + size, n->data + done, left);
            size += left;
            ++p->whole;
        }
    }
    item->datagram = 1;
    item->count = 1;
    item->vec[0].data = p->out;
    item->vec[0].size = size;
    return 1;
}
static void on_sent(void *user, const opq_item *item, op_ssize accepted, int blocked) {
    part *p = user;
    fp_mesh *m = p->mesh;
    member *e = p->member;
    (void)item;
    (void)blocked;
    if (accepted <= 0 || !e || !m->net)
        return; /* the next pick makes it again */
    uint64_t now = op_monotonic_ns();
    queue *q = &e->q;
    p->sent = now;
    if (p->out[0] == SPLIT)
        ++p->number;
    for (; p->whole; --p->whole) {
        ip *n = q->next;
        uint64_t switches = e->traffic.switches;
        fp_route_sent(&e->traffic, kind_of(p), n->size, now, 1, 1);
        m->net->report_event |= switches != e->traffic.switches;
        ++m->net->tx_packets;
        p->used = now;
        if (!(q->next = n->next))
            q->last = NULL;
        q->next_bytes -= n->size;
        q->done = 0;
        free(n);
    }
    if (p->begun)
        q->done = p->begun;
}

/* ---- service ---- */
static bool on_wanted(void *user, unsigned *cursor, char name[32]) {
    const fp_mesh *m = user;
    uint64_t now = op_monotonic_ns();
    unsigned i = 0;
    for (const member *e = m->all; e; e = e->next)
        if (i++ >= *cursor && !carried(m, e) && now >= e->retry_at && wants(e, now)) {
            *cursor = i;
            memcpy(name, e->name, 32);
            return true;
        }
    return false;
}
static unsigned on_relay(void *user, const char *name) {
    const fp_mesh *m = user;
    const member *e = member_find(m, name);
    uint64_t now = op_monotonic_ns();
    if (!e || !(wants(e, now) || (e->part && since(e->part->used, now) < MESH_LINGER)))
        return 0;
    if (strict(m))
        return FP_RELAY_WAITS;
    /* While nothing is sent a direct path needs no relay beside it. */
    return e->part && !e->part->recovering && !lively(e->part, now) &&
                   fp_link_path(e->part->link, NULL) != FASTP2P_PATH_SITE_RELAY
               ? FP_RELAY_WAITS : FP_RELAY_ALLOWED;
}
static unsigned on_known(void *user, const char *name, const uint8_t key[32]) {
    const member *e = member_find(user, name);
    (void)key;
    return e && !e->part && wants(e, op_monotonic_ns()) ? FP_KEY_WAITS : 0;
}
static void on_fail(void *user, const char *name, int code, const char *reason) {
    fp_mesh *m = user;
    member *e = member_find(m, name);
    uint64_t now = op_monotonic_ns();
    if (!e || carried(m, e) || !wants(e, now))
        return;
    e->pause = !e->pause ? PAUSE_MIN : 2 * e->pause < PAUSE_MAX ? 2 * e->pause : PAUSE_MAX;
    e->retry_at = now + e->pause;
    e->wake_until = 0;
    failed(e, code == FASTP2P_EUNREACH ? "offline" : code == FASTP2P_EUNSUPPORTED ? "version" : "closed", now);
    lost(m, queue_clear(&e->q), reason);
}
/* A member got a link or lost it: worth telling at once. */
static void changed(fp_mesh *m) {
    if (m->net)
        m->net->report_event = 1;
}
static void *on_attach(void *user, fp_link *link, unsigned index) {
    fp_mesh *m = user;
    part *p = calloc(1, sizeof(*p));
    (void)index;
    if (!p)
        return NULL;
    p->mesh = m;
    p->link = link;
    p->opened = p->used = p->sent = p->nudged = op_monotonic_ns();
    p->next = m->parts;
    m->parts = p;
    if ((p->member = member_find(m, fp_link_peer(link)))) {
        p->member->part = p;
        p->member->retry_at = p->member->pause = 0;
        p->member->rests = false;
        changed(m);
    }
    return p;
}
static void on_requeue(void *user) { (void)user; /* all that waits does so with the member */ }
static void on_detach(void *user, int code, const char *reason) {
    part *p = user;
    fp_mesh *m = p->mesh;
    member *e = p->member;
    (void)reason;
    for (part **at = &m->parts; *at; at = &(*at)->next)
        if (*at == p) {
            *at = p->next;
            break;
        }
    if (e && e->part == p) {
        e->part = m->parts;
        while (e->part && e->part->member != e)
            e->part = e->part->next;
        e->q.done = 0;
        changed(m);
        /* A link that rested is not missed. */
        if (code == FASTP2P_ECLOSED)
            e->rests = true;
        else
            failed(e, code == FASTP2P_EUNREACH ? "heartbeat" : "closed", op_monotonic_ns());
    }
    free(p->pieces);
    free(p);
}
static fp_use on_busy(void *user, uint64_t *grace, uint64_t now) {
    const part *p = user;
    bool open = p->member && p->member->part == p && wants(p->member, now);
    *grace = open || since(p->used, now) < LINGER_GRACE ? GRACE : LINGER_GRACE;
    if (!open && (!p->member || p->recovering || since(p->used, now) >= MESH_LINGER))
        return p->member && since(p->nudged, now) < MESH_LINGER ? FP_USE_KEPT : FP_USE_NONE;
    return lively(p, now) ? FP_USE_ACTIVE : FP_USE_KEPT;
}
static void on_recover(void *user, bool recovering, uint64_t silent, uint64_t now) {
    (void)silent;
    (void)now;
    ((part *)user)->recovering = recovering;
}
static void on_service(void *user, uint64_t now) {
    (void)user;
    (void)now;
}
static int on_opened(void *user, int64_t sid, void **stream) {
    (void)user;
    (void)sid;
    *stream = NULL;
    return 0;
}
static int on_data(void *user, void *stream, const uint8_t *data, size_t size, int fin) {
    (void)user;
    (void)stream;
    (void)data;
    (void)size;
    (void)fin;
    return 0;
}
static void on_acked(void *user, void *stream, uint64_t end) {
    (void)user;
    (void)stream;
    (void)end;
}
static void on_stream(void *user, void *stream) {
    (void)user;
    (void)stream;
}
/* It has no streams. Those of a later version get no credit and stand still. */
const fp_service *fp_mesh_ops(void) {
    static const fp_service ops = {
        .magic = {'F', 'M'}, .tag = WHOLE,
        .wanted = on_wanted, .relay = on_relay, .known = on_known, .fail = on_fail,
        .attach = on_attach, .requeue = on_requeue, .detach = on_detach,
        .busy = on_busy, .recover = on_recover, .service = on_service,
        .opened = on_opened, .data = on_data, .acked = on_acked, .writable = on_stream, .closed = on_stream,
        .datagram = on_datagram, .pick = on_pick, .sent = on_sent,
    };
    return &ops;
}
