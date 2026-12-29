/* What the mesh does with packets, without a connection: the datagrams of one
 * end are handed to the other, with a clock of our own. */
#include "platform.h"
#include <stdio.h>
#include <stdlib.h>
static uint64_t clock_ns = UINT64_C(1000000000000);
static uint64_t fake_clock(void) { return clock_ns; }
#define op_monotonic_ns fake_clock
#include "../src/mesh.c"
#undef op_monotonic_ns
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAILED %s:%d: %s\n", __FILE__, __LINE__, #x); exit(1); } } while (0)

struct fp_link { const char *peer; fastp2p_path_kind path; };
opq *fp_link_quic(const fp_link *l) { (void)l; return NULL; }
const char *fp_link_peer(const fp_link *l) { return l->peer; }
fastp2p_path_kind fp_link_path(const fp_link *l, uint32_t *route) { (void)route; return l->path; }
int opq_get_stats(const opq *q, opq_stats *out) { (void)q; *out = (opq_stats){.rtt_ns = 7}; return 0; }

static unsigned seed = 1;
static unsigned any(unsigned n) { return (seed = seed * 1103515245u + 12345u) >> 8 & 0xffffff ? (seed >> 8) % n : 0; }

/* ---- nodes ---- */
#define SEEN 200000
typedef struct {
    fp_mesh *mesh;
    fp_sdwan net;
    unsigned got, disorder, notes;
    uint32_t last[8];
    uint8_t *seen, last_packet[FP_SDWAN_MTU];
    size_t last_size;
    uint64_t delay[8]; /* longest, per flow */
} node;
/* 20 IP, 8 UDP, then number 4, time 8, and a pattern. */
static uint8_t byte_of(uint32_t number, size_t i) { return (uint8_t)((number * 31u + i * 7u) >> 1); }
static size_t make(uint8_t *p, uint32_t from, uint32_t to, unsigned flow, uint32_t number, size_t size) {
    size = size < 40 ? 40 : size;
    memset(p, 0, 28);
    p[0] = 0x45;
    p[2] = (uint8_t)(size >> 8), p[3] = (uint8_t)size;
    p[8] = 64, p[9] = 17;
    for (int i = 0; i < 4; ++i) {
        p[12 + i] = (uint8_t)(from >> (24 - 8 * i));
        p[16 + i] = (uint8_t)(to >> (24 - 8 * i));
    }
    p[21] = (uint8_t)flow, p[23] = 9;
    memcpy(p + 28, &number, 4);
    memcpy(p + 32, &clock_ns, 8);
    for (size_t i = 40; i < size; ++i)
        p[i] = byte_of(number, i);
    return size;
}
static void deliver(void *user, uint8_t *p, size_t size) {
    node *n = user;
    uint32_t number;
    uint64_t at;
    CHECK(size >= 40 && total_of(p) == size);
    memcpy(&number, p + 28, 4);
    memcpy(&at, p + 32, 8);
    for (size_t i = 40; i < size; ++i)
        CHECK(p[i] == byte_of(number, i));
    unsigned flow = p[21] & 7;
    if (n->seen) {
        CHECK(number < SEEN && !n->seen[number]);
        n->seen[number] = 1;
    }
    n->disorder += number < n->last[flow];
    n->last[flow] = number;
    n->delay[flow] = clock_ns - at > n->delay[flow] ? clock_ns - at : n->delay[flow];
    memcpy(n->last_packet, p, n->last_size = size);
    ++n->got;
}
static void note(void *user, const char *why) { (void)why; ++((node *)user)->notes; }
static void configure(node *n, const char *text) {
    json_object *j = json_tokener_parse(text);
    fp_sdwan fresh;
    char why[128] = "";
    if (!j || fp_sdwan_parse(&fresh, j, why, sizeof(why))) {
        fprintf(stderr, "configuration: %s\n", why);
        exit(1);
    }
    json_object_put(j);
    n->net = fresh;
    if (!n->mesh)
        CHECK(n->mesh = fp_mesh_new(&(fp_mesh_host){deliver, note, n}));
    fp_mesh_apply(n->mesh, &n->net);
}
static void node_free(node *n) {
    fp_mesh_free(n->mesh);
    free(n->seen);
    memset(n, 0, sizeof(*n));
}
#define PEER(name, last, more) "{\"Node\":\"" name "\",\"Address\":\"10.3.2." last "\"" more "}"
#define NET(last, peers, more) "{\"Address\":\"10.3.2." last "\",\"Peers\":[" peers "]" more "}"
#define IP(last) (0x0a030200u + (last))
static fp_link to_a = {"node-aaaa", FASTP2P_PATH_DIRECT}, to_b = {"node-bbbb", FASTP2P_PATH_DIRECT};
static bool wanted(const node *n, const char *name) {
    char peer[32];
    for (unsigned cursor = 0; on_wanted(n->mesh, &cursor, peer);)
        if (!strcmp(peer, name))
            return true;
    return false;
}
/* One datagram, or 0. */
static size_t take_one(part *p, uint8_t *out, size_t max, bool sent) {
    opq_item item = {0};
    CHECK(!on_pick(p, FP_LEVEL_REALTIME, &item, max) && !on_pick(p, FP_LEVEL_BULK, &item, max));
    if (!on_pick(p, FP_LEVEL_NETWORK, &item, max))
        return 0;
    CHECK(item.datagram && item.count == 1 && item.vec[0].size <= max);
    memcpy(out, item.vec[0].data, item.vec[0].size);
    on_sent(p, &item, sent ? 1 : -1, 0);
    return item.vec[0].size;
}
static unsigned carry(part *from, part *to, size_t max) {
    uint8_t d[DATAGRAM_MAX];
    unsigned count = 0;
    for (size_t size; (size = take_one(from, d, max, true)); ++count)
        on_datagram(to, d, size);
    return count;
}

/* ---- cases ---- */
typedef struct { size_t size; unsigned number; uint8_t data[DATAGRAM_MAX]; } flight;
static void cut_one(unsigned loss, unsigned swap, bool moving) {
    node a = {0}, b = {0};
    configure(&a, NET("1", PEER("node-bbbb", "2", ""), ""));
    configure(&b, NET("2", PEER("node-aaaa", "1", ""), ""));
    CHECK(b.seen = calloc(SEEN, 1));
    part *ab = on_attach(a.mesh, &to_b, 2), *ba = on_attach(b.mesh, &to_a, 2);
    static flight air[8];
    unsigned count = 0, datagrams = 0, lost_ = 0, sent = 100000;
    uint8_t p[FP_SDWAN_MTU];
    size_t max = 1156;
    for (uint32_t i = 0; i < sent;) {
        for (unsigned k = any(12); k-- && i < sent; ++i)
            fp_mesh_send(a.mesh, p, make(p, IP(1), IP(2), any(3), i, any(3) ? 1280 - any(3) * any(400) : 40 + any(100)), clock_ns);
        if (moving && !any(50))
            max = any(2) ? 1156 : 1336;
        for (;;) {
            flight f;
            while (!any(10)) /* full: it offers the same again */
                take_one(ab, f.data, any(2) ? 1156 : 1336, false);
            if (!(f.size = take_one(ab, f.data, max, true)))
                break;
            f.number = ++datagrams;
            if (any(1000) < loss) {
                ++lost_;
                continue;
            }
            air[count++] = f;
            if (count > swap) {
                unsigned one = any(count);
                for (unsigned k = 0; k < count; ++k) /* late, but not for ever */
                    one = datagrams - air[k].number >= 12 ? k : one;
                on_datagram(ba, air[one].data, air[one].size);
                air[one] = air[--count];
            }
        }
        clock_ns += 100000;
    }
    while (count) {
        --count;
        on_datagram(ba, air[count].data, air[count].size);
    }
    printf("lost %u of %u datagrams, late by up to %u: %u of %u packets, %u out of order\n", lost_, datagrams, swap, b.got, sent, b.disorder);
    CHECK(!a.net.drop_link && !b.net.drop_route && !b.net.drop_parse);
    if (!loss)
        CHECK(b.got == sent);
    if (!swap)
        CHECK(!b.disorder);
    /* On average a datagram has a packet and parts of two. */
    CHECK(sent - b.got <= lost_ * 5);
    CHECK(a.net.tx_packets == sent && b.net.rx_from_peer == b.got);
    on_detach(ab, FASTP2P_ECLOSED, "");
    on_detach(ba, FASTP2P_ECLOSED, "");
    node_free(&a);
    node_free(&b);
}
static void cut(void) {
    cut_one(0, 0, false);
    cut_one(0, 0, true);
    cut_one(0, 7, true);
    cut_one(20, 0, false);
    cut_one(20, 5, true);
}
static void sizes(void) {
    static const struct { size_t size, max; unsigned packets, datagrams; } want[] = {
        {1280, 1336, 1000, 1000}, {1280, 1156, 1000, 1130}, {40, 1336, 990, 30}, {40, 1156, 980, 35}, {1100, 1156, 1000, 1000}};
    for (unsigned i = 0; i < 5; ++i) {
        node a = {0}, b = {0};
        configure(&a, NET("1", PEER("node-bbbb", "2", ""), ""));
        configure(&b, NET("2", PEER("node-aaaa", "1", ""), ""));
        part *ab = on_attach(a.mesh, &to_b, 2), *ba = on_attach(b.mesh, &to_a, 2);
        uint8_t p[FP_SDWAN_MTU];
        unsigned datagrams = 0;
        for (uint32_t k = 0; k < want[i].packets;) {
            for (unsigned n = 0; n < 200 && k < want[i].packets; ++n)
                fp_mesh_send(a.mesh, p, make(p, IP(1), IP(2), 1, k++, want[i].size), clock_ns);
            datagrams += carry(ab, ba, want[i].max);
        }
        printf("%u packets of %zu in %u datagrams of %zu\n", want[i].packets, want[i].size, datagrams, want[i].max);
        CHECK(b.got == want[i].packets && datagrams <= want[i].datagrams + 5);
        on_detach(ab, 0, "");
        on_detach(ba, 0, "");
        node_free(&a);
        node_free(&b);
    }
}
/* Whatever a peer sends, nothing but packets from its own address arrives. */
static void nothing(void *user, uint8_t *p, size_t size) {
    CHECK(size >= 20 && size <= FP_SDWAN_MTU && total_of(p) == size && p[15] == 1 && p[19] == 2);
    ++((node *)user)->got;
}
static void garbage(void) {
    node a = {0}, b = {0};
    configure(&a, NET("1", PEER("node-bbbb", "2", "") "," PEER("node-cccc", "3", ""), ""));
    configure(&b, NET("2", PEER("node-aaaa", "1", "") "," PEER("node-cccc", "3", ",\"Routes\":[\"192.168.7.0/24\"]"), ""));
    b.mesh->host.deliver = nothing;
    part *ab = on_attach(a.mesh, &to_b, 2), *ba = on_attach(b.mesh, &to_a, 2);
    uint8_t p[FP_SDWAN_MTU], d[DATAGRAM_MAX];
    for (uint32_t i = 0; i < 300000; ++i) {
        fp_mesh_send(a.mesh, p, make(p, IP(1), IP(2), any(8), i, 40 + any(1240)), clock_ns);
        size_t size = take_one(ab, d, 1156, true);
        for (unsigned k = any(4); size && k--;)
            d[any(3) ? any(30) % size : any((unsigned)size)] ^= (uint8_t)(1u << any(8));
        size = size && !any(5) ? 1 + any((unsigned)size) : size;
        d[0] = any(2) ? WHOLE : SPLIT;
        uint8_t *exact = malloc(size + !size); /* reading beyond it is found */
        memcpy(exact, d, size);
        if (size)
            on_datagram(ba, exact, size);
        free(exact);
        clock_ns += 100000;
    }
    printf("%u packets passed, %llu had another address, %llu were malformed\n", b.got,
           (unsigned long long)b.net.drop_route, (unsigned long long)b.net.drop_parse);
    CHECK(b.got > 1000 && b.net.drop_route > 1000 && b.net.drop_parse > 1000);
    /* The address of another member, one of its subnets, one of nobody, ours. */
    static const uint32_t from[] = {IP(3), 0xc0a80705u, IP(9), IP(2)};
    unsigned got = b.got;
    d[0] = WHOLE;
    for (unsigned i = 0; i < 4; ++i) {
        uint64_t before = b.net.drop_route;
        on_datagram(ba, d, 1 + make(d + 1, from[i], IP(2), 0, 1, 100));
        CHECK(b.got == got && b.net.drop_route == before + 1);
    }
    /* To another member: only a center passes it on. */
    on_datagram(ba, d, 1 + make(d + 1, IP(1), IP(3), 0, 1, 100));
    CHECK(b.got == got && !wanted(&b, "node-cccc"));
    /* From somebody who is not a member. */
    fp_link other = {"node-xxxx", FASTP2P_PATH_DIRECT};
    part *bx = on_attach(b.mesh, &other, 2);
    on_datagram(bx, d, 1 + make(d + 1, IP(1), IP(2), 0, 1, 100));
    CHECK(b.got == got);
    on_detach(ab, 0, "");
    on_detach(ba, 0, "");
    on_detach(bx, 0, "");
    node_free(&a);
    node_free(&b);
}

static void center(void) {
    node a = {0}, h = {0}, b = {0};
    static const char spoke[] = ",\"Mode\":\"central\",\"Center\":\"node-hhhh\"";
    char text[1000];
    snprintf(text, sizeof(text), "{\"Address\":\"10.3.2.1\",\"Peers\":[" PEER("node-hhhh", "9", "") "," PEER("node-bbbb", "2", "") "]%s}", spoke);
    configure(&a, text);
    snprintf(text, sizeof(text), "{\"Address\":\"10.3.2.2\",\"Peers\":[" PEER("node-hhhh", "9", "") "," PEER("node-aaaa", "1", "") "]%s}", spoke);
    configure(&b, text);
    snprintf(text, sizeof(text), "{\"Address\":\"10.3.2.9\",\"Peers\":[" PEER("node-aaaa", "1", "") "," PEER("node-bbbb", "2", "") "]%s}", spoke);
    configure(&h, text);
    /* As the client resolves it. */
    a.net.center_index = b.net.center_index = 0;
    h.net.center_index = FP_SDWAN_LOCAL;
    fp_mesh_apply(a.mesh, &a.net);
    uint8_t p[FP_SDWAN_MTU], d[DATAGRAM_MAX];
    fp_link to_h = {"node-hhhh", FASTP2P_PATH_DIRECT};
    fp_mesh_send(a.mesh, p, make(p, IP(1), IP(2), 0, 1, 500), clock_ns);
    CHECK(wanted(&a, "node-hhhh") && !wanted(&a, "node-bbbb"));
    part *ah = on_attach(a.mesh, &to_h, 2), *ha = on_attach(h.mesh, &to_a, 2);
    CHECK(carry(ah, ha, 1336) == 1 && !h.got && wanted(&h, "node-bbbb") && fp_mesh_more(h.mesh));
    fp_mesh_step(h.mesh, clock_ns);
    CHECK(!fp_mesh_more(h.mesh));
    part *hb = on_attach(h.mesh, &to_b, 2), *bh = on_attach(b.mesh, &to_h, 2);
    CHECK(carry(hb, bh, 1336) == 1 && b.got == 1 && b.last_packet[8] == 63 && b.last_packet[15] == 1);
    unsigned sum = 0;
    for (int i = 0; i < 20; i += 2)
        sum += (unsigned)b.last_packet[i] << 8 | b.last_packet[i + 1];
    CHECK((sum >> 16) + (sum & 0xffff) == 0xffff);
    /* A member may not speak for another one, nor past its time to live. */
    d[0] = WHOLE;
    on_datagram(ha, d, 1 + make(d + 1, IP(2), IP(9), 0, 1, 100));
    size_t size = make(d + 1, IP(1), IP(2), 0, 1, 100);
    d[1 + 8] = 1;
    on_datagram(ha, d, 1 + size);
    CHECK(!h.got && !carry(hb, bh, 1336) && h.net.drop_route == 2);
    /* Two members talk only through the center. */
    part *ab = on_attach(a.mesh, &to_b, 2);
    on_datagram(ab, d, 1 + make(d + 1, IP(2), IP(1), 0, 1, 100));
    CHECK(!a.got && a.net.drop_route == 1);
    on_datagram(ah, d, 1 + make(d + 1, IP(2), IP(1), 0, 1, 100));
    CHECK(a.got == 1);
    for (int i = 0; i < 5; ++i)
        on_detach((part *[]){ah, ha, hb, bh, ab}[i], 0, "");
    node_free(&a);
    node_free(&b);
    node_free(&h);
}

/* A download that slows down when it loses packets, and a flow with few. */
static void fair(void) {
    node a = {0}, b = {0};
    configure(&a, NET("1", PEER("node-bbbb", "2", ""), ""));
    configure(&b, NET("2", PEER("node-aaaa", "1", ""), ""));
    part *ab = on_attach(a.mesh, &to_b, 2), *ba = on_attach(b.mesh, &to_a, 2);
    enum { RATE = 20000000, STEP = 100000, RTT = 40 }; /* bit/s, ns, ms */
    uint8_t p[FP_SDWAN_MTU], d[DATAGRAM_MAX];
    double window = 10, credit = 0;
    uint32_t number = 0, few = 0;
    unsigned bytes = 0, in_flight = 0;
    uint64_t start = clock_ns, cut_at = 0, few_at = start, drops = 0;
    static unsigned arriving[RTT * 10 + 1];
    memset(arriving, 0, sizeof(arriving));
    uint64_t late_bulk = 0;
    for (unsigned step = 0; step < 300000; ++step, clock_ns += STEP) {
        unsigned *back = &arriving[step % (RTT * 10)];
        in_flight -= *back;
        window += *back / window;
        *back = 0;
        if (a.net.drop_link > drops) { /* the sender notices one round trip later, or so */
            in_flight -= (unsigned)(a.net.drop_link - drops);
            drops = a.net.drop_link;
            if (clock_ns - cut_at > RTT * MS) {
                window = window * 0.7 > 2 ? window * 0.7 : 2;
                cut_at = clock_ns;
            }
        }
        for (; in_flight < window; ++in_flight)
            fp_mesh_send(a.mesh, p, make(p, IP(1), IP(2), 1, ++number, 1280), clock_ns);
        if (clock_ns >= few_at) {
            fp_mesh_send(a.mesh, p, make(p, IP(1), IP(2), 2, ++few, 100), clock_ns);
            few_at += 20 * MS;
        }
        credit += (double)RATE / 8 * STEP / 1e9;
        if (credit > 3000)
            credit = 3000;
        while (credit > 0) {
            size_t size = take_one(ab, d, 1336, true);
            if (!size)
                break;
            credit -= (double)size + 40;
            unsigned before = b.last[1];
            on_datagram(ba, d, size);
            if (b.last[1] != before) {
                arriving[(step + RTT * 10 - 1) % (RTT * 10)] += 1;
                bytes += clock_ns - start > 5 * NS ? 1280 : 0;
            }
        }
        if (clock_ns - start == 5 * NS)
            b.delay[1] = b.delay[2] = 0;
        late_bulk = b.delay[1];
    }
    double seconds = (double)(clock_ns - start) / 1e9 - 5;
    printf("download %.1f of %.1f Mbit/s, waits up to %.1f ms; the other flow up to %.1f ms, %u drops\n", bytes * 8 / seconds / 1e6,
           RATE / 1e6, (double)late_bulk / 1e6, (double)b.delay[2] / 1e6, (unsigned)a.net.drop_link);
    CHECK(bytes * 8 / seconds > RATE * 0.75 && b.delay[2] < 5 * MS && late_bulk < 80 * MS && b.last[2] == few);
    on_detach(ab, 0, "");
    on_detach(ba, 0, "");
    node_free(&a);
    node_free(&b);
}

static void demand(void) {
    node a = {0};
    uint8_t p[FP_SDWAN_MTU], d[DATAGRAM_MAX];
    fp_mesh_status s;
#define SEND(last) fp_mesh_send(a.mesh, p, make(p, IP(1), IP(last), 0, 1, 100), clock_ns)
#define LATER(ns) do { clock_ns += (ns); fp_mesh_step(a.mesh, clock_ns); } while (0)
    configure(&a, NET("1", PEER("node-bbbb", "2", "") "," PEER("node-cccc", "3", ""), ""));
    CHECK(!wanted(&a, "node-bbbb") && !on_relay(a.mesh, "node-bbbb"));
    SEND(2);
    CHECK(wanted(&a, "node-bbbb") && !wanted(&a, "node-cccc") && on_relay(a.mesh, "node-bbbb") == FP_RELAY_ALLOWED);
    CHECK(fp_mesh_get(a.mesh, 0, &s, clock_ns) && s.waiting && s.kind == FP_ROUTE_NONE);
    /* Offline: it asks less and less often, however many packets come. */
    unsigned asked = 0;
    for (unsigned i = 0; i < 1200; ++i) {
        SEND(2);
        if (wanted(&a, "node-bbbb")) {
            on_fail(a.mesh, "node-bbbb", FASTP2P_EUNREACH, "peer offline");
            ++asked;
        }
        LATER(100 * MS);
    }
    CHECK(asked >= 6 && asked <= 9 && fp_mesh_get(a.mesh, 0, &s, clock_ns) && !strcmp(s.failure, "offline"));
    fp_mesh_online(a.mesh, "node-bbbb");
    SEND(2);
    CHECK(wanted(&a, "node-bbbb"));
    /* What waits does not wait for ever, and there is not much of it. */
    for (unsigned i = 0; i < 1000; ++i)
        fp_mesh_send(a.mesh, p, make(p, IP(1), IP(2), i, i, 1280), clock_ns);
    CHECK(a.mesh->members[0]->q.bytes <= HELD_BYTES);
    LATER(HELD_TIME + MS);
    CHECK(!wanted(&a, "node-bbbb") && queue_empty(&a.mesh->members[0]->q));
    CHECK(!fp_mesh_wake(a.mesh, "node-cccc", clock_ns) && fp_mesh_wake(a.mesh, "node-xxxx", clock_ns) && wanted(&a, "node-cccc"));
    LATER(WAKE_TIME);
    CHECK(!wanted(&a, "node-cccc"));

    /* Connected, then at rest. */
    SEND(2);
    part *ab = on_attach(a.mesh, &to_b, 2);
    CHECK(!wanted(&a, "node-bbbb") && take_one(ab, d, 1336, true) && !take_one(ab, d, 1336, true));
    CHECK(fp_mesh_get(a.mesh, 0, &s, clock_ns) && s.kind == FP_ROUTE_DIRECT && s.rtt == 7 && s.traffic->bytes[FP_ROUTE_DIRECT].tx == 100);
    uint64_t grace;
    LATER(MESH_LINGER - MS);
    CHECK(on_busy(ab, &grace, clock_ns) && grace == LINGER_GRACE);
    LATER(2 * MS);
    CHECK(!on_busy(ab, &grace, clock_ns));
    /* The link breaks: what waited goes over the next, whole. */
    fp_mesh_send(a.mesh, p, make(p, IP(1), IP(2), 0, 1, 1280), clock_ns);
    fp_mesh_send(a.mesh, p, make(p, IP(1), IP(2), 0, 2, 1280), clock_ns);
    CHECK(on_busy(ab, &grace, clock_ns) && grace == GRACE && take_one(ab, d, 1156, true) == 1156 && a.mesh->members[0]->q.done);
    on_recover(ab, true, NS, clock_ns);
    CHECK(!take_one(ab, d, 1156, true));
    on_detach(ab, FASTP2P_EUNREACH, "lost");
    CHECK(wanted(&a, "node-bbbb"));
    ab = on_attach(a.mesh, &to_b, 2);
    CHECK(take_one(ab, d, 1336, true) == 1281 && take_one(ab, d, 1336, true) == 1281);

    /* A new configuration: what is still right stays. */
    SEND(2);
    SEND(3);
    configure(&a, NET("1", PEER("node-bbbb", "2", ""), ""));
    CHECK(!wanted(&a, "node-cccc") && take_one(ab, d, 1336, true) == 101);
    SEND(2);
    configure(&a, NET("1", PEER("node-bbbb", "7", "") "," PEER("node-cccc", "2", ""), "")); /* the address moved */
    CHECK(!take_one(ab, d, 1336, true));
    fp_mesh_apply(a.mesh, NULL);
    SEND(2);
    on_datagram(ab, d, 101);
    CHECK(!wanted(&a, "node-bbbb") && !on_busy(ab, &grace, clock_ns) && !a.got);
    configure(&a, NET("1", PEER("node-bbbb", "2", ""), ""));
    SEND(2);
    CHECK(take_one(ab, d, 1336, true) == 101);

    /* No relays: packets wait, the others may use it. */
    configure(&a, NET("1", PEER("node-bbbb", "2", ""), ",\"Relay\":\"forbid\""));
    to_b.path = FASTP2P_PATH_SITE_RELAY;

    SEND(2);
    CHECK(!take_one(ab, d, 1156, true) && wanted(&a, "node-bbbb") && on_relay(a.mesh, "node-bbbb") == FP_RELAY_WAITS);
    CHECK(fp_mesh_get(a.mesh, 0, &s, clock_ns) && s.waiting && s.kind == FP_ROUTE_NONE);
    to_b.path = FASTP2P_PATH_DIRECT;

    CHECK(take_one(ab, d, 1336, true) == 101 && !wanted(&a, "node-bbbb"));
    on_detach(ab, 0, "");

    /* The DNS server's link is kept, with a sign of life for the other end. */
    configure(&a, NET("1", PEER("node-bbbb", "2", "") "," PEER("node-cccc", "3", ""), ",\"DNS\":\"10.3.2.3\""));
    CHECK(wanted(&a, "node-cccc") && !wanted(&a, "node-bbbb"));
    fp_link to_c = {"node-cccc", FASTP2P_PATH_DIRECT};
    part *ac = on_attach(a.mesh, &to_c, 2);
    CHECK(!take_one(ac, d, 1336, true));
    unsigned signs = 0;
    for (unsigned i = 0; i < 1000; ++i) {
        LATER(NS);
        size_t size = take_one(ac, d, 1336, true);
        CHECK(size < 2 && on_busy(ac, &grace, clock_ns));
        signs += size == 1;
    }
    CHECK(signs == 1000 / (NUDGE / NS));
    on_datagram(ac, d, 1);
    CHECK(!a.net.drop_parse);
    on_detach(ac, 0, "");

    /* All links are kept, at a low price while nothing is sent. */
    configure(&a, NET("1", PEER("node-bbbb", "2", "") "," PEER("node-cccc", "3", ""), ",\"OnDemand\":false"));
    CHECK(wanted(&a, "node-bbbb") && wanted(&a, "node-cccc"));
    ab = on_attach(a.mesh, &to_b, 2);
    CHECK(!wanted(&a, "node-bbbb") && on_busy(ab, &grace, clock_ns) == FP_USE_ACTIVE && on_relay(a.mesh, "node-bbbb") == FP_RELAY_ALLOWED);
    LATER(MESH_LINGER + NS);
    CHECK(on_busy(ab, &grace, clock_ns) == FP_USE_KEPT && grace == GRACE && on_relay(a.mesh, "node-bbbb") == FP_RELAY_WAITS);
    to_b.path = FASTP2P_PATH_SITE_RELAY;
    CHECK(on_relay(a.mesh, "node-bbbb") == FP_RELAY_ALLOWED);
    to_b.path = FASTP2P_PATH_DIRECT;
    on_datagram(ab, (const uint8_t[]){WHOLE}, 1); /* a sign of life is no traffic */
    CHECK(on_busy(ab, &grace, clock_ns) == FP_USE_KEPT);
    SEND(2);
    CHECK(on_busy(ab, &grace, clock_ns) == FP_USE_ACTIVE && on_relay(a.mesh, "node-bbbb") == FP_RELAY_ALLOWED);
    CHECK(take_one(ab, d, 1336, true) == 101);
    on_detach(ab, FASTP2P_EUNREACH, "lost");
    CHECK(wanted(&a, "node-bbbb"));
    /* The peer left on purpose, as phones do: until we send, or it comes online again. */
    ab = on_attach(a.mesh, &to_b, 2);
    on_detach(ab, FASTP2P_ECLOSED, "");
    CHECK(!wanted(&a, "node-bbbb") && fp_mesh_get(a.mesh, 0, &s, clock_ns) && !s.kept);
    SEND(2);
    CHECK(wanted(&a, "node-bbbb"));
    LATER(HELD_TIME + MS);
    CHECK(!wanted(&a, "node-bbbb"));
    fp_mesh_online(a.mesh, "node-bbbb");
    CHECK(wanted(&a, "node-bbbb"));
    on_fail(a.mesh, "node-bbbb", FASTP2P_EUNSUPPORTED, "");
    CHECK(!wanted(&a, "node-bbbb") && fp_mesh_get(a.mesh, 0, &s, clock_ns) && !strcmp(s.failure, "version"));
    /* A phone does not follow. In a star only the center counts. */
    configure(&a, NET("1", PEER("node-bbbb", "2", ""), ",\"OnDemand\":true"));
    ab = on_attach(a.mesh, &to_b, 2);
    LATER(MESH_LINGER + NS);
    on_datagram(ab, (const uint8_t[]){WHOLE}, 1);
    CHECK(!on_busy(ab, &grace, clock_ns));
    on_detach(ab, 0, "");
    node_free(&a);
}

int main(int argc, char **argv) {
    static const struct { const char *name; void (*run)(void); } cases[] = {
        {"cut", cut}, {"sizes", sizes}, {"garbage", garbage}, {"center", center}, {"fair", fair}, {"demand", demand}};
    for (unsigned i = 0; i < sizeof(cases) / sizeof(*cases); ++i)
        if (argc < 2 || !strcmp(argv[1], cases[i].name)) {
            printf("%s\n", cases[i].name);
            cases[i].run();
        }
    puts("mesh packets passed");
    return 0;
}
