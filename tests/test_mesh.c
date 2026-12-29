/* The virtual network between two ends, over simulated carriers and real QUIC. */
#include <stdint.h>
static uint64_t idle_time = UINT64_C(30000000000);
#define IDLE_TIME idle_time
#include "keys.h"
#include "../src/conn.c"
#include "mesh.h"
#include "session.h"
#include "platform.h"
#include "wire.h"
#include <arpa/inet.h>
#include <errno.h>
#include <signal.h>
#include "wires.h"

enum { FLOWS_MAX = 4, SEEN = 1 << 20, WAITING = 512 };
#define NET(last) (0x0a010100u + (last)) /* 10.1.1.x */
typedef struct {
    fp_mesh *mesh;
    fp_sdwan nets[2]; /* one is in use */
    int net;
    fp_services services;
    int server, wake[2];
    fp_conn *conn;
    uint32_t handle[3];
    pthread_t thread;
    _Atomic int stop, up, drop, fresh, hold, offline, relay, kind_now;
    _Atomic unsigned asked, conns, notes;
    _Atomic uint64_t id;
    void (*_Atomic order)(void);
    /* Packets of this host. */
    pthread_mutex_t lock;
    struct { unsigned size; uint8_t data[FP_SDWAN_MTU]; } in[WAITING];
    unsigned head, tail;
    /* Those that came. */
    _Atomic unsigned got, twice, disorder;
    _Atomic uint64_t bytes, longest, last_at, gap; /* us */
    uint32_t newest[FLOWS_MAX];
    uint32_t *seen; /* number + 1 */
    /* A sender that waits for answers, like TCP: at most so many bytes under way. */
    _Atomic unsigned window;
    uint32_t next;
    uint64_t answered;
} end;
static int on_demand = 1;
static end A, B; /* A is the QUIC client, side 0 */
fp_session_hub *fp_client_hub(fastp2p_client *c) { (void)c; return NULL; } /* there are no sessions here */

/* ---- packets: 20 IP, 8 UDP, number 4, time 8, bytes so far 8, a pattern ---- */
static uint8_t byte_of(uint32_t number, size_t i) { return (uint8_t)((number * 31u + i * 7u) >> 1); }
static size_t make(uint8_t *p, uint32_t from, uint32_t to, unsigned flow, uint32_t number, uint64_t total, size_t size) {
    uint64_t now = us();
    memset(p, 0, 28);
    p[0] = 0x45, p[2] = (uint8_t)(size >> 8), p[3] = (uint8_t)size, p[8] = 64, p[9] = 17;
    for (int i = 0; i < 4; ++i) {
        p[12 + i] = (uint8_t)(from >> (24 - 8 * i));
        p[16 + i] = (uint8_t)(to >> (24 - 8 * i));
    }
    p[21] = (uint8_t)flow, p[23] = 9;
    memcpy(p + 28, &number, 4);
    memcpy(p + 32, &now, 8);
    memcpy(p + 40, &total, 8);
    for (size_t i = 48; i < size; ++i)
        p[i] = byte_of(number, i);
    return size;
}
static uint32_t self_of(const end *e) { return NET(e->server ? 2 : 1); }
static uint32_t peer_of(const end *e) { return NET(e->server ? 1 : 2); }
static void end_wake(end *e) { if (write(e->wake[1], "x", 1) < 0) {} }
static void send_to(end *e, uint32_t to, unsigned flow, uint32_t number, size_t size) {
    pthread_mutex_lock(&e->lock);
    CHECK(e->tail - e->head < WAITING);
    e->in[e->tail % WAITING].size = (unsigned)make(e->in[e->tail % WAITING].data, self_of(e), to, flow, number, 0, size);
    ++e->tail;
    pthread_mutex_unlock(&e->lock);
    end_wake(e);
}
static void deliver(void *user, uint8_t *p, size_t size) {
    end *e = user;
    uint32_t number;
    uint64_t at, total, now = us();
    CHECK(size >= 48 && (size_t)(p[2] << 8 | p[3]) == size);
    memcpy(&number, p + 28, 4);
    memcpy(&at, p + 32, 8);
    memcpy(&total, p + 40, 8);
    for (size_t i = 48; i < size; ++i)
        CHECK(p[i] == byte_of(number, i));
    unsigned flow = p[21];
    CHECK(flow < FLOWS_MAX);
    if (flow == 3) { /* an answer: all up to there has arrived */
        e->answered = total > e->answered ? total : e->answered;
        return;
    }
    size_t mark = (number * FLOWS_MAX + flow) % SEEN;
    e->twice += e->seen[mark] == number + 1;
    e->seen[mark] = number + 1;
    if (number < e->newest[flow])
        ++e->disorder;
    else
        e->newest[flow] = number;
    e->longest = now - at > e->longest ? now - at : e->longest;
    if (e->last_at && now - e->last_at > e->gap)
        e->gap = now - e->last_at;
    e->last_at = now;
    e->bytes += size;
    ++e->got;
    if (flow == 2) { /* to be answered, as TCP does for every other segment */
        if (number % 2) {
            uint8_t answer[48];
            fp_mesh_send(e->mesh, answer, make(answer, self_of(e), peer_of(e), 3, number, total, sizeof(answer)), op_monotonic_ns());
        }
    }
}
static void note(void *user, const char *why) { (void)why; ++((end *)user)->notes; }

/* ---- one end ---- */
static int send_direct(void *user, const uint8_t *d, size_t n) { return frame_out(wires[DIRECT].end[((end *)user)->server], wires[DIRECT].stream, d, n); }
static int send_relay(void *user, const uint8_t *d, size_t n) { return frame_out(wires[RELAY].end[((end *)user)->server], wires[RELAY].stream, d, n); }
static void closed_direct(void *user) { ((end *)user)->handle[DIRECT] = 0; }
static void closed_relay(void *user) { ((end *)user)->handle[RELAY] = 0; }
static fp_carrier carrier_of(end *e, int kind) {
    return kind == DIRECT ? (fp_carrier){FASTP2P_PATH_DIRECT, false, 1500, send_direct, closed_direct, e}
                          : (fp_carrier){FASTP2P_PATH_SITE_RELAY, false, 1284, send_relay, closed_relay, e};
}
static const char *secrets[] = {"one secret for both ends 0123456", "two secret for both ends 0123456",
                                "3rd secret for both ends 0123456", "4th secret for both ends 0123456"};
static void conn_up(end *e, int kind) {
    fp_conn_options o = {.services = &e->services, .self = e->server ? "node-bbbb" : "node-aaaa",
                         .peer = e->server ? "node-aaaa" : "node-bbbb",
                         .secret = (const uint8_t *)secrets[e->conns % 4], .key = test_key(e->server ? 'b' : 'a'),
                         .peer_key = test_public(e->server ? 'a' : 'b'), .client = !e->server,
                         .first = carrier_of(e, kind), .rtt = 10000000};
    CHECK(e->conn = fp_conn_new(&o, op_monotonic_ns()));
    e->handle[kind] = fp_conn_first(e->conn);
    e->id = fp_conn_id(e->conn);
    ++e->conns;
}
static void own_packets(end *e, uint64_t now) {
    static __thread uint8_t p[FP_SDWAN_MTU];
    for (unsigned size;;) {
        pthread_mutex_lock(&e->lock);
        if ((size = e->head != e->tail ? e->in[e->head % WAITING].size : 0))
            memcpy(p, e->in[e->head++ % WAITING].data, size);
        pthread_mutex_unlock(&e->lock);
        if (!size)
            break;
        fp_mesh_send(e->mesh, p, size, now);
    }
    for (uint64_t sent; (sent = (uint64_t)e->next * FP_SDWAN_MTU) < e->answered + e->window; ++e->next)
        fp_mesh_send(e->mesh, p, make(p, self_of(e), peer_of(e), 2, e->next, sent + FP_SDWAN_MTU, FP_SDWAN_MTU), now);
}
static void *end_run(void *arg) {
    end *e = arg;
    uint8_t buffer[2048];
    while (!e->stop) {
        uint64_t now = op_monotonic_ns(), at = e->conn ? fp_conn_deadline(e->conn, now) : UINT64_MAX;
        struct pollfd p[3] = {{e->wake[0], POLLIN, 0}, {wires[1].end[e->server], POLLIN, 0}, {wires[2].end[e->server], POLLIN, 0}};
        int ms = (e->conn && fp_conn_more(e->conn)) || fp_mesh_more(e->mesh) ? 0 : at <= now ? 0
                 : at - now > 100000000 ? 100 : (int)((at - now) / 1000000 + 1);
        poll(p, 3, ms);
        while (read(e->wake[0], buffer, sizeof(buffer)) > 0) {}
        now = op_monotonic_ns();
        if (e->order) {
            e->order();
            e->order = NULL;
        }
        if (e->fresh && !e->conn) {
            conn_up(e, e->fresh);
            e->fresh = 0;
        }
        int kind;
        if (e->conn && (kind = e->up)) {
            fp_carrier k = carrier_of(e, kind);
            CHECK(e->handle[kind] = fp_conn_carrier_up(e->conn, &k, e->id, 10000000, now));
            e->up = 0;
        }
        if (e->conn && (kind = e->drop)) {
            fp_conn_carrier_down(e->conn, e->handle[kind], now);
            e->drop = 0;
        }
        own_packets(e, now);
        fp_mesh_step(e->mesh, now);
        /* What the punch would do. */
        char peer[32];
        end *other = e == &A ? &B : &A;
        for (unsigned cursor = 0; e == &A && fp_services_wanted(&e->services, &cursor, peer);) {
            if (!on_demand && !strcmp(peer, "node-cccc")) { /* there is none */
                fp_services_fail(&e->services, peer, FASTP2P_EUNREACH, "peer offline");
                continue;
            }
            CHECK(!strcmp(peer, "node-bbbb"));
            if (e->offline) {
                ++e->asked;
                fp_services_fail(&e->services, peer, FASTP2P_EUNREACH, "peer offline");
                cursor = 0;
            } else if (!e->conn && !e->hold && !other->fresh && !other->conn) {
                int way = e->relay ? RELAY : DIRECT;
                if (way == RELAY && fp_services_relay(&e->services, peer) != FP_RELAY_ALLOWED)
                    continue;
                ++e->asked;
                conn_up(e, way);
                other->fresh = way;
                end_wake(other);
            }
        }
        for (kind = 1; kind < 3; ++kind)
            for (int k = 0; k < 256; ++k) {
                ssize_t size = frame_in(wires[kind].end[e->server], wires[kind].stream, buffer);
                if (size < 0)
                    break;
                if (e->conn && e->handle[kind])
                    fp_conn_receive(e->conn, e->handle[kind], buffer, (size_t)size, now);
            }
        if (e->conn && fp_conn_service(e->conn, now)) {
            fp_conn_free(e->conn);
            e->conn = NULL;
            e->id = 0;
        }
        e->kind_now = e->conn ? (int)e->conn->kind : -1;
    }
    fp_conn_free(e->conn);
    e->conn = NULL;
    return NULL;
}
/* Two members, .1 and .2, and with `more` another network behind each. */
static void configure(end *e, bool more, bool no_relay, bool member) {
    fp_sdwan *n = &e->nets[e->net ^= 1];
    memset(n, 0, sizeof(*n));
    n->address = self_of(e);
    n->no_relay = no_relay;
    n->on_demand = on_demand;
    n->peer_count = member ? 2 : 1;
    /* The order may change, the member is the same. */
    int at = member && more ? 1 : 0;
    strcpy(n->peers[0].node, "node-cccc");
    if (member)
        strcpy(n->peers[at].node, e->server ? "node-aaaa" : "node-bbbb"), strcpy(n->peers[!at].node, "node-cccc");
    fp_sdwan_route *r = n->table.routes;
    unsigned c = 0;
    r[c++] = (fp_sdwan_route){.network = self_of(e), .bits = 32, .owner = FP_SDWAN_LOCAL};
    if (member)
        r[c++] = (fp_sdwan_route){.network = peer_of(e), .bits = 32, .owner = at};
    r[c++] = (fp_sdwan_route){.network = NET(3), .bits = 32, .owner = member ? !at : 0};
    n->table.count = c;
    fp_mesh_apply(e->mesh, n);
}
static void end_up(end *e, int server) {
    memset(e, 0, sizeof(*e));
    e->server = server;
    CHECK(!pipe(e->wake) && !pthread_mutex_init(&e->lock, NULL));
    fcntl(e->wake[0], F_SETFL, O_NONBLOCK);
    fcntl(e->wake[1], F_SETFL, O_NONBLOCK);
    CHECK(e->seen = calloc(SEEN, 4));
    CHECK(e->mesh = fp_mesh_new(&(fp_mesh_host){deliver, note, e}));
    fp_services_add(&e->services, fp_mesh_ops(), e->mesh);
    configure(e, false, false, true);
}
static void all_up(int stream, unsigned delay, unsigned mbps) {
    wire_up(DIRECT, 0, delay, mbps, 1452);
    wire_up(RELAY, stream, delay * 2, mbps, 1284);
    end_up(&A, 0);
    end_up(&B, 1);
    pthread_create(&B.thread, NULL, end_run, &B);
    pthread_create(&A.thread, NULL, end_run, &A);
}
static void all_down(void) {
    A.stop = B.stop = 1;
    for (int i = 0; i < 2; ++i) {
        end *e = i ? &B : &A;
        pthread_join(e->thread, NULL);
        CHECK(!e->twice);
        fp_mesh_free(e->mesh);
        free(e->seen);
        close(e->wake[0]);
        close(e->wake[1]);
    }
    wire_down(DIRECT);
    wire_down(RELAY);
}
static void ask(end *e, void (*what)(void)) { /* runs it on the owner thread */
    e->order = what;
    end_wake(e);
    WAIT(!e->order, 5000);
}
static void path_up(int kind) {
    A.up = B.up = kind;
    end_wake(&A);
    end_wake(&B);
    WAIT(!A.up && !B.up, 2000);
}
static fp_mesh_status status;
static void look_a(void) { fp_mesh_get(A.mesh, 0, &status, op_monotonic_ns()); }
/* `count` packets in each direction, one per ms, of all sizes. */
static void both_ways(uint32_t *number, unsigned count) {
    for (unsigned i = 0; i < count; ++i, ++*number) {
        size_t size = i % 3 ? 48 + *number * 37 % (FP_SDWAN_MTU - 47) : FP_SDWAN_MTU;
        send_to(&A, NET(2), 0, *number, size);
        send_to(&B, NET(1), 1, *number, size);
        nap(1);
    }
}

/* ---- cases ---- */
static void talk_case(void) {
    uint32_t n = 0;
    all_up(0, 5, 0);
    both_ways(&n, 500);
    WAIT(A.got == 500 && B.got == 500, 1000);
    CHECK(A.conns == 1 && B.conns == 1 && !A.notes && !B.notes);
    ask(&A, look_a);
    CHECK(status.kind == FP_ROUTE_DIRECT && status.rtt > 9000000 && status.rtt < 60000000 && !status.waiting);
    CHECK(status.traffic->bytes[FP_ROUTE_DIRECT].rx > 100000 && status.traffic->bytes[FP_ROUTE_DIRECT].tx > 100000);
    printf("talk: the slowest took %llu ms, out of order %u\n", (unsigned long long)B.longest / 1000, B.disorder);
    /* For somebody who is not there, and from an address that is not the sender's. */
    send_to(&A, NET(9), 0, n, 100);
    WAIT(A.notes == 1, 1000);
    all_down();
}
/* From the relay to a direct path and back, while packets go. */
static void path_run(int stream) {
    uint32_t n = 0;
    all_up(stream, 10, 0);
    A.relay = 1;
    both_ways(&n, 300);
    CHECK(A.kind_now == FASTP2P_PATH_SITE_RELAY);
    path_up(DIRECT);
    for (int i = 0; i < 60 && A.kind_now != FASTP2P_PATH_DIRECT; ++i)
        both_ways(&n, 100);
    CHECK(A.kind_now == FASTP2P_PATH_DIRECT);
    both_ways(&n, 300);
    /* What does not arrive was dropped on purpose: a queue stood while QUIC was
     * still finding out how much the path takes. */
    WAIT(n - A.got == B.nets[1].drop_link && n - B.got == A.nets[1].drop_link, 1000);
    unsigned late = B.disorder, lost = n - A.got + n - B.got;
    CHECK(lost < 6);
    CHECK(A.gap < 250000 && B.gap < 250000);
    A.gap = B.gap = 0;
    unsigned to_a = A.got, to_b = B.got;
    wires[DIRECT].cut = 3; /* nobody says so */
    both_ways(&n, 2500);
    CHECK(A.kind_now == FASTP2P_PATH_SITE_RELAY && A.conns == 1);
    printf("path over %s: %u overtaken; when the path broke it stood still for %llu and %llu ms, %u and %u of 2500 lost\n",
           stream ? "tcp" : "udp", late, (unsigned long long)A.gap / 1000, (unsigned long long)B.gap / 1000, 2500 - (A.got - to_a), 2500 - (B.got - to_b));
    CHECK(A.gap < 2500000 && B.gap < 2500000);
    unsigned before = B.got;
    both_ways(&n, 300);
    WAIT(B.got >= before + 300, 1000);
    all_down();
}
static void path_case(void) { path_run(0); }
static void path_tcp_case(void) { path_run(1); }
/* Nothing gets through for 10 s. The link remains, old packets do not. */
static void outage_case(void) {
    uint32_t n = 0;
    all_up(0, 5, 0);
    both_ways(&n, 200);
    WAIT(B.got == 200, 1000);
    wires[DIRECT].cut = 3;
    for (int i = 0; i < 100; ++i, ++n) {
        send_to(&A, NET(2), 0, n, 500);
        nap(100);
    }
    B.longest = 0;
    unsigned before = B.got;
    wires[DIRECT].cut = 0;
    uint64_t t = us();
    WAIT(B.got > before, 4000);
    t = us() - t;
    nap(500);
    printf("outage: goes on after %llu ms, %u kept, the oldest %llu ms\n", (unsigned long long)t / 1000, B.got - before,
           (unsigned long long)B.longest / 1000);
    CHECK(A.conns == 1 && B.conns == 1 && B.longest < 6000000);
    before = B.got;
    both_ways(&n, 100);
    WAIT(B.got >= before + 100, 1000);
    all_down();
}
/* The link rests after a while, and the next packet brings another. */
static void idle_case(void) {
    uint32_t n = 0;
    idle_time = 1000000000;
    all_up(0, 5, 0);
    both_ways(&n, 20);
    WAIT(A.got == 20 && B.got == 20 && A.id, 1000);
    nap(1200);
    CHECK(A.id && B.id);
    send_to(&B, NET(1), 1, n++, 100); /* one direction is enough to stay */
    nap(1500);
    CHECK(A.id && B.id);
    WAIT(!A.id && !B.id, 4000);
    ask(&A, look_a);
    CHECK(status.kind == FP_ROUTE_NONE && !status.failure && !status.waiting);
    nap(300);
    CHECK(A.conns == 1); /* and not without a reason */
    send_to(&A, NET(2), 0, n++, 100);
    WAIT(B.got == 21, 1000);
    CHECK(A.conns == 2);
    all_down();
}
/* One that is to be kept is made without a packet, and stays. */
static void keep_case(void) {
    uint32_t n = 0;
    idle_time = 1000000000;
    on_demand = 0;
    status = (fp_mesh_status){0};
    all_up(0, 5, 0);
    for (int i = 0; i < 100 && status.kind != FP_ROUTE_DIRECT; ++i) {
        nap(20);
        ask(&A, look_a);
    }
    CHECK(status.kept && status.kind == FP_ROUTE_DIRECT);
    nap(6000);
    CHECK(A.id && B.id && A.conns == 1 && B.conns == 1 && !A.got && !B.got);
    send_to(&A, NET(2), 0, n++, 100);
    WAIT(B.got == 1, 1000);
    all_down();
    on_demand = 1;
    idle_time = UINT64_C(30000000000);
}
static void wake_online(void) { fp_mesh_online(A.mesh, "node-bbbb"); }
static void wake_only(void) { CHECK(!fp_mesh_wake(A.mesh, "node-bbbb", op_monotonic_ns()) && fp_mesh_wake(A.mesh, "nobody", 0)); }
static void offline_case(void) {
    all_up(0, 5, 0);
    A.offline = 1;
    send_to(&A, NET(2), 0, 0, 100);
    uint64_t begin = us();
    WAIT(A.asked == 1 && A.notes, 1000);
    for (uint32_t n = 1; n < 20; ++n) {
        send_to(&A, NET(2), 0, n, 100);
        nap(20);
    }
    CHECK(A.asked <= 1 + (us() - begin) / 1000000); /* not for every packet, however slow this computer is */
    ask(&A, look_a);
    CHECK(status.failure && !strcmp(status.failure, "offline") && status.kind == FP_ROUTE_NONE);
    A.offline = 0;
    ask(&A, wake_online);
    send_to(&A, NET(2), 0, 100, 100);
    WAIT(B.got == 1, 500);
    all_down();
    all_up(0, 5, 0);
    ask(&A, wake_only);
    WAIT(A.kind_now == FASTP2P_PATH_DIRECT, 1000);
    CHECK(!B.got);
    all_down();
}
/* Relay: forbid. */
static void strict_a(void) { configure(&A, false, true, true); }
static void loose_a(void) { configure(&A, false, false, true); }
static void forbid_case(void) {
    uint32_t n = 0;
    all_up(0, 5, 0);
    ask(&A, strict_a);
    A.relay = 1;
    send_to(&A, NET(2), 0, n++, 100);
    nap(300);
    CHECK(!A.conns && !B.got);
    A.relay = 0; /* found a direct path */
    end_wake(&A);
    WAIT(B.got == 1, 1000);
    /* It breaks, and the link goes on through the relay for others. */
    path_up(RELAY);
    nap(300);
    wires[DIRECT].cut = 3;
    A.drop = B.drop = DIRECT;
    end_wake(&A);
    end_wake(&B);
    WAIT(A.kind_now == FASTP2P_PATH_SITE_RELAY && B.kind_now == FASTP2P_PATH_SITE_RELAY, 3000);
    nap(100);
    send_to(&A, NET(2), 0, n++, 100);
    nap(500);
    CHECK(B.got == 1);
    wires[DIRECT].cut = 0;
    path_up(DIRECT);
    WAIT(A.kind_now == FASTP2P_PATH_DIRECT, 15000);
    unsigned held = B.got; /* the packet may have become too old */
    send_to(&A, NET(2), 0, n++, 100);
    WAIT(B.got > held && A.kind_now == FASTP2P_PATH_DIRECT, 1000);
    ask(&A, loose_a);
    all_down();
}
static void grow_a(void) { configure(&A, true, false, true); }
static void grow_b(void) { configure(&B, true, false, true); }
static void expel_a(void) { configure(&A, false, false, false); }
/* A new configuration does not disturb those that remain. */
static void config_case(void) {
    uint32_t n = 0;
    all_up(0, 5, 0);
    both_ways(&n, 200);
    ask(&A, grow_a);
    both_ways(&n, 200);
    ask(&B, grow_b);
    both_ways(&n, 200);
    WAIT(A.got == 600 && B.got == 600, 1000);
    CHECK(A.conns == 1 && !A.notes && !B.notes);
    ask(&A, expel_a);
    unsigned a = A.got, b = B.got;
    for (int i = 0; i < 20; ++i, ++n) {
        send_to(&B, NET(1), 1, n, 100);
        send_to(&A, NET(2), 0, n, 100);
        nap(5);
    }
    nap(200);
    CHECK(A.got == a && B.got == b && A.notes && !A.nets[A.net].rx_from_peer);
    all_down();
}
/* A window of 1 MB, as TCP would have it. */
static unsigned rate(unsigned window, unsigned ms) {
    A.window = window;
    end_wake(&A);
    nap(500);
    uint64_t bytes = B.bytes, t = us();
    nap(ms);
    return (unsigned)((B.bytes - bytes) * 8 / (us() - t));
}
/* With checks in all of its code it is the computer that sets the rate. */
#if defined(__SANITIZE_ADDRESS__)
enum { EXPECTED = 40 };
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
enum { EXPECTED = 40 };
#else
enum { EXPECTED = 70 };
#endif
#else
enum { EXPECTED = 70 };
#endif
static void rate_case(void) {
    all_up(0, 5, 100);
    unsigned got = 0;
    for (int i = 0; i < 3 && got <= EXPECTED; ++i) { /* the computer may have stood still */
        B.longest = 0;
        got = rate(400 * 1024, 2500);
        printf("rate: %u of 100 Mbit/s, waits up to %llu ms\n", got, (unsigned long long)B.longest / 1000);
    }
    CHECK(got > EXPECTED);
    all_down();
    all_up(0, 0, 0);
    got = rate(1024 * 1024, 2000);
    printf("rate: %u Mbit/s without a limit\n", got);
    CHECK(got > 200);
    all_down();
}
int main(int argc, char **argv) {
    static const struct { const char *name; void (*run)(void); } cases[] = {
        {"talk", talk_case}, {"path", path_case}, {"path-tcp", path_tcp_case}, {"outage", outage_case}, {"idle", idle_case}, {"keep", keep_case},
        {"offline", offline_case}, {"forbid", forbid_case}, {"config", config_case}, {"rate", rate_case},
    };
    signal(SIGPIPE, SIG_IGN);
    CHECK(!op_platform_init());
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
        if (argc < 2 || !strcmp(argv[1], cases[i].name)) {
            cases[i].run();
            if (argc > 1)
                return 0;
        }
    return argc > 1;
}
