/* The connection to a peer, on two simulated carriers, while files, video and
 * input run over the public session interface. Conn.c is included to reach
 * its state: some cases need a move that the policy would not choose. */
#include <stdint.h>
static uint64_t idle_time = UINT64_C(30000000000);
#define IDLE_TIME idle_time
#include "keys.h"
#include "../src/conn.c"
#include "session.h"
#include "platform.h"
#include "wire.h"
#include <arpa/inet.h>
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAILED %s:%d: %s\n", __FILE__, __LINE__, #x); exit(1); } } while (0)
static uint64_t us(void) { return op_monotonic_ns() / 1000; }
static void nap(unsigned ms) { usleep(ms * 1000); }

/* ---- the two paths ---- */
enum { DIRECT = 1, RELAY = 2, SLOTS = 16384 };
typedef struct { uint64_t at; int to, size; uint8_t data[1500]; } packet;
typedef struct {
    int end[2], mid[2]; /* endpoint side, middle side */
    int stream;         /* ordered and reliable, like a relay over TCP */
    _Atomic unsigned delay_us, loss_permille, largest, cut, mbps, oversized, forge, forged, echo, divert;
    _Atomic int stop;
    packet *queue;
    pthread_t thread;
} wire;
static wire wires[3];
static ssize_t frame_in(int fd, int stream, uint8_t *data) {
    uint8_t head[2];
    if (!stream)
        return recv(fd, data, 1500, 0);
    if (recv(fd, head, 2, MSG_PEEK) != 2)
        return -1;
    int size = head[0] << 8 | head[1], have = 0;
    CHECK(size > 0 && size <= 1500);
    if (ioctl(fd, FIONREAD, &have) || have < size + 2)
        return -1;
    CHECK(recv(fd, head, 2, 0) == 2 && recv(fd, data, (size_t)size, 0) == size);
    return size;
}
/* 0 sent, 1 busy. A frame is written whole or not at all. */
static int frame_out(int fd, int stream, const uint8_t *data, size_t size) {
    if (!stream)
        return send(fd, data, size, 0) == (ssize_t)size ? 0 : 1;
    uint8_t b[1502] = {(uint8_t)(size >> 8), (uint8_t)size};
    memcpy(b + 2, data, size);
    for (size_t at = 0; at < size + 2;) {
        ssize_t n = send(fd, b + at, size + 2 - at, 0);
        if (n > 0)
            at += (size_t)n;
        else if (!at)
            return 1;
        else
            poll(&(struct pollfd){fd, POLLOUT, 0}, 1, 1);
    }
    return 0;
}
static void *wire_run(void *arg) {
    wire *w = arg;
    unsigned head = 0, tail = 0, seed = 7;
    uint64_t busy[2] = {0}, last[2] = {0};
    while (!w->stop) {
        struct pollfd p[2] = {{w->mid[0], POLLIN, 0}, {w->mid[1], POLLIN, 0}};
        poll(p, 2, head != tail ? 0 : 1);
        for (int from = 0; from < 2; ++from)
            for (int n = 0; n < 64 && tail - head < SLOTS; ++n) {
                packet *q = &w->queue[tail % SLOTS];
                ssize_t size = frame_in(w->mid[from], w->stream, q->data);
                if (size <= 0)
                    break;
                q->size = (int)size;
                seed = seed * 1103515245u + 12345u;
                int lost = (seed >> 16) % 1000 < w->loss_permille;
                if (size > (ssize_t)w->largest) {
                    ++w->oversized;
                    continue;
                }
                if (w->cut & (1u << from) || (lost && !w->stream))
                    continue;
                if (w->echo && q->size > 4 && (q->data[0] == PING || q->data[0] == PONG)) {
                    /* Nothing arrives, but heartbeats come back to the sender
                     * and old ones reach the receiver again. */
                    static uint8_t old[2][64][SIGNAL_SIZE];
                    static unsigned count[2];
                    frame_out(w->mid[from], w->stream, q->data, (size_t)size);
                    if (w->echo == 1)
                        memcpy(old[from][count[from]++ % 64], q->data, SIGNAL_SIZE);
                    else if (count[from]) /* one each, or they would multiply */
                        frame_out(w->mid[!from], w->stream, old[from][count[from]++ % 64], SIGNAL_SIZE);
                }
                if (w->echo == 2)
                    continue;
                uint64_t now = us(), queued = w->stream ? 400000 : 50000;
                if (w->mbps) {
                    busy[from] = busy[from] > now * 1000 ? busy[from] : now * 1000;
                    if (busy[from] > (now + queued) * 1000 && !w->stream)
                        continue;
                    busy[from] += (uint64_t)size * 8000 / w->mbps;
                    now = busy[from] / 1000;
                }
                q->at = now + w->delay_us + (lost ? 3 * w->delay_us : 0);
                if (w->stream && q->at < last[from])
                    q->at = last[from]; /* everything behind a lost segment waits */
                last[from] = q->at;
                q->to = !from;
                ++tail;
            }
        for (; head != tail && w->queue[head % SLOTS].at <= us(); ++head) {
            packet *q = &w->queue[head % SLOTS];
            if (w->cut & (2u >> q->to))
                continue;
            if (w->divert && q->data[0] == DATA && ++w->divert % 50 == 0) { /* not copied, but moved elsewhere */
                frame_out(wires[RELAY].mid[q->to], wires[RELAY].stream, q->data, (size_t)q->size);
                continue;
            }
            while (frame_out(w->mid[q->to], w->stream, q->data, (size_t)q->size) && w->stream && !w->stop)
                usleep(50);
            if (w->forge && q->size > 4 && q->data[0] == DATA && !(q->data[4] & 0x80)) {
                q->data[3] = (uint8_t)(q->data[3] + 1 + w->forged++ % 8); /* seen before, now under one of the next ids */
                if (w->forged & 1)
                    q->data[q->size - 1] ^= 1;
                frame_out(w->mid[q->to], w->stream, q->data, (size_t)q->size);
            }
        }
    }
    return NULL;
}
static void wire_up(int kind, int stream, unsigned delay_ms, unsigned mbps, unsigned largest) {
    wire *w = &wires[kind];
    memset(w, 0, sizeof(*w));
    w->queue = malloc(SLOTS * sizeof(packet));
    w->stream = stream;
    w->delay_us = delay_ms * 1000;
    w->mbps = mbps;
    w->largest = largest;
    for (int i = 0; i < 2; ++i) {
        int s[2], size = 1 << 20;
        CHECK(!socketpair(AF_UNIX, stream ? SOCK_STREAM : SOCK_DGRAM, 0, s));
        for (int k = 0; k < 2; ++k) {
            setsockopt(s[k], SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
            setsockopt(s[k], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
            fcntl(s[k], F_SETFL, O_NONBLOCK);
        }
        w->end[i] = s[0];
        w->mid[i] = s[1];
    }
    pthread_create(&w->thread, NULL, wire_run, w);
}
static void wire_down(int kind) {
    wire *w = &wires[kind];
    w->stop = 1;
    pthread_join(w->thread, NULL);
    for (int i = 0; i < 2; ++i) {
        close(w->end[i]);
        close(w->mid[i]);
    }
    free(w->queue);
}

/* ---- one end ---- */
typedef struct {
    fp_session_hub *hub;
    fp_services services;
    int server, wake[2];
    fp_conn *conn;
    fp_carrier carrier[3];
    uint32_t handle[3];
    int sent_after[3]; /* closed: nothing may be sent any more */
    pthread_t thread;
    /* orders to the owner thread: a carrier kind, or 1 */
    _Atomic int stop, up, drop, want, reuse, fresh, kill, vanish;
    int only; /* the one wire this end reads, 0: both */
    _Atomic int ready, ended, code, sought, conns, epoch;
    _Atomic unsigned kind, moves, taken, closed, rejected;
    _Atomic uint64_t moved_at, id, named; /* named: what the peer says its connection is */
    const char *secret;
    char key, expects; /* names of keys, see keys.h */
    char why[128];
} end;
struct fastp2p_client { end e; };
static fastp2p_client A, B; /* A is the QUIC client, side 0 */
fp_session_hub *fp_client_hub(fastp2p_client *c) { return c->e.hub; }
static void end_wake(void *user) { if (write(((end *)user)->wake[1], "x", 1) < 0) {} }
static int carrier_send(end *e, int kind, const uint8_t *data, size_t size) {
    CHECK(!e->sent_after[kind] && data[1] == VERSION && data[2] & 0x80);
    return frame_out(wires[kind].end[e->server], wires[kind].stream, data, size);
}
static int send_direct(void *user, const uint8_t *data, size_t size) { return carrier_send(user, DIRECT, data, size); }
static int send_relay(void *user, const uint8_t *data, size_t size) { return carrier_send(user, RELAY, data, size); }
static void closed_direct(void *user) { end *e = user; ++e->closed; e->sent_after[DIRECT] = 1; e->handle[DIRECT] = 0; }
static void closed_relay(void *user) { end *e = user; ++e->closed; e->sent_after[RELAY] = 1; e->handle[RELAY] = 0; }
static fp_carrier carrier_of(end *e, int kind) {
    e->sent_after[kind] = 0;
    return kind == DIRECT ? (fp_carrier){FASTP2P_PATH_DIRECT, 1500, send_direct, closed_direct, e}
                          : (fp_carrier){FASTP2P_PATH_SITE_RELAY, 1284, send_relay, closed_relay, e};
}
static void conn_up(end *e, int first) {
    fp_conn_options o = {.services = &e->services, .self = e->server ? "node-bbbb" : "node-aaaa",
                         .peer = e->server ? "node-aaaa" : "node-bbbb", .secret = (const uint8_t *)e->secret,
                         .key = test_key(e->key), .peer_key = test_public(e->expects),
                         .client = !e->server, .first = carrier_of(e, first), .rtt = 10000000};
    o.first.mtu = 1203;
    CHECK(!fp_conn_new(&o, op_monotonic_ns()));
    o.first = carrier_of(e, first);
    CHECK(e->conn = fp_conn_new(&o, op_monotonic_ns()));
    e->handle[first] = fp_conn_first(e->conn);
    e->id = fp_conn_id(e->conn);
    e->kind = (unsigned)first;
    e->ready = e->ended = 0;
    ++e->taken;
    ++e->conns;
}
/* Make the policy choose this carrier next, by a planned move. */
static void prefer(end *e, int kind) {
    fp_pathset *ps = &e->conn->paths;
    for (unsigned i = 0; i < FP_PATHSET_MAX; ++i)
        if (ps->c[i].handle) {
            ps->c[i].rank = ps->c[i].handle == e->handle[kind];
            ps->c[i].alive_since = 0;
            ps->c[i].forced = 0;
        }
    ps->upgrade_at = 0;
}
static void orders(end *e, uint64_t now) {
    int kind;
    if ((kind = e->up)) {
        fp_carrier k = carrier_of(e, kind);
        e->handle[kind] = fp_conn_carrier_up(e->conn, &k, e->named, 10000000, now);
        e->taken += e->handle[kind] != 0;
        e->up = 0;
    }
    if ((kind = e->drop)) {
        fp_conn_carrier_down(e->conn, e->handle[kind], now);
        e->drop = 0;
    }
    if ((kind = e->want)) {
        prefer(e, kind);
        e->want = 0;
    }
    if (e->reuse) { /* an id from the past must not move anything */
        opq *q = e->conn->q;
        uint32_t before = opq_path_current(q)->id;
        for (uint32_t id = 0; id <= e->conn->last_id; id += id < 0x7f00 ? 0x100 : 1) {
            opq_path p = path_of(find(e->conn, e->handle[1 + (id & 1)]), id);
            CHECK(opq_path_migrate(q, &p, id & 1) == -1);
        }
        CHECK(opq_path_current(q)->id == before);
        e->reuse = 0;
    }
}
static void *end_run(void *arg) {
    end *e = arg;
    uint8_t buffer[2048];
    while (!e->stop) {
        struct pollfd p[3] = {{e->wake[0], POLLIN, 0}, {wires[1].end[e->server], POLLIN, 0}, {wires[2].end[e->server], POLLIN, 0}};
        uint64_t now = op_monotonic_ns(), at = e->conn ? fp_conn_deadline(e->conn, now) : UINT64_MAX;
        /* Only what the interface promises wakes it, except for orders. */
        poll(p, 3, e->conn && fp_conn_more(e->conn) ? 0 : at <= now ? 0 : at - now > 5000000 ? 5 : (int)((at - now) / 1000000 + 1));
        while (read(e->wake[0], buffer, sizeof(buffer)) > 0) {}
        now = op_monotonic_ns();
        if (e->vanish && e->conn) { /* killed: no goodbye */
            e->conn->ready = false;
            fp_conn_free(e->conn);
            e->conn = NULL;
            e->id = 0;
            e->vanish = 0;
        }
        if (e->kill && e->conn) {
            fp_conn_end(e->conn, e->kill, "test", now);
            e->kill = 0;
        }
        if (e->fresh && !e->conn) {
            conn_up(e, e->fresh);
            e->fresh = 0;
        }
        if (e->conn)
            orders(e, now);
        fp_hub_service(e->hub, now);
        for (int kind = 1; kind < 3; ++kind)
            for (int n = 0; n < 128 && (!e->only || e->only == kind); ++n) {
                ssize_t size = frame_in(wires[kind].end[e->server], wires[kind].stream, buffer);
                if (size < 0)
                    break;
                if (e->conn && e->handle[kind])
                    fp_conn_receive(e->conn, e->handle[kind], buffer, (size_t)size, now);
            }
        if (e->conn) {
            int rc = fp_conn_service(e->conn, now);
            fp_conn_status st = fp_conn_get(e->conn, now);
            CHECK(st.ended == (rc != 0));
            unsigned kind = e->conn->kind == FASTP2P_PATH_DIRECT ? DIRECT : RELAY;
            if (kind != e->kind) {
                e->kind = kind;
                e->moved_at = us();
                ++e->moves;
            }
            unsigned rejected = 0;
            for (unsigned i = 0; i < FP_PATHSET_MAX; ++i)
                rejected += e->conn->paths.c[i].fails;
            e->rejected = rejected > e->rejected ? rejected : e->rejected;
            e->sought |= st.seek;
            if (rc) {
                snprintf(e->why, sizeof(e->why), "%s", st.reason);
                e->code = st.code;
                e->id = 0;
                fp_conn_free(e->conn);
                e->conn = NULL;
                e->ended = 1;
            } else {
                e->ready = st.open;
            }
        }
        fp_hub_dispatch(e->hub);
    }
    fp_conn_free(e->conn);
    e->conn = NULL;
    CHECK(e->taken == e->closed); /* each one once */
    fp_hub_online(e->hub, false);
    return NULL;
}
static char a_expects = 'b', b_expects = 'a';
static void end_up(end *e, int server, int first) {
    memset(e, 0, sizeof(*e));
    e->server = server;
    e->secret = "one secret for both ends 0123456";
    e->key = server ? 'b' : 'a';
    e->expects = server ? b_expects : a_expects;
    CHECK(!pipe(e->wake));
    fcntl(e->wake[0], F_SETFL, O_NONBLOCK);
    fcntl(e->wake[1], F_SETFL, O_NONBLOCK);
    CHECK(e->hub = fp_hub_new(end_wake, e));
    fp_services_add(&e->services, fp_hub_ops(), e->hub);
    fp_hub_online(e->hub, true);
    if (first)
        conn_up(e, first);
    pthread_create(&e->thread, NULL, end_run, e);
}
static void end_down(end *e) {
    e->stop = 1;
    pthread_join(e->thread, NULL);
    fp_hub_free(e->hub);
    close(e->wake[0]);
    close(e->wake[1]);
}
#define WAIT(cond, ms) do { uint64_t until_ = us() + (ms) * 1000u; while (!(cond) && us() < until_) nap(1); CHECK(cond); } while (0)
/* A new way to the peer, found at both ends. */
static void carrier_up(int kind) {
    A.e.named = B.e.id;
    B.e.named = A.e.id;
    A.e.up = B.e.up = kind;
    WAIT(!A.e.up && !B.e.up, 2000);
}

/* ---- load ---- */
enum { VIDEO = 1, INPUT = 2, FILE_UP = 3, FILE_DOWN = 4, VIDEO_SIZE = 1152 };
typedef struct { uint32_t seq; uint64_t sent; } stamp;
typedef struct {
    fastp2p_session *s;
    uint8_t id;
    _Atomic uint64_t count, sent, highest, last_at, gap, late; /* gap and late since the last reset */
    pthread_t thread;
} flow;
static _Atomic int stopping, drained;
static flow video_tx, video_rx, input_tx, input_rx, up_tx, up_rx, down_tx, down_rx;
static uint8_t pattern(uint64_t i) { return (uint8_t)(i * 2654435761u >> 13); }
static void *datagram_tx(void *arg) { /* video: 60 bursts of 8 a second. input: 100 a second */
    flow *f = arg;
    uint8_t b[VIDEO_SIZE] = {0};
    uint32_t seq = 0;
    for (uint64_t next = us(); !stopping; next += f->id == VIDEO ? 16667 : 10000) {
        for (int i = 0; i < (f->id == VIDEO ? 8 : 1); ++i) {
            stamp st = {seq, us()};
            memcpy(b, &st, sizeof(st));
            fastp2p_slice x = {.body = b, .body_size = f->id == VIDEO ? VIDEO_SIZE : 32};
            size_t queued = 0;
            if (fastp2p_datagram_send(f->s, f->id, &x, 1, &queued) == 0 && queued) {
                ++seq;
                ++f->count;
            }
        }
        uint64_t now = us();
        if (next > now)
            usleep((useconds_t)(next - now));
    }
    return NULL;
}
static void *datagram_rx(void *arg) {
    flow *f = arg;
    uint8_t b[2048];
    while (!drained) {
        fastp2p_datagram d = {.data = b, .capacity = sizeof(b)};
        int n = fastp2p_datagram_recv(f->s, f->id, &d, 1, 100);
        if (n < 0 && n != FASTP2P_ETIMEDOUT && n != FASTP2P_EAGAIN)
            break;
        if (n <= 0)
            continue;
        stamp st;
        memcpy(&st, b, sizeof(st));
        uint64_t now = us();
        if (f->last_at && now - f->last_at > f->gap)
            f->gap = now - f->last_at;
        if (now - st.sent > f->late)
            f->late = now - st.sent;
        f->last_at = now;
        ++f->count;
    }
    return NULL;
}
static void *stream_tx(void *arg) {
    flow *f = arg;
    uint8_t *b = malloc(65536);
    uint64_t at = 0;
    int rv = 0;
    while (!stopping && !rv) {
        size_t done = 0;
        for (size_t i = 0; i < 65536; ++i)
            b[i] = pattern(at + i);
        rv = fastp2p_stream_write(f->s, f->id, b, 65536, &done, 200);
        if (rv == FASTP2P_ETIMEDOUT || rv == FASTP2P_EAGAIN)
            rv = 0;
        at += done;
        f->count = at;
    }
    fastp2p_channel_finish(f->s, f->id);
    free(b);
    return NULL;
}
static void *stream_rx(void *arg) {
    flow *f = arg;
    uint8_t *b = malloc(65536);
    for (uint64_t at = 0;;) {
        size_t done = 0;
        int rv = fastp2p_stream_read(f->s, f->id, b, 65536, &done, 60000);
        for (size_t i = 0; i < done; ++i)
            CHECK(b[i] == pattern(at + i));
        at += done;
        f->count = at;
        if (done)
            f->last_at = us();
        if (rv)
            break;
    }
    free(b);
    return NULL;
}
static void flow_start(flow *f, fastp2p_session *s, int id, void *(*run)(void *)) {
    memset(f, 0, sizeof(*f));
    f->s = s;
    f->id = (uint8_t)id;
    pthread_create(&f->thread, NULL, run, f);
}
static fastp2p_session *sa, *sb;
static void both(int id, int kind, int priority) {
    fastp2p_channel_options o = {.struct_size = sizeof(o), .id = (uint8_t)id, .kind = (fastp2p_channel_kind)kind, .priority = (fastp2p_priority)priority};
    CHECK(!fastp2p_channel_open(sa, &o) && !fastp2p_channel_open(sb, &o));
}
static unsigned recover_ms;
static void sessions(void) {
    fastp2p_listen_options lo = {.struct_size = sizeof(lo), .service = "test.switch"};
    fastp2p_listener *l = NULL;
    CHECK(!fastp2p_listen(&B, &lo, &l));
    fastp2p_connect_options o = {.struct_size = sizeof(o), .peer_node = "node-bbbb", .service = "test.switch", .recover_ms = recover_ms};
    CHECK(!fastp2p_session_connect(&A, &o, &sa));
    CHECK(!fastp2p_listener_next(l, 5000, &sb) && !fastp2p_session_accept(sb));
    CHECK(fastp2p_session_wait(sa, FASTP2P_ON_OPEN, 5000) & FASTP2P_ON_OPEN);
    fastp2p_listener_release(l);
}
static void ends(int first) {
    end_up(&B.e, 1, first);
    end_up(&A.e, 0, first);
    WAIT(A.e.ready && B.e.ready, 10000);
}
static void begin(int first) {
    stopping = drained = 0;
    ends(first);
    sessions();
    carrier_up(first == DIRECT ? RELAY : DIRECT);
    if (first == RELAY) /* else the policy would take the better one */
        A.e.want = RELAY;
    both(VIDEO, FASTP2P_CHANNEL_DATAGRAM, FASTP2P_PRIORITY_MEDIA);
    both(INPUT, FASTP2P_CHANNEL_DATAGRAM, FASTP2P_PRIORITY_REALTIME);
    both(FILE_UP, FASTP2P_CHANNEL_STREAM, FASTP2P_PRIORITY_BULK);
    both(FILE_DOWN, FASTP2P_CHANNEL_STREAM, FASTP2P_PRIORITY_BULK);
    flow_start(&video_rx, sa, VIDEO, datagram_rx);
    flow_start(&input_rx, sb, INPUT, datagram_rx);
    flow_start(&up_rx, sb, FILE_UP, stream_rx);
    flow_start(&down_rx, sa, FILE_DOWN, stream_rx);
    flow_start(&video_tx, sb, VIDEO, datagram_tx);
    flow_start(&input_tx, sa, INPUT, datagram_tx);
    flow_start(&up_tx, sa, FILE_UP, stream_tx);
    flow_start(&down_tx, sb, FILE_DOWN, stream_tx);
}
static uint64_t mark_bytes, mark_at;
static void mark(void) {
    video_rx.gap = input_rx.gap = video_rx.late = input_rx.late = 0;
    mark_bytes = up_rx.count + down_rx.count;
    mark_at = us();
}
static void report(const char *what) {
    double seconds = (double)(us() - mark_at) / 1e6;
    uint64_t vg = us() - video_rx.last_at, ig = us() - input_rx.last_at;
    vg = vg > video_rx.gap ? vg : video_rx.gap;
    ig = ig > input_rx.gap ? ig : input_rx.gap;
    printf("  %-34s on %-6s | longest gap: video %5.0f ms, input %5.0f ms | worst delay: input %5.0f ms | files %6.1f Mbit/s\n",
           what, A.e.kind == DIRECT ? "direct" : "relay", (double)vg / 1e3, (double)ig / 1e3, (double)input_rx.late / 1e3,
           (double)(up_rx.count + down_rx.count - mark_bytes) * 8 / seconds / 1e6);
    fflush(stdout);
}
/* Ask for a planned move and wait until both ends use the new path. */
static int switch_to(int kind) {
    mark();
    uint64_t from = us();
    A.e.want = kind;
    while ((A.e.kind != (unsigned)kind || B.e.kind != (unsigned)kind) && us() < from + 5000000)
        usleep(200);
    int ok = A.e.kind == (unsigned)kind && B.e.kind == (unsigned)kind;
    if (ok)
        printf("  moved to %s after %.0f ms (client), %.0f ms (server)\n", kind == DIRECT ? "direct" : "relay",
               (double)(A.e.moved_at - from) / 1e3, (double)(B.e.moved_at - from) / 1e3);
    else
        printf("  NOT moved to %s: client on %u, server on %u, refused %u\n", kind == DIRECT ? "direct" : "relay", A.e.kind, B.e.kind, A.e.rejected);
    return ok;
}
static void down(void) {
    end_down(&A.e);
    end_down(&B.e);
    fastp2p_session_release(sa);
    fastp2p_session_release(sb);
    sa = sb = NULL;
    wire_down(DIRECT);
    wire_down(RELAY);
}
static void done(void) {
    stopping = 1;
    flow *tx[] = {&video_tx, &input_tx, &up_tx, &down_tx};
    for (int i = 0; i < 4; ++i)
        pthread_join(tx[i]->thread, NULL);
    pthread_join(up_rx.thread, NULL);
    pthread_join(down_rx.thread, NULL);
    nap(300);
    drained = 1;
    pthread_join(video_rx.thread, NULL);
    pthread_join(input_rx.thread, NULL);
    fastp2p_session_info i = {.struct_size = sizeof(i)};
    fastp2p_session_stats st = {.struct_size = sizeof(st)};
    CHECK(!fastp2p_session_get_info(sa, &i) && !fastp2p_session_get_stats(sa, &st));
    printf("  files: up %llu of %llu bytes, down %llu of %llu, contents checked\n",
           (unsigned long long)up_rx.count, (unsigned long long)up_tx.count, (unsigned long long)down_rx.count, (unsigned long long)down_tx.count);
    printf("  datagrams not delivered: video %.2f%% (%llu), input %.2f%% (%llu)\n",
           100.0 * (double)(video_tx.count - video_rx.count) / (double)video_tx.count, (unsigned long long)(video_tx.count - video_rx.count),
           100.0 * (double)(input_tx.count - input_rx.count) / (double)input_tx.count, (unsigned long long)(input_tx.count - input_rx.count));
    printf("  moves %u, refused %u, path epoch %llu, too large for the relay %u\n", A.e.moves, A.e.rejected,
           (unsigned long long)st.path_epoch, wires[RELAY].oversized);
    CHECK(i.state == FASTP2P_SESSION_OPEN && !A.e.ended && !B.e.ended);
    CHECK(up_rx.count == up_tx.count && down_rx.count == down_tx.count);
    CHECK(A.e.conns == 1 && B.e.conns == 1 && !wires[RELAY].oversized);
    down();
    puts("  same connection, same session: ok");
}
static void wires_up(int stream) {
    wire_up(DIRECT, 0, 5, 100, 1500);
    wire_up(RELAY, stream, 40, 20, 1284);
}
static void planned(int stream) {
    wires_up(stream);
    begin(RELAY);
    nap(1500), mark(), nap(1500), report("steady");
    for (int i = 0; i < 2; ++i) {
        CHECK(switch_to(DIRECT));
        nap(2000), report("2 s around the move");
        mark(), nap(1500), report("steady");
        CHECK(switch_to(RELAY));
        nap(2000), report("2 s around the move");
        mark(), nap(1500), report("steady");
    }
    done();
}
static void blackhole(int stream, unsigned cut) { /* bit 0: from the client, bit 1: from the server */
    wires_up(stream);
    begin(DIRECT);
    for (int i = 0; i < 2; ++i) {
        nap(1500), mark(), nap(1000), report("steady");
        mark();
        wires[DIRECT].cut = cut;
        nap(3000), report("direct cut, 3 s");
        CHECK(A.e.kind == RELAY && B.e.kind == RELAY);
        wires[DIRECT].cut = 0;
        CHECK(switch_to(DIRECT));
        nap(2000), report("direct back, 2 s");
    }
    done();
}
/* Heartbeats pass on the direct path, full-sized packets do not. */
static void narrow(void) {
    wires_up(0);
    begin(RELAY);
    nap(1500), mark(), nap(1500), report("steady");
    wires[DIRECT].largest = 600;
    mark();
    A.e.want = DIRECT;
    uint64_t from = us();
    WAIT(A.e.rejected, 15000);
    printf("  the narrow path was given up after %.0f ms\n", (double)(us() - from) / 1e3);
    report("tried a narrow direct path");
    CHECK(A.e.kind == RELAY && B.e.kind == RELAY);
    /* It is all that is left for a while, and must not trap the connection. */
    wires[RELAY].cut = 3;
    nap(1500);
    CHECK(A.e.kind == DIRECT);
    wires[RELAY].cut = 0;
    from = us();
    WAIT(A.e.kind == RELAY && B.e.kind == RELAY, 5000);
    printf("  back on the relay %.0f ms after it returned\n", (double)(us() - from) / 1e3);
    wires[DIRECT].largest = 1500;
    CHECK(switch_to(DIRECT));
    nap(1500), report("direct works, 1.5 s");
    done();
}
static fastp2p_session_info info(fastp2p_session *s) {
    fastp2p_session_info i = {.struct_size = sizeof(i)};
    CHECK(!fastp2p_session_get_info(s, &i));
    return i;
}
static int state(fastp2p_session *s) { return info(s).state; }
static void cut(unsigned both_ways) { wires[DIRECT].cut = wires[RELAY].cut = both_ways; }
static void outage(unsigned seconds) {
    wires_up(0);
    begin(DIRECT);
    nap(1500);
    CHECK(!A.e.sought && !B.e.sought);
    fastp2p_session_wait(sa, FASTP2P_ON_RECOVERY, 0);
    uint64_t from = us();
    cut(3);
    WAIT(state(sa) == FASTP2P_SESSION_RECOVERING && state(sb) == FASTP2P_SESSION_RECOVERING, 3500);
    printf("  both ends report the outage after %.0f ms\n", (double)(us() - from) / 1e3);
    CHECK(us() - from > 2000000);
    WAIT(A.e.sought && B.e.sought, 100);
    CHECK(fastp2p_session_wait(sa, FASTP2P_ON_RECOVERY, 0) == FASTP2P_ON_RECOVERY);
    uint8_t byte = 1;
    fastp2p_slice x = {.body = &byte, .body_size = 1};
    CHECK(fastp2p_datagram_send(sa, INPUT, &x, 1, NULL) == FASTP2P_EAGAIN);
    CHECK(fastp2p_datagram_send(sb, VIDEO, &x, 1, NULL) == FASTP2P_EAGAIN);
    fastp2p_session_wait(sa, FASTP2P_ON_WRITABLE, 0);
    nap(seconds * 1000 - (unsigned)((us() - from) / 1000));
    CHECK(state(sa) == FASTP2P_SESSION_RECOVERING && state(sb) == FASTP2P_SESSION_RECOVERING);
    input_rx.late = video_rx.late = 0;
    wires[RELAY].cut = 0;
    uint64_t at = us(), files = up_rx.count + down_rx.count;
    while ((input_rx.last_at < at || video_rx.last_at < at || up_rx.count + down_rx.count == files) && us() < at + 20000000)
        nap(1);
    printf("  everything cut for %u s, then only the relay returns: data flows after %.0f ms\n", seconds, (double)(us() - at) / 1e3);
    CHECK(us() < at + 3000000);
    CHECK(fastp2p_session_wait(sa, FASTP2P_ON_WRITABLE | FASTP2P_ON_RECOVERY, 1000) > 0);
    CHECK(state(sa) == FASTP2P_SESSION_OPEN && state(sb) == FASTP2P_SESSION_OPEN);
    printf("  oldest after the outage: video %.0f ms, input %.0f ms\n", (double)video_rx.late / 1e3, (double)input_rx.late / 1e3);
    CHECK(input_rx.late < 1500000 && video_rx.late < 1500000); /* nothing from before */
    nap(1000), mark(), nap(2000), report("steady");
    done();
}
static void both_closed(int code, const char *what) {
    CHECK(state(sa) == FASTP2P_SESSION_CLOSED && state(sb) == FASTP2P_SESSION_CLOSED);
    printf("  %s: %d \"%s\" and %d \"%s\"\n", what, info(sa).close_code, info(sa).close_reason, info(sb).close_code, info(sb).close_reason);
    CHECK(info(sa).close_code == code && info(sb).close_code == code);
}
/* The caller sets the limit, and it holds for both ends. */
static void too_long(void) {
    for (int i = 0; i < 2; ++i) {
        wires_up(0);
        recover_ms = i ? 4900 : 1000;
        ends(DIRECT);
        sessions();
        nap(300);
        uint64_t from = us(), least = i ? 4700 : 2000;
        cut(3);
        WAIT(state(sa) == FASTP2P_SESSION_CLOSED && state(sb) == FASTP2P_SESSION_CLOSED, 7000);
        uint64_t took = (us() - from) / 1000;
        printf("  limit %u ms: closed after %llu ms\n", recover_ms, (unsigned long long)took);
        CHECK(took >= least && took < least + 700);
        both_closed(FASTP2P_EUNREACH, "lost");
        WAIT(A.e.ended && B.e.ended, 1000);
        down();
    }
    recover_ms = 0;
}
static void restart(void) {
    /* The peer is killed. Its next punch reveals it. */
    wires_up(0);
    ends(DIRECT);
    sessions();
    B.e.vanish = 1;
    WAIT(!B.e.id, 1000);
    nap(200);
    CHECK(state(sa) == FASTP2P_SESSION_OPEN);
    A.e.named = 0;
    A.e.up = RELAY;
    WAIT(A.e.ended && state(sa) == FASTP2P_SESSION_CLOSED, 1000);
    printf("  restarted: %d \"%s\"\n", info(sa).close_code, info(sa).close_reason);
    CHECK(info(sa).close_code == FASTP2P_EUNREACH && strstr(A.e.why, "restarted") && !A.e.handle[RELAY]);
    down();
    /* It says goodbye. */
    wires_up(0);
    ends(DIRECT);
    sessions();
    uint64_t from = us();
    B.e.kill = FASTP2P_EDENIED;
    WAIT(state(sa) == FASTP2P_SESSION_CLOSED, 1000);
    printf("  goodbye: the other end knows after %.0f ms: \"%s\"\n", (double)(us() - from) / 1e3, info(sa).close_reason);
    CHECK(info(sa).close_code == FASTP2P_ECLOSED && info(sb).close_code == FASTP2P_EDENIED);
    down();
}
/* A request that the peer never answered goes over the next connection. */
static void again(void) {
    wires_up(0);
    ends(DIRECT);
    wires[DIRECT].cut = 3;
    fastp2p_listen_options lo = {.struct_size = sizeof(lo), .service = "test.switch"};
    fastp2p_listener *l = NULL;
    CHECK(!fastp2p_listen(&B, &lo, &l));
    fastp2p_connect_options o = {.struct_size = sizeof(o), .peer_node = "node-bbbb", .service = "test.switch"};
    CHECK(!fastp2p_session_connect(&A, &o, &sa));
    nap(300);
    CHECK(state(sa) == FASTP2P_SESSION_CONNECTING);
    A.e.kill = B.e.kill = FASTP2P_EUNREACH;
    WAIT(A.e.ended && B.e.ended, 1000);
    CHECK(state(sa) == FASTP2P_SESSION_CONNECTING);
    wires[DIRECT].cut = 0;
    A.e.secret = B.e.secret = "another secret for the next conn";
    A.e.fresh = B.e.fresh = DIRECT;
    CHECK(!fastp2p_listener_next(l, 5000, &sb) && !fastp2p_session_accept(sb));
    CHECK(fastp2p_session_wait(sa, FASTP2P_ON_OPEN, 5000) & FASTP2P_ON_OPEN);
    fastp2p_listener_release(l);
    CHECK(A.e.conns == 2);
    down();
    puts("  the request went over the second connection: ok");
}
static void idle(void) {
    idle_time = 1500000000;
    wires_up(0);
    ends(DIRECT);
    sessions();
    nap(2500);
    CHECK(!A.e.ended && !B.e.ended); /* an open session is use enough */
    uint64_t from = us();
    fastp2p_session_close(sa, 3, "bye", 0);
    WAIT(state(sb) == FASTP2P_SESSION_CLOSED, 1000);
    CHECK(info(sb).close_code == 3);
    WAIT(A.e.ended && B.e.ended, 3000);
    printf("  released %.0f ms after the last session: \"%s\" and \"%s\"\n", (double)(us() - from) / 1e3, A.e.why, B.e.why);
    CHECK(us() - from > 1400000 && !A.e.code && !B.e.code && strstr(B.e.why, "peer closed"));
    down();
}
/* Whoever has another key than expected gets no session, in either role. */
enum { WRONG_SERVER, WRONG_CLIENT, MIDDLE };
static void refused(int how);
static void identity(void) {
    for (int how = WRONG_SERVER; how <= MIDDLE; ++how)
        refused(how);
    puts("  no session without the right key: ok");
}
/* Someone in the middle ends both handshakes and passes on what they carry. */
static opq *mid[2];
static _Atomic int mid_stop, mid_passed;
static int mid_send(void *user, uint32_t id, const uint8_t *data, size_t size) {
    int i = (int)(intptr_t)user - 1; /* 0 faces A on the direct wire, 1 faces B on the relay */
    uint8_t p[1500];
    head(p, DATA, id);
    memcpy(p + FP_CONN_HEAD, data, size);
    return frame_out(wires[i ? RELAY : DIRECT].end[!i], 0, p, size + FP_CONN_HEAD);
}
static void *mid_run(void *arg) {
    (void)arg;
    uint8_t b[2048];
    while (!mid_stop) {
        for (int i = 0; i < 2; ++i) {
            opq_path at = {FIRST_ID, 1280, mid_send, (void *)(intptr_t)(i + 1)};
            for (ssize_t n; (n = frame_in(wires[i ? RELAY : DIRECT].end[!i], 0, b)) > 0;)
                if (b[0] == DATA)
                    opq_path_receive(mid[i], &at, b + FP_CONN_HEAD, (size_t)n - FP_CONN_HEAD);
            opq_step(mid[i]);
            size_t n = opq_ready(mid[0]) && opq_ready(mid[1]) ? opq_read(mid[i], b, sizeof(b)) : 0;
            if (n) {
                opq_write(mid[!i], b, n);
                mid_passed += (int)n;
            }
        }
        nap(1);
    }
    return NULL;
}
static void refused(int how) {
    static const char *names[] = {"another server", "another client", "middle"};
    bool middle = how == MIDDLE;
    wires_up(0);
    a_expects = how == WRONG_SERVER ? 'x' : 'b';
    b_expects = how == WRONG_CLIENT ? 'x' : 'a';
    pthread_t t;
    if (middle) {
        for (int i = 0; i < 2; ++i) {
            opq_path first = {FIRST_ID, 1280, mid_send, (void *)(intptr_t)(i + 1)};
            CHECK(mid[i] = opq_new_routed(&first, !i, test_key('m'), test_public(i ? 'b' : 'a')));
        }
        mid_stop = mid_passed = 0;
    }
    end_up(&B.e, 1, 0);
    end_up(&A.e, 0, 0);
    fastp2p_listen_options lo = {.struct_size = sizeof(lo), .service = "test.switch"};
    fastp2p_listener *l = NULL;
    CHECK(!fastp2p_listen(&B, &lo, &l));
    fastp2p_connect_options o = {.struct_size = sizeof(o), .peer_node = "node-bbbb", .service = "test.switch"};
    CHECK(!fastp2p_session_connect(&A, &o, &sa));
    if (middle) /* it holds end 1 of the direct wire and end 0 of the relay */
        pthread_create(&t, NULL, mid_run, NULL);
    A.e.only = middle ? DIRECT : 0;
    B.e.only = middle ? RELAY : 0;
    B.e.fresh = middle ? RELAY : DIRECT;
    A.e.fresh = DIRECT;
    WAIT(A.e.ended && B.e.ended, 2000); /* the other end learns it at once */
    printf("  %s: \"%s\" and \"%s\"\n", names[how], A.e.why, B.e.why);
    CHECK(A.e.code == FASTP2P_EKEY && B.e.code == FASTP2P_EKEY);
    WAIT(state(sa) == FASTP2P_SESSION_CLOSED, 2000); /* told after the end itself */
    CHECK(info(sa).close_code == A.e.code);
    CHECK(fastp2p_listener_next(l, 200, &sb) == FASTP2P_ETIMEDOUT);
    fastp2p_listener_release(l);
    if (middle) {
        mid_stop = 1;
        pthread_join(t, NULL);
        CHECK(!mid_passed);
        opq_free(mid[0]);
        opq_free(mid[1]);
    }
    a_expects = 'b', b_expects = 'a';
    down();
}
/* The direct path is dead, but its heartbeats are copied and sent back. */
static void echoed(void) {
    wires_up(0);
    begin(DIRECT);
    wires[DIRECT].echo = 1;
    nap(2000), mark(), nap(1000), report("steady");
    wires[DIRECT].echo = 2;
    mark();
    uint64_t from = us();
    WAIT(A.e.kind == RELAY && B.e.kind == RELAY, 2000);
    printf("  not fooled: moved after %.0f ms\n", (double)(us() - from) / 1e3);
    nap(2000), report("on the relay");
    CHECK(A.e.kind == RELAY && B.e.kind == RELAY);
    done();
}
static void flapping(void) {
    wires_up(0);
    wires[DIRECT].loss_permille = wires[RELAY].loss_permille = 20;
    begin(DIRECT);
    nap(1000), mark(), nap(1000), report("steady, 2% loss");
    uint64_t gap = 0;
    int moved = 0, again = 0;
    for (int i = 0; i < 30; ++i) {
        /* The check of a path has few packets, and all can get lost. The
         * policy would then try again later. */
        int ok = switch_to(i & 1 ? DIRECT : RELAY);
        if (!ok)
            ++again, ok = switch_to(i & 1 ? DIRECT : RELAY);
        moved += ok;
        nap(300);
        gap = input_rx.gap > gap ? input_rx.gap : gap;
    }
    printf("  %d of 30 moves completed, longest input gap %.0f ms\n", moved, (double)gap / 1e3);
    CHECK(moved == 30 && again <= 1);
    nap(1000), mark(), nap(1000), report("steady, 2% loss");
    done();
}
/* Ids of earlier moves are refused, and the connection stays usable. */
static void old_id(void) {
    wires_up(0);
    begin(RELAY);
    nap(500);
    CHECK(switch_to(DIRECT));
    CHECK(switch_to(RELAY));
    A.e.reuse = 1;
    WAIT(!A.e.reuse, 1000);
    CHECK(A.e.kind == RELAY);
    CHECK(switch_to(DIRECT));
    nap(500);
    done();
}
/* The socket below the current path goes away before the connection moves. */
static void removed(void) {
    wires_up(0);
    begin(DIRECT);
    nap(1500);
    mark();
    A.e.drop = B.e.drop = DIRECT;
    wires[DIRECT].cut = 3;
    nap(3000), report("direct socket closed");
    CHECK(A.e.kind == RELAY && B.e.kind == RELAY);
    /* A new one is found and takes over by itself. */
    wires[DIRECT].cut = 0;
    carrier_up(DIRECT);
    uint64_t from = us();
    WAIT(A.e.kind == DIRECT && B.e.kind == DIRECT, 15000);
    printf("  a new direct path took over after %.0f ms\n", (double)(us() - from) / 1e3);
    nap(500);
    done();
}
/* Packets copied from the wire and sent again under other ids move nothing
 * and use up nothing. Also garbage with a valid header. */
static void forged(void) {
    wires_up(0);
    wires[DIRECT].forge = 1;
    begin(DIRECT);
    nap(2000), mark(), nap(1000), report("with forged packets");
    CHECK(wires[DIRECT].forged > 500);
    CHECK(A.e.kind == DIRECT && B.e.kind == DIRECT && !A.e.moves && !B.e.moves);
    for (int i = 0; i < 4; ++i)
        CHECK(switch_to(i & 1 ? DIRECT : RELAY));
    unsigned moves = B.e.moves;
    wires[DIRECT].divert = 1;
    mark(), nap(1000), report("with diverted packets");
    CHECK(wires[DIRECT].divert > 500 && B.e.moves == moves);
    done();
}
int main(int argc, char **argv) {
    const char *c = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("%s\n", c);
    if (!strcmp(c, "planned")) planned(0);
    else if (!strcmp(c, "planned-tcp")) planned(1);
    else if (!strcmp(c, "blackhole")) blackhole(0, 3);
    else if (!strcmp(c, "client-cut")) blackhole(0, 1);
    else if (!strcmp(c, "server-cut")) blackhole(0, 2);
    else if (!strcmp(c, "blackhole-tcp")) blackhole(1, 3);
    else if (!strcmp(c, "narrow")) narrow();
    else if (!strcmp(c, "outage-3")) outage(3);
    else if (!strcmp(c, "outage-14")) outage(14);
    else if (!strcmp(c, "flapping")) flapping();
    else if (!strcmp(c, "old-id")) old_id();
    else if (!strcmp(c, "removed")) removed();
    else if (!strcmp(c, "forged")) forged();
    else if (!strcmp(c, "echoed")) echoed();
    else if (!strcmp(c, "too-long")) too_long();
    else if (!strcmp(c, "restart")) restart();
    else if (!strcmp(c, "again")) again();
    else if (!strcmp(c, "idle")) idle();
    else if (!strcmp(c, "identity")) identity();
    else return 2;
    return 0;
}
