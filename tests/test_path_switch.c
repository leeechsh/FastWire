/* One QUIC connection that moves between a direct path and a
 * relay while files, video and input run over the public session interface. */
#include "session.h"
#include "quic.h"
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
    _Atomic unsigned delay_us, loss_permille, largest, cut, mbps, oversized, forge, forged;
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
                seed = seed * 1103515245u + 12345u;
                int lost = (seed >> 16) % 1000 < w->loss_permille;
                if (size > (ssize_t)w->largest) {
                    ++w->oversized;
                    continue;
                }
                if (w->cut & (1u << from) || (lost && !w->stream))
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
                q->size = (int)size;
                ++tail;
            }
        for (; head != tail && w->queue[head % SLOTS].at <= us(); ++head) {
            packet *q = &w->queue[head % SLOTS];
            if (w->cut & (2u >> q->to))
                continue;
            while (frame_out(w->mid[q->to], w->stream, q->data, (size_t)q->size) && w->stream && !w->stop)
                usleep(50);
            if (w->forge && q->size > 4 && q->data[0] == 0x20 && !(q->data[4] & 0x80)) {
                q->data[3] = (uint8_t)(100 + w->forged++ % 100); /* seen before, now under another id */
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

/* ---- one end. Every use of a path has its own id, chosen by the client.
 * A packet starts with its type, the version and the id. ---- */
enum { DATA = 0x20, PING = 0x21, PONG = 0x22, HEAD = 4 };
typedef struct {
    fp_session_hub *hub;
    int server, wake[2];
    opq *q;
    fp_session_link *link;
    uint32_t next_id;
    uint8_t exported[32];
    pthread_t thread;
    _Atomic int stop, ready, failed, want, automatic, links, gone, reuse;
    _Atomic unsigned kind, moves, failures;
    _Atomic uint64_t moved_at;
    uint64_t retry_at, ping_at, pong_at[3];
    uint32_t trying;
    int closed; /* the direct socket, as the owner thread knows it */
    int kinds[256]; /* of each id */
} end;
struct fastp2p_client { end e; };
static fastp2p_client A, B; /* A is the QUIC client, side 0 */
fp_session_hub *fp_client_hub(fastp2p_client *c) { return c->e.hub; }
static void end_wake(void *user) { if (write(((end *)user)->wake[1], "x", 1) < 0) {} }
static int put(end *e, int kind, int type, uint32_t id, const uint8_t *data, size_t size) {
    uint8_t b[1500] = {(uint8_t)type, 1, (uint8_t)(id >> 8), (uint8_t)id};
    if (size)
        memcpy(b + HEAD, data, size);
    return frame_out(wires[kind].end[e->server], wires[kind].stream, b, size + HEAD);
}
static int carrier(void *user, uint32_t id, const uint8_t *data, size_t size) {
    end *e = user;
    CHECK(id < 256 && e->kinds[id] && size + HEAD <= 1500);
    CHECK(!e->closed || e->kinds[id] != DIRECT);
    return put(e, e->kinds[id], DATA, id, data, size);
}
static opq_path path_of(end *e, uint32_t id, int kind) {
    CHECK(id < 256);
    e->kinds[id] = kind;
    return (opq_path){id, kind == RELAY ? 1280 : 1496, carrier, e};
}
static void move(end *e, int kind, int immediate) {
    opq_path p = path_of(e, e->next_id, kind);
    if (opq_path_migrate(e->q, &p, immediate)) {
        ++e->failures;
        return;
    }
    e->trying = e->next_id++;
}
static void client_policy(end *e) {
    uint64_t now = us();
    if (e->reuse) { /* an id from the past must not move anything */
        uint32_t before = opq_path_current(e->q);
        for (uint32_t id = 0; id < e->next_id; ++id) {
            opq_path p = path_of(e, id, e->kinds[id] ? e->kinds[id] : DIRECT);
            CHECK(opq_path_migrate(e->q, &p, id & 1) == -1);
        }
        CHECK(opq_path_current(e->q) == before);
        e->reuse = 0;
    }
    if (e->want) {
        int kind = e->want;
        e->want = 0;
        move(e, kind, 0);
    }
    if (e->trying && opq_path_result(e->q, e->trying)) {
        if (opq_path_result(e->q, e->trying) < 0)
            ++e->failures;
        e->trying = 0;
    }
    /* The path layer's own ping. It costs no connection ID and needs no window. */
    if (now > e->ping_at) {
        e->ping_at = now + 100000;
        for (int kind = 1; kind < 3; ++kind)
            put(e, kind, PING, 0, NULL, 0);
    }
    /* Input is acknowledged all the time, so silence means a dead path. Move
     * at once, but only to a path that answered since, maybe the same one. */
    uint64_t heard = opq_last_rx_ns(e->q) / 1000;
    if (e->automatic && now > heard + 400000 && now > e->retry_at)
        for (int kind = 1; kind < 3; ++kind)
            if (e->pong_at[kind] > heard + 200000 && now < e->pong_at[kind] + 200000) {
                e->retry_at = now + 1000000;
                move(e, kind, 1);
                break;
            }
}
static void *end_run(void *arg) {
    end *e = arg;
    uint8_t buffer[2048];
    while (!e->stop) {
        struct pollfd p[3] = {{e->wake[0], POLLIN, 0}, {wires[1].end[e->server], POLLIN, 0}, {wires[2].end[e->server], POLLIN, 0}};
        poll(p, 3, opq_has_more_tx(e->q) ? 0 : 1);
        while (read(e->wake[0], buffer, sizeof(buffer)) > 0) {}
        fp_hub_service(e->hub, op_monotonic_ns());
        if (e->gone && !e->closed) { /* the socket of the direct path was closed */
            e->closed = 1;
            for (uint32_t id = 1; id < 256; ++id)
                if (e->kinds[id] == DIRECT)
                    opq_path_remove(e->q, id);
        }
        for (int kind = 1; kind < 3; ++kind)
            for (int n = 0; n < 128; ++n) {
                ssize_t size = frame_in(wires[kind].end[e->server], wires[kind].stream, buffer);
                if (size < HEAD)
                    break;
                uint32_t id = (uint32_t)buffer[2] << 8 | buffer[3];
                if (buffer[0] == PING)
                    put(e, kind, PONG, 0, NULL, 0);
                else if (buffer[0] == PONG)
                    e->pong_at[kind] = us();
                else if (id && id < 256 && !(e->closed && kind == DIRECT)) {
                    opq_path from = path_of(e, id, kind);
                    opq_path_receive(e->q, &from, buffer + HEAD, (size_t)size - HEAD);
                }
            }
        unsigned kind = (unsigned)e->kinds[opq_path_current(e->q)];
        if (kind != e->kind) {
            e->kind = kind;
            e->moved_at = us();
            ++e->moves;
        }
        fastp2p_path_kind shown = kind == DIRECT ? FASTP2P_PATH_DIRECT : FASTP2P_PATH_SITE_RELAY;
        if (e->link)
            fp_link_service(e->link, shown, op_monotonic_ns());
        if (opq_step(e->q)) {
            printf("    %s connection ended: %s\n", e->server ? "server" : "client", opq_error(e->q));
            e->failed = 1;
            break;
        }
        if (opq_ready(e->q)) {
            if (!e->link) {
                CHECK(!opq_export(e->q, "EXPORTER-FastPeer-session", e->exported, 32));
                CHECK(e->link = fp_link_new(e->hub, e->q, e->server ? "node-bbbb" : "node-aaaa", e->server ? "node-aaaa" : "node-bbbb", e->server));
                ++e->links;
            }
            if (!e->server)
                client_policy(e);
            e->ready = 1;
            fp_link_service(e->link, shown, op_monotonic_ns());
            opq_flush_tx(e->q);
        }
        fp_hub_dispatch(e->hub);
    }
    if (e->link) {
        uint8_t again[32];
        if (!e->failed)
            CHECK(!opq_export(e->q, "EXPORTER-FastPeer-session", again, 32) && !memcmp(again, e->exported, 32));
        fp_link_free(e->link, "stopped");
    }
    fp_hub_online(e->hub, false);
    opq_free(e->q);
    return NULL;
}
static void end_up(end *e, int server, int first) {
    memset(e, 0, sizeof(*e));
    e->server = server;
    e->kind = (unsigned)first;
    e->next_id = 2;
    opq_path p = path_of(e, 1, first), bad = p;
    bad.mtu = 1199;
    CHECK(!opq_new_routed(&bad, server, NULL));
    CHECK(e->q = opq_new_routed(&p, server, NULL));
    struct sockaddr_storage none;
    op_socklen none_len;
    CHECK(opq_peer_endpoint(e->q, &none, &none_len) == -1);
    CHECK(opq_path_migrate(e->q, &p, 0) == -1); /* too early */
    CHECK(!pipe(e->wake));
    fcntl(e->wake[0], F_SETFL, O_NONBLOCK);
    fcntl(e->wake[1], F_SETFL, O_NONBLOCK);
    CHECK(e->hub = fp_hub_new(end_wake, e));
    fp_hub_online(e->hub, true);
    pthread_create(&e->thread, NULL, end_run, e);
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
static _Atomic int finish, drained;
static flow video_tx, video_rx, input_tx, input_rx, up_tx, up_rx, down_tx, down_rx;
static uint8_t pattern(uint64_t i) { return (uint8_t)(i * 2654435761u >> 13); }
static void *datagram_tx(void *arg) { /* video: 60 bursts of 8 a second. input: 100 a second */
    flow *f = arg;
    uint8_t b[VIDEO_SIZE] = {0};
    uint32_t seq = 0;
    for (uint64_t next = us(); !finish; next += f->id == VIDEO ? 16667 : 10000) {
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
    while (!finish && !rv) {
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
static void start(flow *f, fastp2p_session *s, int id, void *(*run)(void *)) {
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
static void begin(int first) {
    finish = drained = 0;
    end_up(&B.e, 1, first);
    end_up(&A.e, 0, first);
    for (int i = 0; i < 10000 && !(A.e.ready && B.e.ready); ++i)
        nap(1);
    CHECK(A.e.ready && B.e.ready);
    fastp2p_listen_options lo = {.struct_size = sizeof(lo), .service = "test.switch"};
    fastp2p_listener *l = NULL;
    CHECK(!fastp2p_listen(&B, &lo, &l));
    fastp2p_connect_options o = {.struct_size = sizeof(o), .peer_node = "node-bbbb", .service = "test.switch"};
    CHECK(!fastp2p_session_connect(&A, &o, &sa));
    CHECK(!fastp2p_listener_next(l, 5000, &sb) && !fastp2p_session_accept(sb));
    CHECK(fastp2p_session_wait(sa, FASTP2P_ON_OPEN, 5000) & FASTP2P_ON_OPEN);
    fastp2p_listener_release(l);
    both(VIDEO, FASTP2P_CHANNEL_DATAGRAM, FASTP2P_PRIORITY_MEDIA);
    both(INPUT, FASTP2P_CHANNEL_DATAGRAM, FASTP2P_PRIORITY_REALTIME);
    both(FILE_UP, FASTP2P_CHANNEL_STREAM, FASTP2P_PRIORITY_BULK);
    both(FILE_DOWN, FASTP2P_CHANNEL_STREAM, FASTP2P_PRIORITY_BULK);
    start(&video_rx, sa, VIDEO, datagram_rx);
    start(&input_rx, sb, INPUT, datagram_rx);
    start(&up_rx, sb, FILE_UP, stream_rx);
    start(&down_rx, sa, FILE_DOWN, stream_rx);
    start(&video_tx, sb, VIDEO, datagram_tx);
    start(&input_tx, sa, INPUT, datagram_tx);
    start(&up_tx, sa, FILE_UP, stream_tx);
    start(&down_tx, sb, FILE_DOWN, stream_tx);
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
        printf("  NOT moved to %s: client on %u, server on %u, failures %u\n", kind == DIRECT ? "direct" : "relay", A.e.kind, B.e.kind, A.e.failures);
    return ok;
}
static void done(void) {
    finish = 1;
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
    printf("  moves %u, refused or failed %u, path epoch %llu, too large for the relay %u\n", A.e.moves, A.e.failures,
           (unsigned long long)st.path_epoch, wires[RELAY].oversized);
    CHECK(i.state == FASTP2P_SESSION_OPEN && !A.e.failed && !B.e.failed);
    CHECK(up_rx.count == up_tx.count && down_rx.count == down_tx.count);
    CHECK(A.e.links == 1 && B.e.links == 1 && !wires[RELAY].oversized);
    A.e.stop = B.e.stop = 1;
    pthread_join(A.e.thread, NULL);
    pthread_join(B.e.thread, NULL);
    fastp2p_session_release(sa);
    fastp2p_session_release(sb);
    fp_hub_free(A.e.hub);
    fp_hub_free(B.e.hub);
    wire_down(DIRECT);
    wire_down(RELAY);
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
    A.e.automatic = 1;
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
static void dead_candidate(void) {
    wires_up(0);
    begin(RELAY);
    nap(1500), mark(), nap(1500), report("steady");
    wires[DIRECT].cut = 3;
    mark();
    A.e.want = DIRECT;
    uint64_t from = us();
    while (!A.e.failures && us() < from + 15000000)
        nap(1);
    printf("  the dead path was given up after %.0f ms\n", (double)(us() - from) / 1e3);
    report("tried a dead direct path");
    CHECK(A.e.kind == RELAY && A.e.failures == 1);
    wires[DIRECT].cut = 0;
    CHECK(switch_to(DIRECT));
    nap(1500), report("direct works, 1.5 s");
    done();
}
static void outage(unsigned seconds) {
    wires_up(0);
    begin(DIRECT);
    A.e.automatic = 1;
    nap(1500);
    wires[DIRECT].cut = wires[RELAY].cut = 3;
    nap(seconds * 1000);
    wires[RELAY].cut = 0;
    uint64_t at = us(), files = up_rx.count + down_rx.count;
    while ((input_rx.last_at < at || video_rx.last_at < at || up_rx.count + down_rx.count == files) && us() < at + 20000000)
        nap(1);
    printf("  everything cut for %u s, then only the relay returns: data flows after %.0f ms\n", seconds, (double)(us() - at) / 1e3);
    CHECK(us() < at + 20000000);
    nap(1000), mark(), nap(2000), report("steady");
    done();
}
static void flapping(void) {
    wires_up(0);
    wires[DIRECT].loss_permille = wires[RELAY].loss_permille = 20;
    begin(DIRECT);
    nap(1000), mark(), nap(1000), report("steady, 2% loss");
    uint64_t gap = 0;
    int moved = 0;
    for (int i = 0; i < 30; ++i) {
        int ok = switch_to(i & 1 ? DIRECT : RELAY);
        moved += ok;
        nap(300);
        gap = input_rx.gap > gap ? input_rx.gap : gap;
    }
    printf("  %d of 30 moves completed, longest input gap %.0f ms\n", moved, (double)gap / 1e3);
    CHECK(moved == 30);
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
    for (int i = 0; i < 1000 && A.e.reuse; ++i)
        nap(1);
    CHECK(!A.e.reuse && A.e.kind == RELAY);
    CHECK(switch_to(DIRECT));
    nap(500);
    done();
}
/* The socket below the current path goes away before the connection moves. */
static void removed(void) {
    wires_up(0);
    begin(DIRECT);
    A.e.automatic = 1;
    nap(1500);
    mark();
    A.e.gone = B.e.gone = 1;
    wires[DIRECT].cut = 3;
    nap(3000), report("direct socket closed");
    CHECK(A.e.kind == RELAY && B.e.kind == RELAY);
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
    else if (!strcmp(c, "dead-candidate")) dead_candidate();
    else if (!strcmp(c, "outage-3")) outage(3);
    else if (!strcmp(c, "outage-14")) outage(14);
    else if (!strcmp(c, "flapping")) flapping();
    else if (!strcmp(c, "old-id")) old_id();
    else if (!strcmp(c, "removed")) removed();
    else if (!strcmp(c, "forged")) forged();
    else return 2;
    return 0;
}
