/* Forwards and SOCKS5 between two ends, over simulated carriers, with real
 * programs' sockets on this machine at both sides. */
#include <stdint.h>
#define IDLE_TIME UINT64_C(1000000000)
#include "keys.h"
#include "../src/conn.c"
#include "forward.h"
#include "session.h"
#include "platform.h"
#include "wire.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <sys/resource.h>
#include "wires.h"

/* ---- one end ---- */
typedef struct {
    fp_session_hub *hub;
    fp_forwards *forwards;
    fp_services services;
    int server, wake[2];
    fp_conn *conn;
    fp_carrier carrier[3];
    uint32_t handle[3];
    pthread_t thread;
    _Atomic int stop, up, drop, fresh, hold, offline, relay, kind_now;
    _Atomic unsigned loops, asked, conns, notes;
    _Atomic uint64_t id;
    void (*_Atomic order)(void);
    char last[200];
} end;
struct fastp2p_client { end e; };
static fastp2p_client A, B; /* A is the QUIC client, side 0, and has the rules */
fp_session_hub *fp_client_hub(fastp2p_client *c) { return c->e.hub; }
static void end_wake(void *user) { if (write(((end *)user)->wake[1], "x", 1) < 0) {} }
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
static void end_note(void *user, uint64_t rule, int code, const char *text) {
    end *e = user;
    (void)rule;
    (void)code;
    snprintf(e->last, sizeof(e->last), "%s", text);
    ++e->notes;
}
static int resolve(const char *host, uint16_t port, op_addr *out) {
    nap(20);
    return strcmp(host, "here.test") ? -1 : op_addr_from_text(out, "127.0.0.1", port);
}
static void *end_run(void *arg) {
    end *e = arg;
    uint8_t buffer[2048];
    static __thread struct curl_waitfd f[FP_FORWARD_WAITS];
    static __thread struct pollfd p[FP_FORWARD_WAITS + 3];
    while (!e->stop) {
        ++e->loops;
        uint64_t now = op_monotonic_ns();
        uint64_t at = e->conn ? fp_conn_deadline(e->conn, now) : UINT64_MAX, other = fp_forwards_deadline(e->forwards, now);
        at = other < at ? other : at;
        p[0] = (struct pollfd){e->wake[0], POLLIN, 0};
        p[1] = (struct pollfd){wires[1].end[e->server], POLLIN, 0};
        p[2] = (struct pollfd){wires[2].end[e->server], POLLIN, 0};
        unsigned n = fp_forwards_waits(e->forwards, f, FP_FORWARD_WAITS);
        for (unsigned i = 0; i < n; ++i)
            p[3 + i] = (struct pollfd){f[i].fd, (short)((f[i].events & CURL_WAIT_POLLIN ? POLLIN : 0) | (f[i].events & CURL_WAIT_POLLOUT ? POLLOUT : 0)), 0};
        int ms = e->conn && fp_conn_more(e->conn) ? 0 : at <= now ? 0 : at - now > 100000000 ? 100 : (int)((at - now) / 1000000 + 1);
        poll(p, 3 + n, ms);
        for (unsigned i = 0; i < n; ++i) {
            short r = p[3 + i].revents;
            CHECK(!(r & POLLNVAL));
            f[i].revents = (short)((r & (POLLIN | POLLHUP | POLLERR) ? CURL_WAIT_POLLIN : 0) | (r & (POLLOUT | POLLERR) ? CURL_WAIT_POLLOUT : 0));
        }
        fp_forwards_ready(e->forwards, f, n);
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
            e->handle[kind] = fp_conn_carrier_up(e->conn, &k, e->id, 10000000, now);
            CHECK(e->handle[kind]);
            e->up = 0;
        }
        if (e->conn && (kind = e->drop)) {
            fp_conn_carrier_down(e->conn, e->handle[kind], now);
            e->drop = 0;
        }
        fp_forwards_step(e->forwards, now);
        fp_hub_service(e->hub, now);
        /* What the punch would do. */
        char peer[32];
        for (unsigned cursor = 0; fp_services_wanted(&e->services, &cursor, peer);) {
            CHECK(!strcmp(peer, "node-bbbb"));
            if (e->offline) {
                ++e->asked;
                fp_services_fail(&e->services, peer, FASTP2P_EUNREACH, "peer offline");
                cursor = 0;
            } else if (!e->conn && !e->hold && !B.e.fresh) {
                ++e->asked;
                int way = e->relay ? RELAY : DIRECT;
                if (way == RELAY && !fp_services_relay(&e->services, peer))
                    continue;
                conn_up(e, way);
                B.e.fresh = way;
                end_wake(&B.e);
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
        fp_hub_dispatch(e->hub);
    }
    fp_conn_free(e->conn);
    e->conn = NULL;
    fp_forwards_stop(e->forwards);
    fp_hub_online(e->hub, false);
    return NULL;
}
static void end_up(end *e, int server) {
    memset(e, 0, sizeof(*e));
    e->server = server;
    CHECK(!pipe(e->wake));
    fcntl(e->wake[0], F_SETFL, O_NONBLOCK);
    fcntl(e->wake[1], F_SETFL, O_NONBLOCK);
    CHECK(e->hub = fp_hub_new(end_wake, e));
    CHECK(e->forwards = fp_forwards_new(resolve, end_note, e));
    fp_services_add(&e->services, fp_hub_ops(), e->hub);
    fp_services_add(&e->services, fp_forwards_ops(), e->forwards);
    fp_hub_online(e->hub, true);
}
static void ends_run(void) {
    pthread_create(&B.e.thread, NULL, end_run, &B.e);
    pthread_create(&A.e.thread, NULL, end_run, &A.e);
}
static void ends_down(void) {
    A.e.stop = B.e.stop = 1;
    for (int i = 0; i < 2; ++i) {
        end *e = i ? &B.e : &A.e;
        pthread_join(e->thread, NULL);
        fp_forwards_free(e->forwards);
        fp_hub_free(e->hub);
        close(e->wake[0]);
        close(e->wake[1]);
    }
}
static void ask(end *e, void (*what)(void)) { /* runs it on the owner thread */
    e->order = what;
    end_wake(e);
    WAIT(!e->order, 5000);
}

/* ---- programs ---- */
static struct sockaddr_in local(uint16_t port) {
    return (struct sockaddr_in){.sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
}
static uint16_t port_of(int fd) {
    struct sockaddr_in a;
    socklen_t n = sizeof(a);
    CHECK(!getsockname(fd, (struct sockaddr *)&a, &n));
    return ntohs(a.sin_port);
}
static int sock(int type, uint16_t port) {
    int fd = socket(AF_INET, type, 0), one = 1;
    struct sockaddr_in a = local(port);
    CHECK(fd >= 0);
    if (type == SOCK_STREAM)
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    CHECK(!bind(fd, (struct sockaddr *)&a, sizeof(a)));
    return fd;
}
static uint16_t unused(int type) { /* a port that is free now */
    int fd = sock(type, 0);
    uint16_t port = port_of(fd);
    close(fd);
    return port;
}
static void patience(int fd, int seconds) {
    struct timeval t = {seconds, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &t, sizeof(t));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &t, sizeof(t));
}
static int dial(uint16_t port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = local(port);
    CHECK(fd >= 0 && !connect(fd, (struct sockaddr *)&a, sizeof(a)));
    patience(fd, 30);
    return fd;
}
static bool put_all(int fd, const void *data, size_t n) {
    for (size_t at = 0; at < n;) {
        ssize_t k = send(fd, (const uint8_t *)data + at, n - at, 0);
        if (k <= 0)
            return false;
        at += (size_t)k;
    }
    return true;
}
static bool get_all(int fd, void *data, size_t n) {
    for (size_t at = 0; at < n;) {
        ssize_t k = recv(fd, (uint8_t *)data + at, n - at, 0);
        if (k <= 0)
            return false;
        at += (size_t)k;
    }
    return true;
}
static uint8_t pattern(uint64_t i, unsigned seed) { return (uint8_t)((i * 2654435761u + seed * 97u) >> 13); }
typedef struct { int fd; uint64_t size; unsigned seed; _Atomic uint64_t done; _Atomic int hold; bool ok; } pipe_end;
static void *pump_out(void *arg) {
    pipe_end *p = arg;
    uint8_t b[8192];
    while (p->done < p->size) {
        size_t n = p->size - p->done < sizeof(b) ? (size_t)(p->size - p->done) : sizeof(b);
        for (size_t i = 0; i < n; ++i)
            b[i] = pattern(p->done + i, p->seed);
        ssize_t k = send(p->fd, b, n, 0);
        if (k <= 0)
            return NULL;
        p->done += (uint64_t)k;
    }
    p->ok = true;
    return NULL;
}
static _Atomic uint64_t arrived; /* at all programs. What was sent may still wait in a buffer */
static void *pump_in(void *arg) { /* until the end. ok: all is right */
    pipe_end *p = arg;
    uint8_t b[8192];
    for (;;) {
        while (p->hold)
            nap(5);
        ssize_t k = recv(p->fd, b, sizeof(b), 0);
        if (k < 0)
            return NULL;
        if (!k)
            break;
        for (ssize_t i = 0; i < k; ++i)
            if (b[i] != pattern(p->done + (uint64_t)i, p->seed)) {
                fprintf(stderr, "wrong byte at %llu\n", (unsigned long long)(p->done + (uint64_t)i));
                return NULL;
            }
        p->done += (uint64_t)k;
        arrived += (uint64_t)k;
    }
    p->ok = p->done == p->size;
    return NULL;
}
/* A server. The first 24 bytes say what it does: how much it gets and gives,
 * whether it gives at once or only after the end, and the seed. */
typedef struct { uint64_t up, down; uint32_t after, seed; } plan;
static _Atomic uint64_t served, gave;
static void *serve_one(void *arg) {
    int fd = (int)(intptr_t)arg;
    plan w;
    patience(fd, 60);
    if (!get_all(fd, &w, sizeof(w))) {
        close(fd);
        return NULL;
    }
    pipe_end in = {.fd = fd, .size = w.up, .seed = w.seed}, out = {.fd = fd, .size = w.down, .seed = w.seed + 1};
    pthread_t t;
    if (!w.after)
        pthread_create(&t, NULL, pump_out, &out);
    pump_in(&in);
    if (w.after && in.ok) {
        nap(100);
        pump_out(&out);
    }
    if (!w.after)
        pthread_join(t, NULL);
    gave += out.done;
    served += in.ok && out.ok;
    close(fd);
    return NULL;
}
static void *serve(void *arg) {
    int fd = (int)(intptr_t)arg;
    for (;;) {
        int one = accept(fd, NULL, NULL);
        if (one < 0)
            return NULL;
        pthread_t t;
        pthread_attr_t small;
        pthread_attr_init(&small);
        pthread_attr_setstacksize(&small, 256 * 1024);
        pthread_attr_setdetachstate(&small, PTHREAD_CREATE_DETACHED);
        CHECK(!pthread_create(&t, &small, serve_one, (void *)(intptr_t)one));
    }
}
static uint16_t tcp_server(void) {
    int fd = sock(SOCK_STREAM, 0);
    CHECK(!listen(fd, 512));
    pthread_t t;
    pthread_create(&t, NULL, serve, (void *)(intptr_t)fd);
    pthread_detach(t);
    return port_of(fd);
}
/* Answers with the packet itself, its bytes plus one. */
static _Atomic unsigned udp_seen;
static void *udp_echo(void *arg) {
    int fd = (int)(intptr_t)arg;
    uint8_t b[9000];
    struct sockaddr_in from;
    for (;;) {
        socklen_t n = sizeof(from);
        ssize_t k = recvfrom(fd, b, sizeof(b), 0, (struct sockaddr *)&from, &n);
        if (k < 0)
            return NULL;
        ++udp_seen;
        for (ssize_t i = 0; i < k; ++i)
            ++b[i];
        sendto(fd, b, (size_t)k, 0, (struct sockaddr *)&from, n);
    }
}
static uint16_t udp_server(void) {
    int fd = sock(SOCK_DGRAM, 0), size = 1 << 20;
    setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
    pthread_t t;
    pthread_create(&t, NULL, udp_echo, (void *)(intptr_t)fd);
    pthread_detach(t);
    return port_of(fd);
}
static uint16_t rule_add(fp_forward_kind kind, const char *host, uint16_t target, bool direct_only) {
    uint16_t port = unused(kind == FP_FORWARD_UDP ? SOCK_DGRAM : SOCK_STREAM);
    fp_forward_rule r = {.kind = kind, .name = "test", .peer = "node-bbbb", .port = port, .host = host,
                         .target = target, .direct_only = direct_only};
    CHECK(!fp_forwards_add(A.e.forwards, &r, true, NULL));
    return port;
}
/* One client of tcp_server(). */
typedef struct { uint16_t port; plan w; bool ok; pipe_end out, in; pthread_t thread; } job;
static void *job_run(void *arg) {
    job *j = arg;
    int fd = dial(j->port);
    pthread_t t;
    j->in = (pipe_end){.fd = fd, .size = j->w.down, .seed = j->w.seed + 1};
    j->out = (pipe_end){.fd = fd, .size = j->w.up, .seed = j->w.seed};
    if (put_all(fd, &j->w, sizeof(j->w))) {
        pthread_create(&t, NULL, pump_in, &j->in);
        pump_out(&j->out);
        shutdown(fd, SHUT_WR);
        pthread_join(t, NULL);
        j->ok = j->in.ok && j->out.ok;
    }
    close(fd);
    return NULL;
}
static void job_start(job *j, uint16_t port, uint64_t up, uint64_t down, bool after, unsigned seed) {
    *j = (job){.port = port, .w = {up, down, after, seed}};
    pthread_create(&j->thread, NULL, job_run, j);
}
static bool job_end(job *j) {
    pthread_join(j->thread, NULL);
    return j->ok;
}

/* ---- cases ---- */
static void all_up(unsigned delay_ms, unsigned mbps) {
    wire_up(DIRECT, 0, delay_ms, mbps, 1500);
    wire_up(RELAY, 1, delay_ms, mbps, 1500);
    end_up(&A.e, 0);
    end_up(&B.e, 1);
}
static void all_down(void) {
    ends_down();
    wire_down(DIRECT);
    wire_down(RELAY);
}
static void tcp_case(void) {
    enum { N = 24 };
    static job j[N];
    all_up(5, 0);
    wires[DIRECT].loss_permille = 10;
    uint16_t port = rule_add(FP_FORWARD_TCP, "127.0.0.1", tcp_server(), false), by_name = rule_add(FP_FORWARD_TCP, "here.test", tcp_server(), false);
    ends_run();
    uint64_t start = us();
    for (unsigned i = 0; i < N; ++i) /* both ways at once, one after the other, nothing at all */
        job_start(&j[i], i & 1 ? port : by_name, i % 6 == 5 ? 0 : i * 70001, i % 6 == 4 ? 0 : 1000000 + i, i % 3 == 0, i);
    for (unsigned i = 0; i < N; ++i)
        CHECK(job_end(&j[i]));
    WAIT(served == N, 1000);
    CHECK(A.e.conns == 1);
    static job big;
    job_start(&big, port, 20000000, 20000000, false, 99);
    CHECK(job_end(&big));
    printf("tcp: %u connections and 40 MB in %.1f s\n", N, (double)(us() - start) / 1e6);
    all_down();
}
/* One connection uses a fast line although the peer is far away. */
static void far_case(void) {
    all_up(50, 300); /* it carries about two thirds of that */
    uint16_t port = rule_add(FP_FORWARD_TCP, "127.0.0.1", tcp_server(), false);
    ends_run();
    double rate[2];
    for (int up = 0; up < 2; ++up) {
        static job j;
        const uint64_t warm = 40000000, all = 200000000;
        job_start(&j, port, up ? all : 0, up ? 0 : all, false, 7);
        _Atomic uint64_t *done = up ? &j.out.done : &j.in.done;
        WAIT(*done >= warm, 20000);
        uint64_t start = us();
        CHECK(job_end(&j));
        rate[up] = (double)(all - warm) * 8 / (double)(us() - start);
    }
    printf("far: %.0f Mbit/s down, %.0f up, of 300 with 100 ms\n", rate[0], rate[1]);
    CHECK(rate[0] > 110 && rate[1] > 110); /* 1 MB under way would be 80 at most */
    all_down();
}
/* A program that does not read stops its sender, and nobody else. */
static void stalled_case(void) {
    all_up(2, 0);
    uint16_t port = rule_add(FP_FORWARD_TCP, "127.0.0.1", tcp_server(), false);
    ends_run();
    int fd = dial(port);
    plan w = {0, 60000000, 0, 5};
    CHECK(put_all(fd, &w, sizeof(w)));
    pipe_end in = {.fd = fd, .size = w.down, .seed = w.seed + 1, .hold = 1};
    pthread_t t;
    pthread_create(&t, NULL, pump_in, &in);
    nap(1500);
    unsigned loops = A.e.loops + B.e.loops;
    nap(1000);
    loops = A.e.loops + B.e.loops - loops;
    static job j;
    job_start(&j, port, 3000000, 3000000, false, 6);
    CHECK(job_end(&j));
    in.hold = 0;
    shutdown(fd, SHUT_WR);
    pthread_join(t, NULL);
    CHECK(in.ok);
    close(fd);
    printf("stalled: %u loops a second while it waits\n", loops);
    CHECK(loops < 300);
    /* It never reads and goes away: the server must notice. */
    fd = dial(port);
    CHECK(put_all(fd, &w, sizeof(w)));
    nap(700);
    gave = 0;
    struct linger hard = {1, 0};
    setsockopt(fd, SOL_SOCKET, SO_LINGER, &hard, sizeof(hard));
    close(fd);
    WAIT(gave > 0, 3000);
    CHECK(gave < 20000000);
    all_down();
}
static int socks_hello(uint16_t port, const char *user, const char *password) {
    int fd = dial(port);
    uint8_t b[600] = {5, 1, user ? 2 : 0};
    CHECK(put_all(fd, b, 3) && get_all(fd, b, 2) && b[0] == 5);
    if (user && b[1] == 2) {
        size_t n = strlen(user), m = strlen(password);
        b[0] = 1;
        b[1] = (uint8_t)n;
        memcpy(b + 2, user, n);
        b[2 + n] = (uint8_t)m;
        memcpy(b + 3 + n, password, m);
        CHECK(put_all(fd, b, 3 + n + m) && get_all(fd, b, 2) && b[0] == 1);
    }
    if (b[1]) {
        close(fd);
        return -1;
    }
    return fd;
}
static int socks_ask(int fd, int command, const char *host, uint16_t port, struct sockaddr_in *bound) {
    uint8_t b[300] = {5, (uint8_t)command, 0};
    size_t n = 3;
    struct in_addr ip;
    if (inet_pton(AF_INET, host, &ip) == 1) {
        b[n++] = 1;
        memcpy(b + n, &ip, 4);
        n += 4;
    } else {
        b[n++] = 3;
        b[n++] = (uint8_t)strlen(host);
        memcpy(b + n, host, strlen(host));
        n += strlen(host);
    }
    b[n++] = (uint8_t)(port >> 8);
    b[n++] = (uint8_t)port;
    CHECK(put_all(fd, b, n));
    if (!get_all(fd, b, 10))
        return -1;
    CHECK(b[0] == 5 && b[3] == 1);
    if (bound) {
        *bound = local(0);
        memcpy(&bound->sin_addr, b + 4, 4);
        memcpy(&bound->sin_port, b + 8, 2);
    }
    return b[1];
}
static int socks_try(uint16_t port, const char *host, uint16_t target) {
    int fd = socks_hello(port, NULL, NULL);
    CHECK(fd >= 0);
    int rv = socks_ask(fd, 1, host, target, NULL);
    if (rv > 0) {
        uint8_t b;
        CHECK(recv(fd, &b, 1, 0) <= 0); /* it is closed */
    }
    close(fd);
    return rv;
}
static void no_service(void) { fp_forwards_serve(B.e.forwards, false); }
static void socks_case(void) {
    all_up(5, 0);
    uint16_t port = rule_add(FP_FORWARD_SOCKS, NULL, 0, false), locked = unused(SOCK_STREAM), target = tcp_server(), echo = udp_server();
    fp_forward_rule r = {.kind = FP_FORWARD_SOCKS, .peer = "node-bbbb", .port = locked, .user = "me", .password = "secret"};
    CHECK(!fp_forwards_add(A.e.forwards, &r, true, NULL));
    ends_run();
    static const char *const hosts[] = {"127.0.0.1", "here.test"};
    for (int i = 0; i < 4; ++i) {
        int fd = i & 1 ? socks_hello(locked, "me", "secret") : socks_hello(port, NULL, NULL);
        CHECK(fd >= 0 && !socks_ask(fd, 1, hosts[i / 2], target, NULL));
        plan w = {10, 300000, 1, 3};
        uint8_t up[10];
        for (unsigned k = 0; k < 10; ++k)
            up[k] = pattern(k, 3);
        CHECK(put_all(fd, &w, sizeof(w)) && put_all(fd, up, 10));
        shutdown(fd, SHUT_WR);
        pipe_end in = {.fd = fd, .size = 300000, .seed = 4};
        pump_in(&in);
        CHECK(in.ok);
        close(fd);
    }
    CHECK(socks_hello(locked, "me", "wrong") < 0 && socks_hello(locked, NULL, NULL) < 0);
    CHECK(socks_try(port, "127.0.0.1", unused(SOCK_STREAM)) == 5);
    CHECK(socks_try(port, "nowhere.test", 80) == 4);

    /* UDP, to two targets, with the sizes that fit in one packet and not. */
    struct sockaddr_in at;
    int fd = socks_hello(port, NULL, NULL), udp = sock(SOCK_DGRAM, 0);
    CHECK(!socks_ask(fd, 3, "0.0.0.0", 0, &at));
    patience(udp, 3);
    static const size_t sizes[] = {1, 0, 900, 1190, 1300, 4000, 8192};
    for (unsigned k = 0; k < 14; ++k) {
        size_t size = sizes[k / 2];
        static uint8_t b[9000], got[9000];
        size_t head;
        memset(b, 0, 4);
        if (k & 1) {
            struct sockaddr_in to = local(echo);
            b[3] = 1;
            memcpy(b + 4, &to.sin_addr, 4);
            memcpy(b + 8, &to.sin_port, 2);
            head = 10;
        } else {
            b[3] = 3;
            b[4] = 9;
            memcpy(b + 5, "here.test", 9);
            b[14] = (uint8_t)(echo >> 8);
            b[15] = (uint8_t)echo;
            head = 16;
        }
        for (size_t i = 0; i < size; ++i)
            b[head + i] = pattern(i, k);
        b[2] = 1; /* a fragment: not for us */
        CHECK(sendto(udp, b, head + size, 0, (struct sockaddr *)&at, sizeof(at)) > 0);
        b[2] = 0;
        CHECK(sendto(udp, b, head + size, 0, (struct sockaddr *)&at, sizeof(at)) > 0);
        ssize_t n = recv(udp, got, sizeof(got), 0);
        if (n != (ssize_t)size + 10 || got[0] || got[1] || got[3] != 1 || (got[8] << 8 | got[9]) != echo)
            fprintf(stderr, "case %u size %zu: %zd, errno %d, seen %u, %02x %02x %02x %02x %02x%02x want %04x\n", k, size, n, errno, udp_seen, got[0], got[1], got[2], got[3], got[8], got[9], echo);
        CHECK(n == (ssize_t)size + 10 && !got[0] && !got[1] && !got[2] && got[3] == 1 && (got[8] << 8 | got[9]) == echo);
        for (size_t i = 0; i < size; ++i)
            CHECK(got[10 + i] == (uint8_t)(pattern(i, k) + 1));
    }
    int other = sock(SOCK_DGRAM, 0); /* another program must not get in */
    uint8_t b[20] = {0, 0, 0, 1, 127, 0, 0, 1, (uint8_t)(echo >> 8), (uint8_t)echo};
    unsigned seen = udp_seen;
    sendto(other, b, 11, 0, (struct sockaddr *)&at, sizeof(at));
    nap(200);
    CHECK(seen == udp_seen);
    close(fd); /* ends the association */
    nap(100);
    sendto(udp, b, 11, 0, (struct sockaddr *)&at, sizeof(at));
    nap(200);
    CHECK(seen == udp_seen);

    ask(&B.e, no_service);
    CHECK(socks_try(port, "127.0.0.1", target) == 2);
    all_down();
    printf("socks: ok\n");
}
static void offline_case(void) {
    all_up(5, 0);
    uint16_t socks = rule_add(FP_FORWARD_SOCKS, NULL, 0, false), port = rule_add(FP_FORWARD_TCP, "127.0.0.1", tcp_server(), false);
    uint16_t udp = rule_add(FP_FORWARD_UDP, "127.0.0.1", udp_server(), false);
    A.e.offline = 1;
    ends_run();
    uint64_t start = us();
    CHECK(socks_try(socks, "127.0.0.1", 80) == 4 && us() - start < 300000);
    unsigned asked = A.e.asked;
    int out = sock(SOCK_DGRAM, 0);
    struct sockaddr_in to = local(udp);
    for (int i = 0; i < 30; ++i) { /* not one question each */
        int fd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in at = local(port);
        uint8_t b;
        CHECK(fd >= 0);
        patience(fd, 5);
        CHECK(connect(fd, (struct sockaddr *)&at, sizeof(at)) ? errno == ECONNRESET : recv(fd, &b, 1, 0) <= 0);
        close(fd);
        sendto(out, "x", 1, 0, (struct sockaddr *)&to, sizeof(to));
    }
    CHECK(A.e.asked - asked < 3 && strstr(A.e.last, "offline"));
    A.e.offline = 0;
    nap(1100);
    static job j;
    job_start(&j, port, 1000, 1000, true, 1);
    CHECK(job_end(&j));
    all_down();
    printf("offline: ok\n");
}
static void udp_case(void) {
    all_up(10, 0);
    uint16_t port = rule_add(FP_FORWARD_UDP, "here.test", udp_server(), false);
    ends_run();
    int s[2] = {sock(SOCK_DGRAM, 0), sock(SOCK_DGRAM, 0)}, size = 1 << 20;
    struct sockaddr_in to = local(port);
    for (int i = 0; i < 2; ++i) {
        patience(s[i], 3);
        setsockopt(s[i], SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
    }
    static uint8_t b[9000], got[9000];
    for (size_t n = 0; n <= 8192; n += n < 1100 ? 157 : n < 1300 ? 1 : 233)
        for (int i = 0; i < 2; ++i) {
            for (size_t k = 0; k < n; ++k)
                b[k] = pattern(k, (unsigned)n + (unsigned)i);
            CHECK(sendto(s[i], b, n, 0, (struct sockaddr *)&to, sizeof(to)) == (ssize_t)n);
            ssize_t r = recv(s[i], got, sizeof(got), 0);
            if (r != (ssize_t)n)
                fprintf(stderr, "size %zu socket %d: %zd, errno %d, seen %u, note %s\n", n, i, r, errno, udp_seen, A.e.last);
            CHECK(r == (ssize_t)n);
            for (size_t k = 0; k < n; ++k)
                CHECK(got[k] == (uint8_t)(b[k] + 1));
        }
    /* Many at once on a line that loses: whole or not at all. */
    wires[DIRECT].loss_permille = 20;
    unsigned back = 0, sent = 0;
    struct timeval t = {0, 1000};
    setsockopt(s[0], SOL_SOCKET, SO_RCVTIMEO, &t, sizeof(t));
    for (int round = 0; round < 400; ++round) {
        size_t n = 1 + (size_t)(round * 37 % 5000);
        memset(b, round, n);
        sent += sendto(s[0], b, n, 0, (struct sockaddr *)&to, sizeof(to)) == (ssize_t)n;
        for (ssize_t k; (k = recv(s[0], got, sizeof(got), 0)) > 0;) {
            ++back;
            for (ssize_t i = 1; i < k; ++i)
                CHECK(got[i] == got[0]);
        }
    }
    nap(200);
    while (recv(s[0], got, sizeof(got), 0) > 0)
        ++back;
    printf("udp: %u of %u came back over a line that loses 2%% each way\n", back, sent);
    CHECK(back > sent * 3 / 4);
    all_down();
}
/* More of everything than there is room for. */
static void limits_case(void) {
    all_up(2, 0);
    uint16_t target = udp_server(), udp = rule_add(FP_FORWARD_UDP, "127.0.0.1", target, false);
    uint16_t server = tcp_server(), tcp = rule_add(FP_FORWARD_TCP, "127.0.0.1", server, false);
    ends_run();
    struct sockaddr_in to = local(udp);
    int s[700];
    unsigned back = 0;
    for (int i = 0; i < 700; ++i) {
        s[i] = sock(SOCK_DGRAM, 0);
        patience(s[i], 1);
        sendto(s[i], "x", 1, 0, (struct sockaddr *)&to, sizeof(to));
        if (i % 50 == 49)
            nap(20);
    }
    for (int i = 0; i < 700; ++i) {
        uint8_t b;
        back += (i < 480 || i > 690 ? recv(s[i], &b, 1, 0) : recv(s[i], &b, 1, MSG_DONTWAIT)) == 1;
        if (i > 690 && !back)
            break;
    }
    CHECK(back >= 480);
    nap(1100); /* those rest now, so others may take their place */
    for (int i = 480; i < 700; ++i) {
        sendto(s[i], "y", 1, 0, (struct sockaddr *)&to, sizeof(to));
        uint8_t b[2];
        nap(1);
        if (i == 699)
            CHECK(recv(s[i], b, 1, 0) == 1);
    }
    for (int i = 0; i < 700; ++i)
        close(s[i]);
    nap(1100);
    enum { N = 400 };
    static job j[N];
    served = 0;
    for (unsigned i = 0; i < N; ++i) {
        job_start(&j[i], tcp, 20000, 20000, i & 1, i);
        if (i % 50 == 49)
            nap(10);
    }
    unsigned good = 0;
    for (unsigned i = 0; i < N; ++i)
        good += job_end(&j[i]);
    printf("limits: %u of 700 UDP programs, %u of %u connections at once\n", back, good, N);
    CHECK(good == N);
    all_down();
}
static void path_case(void) {
    enum { N = 6 };
    static job j[N];
    all_up(5, 60);
    uint16_t port = rule_add(FP_FORWARD_TCP, "127.0.0.1", tcp_server(), false);
    ends_run();
    for (unsigned i = 0; i < N; ++i)
        job_start(&j[i], port, 6000000, 6000000, i & 1, i);
    WAIT(A.e.conns == 1 && B.e.conns == 1, 3000);
    nap(1000);
    A.e.up = B.e.up = RELAY;
    WAIT(!A.e.up && !B.e.up, 1000);
    nap(700);
    wires[DIRECT].cut = 3; /* the relay takes over */
    nap(1500);
    uint64_t before = arrived;
    nap(2500);
    CHECK(arrived > before + 100000);
    wires[RELAY].cut = 3; /* and now there is nothing */
    nap(8000);
    wires[DIRECT].cut = 0;
    for (unsigned i = 0; i < N; ++i)
        CHECK(job_end(&j[i]));
    CHECK(A.e.conns == 1);
    all_down();
    printf("path: all went on, over a change of the path and 8 s without any\n");
}
/* Waiting costs nothing, and the connection goes when nobody needs it. */
static void quiet_case(void) {
    all_up(5, 0);
    uint16_t port = rule_add(FP_FORWARD_TCP, "127.0.0.1", tcp_server(), false), socks = rule_add(FP_FORWARD_SOCKS, NULL, 0, false);
    A.e.hold = 1;
    ends_run();
    nap(300);
    unsigned loops = A.e.loops;
    nap(1000);
    unsigned idle = A.e.loops - loops;
    CHECK(!A.e.conns);
    int fd[6];
    for (int i = 0; i < 6; ++i) {
        fd[i] = i & 1 ? socks_hello(socks, NULL, NULL) : dial(port);
        if (i & 1) {
            uint8_t b[10] = {5, 1, 0, 1, 127, 0, 0, 1, 0, 80};
            CHECK(put_all(fd[i], b, 10));
        }
        plan w = {0, 100, 1, 1};
        CHECK(put_all(fd[i], &w, sizeof(w)));
    }
    shutdown(fd[0], SHUT_WR);
    nap(300);
    loops = A.e.loops;
    nap(1000);
    unsigned waiting = A.e.loops - loops;
    A.e.hold = 0;
    end_wake(&A.e);
    pipe_end in = {.fd = fd[0], .size = 100, .seed = 2};
    pump_in(&in);
    CHECK(in.ok);
    nap(500);
    loops = A.e.loops + B.e.loops;
    nap(1000);
    unsigned open = A.e.loops + B.e.loops - loops;
    for (int i = 0; i < 6; ++i)
        close(fd[i]);
    CHECK(A.e.id);
    WAIT(!A.e.id && !B.e.id, 6000); /* LINGER is 2 s here, and the idle time 1 s */
    printf("quiet: %u loops a second without use, %u while programs wait, %u with open connections\n", idle, waiting, open);
    CHECK(idle < 30 && waiting < 30 && open < 200);
    static job j;
    job_start(&j, port, 1000, 1000, true, 1);
    CHECK(job_end(&j) && A.e.conns == 2);
    all_down();
}
/* A rule without relay never uses one, also when another rule does. */
static void relay_case(void) {
    all_up(5, 0);
    uint16_t server = tcp_server(), strict = rule_add(FP_FORWARD_TCP, "127.0.0.1", server, true), any = rule_add(FP_FORWARD_TCP, "127.0.0.1", server, false);
    A.e.relay = 1;
    ends_run();
    int fd = dial(strict);
    nap(500);
    CHECK(!A.e.conns);
    static job j;
    job_start(&j, any, 100000, 100000, true, 1);
    CHECK(job_end(&j) && A.e.conns == 1);
    int other = dial(any); /* keeps the connection */
    plan w = {0, 1000, 1, 1};
    CHECK(put_all(fd, &w, sizeof(w)));
    shutdown(fd, SHUT_WR);
    nap(500);
    CHECK(served == 1); /* only the other one */
    A.e.up = B.e.up = DIRECT;
    WAIT(!A.e.up && !B.e.up, 1000);
    pipe_end in = {.fd = fd, .size = 1000, .seed = 2};
    pump_in(&in);
    if (!in.ok)
        fprintf(stderr, "got %llu, note %s, path %d\n", (unsigned long long)in.done, A.e.last, A.e.kind_now);
    CHECK(in.ok && A.e.conns == 1 && A.e.kind_now == FASTP2P_PATH_DIRECT);
    close(fd);
    close(other);
    all_down();
    printf("relay: ok\n");
}

/* Rules change while connections are open. */
static uint16_t r_port[5], r_target;
static int r_result;
static const char *r_state[2];
static fp_forward_rule rule_of(int i, const char *bind, uint16_t target) {
    return (fp_forward_rule){.kind = FP_FORWARD_TCP, .name = "rule", .peer = "node-bbbb", .bind_ip = bind,
                             .port = r_port[i], .host = "127.0.0.1", .target = target};
}
static fp_forwards *next_rules(const fp_forward_rule *r, int n) {
    fp_forwards *f = fp_forwards_new(resolve, NULL, NULL);
    for (int i = 0; i < n; ++i)
        CHECK(!fp_forwards_add(f, &r[i], false, NULL));
    fp_forwards_mark_profile(f);
    return f;
}
static void change(const fp_forward_rule *r, int n, bool commit) {
    fp_forwards *next = next_rules(r, n);
    fp_forwards_update *u = NULL;
    r_result = fp_forwards_prepare(A.e.forwards, next, FP_FORWARDS_PORTS, "node-aaaa", &u);
    CHECK(!r_result == (u != NULL));
    if (commit)
        fp_forwards_commit(u);
    else
        fp_forwards_abort(u);
    fp_forwards_free(next);
}
static void order_profile(void) { fp_forwards_mark_profile(A.e.forwards); }
static void order_change(void) { /* 0 stays, 1 has another address, 2 goes, 3 comes */
    fp_forward_rule r[] = {rule_of(0, NULL, r_target), rule_of(1, "0.0.0.0", r_target), rule_of(3, NULL, r_target)};
    change(r, 3, true);
}
static void order_abort(void) {
    fp_forward_rule r[] = {rule_of(0, "0.0.0.0", r_target), rule_of(3, NULL, 9)};
    change(r, 2, false);
}
static void order_push(void) { /* 4 comes from the gateway */
    fp_forward_rule r = rule_of(4, NULL, r_target);
    fp_forwards_apply(A.e.forwards, &r, 1, false);
}
static void order_conflict(void) {
    fp_forward_rule r[] = {rule_of(0, NULL, r_target), rule_of(4, NULL, r_target)};
    change(r, 2, true);
}
static void order_pushed_list(void) { /* only 0 and 4 stay */
    fp_forward_rule r[] = {rule_of(4, NULL, r_target), rule_of(0, "127.0.0.1", r_target)};
    r[1].name = "renamed";
    fp_forwards_apply(A.e.forwards, r, 2, true);
}
static void order_look(void) {
    r_state[0] = fp_forwards_state(A.e.forwards, false, r_port[0]);
    r_state[1] = fp_forwards_state(A.e.forwards, false, r_port[1]);
}
static bool alive(int fd) {
    uint8_t b;
    return recv(fd, &b, 1, MSG_DONTWAIT) < 0 && (errno == EAGAIN || errno == EWOULDBLOCK);
}
static bool works(int i) {
    static job j;
    job_start(&j, r_port[i], 1000, 1000, true, 1);
    return job_end(&j);
}
static bool refused(int i) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = local(r_port[i]);
    bool rv = connect(fd, (struct sockaddr *)&a, sizeof(a)) != 0;
    close(fd);
    return rv;
}
static int hold_open(int i) {
    int fd = dial(r_port[i]);
    plan w = {0, 100, 1, 1};
    CHECK(put_all(fd, &w, sizeof(w)));
    nap(150);
    return fd;
}
static void rules_case(void) {
    all_up(2, 0);
    r_target = tcp_server();
    for (int i = 0; i < 5; ++i)
        r_port[i] = unused(SOCK_STREAM);
    for (int i = 0; i < 3; ++i) {
        fp_forward_rule r = rule_of(i, NULL, r_target);
        CHECK(!fp_forwards_add(A.e.forwards, &r, true, NULL));
        CHECK(fp_forwards_add(A.e.forwards, &r, true, NULL) == FASTP2P_ESTATE);
    }
    fp_forward_rule bad = rule_of(3, "300.0.0.1", 1);
    CHECK(fp_forwards_add(A.e.forwards, &bad, true, NULL) == FASTP2P_EINVAL);
    ends_run();
    ask(&A.e, order_profile);
    ask(&A.e, order_look);
    CHECK(!strcmp(r_state[0], "listening"));
    int fd[3];
    for (int i = 0; i < 3; ++i)
        fd[i] = hold_open(i);
    ask(&A.e, order_look);
    CHECK(!strcmp(r_state[0], "direct"));
    ask(&A.e, order_abort);
    CHECK(!r_result && alive(fd[0]) && alive(fd[1]) && alive(fd[2]) && works(0) && refused(3));
    ask(&A.e, order_change);
    nap(50);
    CHECK(!r_result && alive(fd[0]) && !alive(fd[1]) && !alive(fd[2]) && works(0) && works(1) && refused(2) && works(3));
    ask(&A.e, order_push);
    CHECK(works(4));
    ask(&A.e, order_conflict);
    CHECK(r_result == FASTP2P_ESTATE && works(1) && works(4));
    int pushed = hold_open(4);
    ask(&A.e, order_pushed_list);
    CHECK(alive(fd[0]) && alive(pushed) && works(0) && works(4) && refused(1) && refused(3));
    for (int i = 0; i < 3; ++i)
        close(fd[i]);
    close(pushed);
    all_down();
    printf("rules: ok\n");
}
/* Forwards fill the line, and a session still gets its input through. */
static void sharing_case(void) {
    all_up(10, 30);
    uint16_t port = rule_add(FP_FORWARD_TCP, "127.0.0.1", tcp_server(), false);
    ends_run();
    static job j[4];
    for (unsigned i = 0; i < 4; ++i)
        job_start(&j[i], port, 5000000, 0, false, i);
    fastp2p_listen_options lo = {.struct_size = sizeof(lo), .service = "test"};
    fastp2p_listener *l;
    CHECK(!fastp2p_listen(&B, &lo, &l));
    fastp2p_connect_options co = {.struct_size = sizeof(co), .peer_node = "node-bbbb", .service = "test"};
    fastp2p_session *a, *b;
    CHECK(!fastp2p_session_connect(&A, &co, &a) && !fastp2p_listener_next(l, 5000, &b) && !fastp2p_session_accept(b));
    CHECK(fastp2p_session_wait(a, FASTP2P_ON_OPEN, 5000) & FASTP2P_ON_OPEN);
    fastp2p_channel_options input = {.struct_size = sizeof(input), .id = 1, .kind = FASTP2P_CHANNEL_DATAGRAM, .priority = FASTP2P_PRIORITY_REALTIME},
                           file = {.struct_size = sizeof(file), .id = 2, .kind = FASTP2P_CHANNEL_STREAM, .priority = FASTP2P_PRIORITY_BULK};
    CHECK(!fastp2p_channel_open(a, &input) && !fastp2p_channel_open(b, &input) && !fastp2p_channel_open(a, &file) && !fastp2p_channel_open(b, &file));
    uint64_t got = 0, late = 0, moved = 0;
    static uint8_t big[65536];
    for (int i = 0; i < 300; ++i) {
        uint64_t t = us();
        fastp2p_slice x = {.body = &t, .body_size = sizeof(t)};
        size_t queued;
        CHECK(!fastp2p_datagram_send(a, 1, &x, 1, &queued) && queued == 1);
        size_t done;
        fastp2p_stream_write(a, 2, big, sizeof(big), &done, 0);
        static uint8_t in[2048];
        fastp2p_datagram d = {.data = in, .capacity = sizeof(in)};
        while (fastp2p_datagram_recv(b, 1, &d, 1, 0) == 1) {
            memcpy(&t, in, sizeof(t));
            uint64_t took = us() - t;
            late = took > late ? took : late;
            ++got;
        }
        while (!fastp2p_stream_read(b, 2, big, sizeof(big), &done, 0) && done)
            moved += done;
        nap(10);
    }
    printf("sharing: %llu of 300 inputs, at most %llu ms late, and %llu KB of the file\n", (unsigned long long)got,
           (unsigned long long)late / 1000, (unsigned long long)moved / 1024);
    CHECK(got > 280 && moved > 100000);
    fastp2p_session_close(a, 0, NULL, 0);
    for (unsigned i = 0; i < 4; ++i)
        CHECK(job_end(&j[i]));
    fastp2p_session_release(a);
    fastp2p_session_release(b);
    fastp2p_listener_release(l);
    all_down();
}
int main(int argc, char **argv) {
    static const struct { const char *name; void (*run)(void); } cases[] = {
        {"tcp", tcp_case}, {"stalled", stalled_case}, {"socks", socks_case}, {"offline", offline_case}, {"udp", udp_case},
        {"limits", limits_case}, {"path", path_case}, {"quiet", quiet_case}, {"relay", relay_case}, {"rules", rules_case},
        {"sharing", sharing_case}, {"far", far_case},
    };
    signal(SIGPIPE, SIG_IGN);
    struct rlimit files; /* both ends and all programs are in this process */
    if (!getrlimit(RLIMIT_NOFILE, &files) && files.rlim_cur < 8192) {
        files.rlim_cur = files.rlim_max < 8192 ? files.rlim_max : 8192;
        setrlimit(RLIMIT_NOFILE, &files);
    }
    CHECK(!op_platform_init());
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
        if (argc < 2 || !strcmp(argv[1], cases[i].name)) {
            cases[i].run();
            if (argc > 1)
                return 0;
        }
    return argc > 1;
}
