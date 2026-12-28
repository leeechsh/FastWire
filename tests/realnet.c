/* One device of tests/realnet.py. Uses the public interface only, and compiles
 * against v0.1.0 as well, so that two engines can be compared.
 *
 *   test-realnet CONFIG CA_FILE answer        echo what sessions send
 *   test-realnet CONFIG CA_FILE call PEER     one session, then exit
 *   test-realnet CONFIG CA_FILE keep PEER N   (not with v0.1.0) keep a session,
 *       cut every address in use N times and wait for the engine to find
 *       another. Needs tests/cut.c preloaded.
 *   test-realnet CONFIG CA_FILE media PEER SECONDS KBPS   send pictures, 60 a
 *       second, in datagrams. The peer asks for what is missing. Also small
 *       datagrams there and back, like input. Times are round trips.
 *   test-realnet CONFIG CA_FILE bulk PEER SECONDS         as much as possible
 *   test-realnet CONFIG CA_FILE forward PEER SECONDS KBYTES   what a forwarded
 *       port carries: small messages, then as much as possible each way, but no
 *       more than KBYTES (0: no limit)
 *   test-realnet CONFIG CA_FILE forwardkeep PEER N   as `keep`, for a forwarded
 *       connection. Works with v0.1.0.
 *
 * Results are lines of JSON on stdout. The engine's log goes to stderr. */
#include "fastp2p_service.h"
#include "fastp2p_session.h"
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define SERVICE "fastwire.realnet"
#define CHECK(x) do { \
        int rc_ = (x); \
        if (rc_ < 0) { \
            printf("{\"failed\": \"%s\", \"code\": %d}\n", #x, rc_); \
            exit(1); \
        } \
    } while (0)
enum { STREAM = 1, PICTURES, INPUT, BULK, WAIT = 30000, SETTLE = 7000, SIGN_IN = 20000, DIRECT = 25000 };

static fastp2p_client *client;
static volatile int ready;
static long begun;

static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static void pause_ms(long ms) {
    struct timespec t = {ms / 1000, ms % 1000 * 1000000};
    nanosleep(&t, NULL);
}
static void event(fastp2p_client *c, const fastp2p_event *e, void *user) {
    (void)c;
    (void)user;
    if (e->type == FASTP2P_EVENT_STATE && e->state == FASTP2P_ONLINE)
        ready = 1;
    fprintf(stderr, "%ld %d/%d %s\n", now_ms() - begun, (int)e->type, (int)e->state, e->message ? e->message : "");
}
static fastp2p_forward rules[2];
static volatile int rules_wanted;
static void *run(void *arg) {
    if (rules[0].struct_size) { /* these belong to this thread */
        while (!rules_wanted)
            CHECK(fastp2p_client_step(arg, 10));
        for (int i = 0; i < 2; ++i)
            CHECK(fastp2p_client_add_forward(arg, &rules[i], NULL));
        rules_wanted = 2;
    }
    CHECK(fastp2p_client_run(arg));
    return NULL;
}
static void stop(int signal_number) {
    (void)signal_number;
    _Exit(0);
}
static void open_channel(fastp2p_session *s) {
    static const struct { uint8_t id; fastp2p_channel_kind kind; fastp2p_priority priority; } all[] = {
        {STREAM, FASTP2P_CHANNEL_STREAM, FASTP2P_PRIORITY_REALTIME},
        {PICTURES, FASTP2P_CHANNEL_DATAGRAM, FASTP2P_PRIORITY_MEDIA},
        {INPUT, FASTP2P_CHANNEL_DATAGRAM, FASTP2P_PRIORITY_REALTIME},
        {BULK, FASTP2P_CHANNEL_STREAM, FASTP2P_PRIORITY_BULK}};
    for (unsigned i = 0; i < 4; ++i) {
        fastp2p_channel_options o = {.struct_size = sizeof(o), .id = all[i].id, .kind = all[i].kind,
                                     .priority = all[i].priority, .max_age_ms = i == 1 ? 1000 : 0};
        CHECK(fastp2p_channel_open(s, &o));
    }
}

/* ---- pictures ---- */
enum { RATE = 60, PIECE = 1100, PIECES = 128, RING = 256, KEPT = 90, NEWS = 16, INPUTS = 50 };
typedef struct {
    uint8_t kind; /* 'P' a piece, 'A' asks for pieces, 'D' done ones, 'I' input, 'O' its echo */
    uint8_t unused;
    uint16_t index, count, size;
    uint32_t number;
} head;
typedef struct {
    uint32_t number, hold_us;
} news;
static uint64_t now_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000 + (uint64_t)t.tv_nsec / 1000;
}
static int post(fastp2p_session *s, uint8_t channel, const head *h, const void *body, size_t size) {
    fastp2p_slice slice = {h, sizeof(*h), body, size};
    size_t queued;
    return fastp2p_datagram_send(s, channel, &slice, 1, &queued);
}
/* The end that shows the pictures. */
static void *watch(void *arg) {
    typedef struct { uint32_t number; uint16_t count, have; uint64_t bits[2], missed, asked, done; } picture;
    static const int REST = 5000; /* for packets that overtake others */
    fastp2p_session *s = arg;
    picture *ring = calloc(RING, sizeof(*ring));
    uint32_t newest = 0, recent[NEWS] = {0}, done = 0;
    uint64_t heard = 0;
    uint8_t data[FASTP2P_DATAGRAM_MAX];
    for (int code = 0; code >= 0 || code == FASTP2P_ETIMEDOUT || code == FASTP2P_EAGAIN;) {
        fastp2p_datagram d = {.data = data, .capacity = sizeof(data)};
        code = fastp2p_datagram_recv(s, PICTURES, &d, 1, 5);
        uint64_t now = now_us();
        head h = {0};
        if (code > 0 && d.size >= sizeof(h)) {
            memcpy(&h, data, sizeof(h));
            heard = now;
        }
        picture *p = &ring[h.number % RING];
        if (h.kind == 'P' && h.count && h.count <= PIECES && h.index < h.count && h.number >= p->number) {
            if (h.number > p->number)
                *p = (picture){.number = h.number};
            newest = h.number > newest ? h.number : newest;
            uint64_t bit = 1ull << (h.index % 64);
            p->count = h.count;
            p->have += !(p->bits[h.index / 64] & bit);
            p->bits[h.index / 64] |= bit;
            if (p->have == p->count && !p->done) {
                p->done = now;
                recent[done++ % NEWS] = h.number;
                news body[NEWS];
                unsigned n = done < NEWS ? done : NEWS;
                for (unsigned i = 0; i < n; ++i)
                    body[i] = (news){recent[i], (uint32_t)(now - ring[recent[i] % RING].done)};
                post(s, PICTURES, &(head){.kind = 'D', .count = (uint16_t)n}, body, n * sizeof(news));
            }
        }
        if (!newest)
            continue;
        fastp2p_session_stats stats = {.struct_size = sizeof(stats)};
        fastp2p_session_get_stats(s, &stats);
        for (uint32_t n = newest > KEPT ? newest - KEPT : 1; n <= newest; ++n) {
            p = &ring[n % RING];
            if (p->number < n)
                *p = (picture){.number = n};
            if (p->done || (n == newest && now - heard < 2 * (uint64_t)REST))
                continue;
            if (!p->missed)
                p->missed = now;
            if (now - p->missed < (uint64_t)REST || (p->asked && now - p->asked < stats.rtt_us * 5ull / 4 + 10000))
                continue;
            uint16_t missing[PIECES], m = 0;
            for (uint16_t i = 0; i < p->count; ++i)
                if (!(p->bits[i / 64] >> (i % 64) & 1))
                    missing[m++] = i;
            p->asked = now;
            post(s, PICTURES, &(head){.kind = 'A', .number = n, .count = m}, missing, m * sizeof(*missing));
        }
    }
    free(ring);
    fastp2p_session_release(s);
    return NULL;
}
static void *react(void *arg) {
    uint8_t data[FASTP2P_DATAGRAM_MAX];
    for (int code = 0; code >= 0 || code == FASTP2P_ETIMEDOUT || code == FASTP2P_EAGAIN;) {
        fastp2p_datagram d = {.data = data, .capacity = sizeof(data)};
        if ((code = fastp2p_datagram_recv(arg, INPUT, &d, 1, 1000)) > 0 && d.size == sizeof(head)) {
            data[0] = 'O';
            post(arg, INPUT, (head *)(void *)data, NULL, 0);
        }
    }
    fastp2p_session_release(arg);
    return NULL;
}
static void *swallow(void *arg) {
    static uint8_t data[65536];
    size_t n;
    while (!fastp2p_stream_read(arg, BULK, data, sizeof(data), &n, FASTP2P_INFINITE))
        ;
    fastp2p_session_release(arg);
    return NULL;
}
/* The end that has them. */
enum { MOST = 600 * RATE };
static fastp2p_session *shown;
static uint64_t picture_at[MOST], input_at[MOST];
static float picture_ms[MOST], input_ms[MOST]; /* 0: never */
static uint16_t pieces;
static unsigned again, refused;
static void *hear(void *channel) {
    static const uint8_t body[PIECE];
    uint8_t data[FASTP2P_DATAGRAM_MAX], id = *(uint8_t *)channel;
    for (;;) {
        fastp2p_datagram d = {.data = data, .capacity = sizeof(data)};
        int code = fastp2p_datagram_recv(shown, id, &d, 1, 1000);
        if (code < 0 && code != FASTP2P_ETIMEDOUT && code != FASTP2P_EAGAIN)
            return NULL;
        head h;
        if (code <= 0 || d.size < sizeof(h))
            continue;
        memcpy(&h, data, sizeof(h));
        uint64_t now = now_us();
        if (h.kind == 'O' && h.number < MOST && !input_ms[h.number])
            input_ms[h.number] = (float)(now - input_at[h.number]) / 1000;
        for (unsigned i = 0; h.kind == 'D' && i < h.count && i < NEWS; ++i) {
            news n;
            memcpy(&n, data + sizeof(h) + i * sizeof(n), sizeof(n));
            if (n.number < MOST && !picture_ms[n.number])
                picture_ms[n.number] = (float)(now - n.hold_us - picture_at[n.number]) / 1000;
        }
        for (unsigned i = 0; h.kind == 'A' && i < (h.count ? h.count : pieces); ++i) {
            uint16_t index = (uint16_t)i;
            if (h.count)
                memcpy(&index, data + sizeof(h) + i * sizeof(index), sizeof(index));
            ++again;
            refused += post(shown, PICTURES, &(head){.kind = 'P', .number = h.number, .index = index, .count = pieces},
                            body, PIECE) < 0;
        }
    }
}
static int smaller(const void *a, const void *b) {
    float x = *(const float *)a, y = *(const float *)b;
    return (x > y) - (x < y);
}
static void summary(const char *name, const float *all, unsigned from, unsigned to) {
    static float v[MOST];
    unsigned n = 0, late = 0;
    for (unsigned i = from; i < to; ++i)
        if (all[i])
            v[n++] = all[i];
    qsort(v, n, sizeof(*v), smaller);
    for (unsigned i = 0; i < n; ++i)
        late += v[i] > v[0] + 100;
    if (!n)
        printf("\"%s\": null", name);
    else
        printf("\"%s\": {\"sent\": %u, \"came\": %u, \"p50\": %.1f, \"p95\": %.1f, \"p99\": %.1f, \"max\": %.1f, "
               "\"late\": %u}", name, to - from, n, v[n / 2], v[n * 95 / 100], v[n * 99 / 100], v[n - 1], late);
}
static void media(fastp2p_session *s, unsigned seconds, unsigned kbps) {
    static uint8_t channels[] = {PICTURES, INPUT};
    static const uint8_t body[PIECE];
    pthread_t thread;
    shown = s;
    pieces = (uint16_t)(kbps * 1000 / 8 / RATE / PIECE);
    pieces = pieces < 1 ? 1 : pieces > PIECES ? PIECES : pieces;
    for (int i = 0; i < 2; ++i)
        pthread_create(&thread, NULL, hear, &channels[i]);
    pause_ms(2000);
    uint64_t begin = now_us();
    unsigned number = 1, inputs = 0, frames = seconds * RATE;
    while (number <= frames && number < MOST) {
        uint64_t now = now_us();
        if (now - begin >= (uint64_t)number * 1000000 / RATE) {
            picture_at[number] = now;
            for (uint16_t i = 0; i < pieces; ++i)
                refused += post(s, PICTURES, &(head){.kind = 'P', .number = number, .index = i, .count = pieces},
                                body, PIECE) < 0;
            ++number;
        }
        if (now - begin >= (uint64_t)inputs * 1000000 / INPUTS && inputs < MOST) {
            input_at[inputs] = now;
            post(s, INPUT, &(head){.kind = 'I', .number = inputs}, NULL, 0);
            ++inputs;
        }
        pause_ms(1);
    }
    pause_ms(2000);
    fastp2p_session_stats stats = {.struct_size = sizeof(stats)};
    CHECK(fastp2p_session_get_stats(s, &stats));
    printf("{\"path\": %d, \"kbps\": %u, ", (int)stats.path, pieces * PIECE * 8 * RATE / 1000);
    summary("pictures", picture_ms, 1, number);
    for (unsigned i = 1; i < number; ++i)
        if (!picture_ms[i] || picture_ms[i] > stats.rtt_min_us / 1000.0 + 50)
            fprintf(stderr, "%.0f ms: picture %u took %.0f ms\n", (double)(picture_at[i] - begin) / 1000, i, picture_ms[i]);
    printf(", ");
    summary("input", input_ms, 0, inputs);
    printf(", \"again\": %u, \"refused\": %u}\n", again, refused);
}
static void bulk(fastp2p_session *s, unsigned seconds) {
    static uint8_t data[65536];
    uint64_t begin, end = (begin = now_us()) + seconds * 1000000ull;
    size_t n;
    while (now_us() < end)
        if (fastp2p_stream_write(s, BULK, data, sizeof(data), &n, 100) == FASTP2P_ECLOSED)
            break;
    fastp2p_channel_stats c = {.struct_size = sizeof(c)};
    fastp2p_session_stats stats = {.struct_size = sizeof(stats)};
    CHECK(fastp2p_channel_get_stats(s, BULK, &c));
    CHECK(fastp2p_session_get_stats(s, &stats));
    printf("{\"path\": %d, \"mbps\": %.2f}\n", (int)stats.path, c.sent * 8.0 / (double)(now_us() - begin));
}

/* ---- forwards ----
 * The far end has one port, for TCP and UDP. The first byte of a connection:
 * 'E' send all back, 'S' swallow all and then say how much it was, 'G' give. */
enum { GAP_US = 20000, PINGS = 60 * 1000000 / GAP_US };
static uint16_t service_port(const char *node) {
    unsigned h = 5381;
    while (*node)
        h = h * 33 + (unsigned char)*node++;
    return (uint16_t)(20000 + h % 20000);
}
static struct sockaddr_in loopback(uint16_t port) {
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(port)};
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return a;
}
static int bound(int kind, uint16_t *port) {
    struct sockaddr_in a = loopback(*port);
    socklen_t size = sizeof(a);
    int fd = socket(AF_INET, kind, 0), on = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    if (fd < 0 || bind(fd, (struct sockaddr *)&a, size) || getsockname(fd, (struct sockaddr *)&a, &size)) {
        puts("{\"failed\": \"bind\"}");
        exit(1);
    }
    *port = ntohs(a.sin_port);
    return fd;
}
static void patience(int fd, long ms) {
    struct timeval t = {ms / 1000, (int)(ms % 1000) * 1000};
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &t, sizeof(t));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &t, sizeof(t));
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(on));
}
static void *serve(void *arg) {
    int fd = (int)(intptr_t)arg;
    char data[65536], what = 0;
    uint64_t total = 0;
    ssize_t n;
    patience(fd, 120000);
    if (recv(fd, &what, 1, 0) == 1) {
        if (what == 'G') {
            memset(data, 7, sizeof(data));
            while (send(fd, data, sizeof(data), 0) > 0)
                ;
        }
        while ((n = recv(fd, data, sizeof(data), 0)) > 0) {
            total += (uint64_t)n;
            if (what == 'E' && send(fd, data, (size_t)n, 0) < 0)
                break;
        }
        if (what == 'S')
            send(fd, &total, sizeof(total), 0);
    }
    close(fd);
    return NULL;
}
static void *serve_udp(void *arg) {
    int fd = (int)(intptr_t)arg;
    char data[2048];
    struct sockaddr_in a;
    for (;;) {
        socklen_t size = sizeof(a);
        ssize_t n = recvfrom(fd, data, sizeof(data), 0, (struct sockaddr *)&a, &size);
        if (n > 0)
            sendto(fd, data, (size_t)n, 0, (struct sockaddr *)&a, size);
    }
    return NULL;
}
static void *serve_tcp(void *arg) {
    pthread_t thread;
    for (;;) {
        int fd = accept((int)(intptr_t)arg, NULL, NULL);
        if (fd >= 0 && !pthread_create(&thread, NULL, serve, (void *)(intptr_t)fd))
            pthread_detach(thread);
    }
    return NULL;
}
static void start_service(void) {
    uint16_t port = service_port(fastp2p_client_node(client));
    int tcp = bound(SOCK_STREAM, &port), udp = bound(SOCK_DGRAM, &port);
    pthread_t thread;
    if (listen(tcp, 64) || pthread_create(&thread, NULL, serve_tcp, (void *)(intptr_t)tcp) ||
        pthread_create(&thread, NULL, serve_udp, (void *)(intptr_t)udp))
        exit(1);
}
static uint16_t near_port;
/* A forwarded connection, or -1. */
static int open_forward(char what, long wait) {
    struct sockaddr_in a = loopback(near_port);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    patience(fd, wait);
    if (!connect(fd, (struct sockaddr *)&a, sizeof(a)) && send(fd, &what, 1, 0) == 1)
        return fd;
    close(fd);
    return -1;
}
/* Until one works, as a user that tries again does. */
static int reach(long patience_ms, long *took) {
    for (long from = now_ms(); (*took = now_ms() - from) < patience_ms; pause_ms(50)) {
        int fd = open_forward('E', patience_ms - *took);
        char c = 1;
        if (fd >= 0 && send(fd, &c, 1, 0) == 1 && recv(fd, &c, 1, 0) == 1) {
            *took = now_ms() - from;
            return fd;
        }
        if (fd >= 0)
            close(fd);
    }
    return -1;
}
typedef struct {
    int fd, udp, stop;
    unsigned sent;
    uint64_t at[PINGS];
    float ms[PINGS]; /* 0: never */
    pthread_t threads[2];
} pinger;
static void *ping_out(void *arg) {
    pinger *p = arg;
    uint32_t m[16] = {0};
    for (uint64_t next = now_us(); !p->stop && p->sent < PINGS; ++p->sent, next += GAP_US) {
        while (now_us() < next)
            pause_ms(1);
        m[0] = p->sent;
        p->at[p->sent] = now_us();
        if (send(p->fd, m, sizeof(m), 0) < 0 && !p->udp)
            break;
    }
    return NULL;
}
static void *ping_in(void *arg) {
    pinger *p = arg;
    uint32_t m[16];
    ssize_t n;
    while ((n = recv(p->fd, m, sizeof(m), p->udp ? 0 : MSG_WAITALL)) == sizeof(m) || (p->udp && !p->stop))
        if (n == sizeof(m) && m[0] < PINGS && !p->ms[m[0]])
            p->ms[m[0]] = (float)(now_us() - p->at[m[0]]) / 1000;
    return NULL;
}
static pinger *ping(int udp) {
    pinger *p = calloc(1, sizeof(*p));
    if ((p->udp = udp)) {
        struct sockaddr_in a = loopback(near_port);
        p->fd = socket(AF_INET, SOCK_DGRAM, 0);
        connect(p->fd, (struct sockaddr *)&a, sizeof(a));
        patience(p->fd, 500);
    } else if ((p->fd = open_forward('E', WAIT)) < 0) {
        free(p);
        return NULL;
    }
    pthread_create(&p->threads[0], NULL, ping_out, p);
    pthread_create(&p->threads[1], NULL, ping_in, p);
    return p;
}
static void ping_end(pinger *p, const char *name) {
    printf("{");
    if (!p) {
        printf("\"%s\": null}\n", name);
        return;
    }
    p->stop = 1;
    pthread_join(p->threads[0], NULL);
    pause_ms(2000);
    shutdown(p->fd, SHUT_RDWR);
    pthread_join(p->threads[1], NULL);
    summary(name, p->ms, 0, p->sent);
    puts("}");
    close(p->fd);
    free(p);
}
static void carry(char what, const char *name, unsigned seconds, uint64_t most) {
    static char data[65536];
    int fd = open_forward(what, 20000);
    uint64_t begin = now_us(), end = begin + seconds * 1000000ull, total = 0;
    ssize_t n = 1;
    while (fd >= 0 && n > 0 && now_us() < end && (!most || total < most)) {
        n = what == 'S' ? send(fd, data, sizeof(data), 0) : recv(fd, data, sizeof(data), 0);
        total += n > 0 ? (uint64_t)n : 0;
    }
    if (fd >= 0 && what == 'S') { /* what has arrived counts */
        shutdown(fd, SHUT_WR);
        if (recv(fd, &total, sizeof(total), MSG_WAITALL) != sizeof(total))
            total = 0;
    }
    uint64_t took = now_us() - begin;
    if (fd >= 0)
        close(fd);
    printf("{\"%s\": %.2f, \"%s_bytes\": %llu}\n", name, (double)total * 8 / (double)took, name, (unsigned long long)total);
}
static void prepare_forward(const char *peer) {
    int udp = -1, tcp = bound(SOCK_STREAM, &near_port);
    udp = bound(SOCK_DGRAM, &near_port);
    close(tcp);
    close(udp);
    for (int i = 0; i < 2; ++i)
        rules[i] = (fastp2p_forward){.struct_size = sizeof(rules[i]), .name = i ? "udp" : "tcp", .local_port = near_port,
                                     .peer_node = peer, .destination_host = "127.0.0.1",
                                     .destination_port = service_port(peer), .protocol = i ? "udp" : "tcp",
                                     .transport = FASTP2P_TRANSPORT_QUIC};
}
static int first_forward(void) {
    rules_wanted = 1;
    while (rules_wanted != 2)
        pause_ms(1);
    fprintf(stderr, "%ld RULES\n", now_ms() - begun);
    long took;
    int fd = reach(40000, &took);
    if (fd < 0) {
        puts("{\"open\": null}");
        exit(0);
    }
    printf("{\"open\": %ld}\n", took);
    return fd;
}
static void forward(unsigned seconds, uint64_t most) {
    close(first_forward());
    pinger *u = ping(1);
    pause_ms(3000); /* let it settle */
    pinger *t = ping(0);
    pause_ms(seconds * 1000L);
    ping_end(t, "tcp");
    ping_end(u, "udp");
    for (int down = 0; down < 2; ++down) {
        t = ping(0);
        pause_ms(300);
        carry(down ? 'G' : 'S', down ? "down" : "up", seconds, most);
        ping_end(t, down ? "tcp_down" : "tcp_up");
    }
}
static void forward_keep(int cuts) {
    int fd = first_forward();
    while (cuts--) {
        for (long until = now_ms() + 12000; now_ms() < until; pause_ms(10)) { /* a direct path may follow */
            char c = 0;
            if (send(fd, &c, 1, 0) < 0 || recv(fd, &c, 1, 0) != 1) {
                puts("{\"back\": null, \"idle\": 1}");
                exit(0);
            }
        }
        fprintf(stderr, "%ld CUT\n", now_ms() - begun);
        raise(SIGUSR1);
        long cut = now_ms(), later;
        int kept = 0;
        char c = 1;
        patience(fd, 60000);
        send(fd, &c, 1, 0);
        kept = recv(fd, &c, 1, 0) == 1;
        long took = now_ms() - cut;
        if (kept) {
            printf("{\"back\": %ld, \"kept\": 1}\n", took);
            continue;
        }
        close(fd);
        if ((fd = reach(60000, &later)) < 0) {
            printf("{\"back\": null, \"lost_after\": %ld}\n", took);
            exit(0);
        }
        printf("{\"back\": %ld, \"kept\": 0, \"lost_after\": %ld}\n", now_ms() - cut, took);
    }
}

static void *echo(void *s) {
    uint8_t data[4096];
    size_t got, sent;
    while (!fastp2p_stream_read(s, STREAM, data, sizeof(data), &got, FASTP2P_INFINITE))
        for (size_t at = 0; at < got; at += sent)
            if (fastp2p_stream_write(s, STREAM, data + at, got - at, &sent, WAIT))
                break;
    fastp2p_session_release(s);
    return NULL;
}
static void answer(void) {
    fastp2p_listen_options o = {.struct_size = sizeof(o), .service = SERVICE};
    fastp2p_listener *listener;
    CHECK(fastp2p_listen(client, &o, &listener));
    start_service();
    puts("{\"answering\": 1}");
    for (;;) {
        fastp2p_session *s;
        CHECK(fastp2p_listener_next(listener, FASTP2P_INFINITE, &s));
        open_channel(s);
        static void *(*const jobs[])(void *) = {echo, watch, react, swallow};
        if (fastp2p_session_accept(s)) {
            fastp2p_session_release(s);
            continue;
        }
        for (int i = 0; i < 4; ++i) {
            pthread_t thread;
            if (i)
                fastp2p_session_retain(s);
            if (pthread_create(&thread, NULL, jobs[i], s))
                exit(1);
            pthread_detach(thread);
        }
    }
}
static int state(fastp2p_session *s, fastp2p_session_info *info) {
    *info = (fastp2p_session_info){.struct_size = sizeof(*info)};
    CHECK(fastp2p_session_get_info(s, info));
    return info->state;
}
static fastp2p_session *call(const char *peer, int once) {
    fastp2p_connect_options o = {.struct_size = sizeof(o), .peer_node = peer, .service = SERVICE, .timeout_ms = WAIT};
    fastp2p_session_info info;
    fastp2p_session *s;
    long from = now_ms();
    fprintf(stderr, "%ld CALL %s\n", from - begun, peer);
    CHECK(fastp2p_session_connect(client, &o, &s));
    open_channel(s);
    while (state(s, &info) != FASTP2P_SESSION_OPEN) {
        if (info.state == FASTP2P_SESSION_CLOSED) {
            printf("{\"open\": null, \"after\": %ld, \"code\": %d}\n", now_ms() - from, info.close_code);
            exit(0);
        }
        pause_ms(1);
    }
    long took = now_ms() - from;
    size_t n;
    uint8_t c = 1;
    long sent = now_ms();
    CHECK(fastp2p_stream_write(s, STREAM, &c, 1, &n, WAIT));
    CHECK(fastp2p_stream_read(s, STREAM, &c, 1, &n, WAIT));
    long echoed = now_ms() - sent;
    fastp2p_session_stats stats = {.struct_size = sizeof(stats)};
    CHECK(fastp2p_session_get_stats(s, &stats));
    printf("{\"open\": %ld, \"path\": %d, \"rtt\": %.1f, \"echo\": %ld}\n", took, (int)stats.path,
           stats.rtt_min_us / 1e3, echoed);
    if (once && stats.path == FASTP2P_PATH_SITE_RELAY) { /* a direct path may follow */
        while (stats.path == FASTP2P_PATH_SITE_RELAY && now_ms() - from < DIRECT && state(s, &info) == FASTP2P_SESSION_OPEN) {
            pause_ms(1);
            CHECK(fastp2p_session_get_stats(s, &stats));
        }
        if (stats.path == FASTP2P_PATH_SITE_RELAY)
            puts("{\"direct\": null}");
        else
            printf("{\"direct\": %ld}\n", now_ms() - from);
    }
    if (once) {
        fastp2p_session_close(s, 0, "done", 1000);
        fastp2p_session_release(s);
    }
    return s;
}
#ifndef REALNET_OLD
static int path(fastp2p_session *s) {
    fastp2p_session_stats stats = {.struct_size = sizeof(stats)};
    CHECK(fastp2p_session_get_stats(s, &stats));
    return (int)stats.path;
}
/* Small messages go round all the time. After a cut, they are back when one
 * that was sent later has made it. The next cut waits for a direct path. */
static void keep(const char *peer, int cuts) {
    fastp2p_session *s = call(peer, 0);
    fastp2p_session_info info;
    long next = now_ms() + 3000, cut = 0, waited = now_ms();
    uint8_t data[256] = {0}, turn = 0;
    size_t n;
    while (cuts || cut) {
        if (state(s, &info) == FASTP2P_SESSION_CLOSED) {
            printf("{\"back\": null, \"after\": %ld, \"code\": %d}\n", now_ms() - cut, info.close_code);
            exit(0);
        }
        int got = 0;
        while (!fastp2p_stream_read(s, STREAM, data, sizeof(data), &n, 0) && n)
            got |= data[n - 1] == turn;
        if (got && cut) {
            printf("{\"back\": %ld, \"over\": %d}\n", now_ms() - cut, path(s));
            waited = now_ms();
            next = cut = 0;
        }
        if (!cut && !next && path(s) != FASTP2P_PATH_SITE_RELAY) {
            printf("{\"direct_again\": %ld}\n", now_ms() - waited);
            next = now_ms() + 5000;
        }
        if (!cut && !next && now_ms() - waited > 60000) {
            puts("{\"direct_again\": null}");
            break;
        }
        if (!cut && next && now_ms() >= next) {
            fprintf(stderr, "%ld CUT\n", now_ms() - begun);
            raise(SIGUSR1);
            cut = now_ms();
            ++turn;
            --cuts;
        }
        fastp2p_stream_write(s, STREAM, &turn, 1, &n, 0);
        pause_ms(10);
    }
    fastp2p_session_close(s, 0, "done", 1000);
    fastp2p_session_release(s);
}
#endif

int main(int argc, char **argv) {
    static char config[65536];
    setvbuf(stdout, NULL, _IONBF, 0);
    begun = now_ms();
    fprintf(stderr, "0 BEGIN at %ld\n", begun);
    signal(SIGTERM, stop);
    signal(SIGHUP, stop);
    signal(SIGPIPE, SIG_IGN);
    FILE *f = argc >= 4 ? fopen(argv[1], "rb") : NULL;
    if (!f || !fread(config, 1, sizeof(config) - 1, f)) {
        fputs("Usage: test-realnet CONFIG CA_FILE answer | call PEER | keep PEER COUNT\n", stderr);
        return 2;
    }
    fclose(f);
    uint8_t seed[32];
    CHECK(fastp2p_client_create_json(config, NULL, argv[2], event, NULL, &client));
    CHECK(fastp2p_client_set_embedded(client, FASTP2P_EMBED_ALLOW_FORWARD));
    CHECK(fastp2p_identity_generate(seed));
    CHECK(fastp2p_client_set_enrollment_seed(client, seed, sizeof(seed)));
    CHECK(fastp2p_client_start(client));
    if (argc >= 6 && !strncmp(argv[3], "forward", 7))
        prepare_forward(argv[4]);
    pthread_t thread;
    pthread_create(&thread, NULL, run, client);
    if (!strcmp(argv[3], "answer"))
        answer();
    while (!ready && now_ms() - begun < SIGN_IN)
        pause_ms(10);
    if (!ready) {
        puts("{\"signed_in\": null}");
        return 0;
    }
    printf("{\"signed_in\": %ld}\n", now_ms() - begun);
    pause_ms(SETTLE); /* the engine looks at its NAT, and the gateway gets used to a new name */
    if (argc == 5 && !strcmp(argv[3], "call"))
        call(argv[4], 1);
#ifndef REALNET_OLD
    if (argc == 6 && !strcmp(argv[3], "keep"))
        keep(argv[4], atoi(argv[5]));
#endif
    if (argc == 7 && !strcmp(argv[3], "forward"))
        forward((unsigned)atoi(argv[5]), strtoull(argv[6], NULL, 10) * 1024);
    if (argc == 6 && !strcmp(argv[3], "forwardkeep"))
        forward_keep(atoi(argv[5]));
    if (argc >= 6 && (!strcmp(argv[3], "media") || !strcmp(argv[3], "bulk"))) {
        fastp2p_session *s = call(argv[4], 0);
        argc > 6 ? media(s, (unsigned)atoi(argv[5]), (unsigned)atoi(argv[6])) : bulk(s, (unsigned)atoi(argv[5]));
        fastp2p_session_close(s, 0, "done", 0);
    }
    pause_ms(200);
    _Exit(0);
}
