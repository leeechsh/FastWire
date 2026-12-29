/* One node of tests/e2e.py for the virtual network. It has no network device:
 * its packets are made and taken here. Public interface only.
 *
 *   test-e2e-mesh CONFIG CA_FILE MESH_JSON     then lines on stdin:
 *     send ADDRESS COUNT      UDP packets, one every 5 ms, that must be answered
 *     rate ADDRESS MS KB      as much as goes with so many KB under way
 *     mesh JSON               another configuration
 *     report                  what the client says about the network
 *     cut                     with tests/cut.c preloaded: lose the path */
#include "fastp2p_service.h"
#include "fastp2p_session.h"
#include <arpa/inet.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define CHECK(x) do { \
        int rc_ = (x); \
        if (rc_ < 0) { \
            printf("FAILED %s: %s\n", #x, fastp2p_strerror(rc_)); \
            exit(1); \
        } \
    } while (0)
/* 20 IP, 8 UDP, then number 4 and total 8. Port 7: send it back. 9: say how much came. */
enum { MTU = 1280, HEAD = 40, BACK = 7, COUNT = 9, REPLY = 1000, SAID = 1001, QUEUE = 1024 };
static struct { int size; uint8_t data[MTU]; } queue[QUEUE]; /* answers of ours */
static unsigned head, tail;
static uint32_t self, target;
static unsigned number, wanted, window; /* what to send */
static uint64_t next_at, begun, ends_at, answered, marked, last_at, gap;
static unsigned back;
static uint32_t came, reached, reached_then; /* packets of a rate: here, and there */
static uint64_t said_at;
static bool *seen;
static float *times; /* ms, of those that came back */

static uint64_t now_us(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000000 + (uint64_t)t.tv_nsec / 1000;
}
static void put32(uint8_t *p, uint32_t v) { v = htonl(v); memcpy(p, &v, 4); }
static uint32_t get32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return ntohl(v); }
static int make(uint8_t *p, uint32_t to, unsigned port, uint32_t n, uint64_t total, int size) {
    memset(p, 0, HEAD);
    p[0] = 0x45, p[2] = (uint8_t)(size >> 8), p[3] = (uint8_t)size, p[8] = 64, p[9] = 17;
    put32(p + 12, self);
    put32(p + 16, to);
    unsigned sum = 0;
    for (int i = 0; i < 20; i += 2)
        sum += (unsigned)p[i] << 8 | p[i + 1];
    sum = (sum & 0xffff) + (sum >> 16);
    sum = ~((sum & 0xffff) + (sum >> 16));
    p[10] = (uint8_t)(sum >> 8), p[11] = (uint8_t)sum;
    p[20] = 4, p[22] = (uint8_t)(port >> 8), p[23] = (uint8_t)port;
    p[24] = (uint8_t)((size - 20) >> 8), p[25] = (uint8_t)(size - 20);
    put32(p + 28, n);
    memcpy(p + 32, &total, 8);
    for (int i = HEAD; i < size; ++i)
        p[i] = (uint8_t)(n * 31 + (unsigned)i * 7);
    return size;
}
static int read_ip(void *user, uint8_t *p, size_t capacity) {
    (void)user;
    if (capacity < MTU)
        return -1;
    if (head != tail) {
        int size = queue[head % QUEUE].size;
        memcpy(p, queue[head++ % QUEUE].data, (size_t)size);
        return size;
    }
    if (window && now_us() > said_at + 20000) { /* the answers are lost, or all that was to be answered */
        answered = (uint64_t)number * MTU;
        said_at = now_us();
    }
    if (window && (uint64_t)number * MTU < answered + window) {
        ++number;
        return make(p, target, COUNT, number, (uint64_t)number * MTU, MTU);
    }
    if (!window && number < wanted && now_us() >= next_at) {
        next_at = now_us() + 5000;
        int size = number % 2 ? MTU : HEAD + (int)(number * 37 % (MTU - HEAD));
        return make(p, target, BACK, number++, now_us(), size);
    }
    return 0;
}
static int write_ip(void *user, const uint8_t *p, size_t size) {
    (void)user;
    unsigned port = size >= HEAD ? (unsigned)p[22] << 8 | p[23] : 0;
    if (!port || get32(p + 16) != self)
        return -1;
    uint32_t n = get32(p + 28), from = get32(p + 12);
    for (size_t i = HEAD; i < size; ++i)
        if (p[i] != (uint8_t)(n * 31 + (unsigned)i * 7)) {
            puts("FAILED a wrong packet");
            exit(1);
        }
    uint64_t total, now = now_us();
    memcpy(&total, p + 32, 8);
    if (port == REPLY) {
        if (from == target && n < wanted && !seen[n]) {
            seen[n] = true;
            times[back++] = (float)(now - total) / 1000;
            gap = last_at && now - last_at > gap ? now - last_at : gap;
            last_at = now;
        }
    } else if (port == SAID) {
        answered = from == target && total > answered ? total : answered;
        reached = n;
        said_at = now;
    } else if ((port == BACK || ++came % 2 == 0) && tail - head < QUEUE) {
        queue[tail % QUEUE].size = make(queue[tail % QUEUE].data, from, port == BACK ? REPLY : SAID, port == BACK ? n : came, total,
                                        port == BACK ? (int)size : HEAD);
        ++tail;
    }
    return 0;
}
static int order(const void *a, const void *b) {
    float x = *(const float *)a, y = *(const float *)b;
    return (x > y) - (x < y);
}
static void event(fastp2p_client *c, const fastp2p_event *e, void *user) {
    (void)c;
    (void)user;
    fprintf(stderr, "%d/%d %s\n", (int)e->type, (int)e->state, e->message ? e->message : "");
}
static void stop(int signal_number) {
    (void)signal_number;
    _Exit(0);
}
static void mesh(fastp2p_client *c, const char *json) {
    CHECK(fastp2p_client_set_mesh(c, json));
    CHECK(fastp2p_client_ip_state(c, &self) < 0 ? FASTP2P_ESTATE : 0);
}
static void command(fastp2p_client *c, char *line) {
    char address[32];
    unsigned a = 0, b = 0;
    line[strcspn(line, "\n")] = 0;
    if (!strncmp(line, "mesh ", 5)) {
        mesh(c, line + 5);
        puts("configured");
    } else if (!strcmp(line, "cut")) {
        raise(SIGUSR1);
    } else if (!strcmp(line, "report")) {
        char *text = fastp2p_client_report(c, FASTP2P_REPORT_NETWORK | FASTP2P_REPORT_SITES);
        printf("report %s\n", text);
        fastp2p_free(text);
    } else if (sscanf(line, "%*s %31s %u %u", address, &a, &b) >= 2 && a) {
        target = ntohl(inet_addr(address));
        number = back = 0;
        answered = last_at = gap = 0;
        begun = said_at = now_us();
        window = b * 1024;
        marked = 0;
        wanted = b ? 0 : a;
        ends_at = b ? begun + a * 1000ull : 0;
        free(seen);
        free(times);
        seen = calloc(a, sizeof(*seen));
        times = calloc(a, sizeof(*times));
    }
}
int main(int argc, char **argv) {
    static char config[65536], line[8192];
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);
    signal(SIGTERM, stop);
    signal(SIGPIPE, SIG_IGN);
    FILE *f = argc == 4 ? fopen(argv[1], "rb") : NULL;
    if (!f || !fread(config, 1, sizeof(config) - 1, f)) {
        fputs("Usage: test-e2e-mesh CONFIG CA_FILE MESH_JSON\n", stderr);
        return 2;
    }
    fclose(f);
    fastp2p_client *c;
    uint8_t seed[32], key[32];
    CHECK(fastp2p_client_create_json(config, NULL, argv[2], event, NULL, &c));
    CHECK(fastp2p_client_set_ip_io(c, read_ip, write_ip, NULL));
#ifndef OLD_ENGINE /* before the mesh used links, to compare the rate */
    CHECK(fastp2p_client_set_embedded(c, 0)); /* leave the firewall alone */
#endif
    CHECK(fastp2p_identity_generate(seed));
    CHECK(fastp2p_identity_public(seed, key));
    CHECK(fastp2p_client_set_enrollment_seed(c, seed, sizeof(seed)));
    CHECK(fastp2p_client_start(c));
    mesh(c, argv[3]);
    for (;;) {
        struct pollfd p = {STDIN_FILENO, POLLIN, 0};
        CHECK(fastp2p_client_step(c, 2));
        if (poll(&p, 1, 0) > 0 && fgets(line, sizeof(line), stdin))
            command(c, line);
        uint64_t now = now_us();
        if (window && !marked && now > begun + 500000) { /* from now on it counts */
            begun = now;
            marked = number;
            reached_then = reached;
        } else if (window && now >= ends_at) {
            printf("rate %u Mbit/s, %.1f%% lost\n", (unsigned)((uint64_t)(reached - reached_then) * MTU * 8 / (now - begun)),
                   100 - 100. * (reached - reached_then) / (double)(number - marked));
            window = 0;
        } else if (wanted && (back == wanted || (number == wanted && now > next_at + 2000000))) {
            qsort(times, back, sizeof(*times), order);
            printf("answered %u of %u in %u ms, longest gap %u ms, half within %.1f ms, 95%% within %.1f ms\n", back, wanted,
                   (unsigned)((now - begun) / 1000), (unsigned)(gap / 1000), back ? times[back / 2] : 0, back ? times[back * 95 / 100] : 0);
            wanted = number = 0;
        }
    }
}
