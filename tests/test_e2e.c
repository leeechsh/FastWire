/* One node of tests/e2e.py. Uses the public interface only, like an application.
 *
 *   test-e2e CONFIG CA_FILE              run the forwards in CONFIG
 *   test-e2e CONFIG CA_FILE answer      and echo what a session sends
 *   test-e2e CONFIG CA_FILE call PEER   do that too, and for every line on
 *                                       stdin send data through a session.
 *                                       "keep" does so until the next line,
 *                                       "pin KEY" and "unpin" say what to expect,
 *                                       "direct" that no relay may be used,
 *                                       "refused" that the next one ends at once
 *
 * It prints its public key. With KEYLESS in the environment it has none. */
#include "fastp2p_service.h"
#include "fastp2p_session.h"
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define SERVICE "fastwire.test"
#define CHECK(x) do { \
        int rc_ = (x); \
        if (rc_ < 0) { \
            printf("FAILED %s: %s\n", #x, fastp2p_strerror(rc_)); \
            exit(1); \
        } \
    } while (0)
enum { STREAM = 1, DATAGRAM = 2, SIZE = 4 << 20, WAIT = 30000 };

static fastp2p_client *client;
static bool keyless, pinned, direct, refused;
static uint8_t expected[32];

static void event(fastp2p_client *c, const fastp2p_event *e, void *user) {
    (void)c;
    (void)user;
    fprintf(stderr, "%d/%d %s\n", (int)e->type, (int)e->state, e->message ? e->message : "");
}
static void *run(void *arg) {
    CHECK(fastp2p_client_run(arg));
    return NULL;
}
static void stop(int signal_number) {
    (void)signal_number;
    _Exit(0);
}
static void open_channels(fastp2p_session *s) {
    fastp2p_channel_options o = {.struct_size = sizeof(o), .id = STREAM, .kind = FASTP2P_CHANNEL_STREAM,
                                 .priority = FASTP2P_PRIORITY_BULK};
    CHECK(fastp2p_channel_open(s, &o));
    o.id = DATAGRAM;
    o.kind = FASTP2P_CHANNEL_DATAGRAM;
    o.priority = FASTP2P_PRIORITY_REALTIME;
    CHECK(fastp2p_channel_open(s, &o));
}

static void *echo_datagrams(void *arg) {
    uint8_t data[FASTP2P_DATAGRAM_MAX];
    fastp2p_datagram d = {.data = data, .capacity = sizeof(data)};
    for (;;) {
        int n = fastp2p_datagram_recv(arg, DATAGRAM, &d, 1, FASTP2P_INFINITE);
        if (n < 0)
            return NULL;
        fastp2p_slice out = {.body = data, .body_size = d.size};
        size_t queued;
        fastp2p_datagram_send(arg, DATAGRAM, &out, 1, &queued);
    }
}
static void *answer(void *arg) {
    (void)arg;
    fastp2p_listen_options o = {.struct_size = sizeof(o), .service = SERVICE,
                                .flags = keyless ? 0 : FASTP2P_LISTEN_REQUIRE_KEY};
    fastp2p_listener *listener;
    CHECK(fastp2p_listen(client, &o, &listener));
    for (;;) {
        fastp2p_session *s;
        CHECK(fastp2p_listener_next(listener, FASTP2P_INFINITE, &s));
        open_channels(s);
        CHECK(fastp2p_session_accept(s));
        pthread_t thread;
        pthread_create(&thread, NULL, echo_datagrams, s);
        static uint8_t data[65536];
        size_t got, sent;
        while (!fastp2p_stream_read(s, STREAM, data, sizeof(data), &got, FASTP2P_INFINITE))
            for (size_t at = 0; at < got; at += sent)
                CHECK(fastp2p_stream_write(s, STREAM, data + at, got - at, &sent, WAIT));
        pthread_join(thread, NULL);
        fastp2p_session_release(s);
    }
    return NULL;
}

static uint8_t pattern(size_t i) { return (uint8_t)(i * 31 + (i >> 8) * 7 + (i >> 16)); }
static void *send_stream(void *s) {
    uint8_t data[65536];
    for (size_t at = 0, sent; at < SIZE; at += sent) {
        for (size_t i = 0; i < sizeof(data); ++i)
            data[i] = pattern(at + i);
        size_t left = SIZE - at < sizeof(data) ? SIZE - at : sizeof(data);
        CHECK(fastp2p_stream_write(s, STREAM, data, left, &sent, WAIT));
    }
    return NULL;
}
static long now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (long)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}
static void pause_ms(long ms) {
    struct timespec t = {ms / 1000, ms % 1000 * 1000000};
    nanosleep(&t, NULL);
}
static fastp2p_session *open_session(const char *peer) {
    fastp2p_connect_options o = {.struct_size = sizeof(o), .peer_node = peer, .service = SERVICE,
                                 .flags = (keyless ? 0 : FASTP2P_CONNECT_REQUIRE_KEY) |
                                          (direct ? FASTP2P_CONNECT_NO_RELAY : 0),
                                 .timeout_ms = getenv("WAIT_MS") ? (uint32_t)atoi(getenv("WAIT_MS")) : WAIT,
                                 .expected_key = pinned ? expected : NULL};
    fastp2p_session *s;
    long from = now_ms();
    CHECK(fastp2p_session_connect(client, &o, &s));
    open_channels(s);
    fastp2p_session_info info = {.struct_size = sizeof(info)};
    for (;;) {
        CHECK(fastp2p_session_get_info(s, &info));
        if (info.state == FASTP2P_SESSION_OPEN)
            break;
        if (info.state == FASTP2P_SESSION_CLOSED) {
            printf("%s session: %d %s\n", refused ? "refused" : "FAILED", info.close_code, info.close_reason);
            if (!refused) {
                fflush(stdout);
                pause_ms(direct ? 2000 : 0); /* does it use a relay now? */
                exit(1);
            }
            fastp2p_session_release(s);
            return NULL;
        }
        pause_ms(1);
    }
    printf("open after %ld ms\n", now_ms() - from);
    if (keyless ? info.key_status != 0 :
        info.key_status != (pinned ? FASTP2P_KEY_PINNED : FASTP2P_KEY_PROVEN) || strlen(info.pairing_code) != 6) {
        puts("FAILED the peer did not prove its key");
        exit(1);
    }
    return s;
}
static void show_path(fastp2p_session *s, int *last) {
    static const char *const names[] = {"none", "lan", "direct", "node", "site"};
    fastp2p_session_stats stats = {.struct_size = sizeof(stats)};
    CHECK(fastp2p_session_get_stats(s, &stats));
    bool tcp = stats.transport == FASTP2P_TRANSPORT_TCP;
    CHECK(stats.datagrams_native == !tcp);
    if ((int)stats.path + 10 * tcp != *last) {
        *last = (int)stats.path + 10 * tcp;
        printf("path %s%s\n", tcp ? "tcp_" : "", names[stats.path]);
    }
}
/* Numbers go out in a stream all the time and must come back, each once and
 * in order, whatever happens to the network. */
static void keep(const char *peer) {
    fastp2p_session *s = open_session(peer);
    fastp2p_session_state state = FASTP2P_SESSION_OPEN;
    uint64_t sent = 0, received = 0;
    long begun = now_ms(), last = begun, gap = 0, stop = 0;
    size_t have = 0;
    uint8_t in[8];
    int path = -1;
    show_path(s, &path);
    puts("keeping");
    while (!stop || (received < sent && now_ms() < stop + 5000)) {
        fastp2p_session_info info = {.struct_size = sizeof(info)};
        CHECK(fastp2p_session_get_info(s, &info));
        show_path(s, &path);
        if (info.state != state) {
            state = info.state;
            printf("%s after %ld ms\n", state == FASTP2P_SESSION_OPEN ? "recovered" :
                   state == FASTP2P_SESSION_RECOVERING ? "recovering" : "closed", now_ms() - last);
        }
        if (state == FASTP2P_SESSION_CLOSED) {
            printf("closed with %d\n", info.close_code);
            fastp2p_session_release(s);
            return;
        }
        size_t n = 0;
        if (!stop && !fastp2p_stream_write(s, STREAM, &sent, sizeof(sent), &n, 0)) {
            if (n != sizeof(sent)) {
                puts("FAILED half a number was taken");
                exit(1);
            }
            ++sent;
        }
        while (!fastp2p_stream_read(s, STREAM, in + have, sizeof(in) - have, &n, 0) && n) {
            uint64_t value;
            if ((have += n) < sizeof(in))
                continue;
            have = 0;
            memcpy(&value, in, sizeof(value));
            if (value != received++) {
                puts("FAILED stream data");
                exit(1);
            }
            gap = now_ms() - last > gap ? now_ms() - last : gap;
            last = now_ms();
        }
        struct pollfd p = {STDIN_FILENO, POLLIN, 0};
        char c;
        if (!stop && poll(&p, 1, 10) > 0 && read(STDIN_FILENO, &c, 1) >= 0)
            stop = now_ms();
        else if (stop)
            pause_ms(10);
    }
    printf("kept %llu of %llu, longest gap %ld ms\n", (unsigned long long)received, (unsigned long long)sent, gap);
    if (received != sent)
        puts("FAILED numbers are missing");
    CHECK(fastp2p_session_close(s, 0, "done", 1000));
    fastp2p_session_release(s);
}
static void call(const char *peer) {
    fastp2p_session *s = open_session(peer);
    pthread_t thread;
    pthread_create(&thread, NULL, send_stream, s);
    static uint8_t data[65536];
    for (size_t at = 0, got; at < SIZE; at += got) {
        CHECK(fastp2p_stream_read(s, STREAM, data, sizeof(data), &got, WAIT));
        for (size_t i = 0; i < got; ++i)
            if (data[i] != pattern(at + i)) {
                puts("FAILED stream data");
                exit(1);
            }
    }
    pthread_join(thread, NULL);
    fastp2p_slice ping = {.body = "ping", .body_size = 4};
    fastp2p_datagram reply = {.data = data, .capacity = sizeof(data)};
    int rc = FASTP2P_ETIMEDOUT;
    for (int i = 0; i < 20 && rc == FASTP2P_ETIMEDOUT; ++i) { /* a datagram may be lost */
        size_t queued;
        CHECK(fastp2p_datagram_send(s, DATAGRAM, &ping, 1, &queued));
        rc = fastp2p_datagram_recv(s, DATAGRAM, &reply, 1, 500);
    }
    CHECK(rc);
    if (reply.size != 4 || memcmp(data, "ping", 4)) {
        puts("FAILED datagram data");
        exit(1);
    }
    int path = -1;
    show_path(s, &path);
    puts("session passed");
    CHECK(fastp2p_session_close(s, 0, "done", 1000));
    fastp2p_session_release(s);
}

int main(int argc, char **argv) {
    static char config[65536];
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stdin, NULL, _IONBF, 0);
    signal(SIGTERM, stop);
    signal(SIGPIPE, SIG_IGN);
    FILE *f = argc >= 3 ? fopen(argv[1], "rb") : NULL;
    if (!f || !fread(config, 1, sizeof(config) - 1, f)) {
        fputs("Usage: test-e2e CONFIG CA_FILE [answer | call PEER]\n", stderr);
        return 2;
    }
    fclose(f);
    uint8_t seed[32], key[32];
    keyless = getenv("KEYLESS") != NULL;
    CHECK(fastp2p_client_create_json(config, NULL, argv[2], event, NULL, &client));
    CHECK(fastp2p_client_set_embedded(client, FASTP2P_EMBED_ALLOW_FORWARD));
    if (!keyless) {
        CHECK(fastp2p_identity_generate(seed));
        CHECK(fastp2p_identity_public(seed, key));
        CHECK(fastp2p_client_set_enrollment_seed(client, seed, sizeof(seed)));
        printf("key ");
        for (int i = 0; i < 32; ++i)
            printf("%02x", key[i]);
        puts("");
    }
    CHECK(fastp2p_client_start(client));
    pthread_t thread;
    pthread_create(&thread, NULL, run, client);
    if (argc > 3) {
        pthread_t server;
        pthread_create(&server, NULL, answer, NULL);
    }
    if (argc == 5 && !strcmp(argv[3], "call"))
        for (char line[80]; fgets(line, sizeof(line), stdin);) {
            if (!strncmp(line, "pin ", 4)) {
                pinned = true;
                for (int i = 0; i < 32; ++i)
                    if (sscanf(line + 4 + 2 * i, "%2hhx", &expected[i]) != 1)
                        return 2;
            } else if (!strcmp(line, "unpin\n")) {
                pinned = false;
            } else if (!strcmp(line, "refused\n")) {
                refused = true;
                CHECK(open_session(argv[4]) ? FASTP2P_ESTATE : 0);
                refused = false;
            } else if (!strcmp(line, "direct\n")) {
                direct = true;
            } else {
                strcmp(line, "keep\n") ? call(argv[4]) : keep(argv[4]);
            }
        }
    pthread_join(thread, NULL);
    return 0;
}
