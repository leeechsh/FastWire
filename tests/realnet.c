/* One device of tests/realnet.py. Uses the public interface only, and compiles
 * against v0.1.0 as well, so that two engines can be compared.
 *
 *   test-realnet CONFIG CA_FILE answer        echo what sessions send
 *   test-realnet CONFIG CA_FILE call PEER     one session, then exit
 *   test-realnet CONFIG CA_FILE keep PEER N   (not with v0.1.0) keep a session,
 *       cut every address in use N times and wait for the engine to find
 *       another. Needs tests/cut.c preloaded.
 *
 * Results are lines of JSON on stdout. The engine's log goes to stderr. */
#include "fastp2p_service.h"
#include "fastp2p_session.h"
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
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
enum { STREAM = 1, WAIT = 30000, SETTLE = 4000, SIGN_IN = 20000 };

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
static void *run(void *arg) {
    CHECK(fastp2p_client_run(arg));
    return NULL;
}
static void stop(int signal_number) {
    (void)signal_number;
    _Exit(0);
}
static void open_channel(fastp2p_session *s) {
    fastp2p_channel_options o = {.struct_size = sizeof(o), .id = STREAM, .kind = FASTP2P_CHANNEL_STREAM,
                                 .priority = FASTP2P_PRIORITY_REALTIME};
    CHECK(fastp2p_channel_open(s, &o));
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
    puts("{\"answering\": 1}");
    for (;;) {
        fastp2p_session *s;
        CHECK(fastp2p_listener_next(listener, FASTP2P_INFINITE, &s));
        open_channel(s);
        pthread_t thread;
        if (fastp2p_session_accept(s) || pthread_create(&thread, NULL, echo, s))
            fastp2p_session_release(s);
        else
            pthread_detach(thread);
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
    if (once) {
        fastp2p_session_close(s, 0, "done", 1000);
        fastp2p_session_release(s);
    }
    return s;
}
#ifndef REALNET_OLD
/* Small messages go round all the time. A gap is a stretch without any. */
static void keep(const char *peer, int cuts) {
    fastp2p_session *s = call(peer, 0);
    fastp2p_session_info info;
    long last = now_ms(), next = last + 3000, cut = 0;
    uint8_t data[256] = {0};
    size_t n;
    while (cuts || cut) {
        if (state(s, &info) == FASTP2P_SESSION_CLOSED) {
            printf("{\"back\": null, \"after\": %ld, \"code\": %d}\n", now_ms() - cut, info.close_code);
            exit(0);
        }
        int got = 0;
        while (!fastp2p_stream_read(s, STREAM, data, sizeof(data), &n, 0) && n)
            got = 1;
        /* What was on its way when the cut came does not count. */
        if (got && (!cut || now_ms() - cut > 1000)) {
            last = now_ms();
            if (cut) {
                printf("{\"back\": %ld}\n", last - cut);
                cut = 0;
                next = last + 5000;
            }
        }
        if (!cut && now_ms() >= next) {
            fprintf(stderr, "%ld CUT\n", now_ms() - begun);
            raise(SIGUSR1);
            cut = now_ms();
            --cuts;
        }
        fastp2p_stream_write(s, STREAM, data, 1, &n, 0);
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
    pause_ms(SETTLE); /* the engine looks at its NAT now */
    if (argc == 5 && !strcmp(argv[3], "call"))
        call(argv[4], 1);
#ifndef REALNET_OLD
    if (argc == 6 && !strcmp(argv[3], "keep"))
        keep(argv[4], atoi(argv[5]));
#endif
    pause_ms(200);
    _Exit(0);
}
