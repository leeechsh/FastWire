/* Punch proofs, and two ends of peers.c over real sockets on this computer. */
#include "peers.h"
#include "keys.h"
#include "proof.h"
#include "wire.h"
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAILED %s:%d: %s\n", __FILE__, __LINE__, #x); exit(1); } } while (0)
#define MS UINT64_C(1000000)
static const uint8_t secret[32] = "one secret for both ends 012345", other[32] = "another secret";

/* ---- the proof alone ---- */
static void proofs(void) {
    fp_proof a, b, c;
    uint8_t x[FP_PROOF_SIZE + 1], y[FP_PROOF_SIZE], first[FP_PROOF_SIZE];
    fp_proof_init(&a, secret, 7, true);
    fp_proof_init(&b, secret, 7, false);
    fp_proof_write(&a, first, 100);
    fp_proof_write(&a, x, 1000);
    CHECK(fp_proof_id(x, FP_PROOF_SIZE) == 7 && !fp_proof_id(x, FP_PROOF_SIZE - 1) && !fp_proof_id(x, FP_PROOF_SIZE + 1));
    CHECK(fp_proof_read(&a, x, FP_PROOF_SIZE, 1100) == -1 && !a.seen); /* its own, sent back */
    fp_proof_init(&c, other, 7, false);
    CHECK(fp_proof_read(&c, x, FP_PROOF_SIZE, 1) == -1);
    fp_proof_init(&c, secret, 8, false);
    CHECK(fp_proof_read(&c, x, FP_PROOF_SIZE, 1) == -1);
    for (int i = 0; i < 44; ++i) { /* every byte that means something */
        x[i] ^= 1;
        CHECK(fp_proof_read(&b, x, FP_PROOF_SIZE, 1) == -1 && !b.seen);
        x[i] ^= 1;
    }
    CHECK(fp_proof_read(&b, x, FP_PROOF_SIZE, 1) == 1 && b.seen && !b.done);
    fp_proof_write(&b, y, 50);
    CHECK(fp_proof_read(&a, y, FP_PROOF_SIZE, 1500) == 1 && a.done && a.rtt == 500); /* of the packet it answers */
    fp_proof_write(&a, x, 1600);
    CHECK(fp_proof_read(&b, x, FP_PROOF_SIZE, 90) == 0 && b.done && b.rtt == 40); /* nobody waits any more */
    CHECK(fp_proof_read(&a, y, FP_PROOF_SIZE, 9000) == 1 && a.rtt == 500);
    /* An answer to an earlier punch between the same ends. */
    fp_proof_init(&a, secret, 7, true);
    for (int i = 0; i < 3; ++i)
        fp_proof_write(&a, x, 1);
    CHECK(fp_proof_read(&a, y, FP_PROOF_SIZE, 2) == 1 && a.seen && !a.done);
}

/* ---- two ends ---- */
struct fastp2p_client { fp_session_hub *hub; };
fp_session_hub *fp_client_hub(fastp2p_client *c) { return c->hub; }
typedef struct {
    fastp2p_client client;
    fp_peers *peers;
    op_socket listener[OP_FAM_COUNT];
    const char *name;
    int notes;
} end;
static end A, B;
static void wake(void *user) { (void)user; }
static void note(void *user, uint64_t punch, const char *text) { ++((end *)user)->notes; CHECK(punch && text); }
static op_socket udp(op_addr *at) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    CHECK(fd >= 0 && !op_addr_from_text(at, "127.0.0.1", 0) && !bind(fd, &at->u.sa, at->len));
    CHECK(!fcntl(fd, F_SETFL, O_NONBLOCK) && !op_addr_socketname(fd, at));
    return fd;
}
static char bravo = 'b'; /* the key that bravo has now */
static void up(end *e, const char *name, char key) {
    *e = (end){.listener = {-1, -1}, .name = name};
    CHECK(e->client.hub = fp_hub_new(wake, e));
    fp_hub_online(e->client.hub, true);
    fp_peers_options o = {.hub = e->client.hub, .self = e->name, .listeners = e->listener, .note = note, .user = e};
    CHECK(e->peers = fp_peers_new(&o));
    CHECK(!fp_peers_set_key(e->peers, test_key(key)) && !fp_hub_set_key(e->client.hub, test_key(key)));
}
static void down(end *e) {
    fp_peers_free(e->peers);
    fp_hub_online(e->client.hub, false);
    fp_hub_free(e->client.hub);
    if (e->listener[0] >= 0)
        op_close(e->listener[0]);
}
static void step(end *e) {
    uint64_t now = op_monotonic_ns();
    uint8_t data[2048];
    if (e->listener[0] >= 0)
        for (;;) {
            op_addr from = {.len = sizeof(from.u.storage)};
            ssize_t n = recvfrom((int)e->listener[0], data, sizeof(data), 0, &from.u.sa, &from.len);
            if (n < 0)
                break;
            CHECK(fp_peers_packet(e->peers, 0, &from, data, (size_t)n, now) || n < 100);
        }
    fp_hub_service(e->client.hub, now);
    fp_peers_service(e->peers, now);
    fp_hub_dispatch(e->client.hub);
}
/* Sleep as the client does: for the sockets and the time that peers.c names. */
static void turn(void) {
    fp_peers_wait w[16];
    struct pollfd p[18];
    nfds_t n = 0;
    uint64_t now = op_monotonic_ns(), at = now + 20 * MS;
    end *both[] = {&A, &B};
    for (int i = 0; i < 2; ++i) {
        unsigned count = fp_peers_waits(both[i]->peers, w, 8);
        for (unsigned k = 0; k < count; ++k)
            p[n++] = (struct pollfd){(int)w[k].fd, (short)((w[k].read ? POLLIN : 0) | (w[k].write ? POLLOUT : 0)), 0};
        if (both[i]->listener[0] >= 0)
            p[n++] = (struct pollfd){(int)both[i]->listener[0], POLLIN, 0};
        uint64_t next = fp_peers_deadline(both[i]->peers, now);
        at = next < at ? next : at;
    }
    poll(p, n, at <= now ? 0 : (int)((at - now + MS - 1) / MS));
    step(&A);
    step(&B);
}
#define UNTIL(x) do { uint64_t limit_ = op_monotonic_ns() + 8000 * MS; while (!(x) && op_monotonic_ns() < limit_) turn(); CHECK(x); } while (0)
static void spend(unsigned ms) { uint64_t until = op_monotonic_ns() + ms * MS; while (op_monotonic_ns() < until) turn(); }

static fastp2p_session *sa, *sb;
static fastp2p_listener *service;
static void session(void) {
    fastp2p_listen_options lo = {.struct_size = sizeof(lo), .service = "test.punch"};
    if (!service)
        CHECK(!fastp2p_listen(&B.client, &lo, &service));
    fastp2p_connect_options o = {.struct_size = sizeof(o), .peer_node = "node-bravo", .service = "test.punch"};
    CHECK(!fastp2p_session_connect(&A.client, &o, &sa));
}
static fastp2p_session_state state(fastp2p_session *s) {
    fastp2p_session_info i = {.struct_size = sizeof(i)};
    CHECK(!fastp2p_session_get_info(s, &i));
    return i.state;
}
static void served(void) {
    UNTIL(sb || !fastp2p_listener_next(service, 0, &sb));
    CHECK(!fastp2p_session_accept(sb));
    UNTIL(state(sa) == FASTP2P_SESSION_OPEN);
}
static void release(void) {
    if (!sa)
        return;
    fastp2p_session_release(sa);
    fastp2p_session_release(sb);
    sa = sb = NULL;
}
typedef struct { fp_attempt *a, *b; } pair;
static pair punch(uint64_t id) {
    uint64_t now = op_monotonic_ns();
    pair p = {fp_attempt_new(A.peers, "node-bravo", test_public(bravo), id, secret, true, now), fp_attempt_new(B.peers, "node-alpha", test_public('a'), id, secret, false, now)};
    CHECK(p.a && p.b);
    return p;
}
static void agree(pair p) {
    uint64_t a = fp_attempt_connection(p.a), b = fp_attempt_connection(p.b);
    fp_attempt_agree(p.b, a, op_monotonic_ns());
    fp_attempt_agree(p.a, b, op_monotonic_ns());
}
static bool won(pair p) { return fp_attempt_result(p.a) == 1 && fp_attempt_result(p.b) == 1; }
static void leave(pair p) {
    uint64_t now = op_monotonic_ns();
    CHECK(fp_attempt_leave(p.a, 0, 0, now) == -1 && fp_attempt_leave(p.b, 0, 0, now) == -1);
}
static bool connected(end *e, const char *peer) { return fp_peers_connected(e->peers, peer, op_monotonic_ns()); }
/* Both ends with a socket of their own. */
static void open_way(pair p, uint32_t *wa, uint32_t *wb) {
    op_addr a, b;
    op_socket fa = udp(&a), fb = udp(&b);
    CHECK((*wa = fp_attempt_dial(p.a, fa, 0, &b, false, op_monotonic_ns())));
    CHECK((*wb = fp_attempt_dial(p.b, fb, 0, &a, false, op_monotonic_ns())));
}

static void own_sockets(void) {
    uint32_t wa, wb;
    session();
    pair p = punch(11);
    CHECK(!fp_attempt_new(A.peers, "node-bravo", test_public(bravo), 11, secret, true, 1)); /* one punch has one attempt */
    CHECK(!fp_attempt_connection(p.a) && !connected(&A, "node-bravo"));
    open_way(p, &wa, &wb);
    spend(200);
    CHECK(!fp_attempt_result(p.a) && !fp_attempt_result(p.b)); /* proven, but nothing is agreed */
    agree(p);
    UNTIL(won(p));
    CHECK(connected(&A, "node-bravo") && fp_attempt_undial(p.a, wa) == -1);
    leave(p);
    served();
    CHECK(connected(&B, "node-alpha"));
    /* The next punch adds a path to it. */
    pair q = punch(12);
    CHECK(fp_attempt_connection(q.a) && fp_attempt_connection(q.a) == fp_attempt_connection(q.b));
    open_way(q, &wa, &wb);
    agree(q);
    UNTIL(won(q));
    leave(q);
    spend(1300); /* the attempts are gone, the paths stay */
    fp_peers_wait w[8];
    CHECK(fp_peers_waits(A.peers, w, 8) == 2 && fp_peers_waits(B.peers, w, 8) == 2);
    CHECK(state(sa) == FASTP2P_SESSION_OPEN);
}
/* B answers on its shared socket, and only learns the address from the proof. */
static void shared_listener(void) {
    op_addr a, b, wrong;
    B.listener[0] = udp(&b);
    session();
    pair p = punch(21);
    agree(p);
    op_socket fd = udp(&a), stranger = udp(&wrong);
    CHECK(fp_attempt_dial(p.a, fd, 0, &b, true, op_monotonic_ns()));
    /* Someone else knows the punch, but not the secret. */
    fp_proof forged;
    uint8_t x[FP_PROOF_SIZE];
    fp_proof_init(&forged, other, 21, true);
    fp_proof_write(&forged, x, 1);
    CHECK(sendto((int)stranger, x, sizeof(x), 0, &b.u.sa, b.len) == sizeof(x));
    CHECK(sendto((int)stranger, "hello", 5, 0, &b.u.sa, b.len) == 5);
    UNTIL(won(p));
    CHECK(recv((int)stranger, x, sizeof(x), 0) == -1); /* no answer */
    op_close(stranger);
    leave(p);
    served();
    CHECK(fp_peers_uses_listener(B.peers, 0) && !fp_peers_uses_listener(A.peers, 0) && !fp_peers_uses_listener(B.peers, 1));
    CHECK(fp_peers_uses_port(A.peers, op_addr_port(&a)) && !fp_peers_uses_port(B.peers, op_addr_port(&b)));
}
/* Two punches for one address, which a router may well show again. */
static void same_address(void) {
    op_addr a, b;
    B.listener[0] = udp(&b);
    op_socket fd = udp(&a);
    fp_attempt *t[3];
    for (unsigned i = 0; i < 3; ++i)
        CHECK((t[i] = fp_attempt_new(B.peers, "node-alpha", test_public('a'), 61 + i, secret, false, op_monotonic_ns())));
    for (unsigned i = 0; i < 3; ++i) {
        fp_proof p;
        uint8_t x[FP_PROOF_SIZE];
        bool answered = false;
        fp_proof_init(&p, secret, 61 + i, true);
        fp_proof_write(&p, x, 1);
        CHECK(sendto((int)fd, x, sizeof(x), 0, &b.u.sa, b.len) == sizeof(x));
        for (int k = 0; k < 40 && !answered; ++k) {
            spend(5);
            while (recv((int)fd, x, sizeof(x), 0) == sizeof(x))
                answered |= fp_proof_read(&p, x, sizeof(x), 2) >= 0;
        }
        CHECK(answered && p.done);
    }
    CHECK(fp_peers_uses_listener(B.peers, 0));
    for (unsigned i = 0; i < 3; ++i)
        fp_attempt_free(t[i]);
    spend(20);
    CHECK(!fp_peers_uses_listener(B.peers, 0)); /* given up, nothing stays */
    op_close(fd);
}
/* One end started again: nothing of the old connection may stay. */
static void restarted(void) {
    uint32_t wa, wb;
    session();
    pair p = punch(31);
    open_way(p, &wa, &wb);
    agree(p);
    UNTIL(won(p));
    leave(p);
    served();
    fastp2p_session *old = sa;
    fp_attempt_free(NULL);
    fastp2p_session_release(sb);
    fastp2p_listener_release(service);
    service = NULL;
    /* B vanishes without a word: its goodbye finds no reader. */
    end lost = B;
    up(&B, "node-bravo", bravo);
    pair q = punch(32);
    CHECK(fp_attempt_connection(q.a) && !fp_attempt_connection(q.b));
    open_way(q, &wa, &wb);
    agree(q);
    CHECK(!connected(&A, "node-bravo"));
    sb = NULL;
    session();
    UNTIL(state(old) == FASTP2P_SESSION_CLOSED);
    UNTIL(won(q));
    leave(q);
    served();
    fastp2p_session_release(old);
    down(&lost);
}
/* Another device has the name now, although the old one still answers. */
static void replaced(void) {
    uint32_t wa, wb;
    session();
    pair p = punch(33);
    open_way(p, &wa, &wb);
    agree(p);
    UNTIL(won(p));
    leave(p);
    served();
    fastp2p_session *old = sa, *other;
    fastp2p_session_release(sb);
    fastp2p_listener_release(service);
    service = NULL;
    end lost = B;
    bravo = 'c';
    up(&B, "node-bravo", bravo);
    fastp2p_connect_options o = {.struct_size = sizeof(o), .peer_node = "node-bravo", .service = "test.punch",
                                 .expected_key = test_public('b')};
    CHECK(connected(&A, "node-bravo"));
    pair q = punch(34);
    CHECK(!connected(&A, "node-bravo") && !fp_attempt_connection(q.a));
    CHECK(!fastp2p_session_connect(&A.client, &o, &other)); /* insists on the old one */
    fp_hub_known(A.client.hub, "node-other", test_public('c'));
    CHECK(state(other) == FASTP2P_SESSION_CONNECTING);
    fp_hub_known(A.client.hub, "node-bravo", test_public('c'));
    fastp2p_session_info i = {.struct_size = sizeof(i)};
    CHECK(!fastp2p_session_get_info(other, &i) && i.state == FASTP2P_SESSION_CLOSED && i.close_code == FASTP2P_EKEY);
    fastp2p_session_release(other);
    open_way(q, &wa, &wb);
    agree(q);
    sb = NULL;
    session();
    UNTIL(state(old) == FASTP2P_SESSION_CLOSED);
    UNTIL(won(q));
    leave(q);
    served();
    /* Nor does it get over the connection with the new one. */
    CHECK(!fastp2p_session_connect(&A.client, &o, &other));
    UNTIL(state(other) == FASTP2P_SESSION_CLOSED);
    CHECK(!fastp2p_session_get_info(other, &i) && i.close_code == FASTP2P_EKEY);
    fastp2p_session_release(other);
    fastp2p_session_release(old);
    down(&lost);
    bravo = 'b';
}
static void given_up(void) {
    op_addr a, b;
    pair p = punch(41);
    agree(p);
    op_socket fd = udp(&a), silent = udp(&b);
    uint32_t w = fp_attempt_dial(p.a, fd, 0, &b, false, op_monotonic_ns());
    CHECK(w);
    spend(120);
    CHECK(fp_attempt_undial(p.a, w) == fd && fp_attempt_undial(p.a, w) == -1);
    spend(20);
    CHECK(!op_addr_socketname(fd, &a)); /* still open: the punch goes on with it */
    op_close(fd);
    op_close(silent);
    fp_attempt_free(p.a);
    fp_attempt_free(p.b);
    /* The connection both agreed to use ends before a way is found. */
    uint32_t wa, wb;
    session();
    p = punch(42);
    open_way(p, &wa, &wb);
    agree(p);
    UNTIL(won(p));
    leave(p);
    served();
    p = punch(43);
    agree(p);
    fp_peers_end(B.peers, FASTP2P_ECLOSED, "test", op_monotonic_ns()); /* frees p.b */
    UNTIL(!connected(&A, "node-bravo"));
    op_socket fa = udp(&a);
    B.listener[0] = udp(&b);
    p.b = fp_attempt_new(B.peers, "node-alpha", test_public('a'), 43, secret, false, op_monotonic_ns());
    CHECK(fp_attempt_dial(p.a, fa, 0, &b, false, op_monotonic_ns()));
    UNTIL(fp_attempt_result(p.a) == -1);
    fp_attempt_free(p.a);
    fp_attempt_free(p.b);
}
/* A punched with a socket on the port that others are told to use. */
static void becomes_shared(void) {
    op_addr a, b;
    session();
    pair p = punch(51);
    agree(p);
    op_socket fa = udp(&a), fb = udp(&b);
    CHECK(fp_attempt_dial(p.a, fa, 0, &b, false, op_monotonic_ns()) && fp_attempt_dial(p.b, fb, 0, &a, false, op_monotonic_ns()));
    UNTIL(won(p));
    uint64_t now = op_monotonic_ns();
    CHECK((A.listener[0] = fp_attempt_leave(p.a, op_addr_port(&a), 0, now)) == fa);
    CHECK(fp_attempt_leave(p.b, op_addr_port(&a), 0, now) == -1);
    served();
    CHECK(fp_peers_uses_listener(A.peers, 0));
    spend(1200);
    CHECK(state(sa) == FASTP2P_SESSION_OPEN);
}

int main(void) {
    static void (*const cases[])(void) = {own_sockets, shared_listener, restarted, given_up, becomes_shared, same_address, replaced};
    proofs();
    for (unsigned i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        up(&A, "node-alpha", 'a');
        up(&B, "node-bravo", bravo);
        cases[i]();
        CHECK(A.notes || i == 3 || i == 5);
        release();
        if (service)
            fastp2p_listener_release(service);
        service = NULL;
        down(&A);
        down(&B);
        printf("PASS %u\n", i);
    }
    return 0;
}
