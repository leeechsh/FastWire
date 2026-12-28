/* Punch proofs, and two ends of peers.c over real sockets on this computer. */
#include "peers.h"
#include "keys.h"
#include "proof.h"
#include "session.h"
#include "tcp_stream.h"
#include "wire.h"
#include <errno.h>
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

/* ---- a relay site without a network ---- */
/* What one end sends is with the other at the next turn. */
struct fp_channel {
    fp_channel *next, *peer;
    fp_relays *owner;
    uint8_t permit; /* the first byte says who may use it */
    uint64_t until;
    void (*receive)(void *, const uint8_t *, size_t, uint64_t);
    void *user;
    struct { size_t size; uint8_t data[FP_RELAY_PACKET]; } queue[64];
    unsigned count;
};
struct fp_relays { char name; };
static fp_channel *channels;
static struct { bool down; unsigned opened, passed; } site;
static void pair_up(void) {
    for (fp_channel *a = channels; a; a = a->next) {
        a->peer = NULL;
        for (fp_channel *b = channels; b; b = b->next)
            if (!site.down && b->owner != a->owner && a->permit && b->permit)
                a->peer = b;
    }
}
fp_channel *fp_channel_open(fp_relays *r, const char *url, const uint8_t permit[FP_PERMIT_SIZE], uint64_t until,
                            void (*receive)(void *, const uint8_t *, size_t, uint64_t), void *user) {
    fp_channel *c = calloc(1, sizeof(*c));
    CHECK(c && r && !strcmp(url, "wss://site/") && ++site.opened);
    *c = (fp_channel){.next = channels, .owner = r, .permit = *permit, .until = until, .receive = receive, .user = user};
    channels = c;
    pair_up();
    return c;
}
void fp_channel_renew(fp_channel *c, const uint8_t permit[FP_PERMIT_SIZE], uint64_t until) {
    CHECK(until > c->until);
    c->permit = *permit;
    c->until = until;
    pair_up();
}
void fp_channel_close(fp_channel *c) {
    fp_channel **at = &channels;
    while (*at != c)
        at = &(*at)->next;
    *at = c->next;
    free(c);
    pair_up();
}
fp_channel_state fp_channel_get(const fp_channel *c) {
    return !c->permit ? FP_CHANNEL_REFUSED : c->peer ? FP_CHANNEL_PRESENT : FP_CHANNEL_ABSENT;
}
int fp_channel_send(fp_channel *c, const uint8_t *packet, size_t size) {
    CHECK(size && size <= FP_RELAY_PACKET);
    if (!c->peer)
        return 0;
    if (c->count == 64)
        return 1;
    c->queue[c->count].size = size;
    memcpy(c->queue[c->count++].data, packet, size);
    return 0;
}
static void pass_on(uint64_t now) {
    for (fp_channel *c = channels; c; c = c->next) {
        for (unsigned i = 0; c->peer && i < c->count; ++i, ++site.passed)
            c->peer->receive(c->peer->user, c->queue[i].data, c->queue[i].size, now);
        c->count = 0;
    }
}

/* ---- two ends ---- */
struct fastp2p_client { fp_session_hub *hub; };
fp_session_hub *fp_client_hub(fastp2p_client *c) { return c->hub; }
typedef struct {
    fastp2p_client client;
    fp_services services;
    fp_peers *peers;
    op_socket listener[OP_FAM_COUNT];
    const char *name;
    int notes;
} end;
static end A, B;
static fp_relays relays[2];
static unsigned renewals;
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
    fp_services_add(&e->services, fp_hub_ops(), e->client.hub);
    fp_peers_options o = {.services = &e->services, .self = e->name, .listeners = e->listener, .note = note, .user = e};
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
    char asks[32];
    for (unsigned at = 0; fp_peers_next_permit(e->peers, &at, asks, now);)
        ++renewals;
    if (e->listener[0] >= 0)
        for (;;) {
            op_addr from = {.len = sizeof(from.u.storage)};
            ssize_t n = recvfrom((int)e->listener[0], data, sizeof(data), 0, &from.u.sa, &from.len);
            if (n < 0)
                break;
            CHECK(fp_peers_packet(e->peers, 0, &from, data, (size_t)n, now) || n < 100);
        }
    fp_hub_service(e->client.hub, now);
    fp_peers_receive(e->peers, now);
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
    for (fp_channel *c = channels; c; c = c->next)
        at = c->count ? now : at;
    poll(p, n, at <= now ? 0 : (int)((at - now + MS - 1) / MS));
    pass_on(op_monotonic_ns());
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
static bool with_tcp;
static fp_attempt *attempt(end *e, uint64_t id) {
    bool a = e == &A;
    fp_punch p = {.peer = a ? "node-bravo" : "node-alpha", .key = test_public(a ? bravo : 'a'), .id = id,
                  .secret = secret, .initiator = a, .tcp = with_tcp};
    return fp_attempt_new(e->peers, &p, op_monotonic_ns());
}
static pair punch(uint64_t id) {
    pair p = {attempt(&A, id), attempt(&B, id)};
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
    CHECK(!attempt(&A, 11)); /* one punch has one attempt */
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
        CHECK((t[i] = attempt(&B, 61 + i)));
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
    fp_services_known(&A.services, "node-other", test_public('c'));
    CHECK(state(other) == FASTP2P_SESSION_CONNECTING);
    fp_services_known(&A.services, "node-bravo", test_public('c'));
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
    p.b = attempt(&B, 43);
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

/* ---- relays ---- */
static void permit(uint8_t a, uint8_t b, unsigned ms) {
    fp_peers_site s = {.url = "wss://site/"};
    s.permit[0] = a;
    fp_peers_permit(A.peers, "node-bravo", &s, 1, ms * MS, op_monotonic_ns());
    s.permit[0] = b;
    fp_peers_permit(B.peers, "node-alpha", &s, 1, ms * MS, op_monotonic_ns());
}
static fastp2p_path_kind path(void) {
    fastp2p_session_stats s = {.struct_size = sizeof(s)};
    CHECK(!fastp2p_session_get_stats(sa, &s));
    return s.path;
}
static void relayed(void) {
    fp_peers_set_relays(A.peers, &relays[0]);
    fp_peers_set_relays(B.peers, &relays[1]);
    site.opened = site.passed = 0;
    session();
    pair p = punch(71);
    permit(1, 1, 60000);
    spend(60);
    CHECK(site.passed && !connected(&A, "node-bravo")); /* proven, but nothing is agreed */
    agree(p);
    served();
    CHECK(path() == FASTP2P_PATH_SITE_RELAY && fp_peers_improvable(A.peers, "node-bravo", op_monotonic_ns()));
    /* The punch goes on, and what it finds joins that connection. */
    CHECK(!fp_attempt_result(p.a) && !fp_attempt_result(p.b));
    uint64_t now = op_monotonic_ns();
    CHECK(!fp_peers_seeks(A.peers, "node-bravo", now));
    uint32_t wa, wb;
    open_way(p, &wa, &wb);
    UNTIL(won(p));
    leave(p);
    UNTIL(path() == FASTP2P_PATH_DIRECT);
    CHECK(state(sa) == FASTP2P_SESSION_OPEN && !fp_peers_improvable(A.peers, "node-bravo", op_monotonic_ns()));
    /* The site goes away and returns: a way of its own again, without a punch. */
    site.down = true;
    pair_up();
    spend(50);
    site.down = false;
    pair_up();
    unsigned passed = site.passed;
    spend(1300);
    CHECK(site.passed > passed && site.opened == 2);
    CHECK(state(sa) == FASTP2P_SESSION_OPEN);
}
/* The punch fails, the relay does not need it. */
static void relay_without_punch(void) {
    fp_peers_set_relays(A.peers, &relays[0]);
    fp_peers_set_relays(B.peers, &relays[1]);
    site.down = true;
    session();
    pair p = punch(72);
    permit(1, 1, 3000);
    agree(p);
    spend(50);
    fp_attempt_free(p.a);
    fp_attempt_free(p.b);
    site.down = false;
    pair_up();
    served();
    uint64_t now = op_monotonic_ns();
    CHECK(path() == FASTP2P_PATH_SITE_RELAY && !fp_peers_seeks(A.peers, "node-bravo", now));
    CHECK(fp_peers_seeks(A.peers, "node-bravo", now + 2000 * MS)); /* and tries again */
    fp_peers_moved(A.peers);
    CHECK(fp_peers_seeks(A.peers, "node-bravo", now));
    renewals = 0;
    UNTIL(renewals == 2); /* both, at half time */
    permit(1, 1, 60000);
    spend(1700);
    CHECK(renewals == 2 && state(sa) == FASTP2P_SESSION_OPEN);
    /* No longer allowed. */
    fp_peers_permit(A.peers, "node-bravo", NULL, 0, 0, op_monotonic_ns());
    unsigned passed = site.passed;
    UNTIL(state(sa) == FASTP2P_SESSION_RECOVERING);
    CHECK(site.passed <= passed + 8);
}
/* One end has no valid permit. */
static void relay_refused(void) {
    fp_peers_set_relays(A.peers, &relays[0]);
    fp_peers_set_relays(B.peers, &relays[1]);
    site.passed = 0;
    session();
    pair p = punch(73);
    permit(1, 0, 60000);
    agree(p);
    spend(300);
    CHECK(!site.passed && !connected(&A, "node-bravo"));
    CHECK(!fp_peers_connected(B.peers, "node-alpha", op_monotonic_ns()));
    fp_attempt_free(p.a);
    fp_attempt_free(p.b);
}

/* ---- TCP ---- */
static void tcp_pair(op_socket *a, op_socket *b) {
    op_addr at;
    int l = socket(AF_INET, SOCK_STREAM, 0), c = socket(AF_INET, SOCK_STREAM, 0), s;
    CHECK(l >= 0 && c >= 0 && !op_addr_from_text(&at, "127.0.0.1", 0) && !bind(l, &at.u.sa, at.len) && !listen(l, 1));
    CHECK(!op_addr_socketname(l, &at) && !connect(c, &at.u.sa, at.len) && (s = accept(l, NULL, NULL)) >= 0);
    CHECK(!fcntl(c, F_SETFL, O_NONBLOCK) && !fcntl(s, F_SETFL, O_NONBLOCK));
    close(l);
    *a = c;
    *b = s;
}
static void open_stream(pair p, uint32_t *wa, uint32_t *wb) {
    op_socket a, b;
    tcp_pair(&a, &b);
    CHECK((*wa = fp_attempt_stream(p.a, a, NULL, 0, op_monotonic_ns())));
    CHECK((*wb = fp_attempt_stream(p.b, b, NULL, 0, op_monotonic_ns())));
}
static void framing(void) {
    static const uint8_t wire[] = {3, 0, 'a', 'b', 'c', 1, 0, 'd', 0xdc, 5};
    uint8_t large[FP_STREAM_PACKET + 1] = {7};
    const uint8_t *p;
    op_socket a, b;
    tcp_pair(&a, &b);
    fp_stream *s = fp_stream_new(b, wire, 1);
    CHECK(s && fp_stream_socket(s) == b && fp_stream_send(s, large, 0) == 2 && fp_stream_send(s, large, sizeof(large)) == 2);
    for (unsigned i = 1; i < sizeof(wire); ++i) { /* byte by byte */
        CHECK(send((int)a, wire + i, 1, 0) == 1);
        spend(1);
        CHECK(fp_stream_read(s, &p) == (i == 4 ? 3 : i == 7));
        CHECK((i != 4 || !memcmp(p, "abc", 3)) && (i != 7 || *p == 'd'));
    }
    CHECK(send((int)a, large, FP_STREAM_PACKET, 0) == FP_STREAM_PACKET); /* the largest */
    spend(1);
    CHECK(fp_stream_read(s, &p) == FP_STREAM_PACKET && *p == 7 && !fp_stream_read(s, &p));
    /* Nobody reads: it refuses in time, and goes on where it was. */
    unsigned sent = 0, got = 0;
    int rc = 0;
    while (!(rc = fp_stream_send(s, large, 1000)) && sent < 100000)
        ++sent;
    CHECK(rc == 1 && sent > 16);
    fp_stream *o = fp_stream_new(a, NULL, 0);
    for (uint64_t end = op_monotonic_ns() + 3000 * MS; got < sent && op_monotonic_ns() < end;) {
        CHECK(fp_stream_flush(s, op_monotonic_ns()) >= 0);
        while ((rc = fp_stream_read(o, &p)) > 0) {
            CHECK(rc == 1000 && *p == 7);
            ++got;
        }
        CHECK(!rc);
    }
    CHECK(got == sent && !fp_stream_flush(s, op_monotonic_ns()));
    /* What was sent last arrives. */
    CHECK(!fp_stream_send(s, large, 5));
    fp_stream_free(s);
    spend(1);
    CHECK(fp_stream_read(o, &p) == 5 && fp_stream_read(o, &p) == -1 && fp_stream_read(o, &p) == -1);
    fp_stream_free(o);
    static const uint8_t bad[][2] = {{0, 0}, {0xdd, 5}, {'G', 'E'}};
    for (unsigned i = 0; i < 3; ++i) {
        tcp_pair(&a, &b);
        CHECK((s = fp_stream_new(b, bad[i], 2)) && fp_stream_read(s, &p) == -1 && fp_stream_flush(s, 1) == -1);
        fp_stream_free(s);
        close((int)a);
    }
}
static bool closed_by_peer(op_socket fd) {
    uint8_t x[4096];
    ssize_t n;
    while ((n = recv((int)fd, x, sizeof(x), 0)) > 0) {}
    return !n || errno != EAGAIN;
}
static fastp2p_session_stats stats(void) {
    fastp2p_session_stats s = {.struct_size = sizeof(s)};
    CHECK(!fastp2p_session_get_stats(sa, &s));
    return s;
}
static void over_tcp(void) {
    uint32_t wa, wb;
    with_tcp = true;
    session();
    pair p = punch(81);
    /* A port that somebody else has, who says nothing or something else. */
    op_socket mute, rude, x, y;
    tcp_pair(&x, &mute);
    CHECK((wa = fp_attempt_stream(p.a, x, NULL, 0, op_monotonic_ns())) && fp_attempt_waits(p.a, wa));
    tcp_pair(&y, &rude);
    CHECK((wb = fp_attempt_stream(p.a, y, NULL, 0, op_monotonic_ns())) && fp_attempt_waits(p.a, wb));
    CHECK(send((int)rude, "HTTP/1.1 400 Bad Request\r\n", 26, 0) == 26);
    UNTIL(closed_by_peer(rude));
    CHECK(!fp_attempt_waits(p.a, wb) && fp_attempt_waits(p.a, wa) && !fp_attempt_result(p.a));
    /* The real one is found next to them. */
    open_stream(p, &wa, &wb);
    agree(p);
    UNTIL(won(p));
    CHECK(!fp_attempt_waits(p.a, wa) && !fp_attempt_waits(p.a, 0));
    served();
    UNTIL(closed_by_peer(mute)); /* others are given up in time */
    close((int)rude);
    close((int)mute);
    leave(p);
    fastp2p_session_stats s = stats();
    CHECK(s.path == FASTP2P_PATH_DIRECT && s.transport == FASTP2P_TRANSPORT_TCP && !s.datagrams_native);
    fp_peers_direct at;
    CHECK(fp_peers_address(A.peers, "node-bravo", &at) && at.tcp && at.fd >= 0);
    spend(1300);
    /* UDP is wanted still, but not at once. */
    uint64_t now = op_monotonic_ns();
    CHECK(fp_peers_improvable(A.peers, "node-bravo", now) && !fp_peers_seeks(A.peers, "node-bravo", now + 2000 * MS));
    fp_peers_moved(A.peers);
    CHECK(fp_peers_seeks(A.peers, "node-bravo", now) && !fp_peers_tcp(A.peers, "node-bravo", now));
    fp_peers_set_udp(A.peers, false);
    CHECK(!fp_peers_improvable(A.peers, "node-bravo", now) && !fp_peers_seeks(A.peers, "node-bravo", now));
    fp_peers_set_udp(A.peers, true);
    /* And taken once it is there. */
    with_tcp = false;
    p = punch(82);
    open_way(p, &wa, &wb);
    agree(p);
    UNTIL(won(p));
    leave(p);
    UNTIL(stats().transport == FASTP2P_TRANSPORT_QUIC);
    CHECK(stats().datagrams_native && state(sa) == FASTP2P_SESSION_OPEN && stats().path_epoch > s.path_epoch);
}
/* B only learns from the first bytes which punch a connection belongs to. */
static void tcp_listener(void) {
    with_tcp = true;
    session();
    pair p = punch(83);
    agree(p);
    op_socket a, b;
    tcp_pair(&a, &b);
    CHECK(fp_attempt_stream(p.a, a, NULL, 0, op_monotonic_ns()));
    uint8_t x[FP_STREAM_EARLY];
    size_t have = 0;
    while (have < 2 + FP_PROOF_SIZE) {
        turn();
        ssize_t n = recv((int)b, x + have, 2 + FP_PROOF_SIZE - have, 0);
        have += n > 0 ? (size_t)n : 0;
    }
    CHECK(op_u16(x) == FP_PROOF_SIZE && fp_attempt_match(p.b, x + 2, FP_PROOF_SIZE));
    CHECK(fp_attempt_stream(p.b, b, x, have, op_monotonic_ns()));
    UNTIL(won(p));
    leave(p);
    served();
    /* The connection breaks: the session waits for another. */
    CHECK(!shutdown((int)b, SHUT_RDWR));
    UNTIL(state(sa) == FASTP2P_SESSION_RECOVERING && fp_peers_seeks(A.peers, "node-bravo", op_monotonic_ns()));
    p = punch(84);
    agree(p);
    uint32_t wa, wb;
    open_stream(p, &wa, &wb);
    UNTIL(won(p));
    leave(p);
    UNTIL(state(sa) == FASTP2P_SESSION_OPEN);
}
/* More than the connection takes: nothing is lost, and nobody spins. */
static void tcp_bulk(void) {
    uint32_t wa, wb;
    with_tcp = true;
    session();
    pair p = punch(85);
    open_stream(p, &wa, &wb);
    agree(p);
    UNTIL(won(p));
    leave(p);
    served();
    enum { TOTAL = 24 << 20 };
    fastp2p_channel_options co = {.struct_size = sizeof(co), .id = 1, .kind = FASTP2P_CHANNEL_STREAM, .priority = FASTP2P_PRIORITY_BULK};
    CHECK(!fastp2p_channel_open(sa, &co) && !fastp2p_channel_open(sb, &co));
    static uint8_t out[65536], in[65536];
    size_t sent = 0, got = 0;
    uint64_t limit = op_monotonic_ns() + 20000 * MS;
    while (got < TOTAL && op_monotonic_ns() < limit) {
        while (sent < TOTAL) {
            size_t n = sizeof(out) < TOTAL - sent ? sizeof(out) : TOTAL - sent;
            for (size_t i = 0; i < n; ++i)
                out[i] = (uint8_t)((sent + i) * 31 >> 3);
            size_t done = 0;
            (void)fastp2p_stream_write(sa, 1, out, n, &done, 0);
            sent += done;
            if (!done)
                break;
        }
        turn();
        size_t n;
        while (!fastp2p_stream_read(sb, 1, in, sizeof(in), &n, 0) && n)
            for (size_t i = 0; i < n; ++i, ++got)
                CHECK(in[i] == (uint8_t)(got * 31 >> 3));
    }
    CHECK(got == TOTAL && stats().packets_lost < 20);
    unsigned turns = 0;
    for (uint64_t end = op_monotonic_ns() + 1000 * MS; op_monotonic_ns() < end; ++turns)
        turn();
    CHECK(turns < 400);
}
/* Which of the two the next punch uses. */
static void takes_turns(void) {
    static const bool expected[] = {false, false, true, false, false, true};
    session();
    for (unsigned i = 0; i < 6; ++i) {
        uint64_t now = op_monotonic_ns();
        with_tcp = fp_peers_tcp(A.peers, "node-bravo", now);
        CHECK(with_tcp == expected[i]);
        pair p = punch(191 + 2 * i); /* one inside the shared network does not count */
        fp_attempt_local(p.a);
        fp_attempt_free(p.a);
        fp_attempt_free(p.b);
        CHECK(fp_peers_tcp(A.peers, "node-bravo", now) == with_tcp);
        p = punch(192 + 2 * i);
        fp_attempt_free(p.a);
        fp_attempt_free(p.b);
    }
    /* UDP is blocked here. It may still work inside a shared network, but once is enough. */
    fp_peers_set_udp(A.peers, false);
    fp_peers_moved(A.peers);
    with_tcp = false;
    CHECK(!fp_peers_tcp(A.peers, "node-bravo", op_monotonic_ns()));
    pair p = punch(210);
    fp_attempt_local(p.a);
    fp_attempt_free(p.a);
    fp_attempt_free(p.b);
    CHECK(fp_peers_tcp(A.peers, "node-bravo", op_monotonic_ns()));
    fp_peers_set_udp(A.peers, true);
    CHECK(!fp_peers_tcp(A.peers, "node-bravo", op_monotonic_ns()));
    /* The peer knows that UDP does not work there. */
    fp_punch o = {.peer = "node-bravo", .key = test_public(bravo), .id = 211, .secret = secret, .initiator = true, .peer_no_udp = true};
    fp_attempt *a = fp_attempt_new(A.peers, &o, op_monotonic_ns());
    CHECK(a && fp_peers_tcp(A.peers, "node-bravo", op_monotonic_ns()));
    fp_attempt_free(a);
}

int main(void) {
    static void (*const cases[])(void) = {own_sockets, shared_listener, restarted, given_up, becomes_shared, same_address, replaced,
                                         relayed, relay_without_punch, relay_refused,
                                         framing, over_tcp, tcp_listener, tcp_bulk, takes_turns};
    proofs();
    for (unsigned i = 0; i < sizeof(cases) / sizeof(*cases); ++i) {
        up(&A, "node-alpha", 'a');
        up(&B, "node-bravo", bravo);
        cases[i]();
        CHECK(A.notes || i == 3 || i == 5 || i == 9 || i == 10 || i == 14);
        release();
        if (service)
            fastp2p_listener_release(service);
        service = NULL;
        down(&A);
        down(&B);
        CHECK(!channels);
        printf("PASS %u\n", i);
    }
    return 0;
}
