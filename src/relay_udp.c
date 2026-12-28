#include "relay_udp.h"
#include "wire.h"
#include <errno.h>
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <string.h>

#define SECOND UINT64_C(1000000000)
#define MS UINT64_C(1000000)
#define TRY_TIME (3 * SECOND)
#define RETRY (10 * SECOND)       /* doubles up to 32 times that */
#define STABLE (60 * SECOND)
#define ACTIVE_ASK (5 * SECOND)
#define IDLE_ASK (15 * SECOND)    /* NATs forget a flow after 30 s or more */
#define ASK_AGAIN (200 * MS)
#define QUIET (300 * MS)
#define ANSWER_TIME (500 * MS)    /* three HELLOs */
#define BAD_ASK (2 * SECOND)
#define LOSS_COUNT 100            /* packets that make a count worth something */
#define BURST 128
enum { HEAD = 12, TAG = 16, WHOLE = HEAD + FP_RELAY_UDP_PACKET };
enum { HELLO = 1, ANSWER = 2 };
enum { SEQ = HEAD + 4, TOKEN = HEAD + 8, BOUND = HEAD + 16, ARRIVED = HEAD + 20, THEIRS = HEAD + 24 };
#define SLOTS (sizeof(((fp_relay_udp *)0)->hellos) / sizeof(((fp_relay_udp *)0)->hellos[0]))

static bool is_open(const fp_relay_udp *u) { return u->told && u->fd != OP_INVALID_SOCKET; }
static bool busy(int error) { return error == EAGAIN || error == EWOULDBLOCK || error == ENOBUFS; }
static bool tag(const fp_relay_udp *u, const uint8_t *data, uint8_t out[32]) {
    unsigned n = 0;
    return HMAC(EVP_sha256(), u->key, sizeof(u->key), data, WHOLE - TAG, out, &n) && n == 32;
}

void fp_relay_udp_set(fp_relay_udp *u, const op_addr *to, const uint8_t id[FP_RELAY_UDP_ID],
                      const uint8_t key[FP_RELAY_UDP_KEY]) {
    fp_relay_udp_close(u);
    *u = (fp_relay_udp){.told = true, .to = *to, .fd = OP_INVALID_SOCKET};
    memcpy(u->id, id, sizeof(u->id));
    memcpy(u->key, key, sizeof(u->key));
}
void fp_relay_udp_close(fp_relay_udp *u) {
    if (is_open(u))
        op_close(u->fd);
    OPENSSL_cleanse(u, sizeof(*u));
}
/* pause: 0 for one that grows with every failure. */
static void leave(fp_relay_udp *u, uint64_t now, uint64_t pause) {
    if (u->up && now - u->up_at >= STABLE)
        u->failures = 0;
    if (u->fd != OP_INVALID_SOCKET)
        op_close(u->fd);
    u->fd = OP_INVALID_SOCKET;
    u->left |= u->up;
    u->up = u->blocked = u->broken = u->more = false;
    u->asked = u->spoke = 0;
    u->retry = now + (pause ? pause : RETRY << u->failures);
    if (u->failures < 5)
        ++u->failures;
}
static bool enter(fp_relay_udp *u, uint64_t now) {
    u->fd = op_socket_open(op_addr_family(&u->to), SOCK_DGRAM, 0);
    if (u->fd == OP_INVALID_SOCKET)
        return false;
    static const int sizes[] = {4 << 20, 1 << 20, 512 << 10};
    for (unsigned k = 0; k < 2; ++k)
        for (unsigned i = 0; i < 3; ++i)
            if (!op_setsockopt(u->fd, SOL_SOCKET, k ? SO_SNDBUF : SO_RCVBUF, &sizes[i], sizeof(sizes[i])))
                break;
    /* Connected: nobody else gets through, and it notices a closed port. The
     * route is that of the WSS connection. */
    if (op_connect(u->fd, &u->to.u.sa, u->to.len))
        return false;
    u->began = u->next = now;
    u->tries = u->bad = 0;
    memset(u->token, 0, sizeof(u->token));
    return true;
}
/* As large as the largest packet, or the way would seem to work and lose those. */
static void ask(fp_relay_udp *u, uint64_t now) {
    uint8_t p[WHOLE] = {0}, mac[32];
    ++u->seq;
    memcpy(p, u->id, sizeof(u->id));
    p[HEAD] = HELLO;
    op_put32(p + SEQ, u->seq);
    memcpy(p + TOKEN, u->token, sizeof(u->token));
    u->hellos[u->seq % SLOTS].at = now;
    u->hellos[u->seq % SLOTS].sent = u->sent;
    u->last = now;
    u->at_last = u->sent + u->received;
    if (!u->asked)
        u->asked = now;
    u->next = now + (u->up ? ASK_AGAIN : (200 * MS) << (u->tries < 4 ? u->tries++ : 4));
    if (!tag(u, p, mac))
        return;
    memcpy(p + WHOLE - TAG, mac, TAG);
    if (op_send(u->fd, p, WHOLE, MSG_DONTWAIT) < 0 && !busy(errno) && errno != EINTR)
        u->broken = true;
}
static bool lossy(uint32_t sent, uint32_t arrived) { return sent >= LOSS_COUNT && arrived < sent - sent / 4; }
/* Some networks let little UDP through. Lines that are just bad lose much
 * less than this, and TCP does worse on those. */
static void count_lost(fp_relay_udp *u, uint32_t sent, uint32_t arrived, uint32_t theirs) {
    uint32_t up = sent - u->base.sent, down = theirs - u->base.theirs;
    if (up < LOSS_COUNT && down < LOSS_COUNT)
        return;
    bool bad = lossy(up, arrived - u->base.arrived) || lossy(down, u->received - u->base.received);
    u->bad = bad ? u->bad + 1 : 0;
    u->base.sent = sent;
    u->base.arrived = arrived;
    u->base.theirs = theirs;
    u->base.received = u->received;
}
static void answer(fp_relay_udp *u, const uint8_t *p, size_t size, uint64_t now) {
    uint8_t mac[32];
    if (size != WHOLE || p[HEAD] != ANSWER || !tag(u, p, mac) || CRYPTO_memcmp(mac, p + WHOLE - TAG, TAG))
        return;
    uint32_t seq = op_u32(p + SEQ);
    if (seq <= u->answered || seq > u->seq || u->seq - seq >= SLOTS)
        return;
    uint64_t took = now - u->hellos[seq % SLOTS].at;
    uint32_t sent = u->hellos[seq % SLOTS].sent;
    u->answered = seq;
    u->rtt = u->rtt ? (3 * u->rtt + took) / 4 : took;
    memcpy(u->token, p + TOKEN, sizeof(u->token));
    if (!p[BOUND]) {
        /* The site sees us at an address where we have not proven to be. */
        if (seq == u->seq)
            ask(u, now);
        return;
    }
    u->asked = u->spoke = 0;
    u->heard = now;
    if (!u->up) {
        u->up = true;
        u->up_at = now;
        u->base.sent = sent;
        u->base.arrived = op_u32(p + ARRIVED);
        u->base.theirs = op_u32(p + THEIRS);
        u->base.received = u->received;
    } else {
        count_lost(u, sent, op_u32(p + ARRIVED), op_u32(p + THEIRS));
    }
    u->next = now + (u->bad ? BAD_ASK : ACTIVE_ASK);
}
static void read_all(fp_relay_udp *u, uint64_t now, fp_relay_udp_receive *receive, void *user) {
    uint8_t p[WHOLE + 1];
    u->more = false;
    for (int i = 0; i < BURST; ++i) {
        op_ssize n = op_recv(u->fd, p, sizeof(p), MSG_DONTWAIT);
        if (n < 0 && errno == EINTR)
            continue;
        if (n < 0) {
            u->broken |= !busy(errno);
            return;
        }
        if (n <= HEAD || n > WHOLE || memcmp(p, u->id, sizeof(u->id)))
            continue;
        uint32_t number = op_u32(p + sizeof(u->id));
        if (!number) {
            answer(u, p, (size_t)n, now);
            continue;
        }
        u->heard = now;
        u->spoke = 0;
        ++u->received;
        receive(user, number, p + HEAD, (size_t)n - HEAD, now);
    }
    u->more = true;
}
static uint64_t later(uint64_t a, uint64_t b) { return a > b ? a : b; }
static uint64_t quiet_at(const fp_relay_udp *u) {
    return u->spoke + later(QUIET, 2 * u->rtt + 100 * MS);
}
/* When to give up. What still arrives says little: often only what we send is
 * lost. So that buys no more than some time for an answer that is late. */
static uint64_t dead_at(const fp_relay_udp *u) {
    if (!u->up)
        return u->began + TRY_TIME;
    if (!u->asked)
        return UINT64_MAX;
    uint64_t wait = later(ANSWER_TIME, 2 * u->rtt + 300 * MS);
    uint64_t at = later(u->asked, u->heard) + wait;
    return at < u->asked + 2 * wait ? at : u->asked + 2 * wait;
}
static uint64_t ask_at(const fp_relay_udp *u) {
    uint64_t at = u->next;
    if (u->up && !u->asked) {
        if (!u->bad && u->at_last == u->sent + u->received)
            at = u->last + IDLE_ASK;
        if (u->spoke && quiet_at(u) < at)
            at = quiet_at(u);
    }
    return at;
}
void fp_relay_udp_service(fp_relay_udp *u, uint64_t now, fp_relay_udp_receive *receive, void *user) {
    if (!u->told)
        return;
    if (u->fd == OP_INVALID_SOCKET) {
        if (now < u->retry)
            return;
        if (!enter(u, now)) {
            leave(u, now, 0);
            return;
        }
    }
    u->blocked = false;
    read_all(u, now, receive, user);
    if (u->bad >= 2)
        leave(u, now, RETRY << 5);
    else if (u->broken || (!u->more && now >= dead_at(u)))
        leave(u, now, 0);
    else if (now >= ask_at(u))
        ask(u, now);
}
int fp_relay_udp_send(fp_relay_udp *u, uint32_t number, const uint8_t *packet, size_t size, uint64_t now) {
    uint8_t p[WHOLE];
    if (size > FP_RELAY_UDP_PACKET)
        return 0;
    memcpy(p, u->id, sizeof(u->id));
    op_put32(p + sizeof(u->id), number);
    memcpy(p + HEAD, packet, size);
    while (op_send(u->fd, p, HEAD + size, MSG_DONTWAIT) < 0) {
        if (errno == EINTR)
            continue;
        if (busy(errno)) {
            u->blocked = true;
            return 1;
        }
        u->broken = true;
        return 0;
    }
    ++u->sent;
    if (!u->spoke)
        u->spoke = now;
    return 0;
}
void fp_relay_udp_check(fp_relay_udp *u, uint64_t now) {
    if (u->up && !u->asked && now - u->heard >= QUIET)
        ask(u, now);
}
bool fp_relay_udp_doubted(const fp_relay_udp *u, uint64_t now) {
    return u->up && u->asked && now - u->asked >= ASK_AGAIN + u->rtt;
}
uint64_t fp_relay_udp_deadline(const fp_relay_udp *u) {
    if (!u->told)
        return UINT64_MAX;
    if (u->fd == OP_INVALID_SOCKET)
        return u->retry;
    if (u->more || u->broken)
        return 0;
    uint64_t ask = ask_at(u), dead = dead_at(u);
    return ask < dead ? ask : dead;
}
bool fp_relay_udp_wait(const fp_relay_udp *u, struct curl_waitfd *out) {
    if (!is_open(u))
        return false;
    *out = (struct curl_waitfd){.fd = (curl_socket_t)u->fd,
                                .events = (short)(CURL_WAIT_POLLIN | (u->blocked ? CURL_WAIT_POLLOUT : 0))};
    return true;
}
