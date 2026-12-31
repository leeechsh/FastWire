/* The ports of the gateway that the NAT measurements ask when one of them is mute, and a wait
 * that fails. Nothing is sent: the test keeps what would have been, and answers it. */
#include "platform.h"
#include <curl/curl.h>
static op_ssize probe_sent(op_socket fd, const void *data, size_t size, int flags,
                           const struct sockaddr *peer, op_socklen len);
static op_ssize probe_read(op_socket fd, void *data, size_t size, int flags, struct sockaddr *from, op_socklen *len);
static CURLMcode waited(CURLM *m, struct curl_waitfd *fds, unsigned count, int ms, int *events);
#define op_underlay_sendto probe_sent
#define op_recvfrom probe_read
#undef curl_multi_poll
#define curl_multi_poll waited
#include "client.c"
#undef op_underlay_sendto
#undef op_recvfrom
#undef curl_multi_poll
#include <assert.h>

static unsigned mute; /* a bit for each port */
static uint16_t asked[64], waiting[64], mapped[64];
static unsigned asks, waits;
static uint16_t moves; /* what a symmetric NAT adds for each new mapping */

static op_ssize probe_sent(op_socket fd, const void *data, size_t size, int flags,
                           const struct sockaddr *peer, op_socklen len) {
    (void)fd; (void)data; (void)flags; (void)len;
    uint16_t port = ntohs(((const struct sockaddr_in *)peer)->sin_port);
    assert(asks < 64 && port >= 27180 && port <= 27183);
    if (!(mute & (1u << (port - 27180)))) {
        mapped[waits] = (uint16_t)(40000 + asks * moves);
        waiting[waits++] = port;
    }
    asked[asks++] = port;
    return (op_ssize)size;
}

static op_ssize probe_read(op_socket fd, void *data, size_t size, int flags, struct sockaddr *from, op_socklen *len) {
    (void)fd; (void)flags;
    if (!waits) {
        errno = EAGAIN;
        return -1;
    }
    uint16_t port = waiting[0], outside = mapped[0];
    --waits;
    memmove(waiting, waiting + 1, waits * sizeof(*waiting));
    memmove(mapped, mapped + 1, waits * sizeof(*mapped));
    char seen[96];
    snprintf(seen, sizeof(seen), "{\"IP\":\"198.51.100.9\",\"port\":%u,\"serverMonoMs\":%u}",
             (unsigned)outside, port - 27179u);
    op_buffer b = {0};
    assert(!op_frame_add(&b, 2, 0, seen, strlen(seen)) && b.len <= size);
    memcpy(data, b.data, b.len);
    op_ssize n = (op_ssize)b.len;
    op_buffer_clear(&b);
    op_addr gateway;
    assert(!op_addr_from_text(&gateway, "192.0.2.7", port));
    memcpy(from, &gateway.u.sa, gateway.len);
    *len = gateway.len;
    return n;
}

static CURLMcode wait_result;
static CURLMcode waited(CURLM *m, struct curl_waitfd *fds, unsigned count, int ms, int *events) {
    (void)m; (void)fds; (void)count; (void)ms;
    *events = 3;
    return wait_result;
}

static fastp2p_client *client(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    for (int f = 0; f < OP_FAM_COUNT; ++f)
        c->udp_listener[f] = c->listener[f] = c->nat[f].fd = c->nat[f].fd2 = -1;
    assert(!op_addr_from_text(&c->gateway_addr[OP_FAM_V4], "192.0.2.7", 27183));
    c->gateway_families = c->families_wanted = FAM_V4;
    return c;
}

/* Returns the type of NAT, with the clock at each deadline that passes unanswered. */
static int discover(unsigned silent) {
    fastp2p_client *c = client();
    nat_discovery *n = &c->nat[OP_FAM_V4];
    mute = silent;
    op_underlay_set_fallback(0);
    asks = waits = 0;
    assert(nat_discovery_open(c, OP_FAM_V4, 0));
    for (int steps = 0; n->fd >= 0; ++steps) {
        assert(steps < 20);
        tick_nat_family(c, OP_FAM_V4, waits ? mono() : n->deadline + 1);
    }
    int type = n->type;
    free(c);
    return type;
}

static void discovery(void) {
    assert(discover(0) == NAT_CONE && asks == 2 && asked[0] == 27180 && asked[1] == 27181);
    assert(discover(1) == NAT_CONE && asks == 3 && asked[1] == 27181 && asked[2] == 27182);
    assert(discover(2) == NAT_CONE && asks == 4 && asked[2] == 27180 && asked[3] == 27182);
    assert(discover(3) == NAT_CONE && asks == 4 && asked[2] == 27182 && asked[3] == 27183);
    assert(discover(12) == NAT_CONE && asks == 2);
    assert(discover(15) == NAT_UNKNOWN);
    moves = 3; /* the third step asks the port of the first one again */
    int usual = discover(0);
    assert(usual != NAT_CONE && usual != NAT_UNKNOWN && asks == 3 && asked[2] == 27180);
    assert(discover(1) == usual && asks == 4 && asked[1] == 27181 && asked[2] == 27182 && asked[3] == 27181);
    moves = 0;
}

static void mapping(void) {
    fastp2p_client *c = client();
    uint64_t now = 100 * NS, deadline = 105 * NS;

    /* Any port tells the mapping, each is asked in turn. */
    nat_probe p = {.fd = 1};
    mute = 7, asks = waits = 0;
    for (int i = 0; i < 3 && !p.mapped_port; ++i) {
        mapping_probe_again(c, &p, OP_FAM_V4, now);
        read_udp_mapping(c, &p, OP_FAM_V4, now);
    }
    assert(asks == 3 && asked[0] == 27181 && asked[1] == 27182 && asked[2] == 27183);
    assert(p.mapped_port == 40000 && p.udp_ports[0] == 40000 && !strcmp(p.mapped_ip, "198.51.100.9"));

    /* The samples keep their order when the first port is mute, but not before it had time. */
    p = (nat_probe){.fd = 1, .sample_udp_ports = 1};
    mute = 1, moves = 3, asks = waits = 0;
    op_addr gateway = c->gateway_addr[OP_FAM_V4];
    for (uint16_t i = 0; i < 4; ++i) {
        op_addr_set_port(&gateway, (uint16_t)(27180 + i));
        assert(!send_mapping_probe(&p, &gateway));
    }
    read_udp_mapping(c, &p, OP_FAM_V4, now);
    assert(!p.mapped_port && !mapping_probe_settle(&p, now + 499 * MS, deadline));
    mapping_probe_again(c, &p, OP_FAM_V4, now);
    assert(asks == 5 && asked[4] == 27180); /* the others have answered */
    assert(mapping_probe_settle(&p, now + 500 * MS, deadline));
    assert(p.mapped_port == 40003 && !strcmp(p.mapped_ip, "198.51.100.9"));
    assert(p.udp_ports[0] == 40003 && p.udp_ports[1] == 40006 && p.udp_ports[2] == 40009 && !p.udp_ports[3]);
    assert(p.udp_server_ms[0] == 2 && p.udp_server_ms[2] == 4 && !p.udp_server_ms[3] && p.udp_ips[0] && !p.udp_ips[3]);

    /* Nothing answered: nothing to settle. The end is near: no more waiting. */
    p = (nat_probe){.fd = 1, .sample_udp_ports = 1};
    assert(!mapping_probe_settle(&p, deadline, deadline));
    p.udp_ports[2] = 40006, p.sampled_at = deadline - 200 * MS;
    assert(mapping_probe_settle(&p, deadline - 100 * MS, deadline) && p.udp_ports[0] == 40006 && !p.udp_ports[2]);
    free(c);
}

static void waiting_fails(void) {
    fastp2p_client *c = client();
    wait_result = CURLM_OK;
    assert(wait_for_events(c, NULL, 0, 10) == 3 && !c->wait_failed_at);
    wait_result = CURLM_UNRECOVERABLE_POLL;
    uint64_t start = mono();
    for (int i = 0; i < 10; ++i)
        assert(!wait_for_events(c, NULL, 0, i ? 1000 : 10));
    assert(mono() - start >= 95 * MS);
    uint64_t said = c->wait_failed_at;
    assert(said > start + 59 * NS && said < start + 61 * NS); /* once, not ten times */
    start = mono();
    assert(!wait_for_events(c, NULL, 0, 0) && mono() - start < 50 * MS); /* there is more to do */
    free(c);
}

int main(void) {
    assert(!op_platform_init());
    discovery();
    mapping();
    waiting_fails();
    puts("probe ports verified");
}
