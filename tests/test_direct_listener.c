/* Exercise the fixed listener with a real QUIC Initial generated on loopback.
 * Only the source address passed to dispatch is substituted, to emulate NAT. */
/* What the mesh and the connections say is up to the test. */
#define fp_mesh_get fake_mesh_get
#define fp_peers_address fake_peers_address
#include "client.c"
#include "keys.h"
#include <assert.h>
#include <fcntl.h>
#include <time.h>

/* Populate the fixed TCP listener's pending queue with a framed handshake. */
static int try_tcp(const char *ip) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->listener[0] = c->listener[1] = -1;
    for (int i = 0; i < NP; ++i)
        c->pending[i].fd = -1;
    tunnel *t = &c->tunnels[0];
    t->id = 42;
    t->state = T_TCP_CONNECT;
    t->server = 1;
    t->transport = FASTP2P_TRANSPORT_TCP;
    t->fd = t->listen_fd = t->alternate_fd = t->cgn_sidecar_fd = t->cgn_udp_sidecar_fd = -1;
    t->udp_sample.fd = t->probes[0].fd = t->probes[1].fd = -1;
    t->tcp_direct_port = 6098;
    t->peer_ready[0] = 1;
    address_copy(t->peer_text[0], "198.51.100.10");
    json_object *j = json_tokener_parse("{\"v4Pool\":[\"203.0.113.7\"]}");
    assert(j);
    learn_peer_v4_egress_pool(c, t, j);
    json_object_put(j);
    int pair[2];
    assert(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
    assert(!fcntl(pair[0], F_SETFL, O_NONBLOCK));
    pending *p = &c->pending[0];
    p->fd = pair[0];
    p->deadline = mono() + NS;
    assert(!op_addr_from_text(&p->peer, ip, 54146));
    uint8_t id[8];
    op_put64(id, t->id);
    tcp_iperf_stream mask = {0};
    assert(!tcp_begin_tx_iperf(&p->rx, &mask));
    assert(!tcp_iperf_frame_add(&p->rx, &mask, 4, 2, id, sizeof(id)));
    tick_accept(c, mono());
    int ok = t->state == T_ACTIVE;
    if (t->fd >= 0)
        op_close(t->fd);
    if (p->fd >= 0)
        op_close(p->fd);
    op_close(pair[1]);
    op_buffer_clear(&t->tx);
    op_buffer_clear(&t->rx);
    op_buffer_clear(&p->rx);
    free(c);
    return ok;
}

static op_addr endpoint(const char *ip, uint16_t port) {
    op_addr a;
    assert(!op_addr_from_text(&a, ip, port));
    return a;
}
static int has_endpoint(const op_addr *targets, unsigned n, const char *ip, uint16_t port) {
    op_addr a = endpoint(ip, port);
    for (unsigned i = 0; i < n; ++i)
        if (same_ip(&a, &targets[i]) && op_addr_port(&targets[i]) == port)
            return 1;
    return 0;
}

/* Replay the 62418/4741 discrepancy with synthetic public endpoints. */
static void test_udp_verification(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    tunnel *t = &c->tunnels[0], *peer = &c->tunnels[1];
    const uint64_t now = mono();
    t->peer_id = 42;
    t->transport = FASTP2P_TRANSPORT_QUIC;
    strcpy(t->mode, "udppunch");
    t->family = OP_FAM_V4;
    t->state = T_PUNCH;
    t->local_port = 62418;
    t->mapped_port = t->mapped_ports[OP_FAM_V4] = 4741;
    strcpy(t->mapped_ip, "203.0.113.7");
    c->nat[OP_FAM_V4].type = NAT_UNKNOWN;
    c->gateway_addr[OP_FAM_V4] = endpoint("198.18.0.5", 27180);
    assert(udp_verify_needed(c, t));
    t->lan = 1;
    assert(!udp_verify_needed(c, t));
    t->lan = 0;
    t->family = OP_FAM_V6;
    assert(!udp_verify_needed(c, t));
    t->family = OP_FAM_V4;
    c->gateway_addr[OP_FAM_V4] = endpoint("192.0.2.1", 27180);
    assert(!udp_verify_needed(c, t));
    c->udp_multi_egress_preserved = 1;
    assert(udp_verify_needed(c, t));
    c->udp_multi_egress_preserved = 0;
    /* A delayed STUN reply must
     * neither consume the first-packet log nor inhibit fallback. */
    int pair[2];
    assert(!socketpair(AF_UNIX, SOCK_DGRAM, 0, pair));
    assert(!fcntl(pair[0], F_SETFL, O_NONBLOCK));
    t->id = 42;
    t->fd = pair[0];
    uint8_t stun[32] = {1, 1, 0, 12, 0x21, 0x12, 0xa4, 0x42};
    assert(send(pair[1], stun, sizeof(stun), 0) == sizeof(stun));
    op_addr other = endpoint("203.0.113.1", 3000);
    read_udp_punch(c, 0, other, NULL, now);
    assert(!t->punch_rx_logged && t->state == T_PUNCH);
    op_close(pair[0]);
    op_close(pair[1]);
    t->fd = -1;
    t->punch_rx_logged = 1;
    assert(!mapping_retry(c, t, now, 1));
    t->punch_rx_logged = 0;
    t->path_count = 1;
    assert(!mapping_retry(c, t, now, 1));
    /* Only an expired, negotiated direct punch counts partial evidence. */
    t->path_check = 1;
    t->punch_rx_logged = 1;
    t->relay_wait = 1;
    assert(!mapping_retry(c, t, now, 1));
    t->relay_wait = 0;
    t->state = T_QUIC;
    assert(!mapping_retry(c, t, now, 1));
    t->state = T_PUNCH;
    t->udp_sub1_seen = 1;
    assert(!mapping_retry(c, t, now, 1));
    t->udp_sub1_seen = 0;
    assert(!mapping_retry(c, t, now, 0));
    assert(mapping_retry(c, t, now, 1) == 1);
    t->path_count = 0;
    t->punch_rx_logged = 0;
    t->feedback_count = 1;
    assert(mapping_retry(c, t, now + NS, 1) == 2);
    t->mapping_misses = (uint8_t)mapping_retry(c, t, now + NS, 0);
    assert(udp_verify_needed(c, t));
    assert(mapping_retry(c, t, now + NS, -1) == 0);
    t->mapping_misses = 0;
    t->feedback_count = 0;
    t->path_check = 0;
    assert(mapping_retry(c, t, now, 1) == 1);
    assert(mapping_retry(c, t, now, 1) == 2);
    t->peer_id = 43;
    assert(!mapping_retry(c, t, now, 0));
    t->peer_id = 42;
    t->mapping_misses = (uint8_t)mapping_retry(c, t, now, 0);
    assert(udp_verify_needed(c, t));
    assert(!mapping_retry(c, t, now + 121 * NS, 0));
    mapping_retry(c, t, now, -1);
    assert(!mapping_retry(c, t, now, 0));

    udp_blade_sample *s = &t->udp_sample;
    s->verify_mapping = 1;
    s->probe_count = s->blade_count = 3;
    s->blade_done[0] = 1;
    s->blade_mapped[0] = endpoint("203.0.113.7", 62418);
    assert(!udp_direct_mapping(c, t, now));
    s->blade_done[1] = 1;
    s->blade_mapped[1] = endpoint("198.51.100.3", 7012);
    assert(!udp_direct_mapping(c, t, now) && t->mapped_port == 4741);
    s->blade_done[2] = 1;
    s->blade_mapped[2] = endpoint("198.51.100.4", 62418);
    assert(udp_direct_mapping(c, t, now));
    assert(t->mapped_port == 62418 && t->verified_exits == 2);
    assert(!strcmp(t->mapped_ip, "198.51.100.4"));
    assert(t->udp_pool_blade_count == 3 && t->udp_pool_blades[2].port == 4741);
    json_object *j = json_object_new_object();
    assert(announce_sym_window(c, t, j, OP_FAM_V4) == 2);
    learn_sym_window_client(c, peer, j);
    assert(peer->peer_udp_blade_count == 3 && peer->sym_base == 62418);
    assert(!peer->peer_udp_multi_egress_preserved && !peer->peer_udp_addr_only);
    assert(peer->peer_path_check && !t->own_udp_multi_egress_preserved);
    t->peer_path_check = t->udp_punch_order = t->udp_punch_role = 1;
    t->udp_punch_kind = t->udp_peer_kind = 2;
    t->sym_count = t->peer_udp_blade_count = 1;
    assert(udp_path_enabled(t));
    json_object_put(j);
    j = json_object_new_object();
    t->mapping_misses = 0;
    assert(announce_sym_window(c, t, j, OP_FAM_V4) == 2);
    assert(op_integer(j, "udpAddrOnly") == 1);
    json_object_put(j);
    /* Only an entirely port-preserving pool may opt out of path checks. */
    j = json_object_new_object();
    t->udp_pool_blade_count = t->verified_exits;
    assert(announce_sym_window(c, t, j, OP_FAM_V4) == 2);
    assert(op_integer(j, "udpMultiEgressPreserved") == 1);
    assert(t->own_udp_multi_egress_preserved && !udp_path_enabled(t));
    json_object_put(j);
    free(c);
}

static void test_egress(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    tunnel *tx = &c->tunnels[0], *rx = &c->tunnels[1];
    tx->transport = FASTP2P_TRANSPORT_TCP;
    tx->family = OP_FAM_V4;
    tx->tcp_mapping = FP_TCP_MAP_STABLE;
    tx->local_port = 65309;
    c->gateway_addr[OP_FAM_V4] = endpoint("192.0.2.1", 27183);
    c->gateway = endpoint("198.18.0.56", 27183);
    op_addr low = endpoint("198.17.255.255", 1), high = endpoint("198.20.0.0", 1);
    assert(!op_addr_is_fake_ipv4(&low) && !op_addr_is_fake_ipv4(&high));
    assert(op_addr_is_fake_ipv4(&c->gateway) && !public_ipv4(&c->gateway));
    c->stun_count = 2;
    strcpy(c->stun_host[0], "198.18.0.9");
    strcpy(c->stun_host[1], "203.0.113.55");
    c->stun_port[0] = c->stun_port[1] = 3478;
    udp_stun_resolve_start(c);
    assert(c->stun_resolve_state[0] == 2 && c->stun_resolve_state[1] == 1);
    rx->peer_ready[OP_FAM_V4] = 1;
    rx->mapped_ports[OP_FAM_V4] = 4321;
    address_copy(rx->mapped_text[OP_FAM_V4], "203.0.113.5");
    address_copy(rx->peer_text[OP_FAM_V4], "192.0.2.1");
    assert(!family_usable(c, rx, OP_FAM_V4));
    address_copy(rx->peer_text[OP_FAM_V4], "198.18.0.56");
    assert(!family_usable(c, rx, OP_FAM_V4));
    address_copy(rx->peer_text[OP_FAM_V4], "198.51.100.10");
    assert(family_usable(c, rx, OP_FAM_V4));
    fp_tcp_family *cat = &c->tcp_nat.family[OP_FAM_V4];
    cat->target_count = 3;
    cat->targets[0].address = c->gateway;
    cat->targets[1].address = endpoint("203.0.113.55", 3478);
    cat->targets[2].address = endpoint("203.0.113.56", 3478);
    op_addr source = endpoint("198.18.0.1", tx->local_port);
    op_addr first = endpoint("203.0.113.7", 14723);
    fp_tcp_family *probe = fp_tcp_punch_sample_start(cat, &source, &first);
    assert(probe && op_addr_port(&probe->source) == tx->local_port);
    if (op_underlay_physical_enabled())
        assert(addr_is_unspecified(&probe->source));
    fp_tcp_punch_sample_free(probe);
    op_addr votes[FP_TCP_PROBE_MAX];
    fp_tcp_family sample = {0};
    sample.samples = 5;
    sample.source_port = tx->local_port;
    sample.mapped[0] = endpoint("203.0.113.7", 14723);
    for (unsigned i = 1; i <= 3; ++i) {
        sample.mapped[i] = endpoint("198.51.100.10", 6009);
        sample.local_ports[i] = tx->local_port;
    }
    sample.mapped[4] = endpoint("198.51.100.10", 5555);
    sample.local_ports[4] = 5555; /* another socket */
    /* A proxy STUN reply may report a real gateway unknown to this side. */
    sample.target_used[1] = endpoint("198.18.0.8", 3478);
    assert(tcp_sample_egress(c, tx, &sample, votes) == 3);
    sample.target_used[1] = endpoint("203.0.113.55", 3478);
    assert(tcp_sample_egress(c, tx, &sample, votes) == 4);
    assert(tx->egress_count == 2);
    tx->pool_addr_count = 3;
    tx->pool_addrs[0] = endpoint("192.0.2.1", 1234);
    tx->pool_addrs[1] = endpoint("198.19.255.255", 1234);
    tx->pool_addrs[2] = endpoint("203.0.113.9", 1234); /* old catalog */
    json_object *j = json_tokener_parse("{\"fromIP\":\"198.51.100.10\",\"coneNatPort\":6009}");
    publish_tcp_pool(c, tx, j);
    assert(json_object_array_length(json_object_object_get(j, "v4Pool")) == 3);
    assert(json_object_object_get(j, "tcpEgress"));
    rx->peer_addr = sample.mapped[1];
    learn_tcp_mapping_client(c, rx, j);
    op_addr targets[TCP_EGRESS_TARGET_MAX];
    unsigned n = tcp_egress_targets(c, rx, mono(), 6009, targets);
    assert(n == 2 && has_endpoint(targets, n, "203.0.113.7", 14723));
    assert(has_endpoint(targets, n, "198.51.100.10", 6009));
    json_object_put(j);
    /* Real STUN observations from the punch socket can disagree with a
     * proxy's mapping. Never promote a singleton or mismatched ports. */
    tx->mapped_port = 22104;
    udp_blade_sample *udp = &tx->udp_sample;
    udp->blade_count = 3;
    udp->blade_done[0] = udp->blade_done[1] = udp->blade_done[2] = 1;
    udp->blade_mapped[0] = endpoint("198.51.100.10", 7020);
    udp->blade_mapped[1] = endpoint("192.0.2.1", 7020);
    udp->blade_mapped[2] = udp->blade_mapped[0];
    assert(!udp_direct_mapping(c, tx, mono()));
    udp->blade_mapped[2] = endpoint("203.0.113.7", 7021);
    assert(!udp_direct_mapping(c, tx, mono()) && tx->mapped_port == 22104);
    op_addr_set_port(&udp->blade_mapped[2], 7020);
    assert(udp_direct_mapping(c, tx, mono()) && tx->mapped_port == 7020);
    assert(tx->udp_pool_blade_count == 2 && tx->mapped_ports[OP_FAM_V4] == 7020);
    assert(!strcmp(tx->mapped_text[OP_FAM_V4], "198.51.100.10"));

    /* The gateway and STUN can see the same address but different ports. */
    tx->pool_addr_count = 0;
    sample.mapped[0] = endpoint("198.51.100.10", 14731);
    for (unsigned i = 1; i <= 3; ++i)
        op_addr_set_port(&sample.mapped[i], 6027);
    assert(tcp_sample_egress(c, tx, &sample, votes) == 4);
    j = json_tokener_parse("{\"fromIP\":\"198.51.100.10\",\"coneNatPort\":6027}");
    publish_tcp_pool(c, tx, j);
    assert(!json_object_object_get(j, "v4Pool"));
    learn_tcp_mapping_client(c, rx, j);
    n = tcp_egress_targets(c, rx, mono(), 6027, targets);
    assert(n == 2 && has_endpoint(targets, n, "198.51.100.10", 6027));
    assert(has_endpoint(targets, n, "198.51.100.10", 14731));
    assert(op_addr_port(&targets[0]) == 6027);
    rx->lan = 1;
    assert(!tcp_egress_targets(c, rx, mono(), 6027, targets));
    rx->lan = 0;
    sample.fresh_source = 1;
    assert(!tcp_sample_egress(c, tx, &sample, votes));
    assert(!tx->egress_count);
    json_object_put(j);

    /* A hint cannot add new destinations, privileged ports or duplicate IPs. */
    j = json_tokener_parse("{\"fromIP\":\"203.0.113.7\",\"tcpEgress\":["
        "\"203.0.113.9\",6009,0,\"203.0.113.7\",22,0,\"203.0.113.7\",6009,65536,"
        "\"203.0.113.7\",\"6009\",0,\"203.0.113.7\",6027,6027,\"203.0.113.7\",6028,0]}");
    learn_tcp_mapping_client(c, rx, j);
    n = tcp_egress_targets(c, rx, mono(), 6009, targets);
    assert(n == 1 && has_endpoint(targets, n, "203.0.113.7", 6027));
    json_object_put(j);

    /* Old peers supply IPs only, sometimes with a per-IP blade port. */
    j = json_tokener_parse("{\"v4Pool\":[\"192.0.2.1\",\"198.18.0.56\",\"10.0.0.1\",\"203.0.113.7\"],"
        "\"tcpPoolAddr\":[\"192.0.2.1\",\"198.51.100.10\"],\"tcpPoolSpan\":[2000,2010],"
        "\"tcpPoolBlades\":[\"192.0.2.1\",6009,0,\"203.0.113.7\",14723,0],"
        "\"udpPoolBlades\":[\"192.0.2.1\",6009,0,\"203.0.113.7\",6009,0],"
        "\"symBase\":6009,\"symCount\":128}");
    learn_tcp_mapping_client(c, rx, j);
    learn_sym_window_client(c, rx, j);
    assert(!rx->peer_egress_count && rx->peer_pool_addr_count == 2);
    assert(rx->peer_udp_blade_count == 1 && rx->peer_blade_count == 1);
    n = tcp_egress_targets(c, rx, mono(), 6009, targets);
    assert(n == 2 && has_endpoint(targets, n, "203.0.113.7", 14723));
    assert(has_endpoint(targets, n, "198.51.100.10", 6009));
    json_object_put(j);
    free(c);
}

static void test_mixed_tcp_mapping(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    tunnel *t = &c->tunnels[0], *rx = &c->tunnels[1];
    t->family = rx->family = OP_FAM_V4;
    t->transport = FASTP2P_TRANSPORT_TCP;
    t->local_port = 15732;
    op_addr source = endpoint("192.0.2.10", t->local_port);
    op_addr gateway_mapping = endpoint("203.0.113.7", 41180);
    fp_tcp_family *cat = &c->tcp_nat.family[OP_FAM_V4];
    cat->targets[0].address = endpoint("192.0.2.1", 27180);
    cat->targets[1] = (fp_tcp_probe_target){endpoint("192.0.2.2", 3478), 1};
    cat->targets[2] = (fp_tcp_probe_target){endpoint("192.0.2.2", 19302), 1};
    cat->targets[3] = (fp_tcp_probe_target){endpoint("192.0.2.3", 3478), 1};
    cat->target_count = 4;
    for (unsigned i = 0; i < 3; ++i) {
        cat->target_used[i] = cat->targets[i + 1].address;
        cat->mapped[i] = endpoint("203.0.113.7", 60897);
        cat->local_ports[i] = 60897;
    }
    cat->samples = 2;
    assert(!tcp_mixed_sample_start(c, &source, &gateway_mapping, NULL));
    cat->samples = 3;
    fp_tcp_family *s = tcp_mixed_sample_start(c, &source, &gateway_mapping, NULL);
    assert(s && s->target_count == 2 && s->source_port == t->local_port && !s->fresh_source);
    assert(!same_ip(&s->targets[0].address, &s->targets[1].address));
    for (unsigned i = 1; i <= 2; ++i) {
        s->samples = i + 1;
        s->target_used[i] = s->targets[i - 1].address;
        s->local_ports[i] = t->local_port;
        s->mapped[i] = endpoint("203.0.113.7", t->local_port);
        tcp_note_mixed_egress(c, t, s);
        assert(t->egress_count == (i == 2));
    }
    json_object *j = json_tokener_parse("{\"fromIP\":\"203.0.113.7\"}");
    publish_tcp_pool(c, t, j);
    learn_tcp_egress(c, rx, j);
    op_addr pair[2];
    assert(tcp_peer_port_pair(rx, pair));
    assert(has_endpoint(pair, 1, "203.0.113.7", 15732));
    assert(has_endpoint(pair + 1, 1, "203.0.113.7", 41180));
    assert(!c->tcp_port_preserving_v4 && t->tcp_mapping != FP_TCP_MAP_STABLE);
    s->mapped[2] = endpoint("203.0.113.8", t->local_port);
    tcp_note_mixed_egress(c, t, s);
    assert(!t->egress_count);
    json_object_put(j);
    fp_tcp_punch_sample_free(s);
    free(c);
}

static void test_mixed_tcp_connect(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    tunnel *t = &c->tunnels[0];
    op_socket listeners[2];
    for (unsigned i = 0; i < 2; ++i) {
        listeners[i] = socket_bound(0, "127.0.0.1", 0, BIND_DEFAULT);
        assert(listeners[i] >= 0 && !op_listen(listeners[i], 1));
    }
    op_socket source = socket_bound(0, "127.0.0.1", 0, BIND_REUSE_PORT);
    assert(source >= 0);
    t->local_port = socket_port(source);
    t->family = OP_FAM_V4;
    t->peer_addr = endpoint("127.0.0.1", socket_port(listeners[0]));
    address_copy(c->local_ip[OP_FAM_V4], "127.0.0.1");
    /* The parser test above exercises the public-IP ACL. Substitute loopback
     * after parsing so both real connect attempts stay on this host. */
    t->peer_egress[0] = (tcp_egress){INADDR_LOOPBACK, socket_port(listeners[0]), socket_port(listeners[1])};
    t->peer_egress_count = 1;
    t->state = T_TCP_CONNECT;
    t->spray_passes = 1;
    t->spray_plan_birthday = 1;
    t->spray_plan_total = 2;
    tcp_spray_inject_batch(c, t, mono());
    assert(t->spray_count == 2 && t->spray_plan_cursor == t->spray_plan_total);
    for (unsigned i = 0; i < 2; ++i) {
        op_pollfd ready = {listeners[i], POLLIN, 0};
        assert(op_poll(&ready, 1, 1000) == 1);
        op_addr from = {0};
        from.len = sizeof(from.u.storage);
        op_socket accepted = op_accept(listeners[i], &from.u.sa, &from.len);
        assert(accepted >= 0 && op_addr_port(&from) == t->local_port);
        op_close(accepted);
        op_close(listeners[i]);
    }
    tcp_spray_close(c, t);
    op_close(source);
    free(c);
}

/* Drive the legacy UDP receiver with real datagrams and a synthetic clock. */
static void test_udp_nomination(int confirmed) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    tunnel *t = &c->tunnels[0];
    t->state = T_PUNCH;
    t->id = 42;
    t->transport = FASTP2P_TRANSPORT_QUIC;
    t->udp_punch_role = UDP_PUNCH_RECEIVE;
    t->fd = socket_bound(1, "127.0.0.1", 0, 0);
    t->udp_candidates[0] = socket_bound(1, "127.0.0.1", 0, 0);
    t->udp_candidate_count = 1;
    op_socket sender = socket_bound(1, "127.0.0.1", 0, 0);
    assert(t->fd >= 0 && t->udp_candidates[0] >= 0 && sender >= 0);
    op_addr first = endpoint("127.0.0.1", socket_port(t->fd));
    op_addr second = endpoint("127.0.0.1", socket_port(t->udp_candidates[0]));
    op_addr peer = endpoint("127.0.0.1", socket_port(sender));
    json_object *j = json_tokener_parse("{\"id\":42}");
    uint64_t now = mono();
    t->deadline = now + 3 * NS;
    assert(!udp_packet(sender, &first, 4, 0, j));
    op_pollfd readable = {t->fd, POLLIN, 0};
    assert(op_poll(&readable, 1, 1000) == 1);
    read_udp_punch(c, 0, peer, j, now);
    assert(t->udp_sub0_seen && !t->udp_sub1_seen);
    read_udp_punch(c, 0, peer, j, now + 300 * MS);
    assert(t->state == T_PUNCH && t->udp_candidate_count == 1);
    if (confirmed) {
        assert(!udp_packet(sender, &second, 4, 2, j));
        readable = (op_pollfd){t->udp_candidates[0], POLLIN, 0};
        assert(op_poll(&readable, 1, 1000) == 1);
        read_udp_punch(c, 0, peer, j, now + 320 * MS);
    } else {
        read_udp_punch(c, 0, peer, j, now + UDP_PUNCH_MULTIPATH_WAIT);
    }
    assert(t->state == T_UNDERLAY && !t->udp_candidate_count);
    assert(socket_port(t->fd) == op_addr_port(confirmed ? &second : &first));
    json_object_put(j);
    op_close(t->fd);
    op_close(sender);
    free(c);
}

/* An ordered window decides who sends first, except through a relay. */
static void test_udp_role(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    tunnel *t = &c->tunnels[0];
    t->family = OP_FAM_V4;
    t->transport = FASTP2P_TRANSPORT_QUIC;
    strcpy(t->mode, "udppunch");
    t->peer_ready[OP_FAM_V4] = 1;
    strcpy(t->peer_text[OP_FAM_V4], "203.0.113.9");
    strcpy(t->mapped_text[OP_FAM_V4], "198.51.100.7");
    t->local_port = t->mapped_port = t->mapped_ports[OP_FAM_V4] = 32000;
    t->udp_punch_order = 1;
    t->udp_peer_kind = 2;
    t->sym_base = t->remote_ports[OP_FAM_V4] = 34000;
    t->sym_count = 128;
    assert(ordered_udp_role(c, t) == UDP_PUNCH_SEND);
    t->relay_wait = 1;
    assert(ordered_udp_role(c, t) == UDP_PUNCH_LEGACY);
    t->relay_wait = 0;
    t->sym_count = 0;
    assert(ordered_udp_role(c, t) == UDP_PUNCH_LEGACY);
    t->udp_punch_kind = 2;
    assert(ordered_udp_role(c, t) == UDP_PUNCH_RECEIVE);
    free(c);
}

static void test_filtered_egress_and_path_preference(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    tunnel *t = c->tunnels;
    c->gateway = endpoint("192.0.2.1", 27183);
    remember_known_v4_egress(c, &c->gateway);
    remember_known_v4_egress_text(c, "198.18.0.44");
    remember_known_v4_egress_text(c, "203.0.113.9");
    remember_known_v4_egress_text(c, "203.0.113.9");
    assert(c->known_v4_egress_count == 1);
    t->peer_addr = endpoint("198.51.100.10", 6009);
    json_object *j = json_tokener_parse("{\"v4Pool\":[\"192.0.2.1\",\"198.18.0.44\","
        "\"203.0.113.7\",\"203.0.113.7\",\"203.0.113.8\\u0000extra\"]}");
    assert(j);
    learn_peer_v4_egress_pool(c, t, j);
    assert(!t->peer_v4_egress_multi && t->peer_pool_addr_count == 2);
    json_object_put(j);
    j = json_tokener_parse("{\"v4Pool\":[\"203.0.113.7\",\"203.0.113.8\"]}");
    assert(j);
    learn_peer_v4_egress_pool(c, t, j);
    assert(t->peer_v4_egress_multi && t->peer_v4_pool_added_extra && t->peer_pool_addr_count == 3);
    json_object_put(j);

    app rule = {.transport = FASTP2P_TRANSPORT_QUIC};
    strcpy(rule.peer, "remote-test");
    for (int i = 0; i < 4; ++i) {
        t[i].state = T_ACTIVE;
        t[i].keyed = t[i].key_acked = t[i].cert_checked = 1;
        t[i].transport = rule.transport;
        t[i].active_since = (unsigned)i + 1;
        strcpy(t[i].peer, rule.peer);
    }
    t[0].relay_wait = t[0].relay_ready = 1;
    strcpy(t[0].relay_peer, rule.peer);
    t[1].transport = FASTP2P_TRANSPORT_TCP;
    assert(active_rule_tunnel(c, &rule) == 3); /* the latest direct one */
    t[3].key_acked = 0;
    assert(active_rule_tunnel(c, &rule) == 2);
    t[2].key_acked = 0;
    assert(active_rule_tunnel(c, &rule) == 0);
    rule.no_relay = 1;
    assert(active_rule_tunnel(c, &rule) == -1);
    free(c);
}

/* What the members do, as far as the reports are concerned. */
static fp_mesh_status members[2];
static op_socket member_fd = -1;
static op_addr member_at;
bool fake_mesh_get(const fp_mesh *m, unsigned i, fp_mesh_status *out, uint64_t now) {
    (void)m; (void)now;
    *out = i < 2 ? members[i] : (fp_mesh_status){0};
    return out->traffic != NULL;
}
bool fake_peers_address(const fp_peers *p, const char *name, fp_peers_direct *out) {
    (void)p;
    if (strcmp(name, "peer-a") || member_fd < 0)
        return false;
    *out = (fp_peers_direct){.fd = member_fd, .remote = member_at};
    return true;
}
static int no_packets(void *arg, uint8_t *packet, size_t cap) {
    (void)arg; (void)packet; (void)cap;
    return 0;
}
static json_object *report(fastp2p_client *c, uint64_t now, const char *kind) {
    report_sdwan(c, now);
    uint16_t main, sub;
    uint8_t *body;
    size_t len;
    if (!kind) {
        assert(!op_buffer_size(&c->ws_tx));
        return NULL;
    }
    assert(op_frame_take(&c->ws_tx, &main, &sub, &body, &len) == 1);
    assert(main == 6 && sub == 13 && !op_buffer_size(&c->ws_tx));
    json_object *j = op_json(body, len);
    if (!j || strcmp(op_string(j, "kind"), kind))
        fprintf(stderr, "expected %s: %.*s\n", kind, (int)len, (char *)body);
    assert(j && !strcmp(op_string(j, "kind"), kind));
    free(body);
    return j;
}
static size_t entries(json_object *j, const char *key) { return json_object_array_length(op_get(j, key)); }

static void test_reports(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    fp_sdwan s = {.address = 1, .peer_count = 2};
    fp_route_stats stats[2] = {0};
    assert(c);
    c->running = c->login_ok = c->report_ok = 1;
    c->state = FASTP2P_ONLINE;
    c->sdwan = &s;
    c->ip_port.read = no_packets;
    c->ws = (CURL *)c; /* ws_frame only checks for non-NULL */
    strcpy(s.peers[0].node, "peer-a");
    strcpy(s.peers[1].node, "peer-b");
    members[0].traffic = &stats[0];
    members[1].traffic = &stats[1];
    uint64_t at = 100 * NS;
    report(c, at, NULL); /* not asked for */
    const char *off = "{\"version\":1,\"request\":2,\"seconds\":0}";
    control_message(c, 6, 12, (const uint8_t *)off, strlen(off));
    assert(c->reports.request == 2 && !c->reports.until);
    json_object *j = report(c, at, "full");
    assert(op_integer(j, "seq") == 1 && !op_integer(j, "detail") && op_integer(j, "active") == 1);
    assert(!entries(j, "links") && entries(j, "idle") == 2);
    json_object_put(j);
    report(c, at += 5 * NS, NULL);

    /* The first one gets a link: who is listed has changed. */
    members[0].waiting = true;
    json_object_put(report(c, at += 5 * NS, "full"));
    members[0].waiting = false;
    members[0].kind = FP_ROUTE_SITE;
    fp_route_sent(&stats[0], FP_ROUTE_SITE, 64, at, 0, 0);
    s.report_event = 1;
    j = report(c, at += NS, "event");
    json_object *l = json_object_array_get_idx(op_get(j, "links"), 0);
    assert(entries(j, "links") == 1 && !strcmp(op_string(l, "peer"), "peer-a"));
    assert(!strcmp(op_string(l, "state"), "relay") && !strcmp(op_string(l, "relay"), "private-site"));
    assert(!strcmp(op_string(op_get(l, "traffic"), "siteState"), "preferred"));
    json_object_put(j);
    /* Then a better way, told at once but not within 250 ms of the last. */
    members[0].kind = FP_ROUTE_DIRECT;
    members[0].rtt = 12345678;
    fp_route_sent(&stats[0], FP_ROUTE_DIRECT, 64, at + 100 * MS, 1, 0);
    s.report_event = 1;
    report(c, at + 100 * MS, NULL);
    j = report(c, at += 250 * MS, "event");
    l = json_object_array_get_idx(op_get(j, "links"), 0);
    json_object *d = op_get(l, "diagnostics"), *h = op_get(d, "history");
    assert(!strcmp(op_string(l, "state"), "direct") && !op_get(l, "relay") && !op_get(d, "remote"));
    assert(json_object_array_length(h) == 1 && op_integer(json_object_array_get_idx(h, 0), "seq") == stats[0].switches);
    json_object_put(j);

    /* Bytes alone wait for the next round, and without any there is little to say. */
    fp_route_received(&stats[0], FP_ROUTE_DIRECT, 100);
    report(c, at + NS, NULL);
    at = c->sdwan_report_at;
    j = report(c, at, "delta");
    l = json_object_array_get_idx(op_get(j, "links"), 0);
    assert(entries(j, "links") == 1 && !op_get(l, "diagnostics"));
    assert(op_integer(op_get(op_get(l, "traffic"), "direct"), "rx") == 100);
    json_object_put(j);
    report(c, at + 5 * NS, NULL);
    j = report(c, at + 30 * NS, "delta");
    assert(!entries(j, "links"));
    json_object_put(j);
    at = c->reports.full_at;
    json_object_put(report(c, at, "full"));

    /* Watched closely: addresses as well. */
    member_fd = socket_bound(1, "127.0.0.1", 0, 0);
    member_at = endpoint("127.0.0.1", 4321);
    c->reports.until = at + 20 * NS;
    c->sdwan_report_at = 0;
    members[0].failure = "heartbeat";
    members[0].failure_at = at;
    j = report(c, at += NS, "full");
    assert(op_integer(j, "detail") == 1);
    l = json_object_array_get_idx(op_get(j, "links"), 0);
    d = op_get(l, "diagnostics");
    char local[48];
    snprintf(local, sizeof(local), "127.0.0.1:%u", (unsigned)socket_port(member_fd));
    assert(op_integer(l, "family") == 4 && !strcmp(op_string(d, "remote"), "127.0.0.1:4321"));
    assert(!strcmp(op_string(d, "local"), local) && !strcmp(op_string(d, "protocol"), "quic"));
    assert(op_integer(d, "rttUs") == 12346 && !strcmp(op_string(d, "rttSource"), "quic"));
    assert(!strcmp(op_string(d, "failure"), "heartbeat") && op_integer(d, "failureMs") == 1000);
    json_object_put(j);
    c->reports.until = 0;

    /* A frame that did not go out: all of it once more. */
    c->ws = NULL;
    fp_route_received(&stats[0], FP_ROUTE_DIRECT, 1);
    uint64_t sent = c->reports.seq;
    report(c, at += 5 * NS, NULL);
    assert(c->reports.seq == sent && !c->sdwan_report_at);
    c->ws = (CURL *)c;
    json_object_put(report(c, at += NS, "full"));
    /* A member at rest leaves the list, and one that is gone does too. */
    members[0].kind = FP_ROUTE_NONE;
    j = report(c, at += 5 * NS, "full");
    assert(!entries(j, "links") && entries(j, "idle") == 2);
    json_object_put(j);
    s.no_relay = 1;
    members[1].kind = FP_ROUTE_DIRECT;
    j = report(c, at += 5 * NS, "full");
    l = json_object_array_get_idx(op_get(j, "links"), 0);
    assert(!strcmp(op_string(op_get(l, "traffic"), "siteState"), "disabled"));
    json_object_put(j);
    op_close(member_fd);
    member_fd = -1;
    memset(members, 0, sizeof(members));
    op_buffer_clear(&c->ws_tx);
    free(c);
}

/* A login is signed until the gateway treats the device as a member. */
static void test_admission(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    uint8_t seed[32] = {1}, nonce[32] = {2};
    assert(c);
    c->node_id = 7;
    control_message(c, 5, 7, nonce, sizeof(nonce));
    assert(!c->enroll_next); /* not logged in, and no key */
    c->login_ok = 1;
    control_message(c, 5, 7, nonce, sizeof(nonce));
    assert(!c->enroll_next && !signs_login(c));
    c->host_enroll_key = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, sizeof(seed));
    control_message(c, 5, 7, nonce, sizeof(nonce));
    assert(c->enroll_next && signs_login(c));
    const char *settings = "{\"features\":1}", *peer = "{\"node\":\"peer-a\"}";
    control_message(c, 6, 7, (const uint8_t *)settings, strlen(settings));
    assert(signs_login(c)); /* those that wait get this as well */
    control_message(c, 5, 10, NULL, 0);
    assert(signs_login(c) && c->enroll_error && c->enroll_next > c->last_rx + 10 * NS);
    control_message(c, 3, PUSH_ONLINE, (const uint8_t *)peer, strlen(peer));
    assert(!signs_login(c) && !c->enroll_next && !c->enroll_error);
    EVP_PKEY_free(c->host_enroll_key);
    EVP_PKEY_free(c->enroll_key);
    free(c);
}

static void test_gateway_stream_recovery(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    c->ws_connected_at = 20 * NS;
    c->ws_connected = c->login_ok = c->report_ok = c->running = 1;
    c->node_id = 250;
    assert(!gateway_stream_retry_ms(c, CURLE_RECV_ERROR, 35 * NS - 1));
    assert(gateway_stream_retry_ms(c, CURLE_RECV_ERROR, 35 * NS) == 350);
    assert(!gateway_stream_retry_ms(c, CURLE_RECV_ERROR, NS));
    c->gateway_early_retry_after = 100 * NS;
    assert(!gateway_stream_retry_ms(c, CURLE_RECV_ERROR, 100 * NS - 1));
    assert(gateway_stream_retry_ms(c, CURLE_RECV_ERROR, 100 * NS) == 350);
    c->gateway_early_retry_after = 0;
    assert(!gateway_stream_retry_ms(c, CURLE_OPERATION_TIMEDOUT, 80 * NS));
    assert(!gateway_stream_retry_ms(c, CURLE_SSL_CONNECT_ERROR, 80 * NS));
    c->login_ok = 0;
    assert(!gateway_stream_retry_ms(c, CURLE_RECV_ERROR, 80 * NS));
    c->login_ok = 1;
    c->report_ok = 0;
    assert(!gateway_stream_retry_ms(c, CURLE_SEND_ERROR, 80 * NS));
    c->report_ok = c->stopping = 1;
    assert(!gateway_stream_retry_ms(c, CURLE_SEND_ERROR, 80 * NS));
    c->stopping = 0;
    assert(gateway_stream_retry_ms(c, CURLE_SEND_ERROR, 80 * NS) == 350);
    c->node_id = 251;
    c->gateway_retry_ms = gateway_stream_retry_ms(c, CURLE_RECV_ERROR, 80 * NS);
    assert(gateway_retry_delay(c) == 100 * MS);
    assert(!c->gateway_retry_ms && !c->reconnect_attempt);
    for (unsigned i = 0; i < 8; ++i) {
        assert(gateway_retry_delay(c) == (NS << (i > 5 ? 5 : i)));
        assert(!gateway_stream_retry_ms(c, CURLE_SEND_ERROR, 80 * NS));
    }
    c->gateway_dual = 1;
    c->login_ok = 0;
    gateway_retry_next_family(c, 1);
    assert(gateway_retry_delay(c) == 50 * MS);
    assert(!c->gateway_retry_ms);

    /* Replay both observed failures through cleanup without network I/O. */
    c->gateway_dual = c->reconnect_attempt = 0;
    c->node_id = 251;
    c->tunnels[0].state = T_ACTIVE;
    c->tunnels[0].transport = FASTP2P_TRANSPORT_QUIC;
    c->tunnels[0].keyed = c->tunnels[0].key_acked = c->tunnels[0].cert_checked = 1;
    for (unsigned i = 0; i < 2; ++i) {
        uint64_t begin = mono();
        if (begin <= 24 * NS)
            break; /* machine just booted, synthetic boundary tests above still run */
        c->ws_connected_at = begin - 24 * NS;
        c->last_rx = begin - 21776 * MS;
        c->login_ok = c->report_ok = c->ws_connected = 1;
        c->reports.until = begin + NS;
        gateway_failed_curl(c, i ? CURLE_SEND_ERROR : CURLE_RECV_ERROR);
        assert(c->state == FASTP2P_RECONNECTING && !c->ws_connected && !c->reports.until);
        assert(tunnel_ready(&c->tunnels[0]));
        uint64_t delay = i ? NS : 100 * MS;
        assert(c->reconnect_at >= begin + delay && c->reconnect_at <= mono() + delay);
        assert(c->gateway_early_retry_after >= begin + 60 * NS || i == 1);
    }
    c->reconnect_attempt = 0;
    uint64_t normal = mono();
    gateway_failed_curl(c, CURLE_COULDNT_CONNECT);
    assert(c->reconnect_at >= normal + NS && c->reconnect_attempt == 1);
    free(c);
}

/* The gateway asks for a release check; the program answers through its handler. */
static struct { int begun, result, cancelled; const char *failure; } update;
static int update_enabled(void *user) { return user == &update; }
static int update_begin(const char *request, void *user) {
    json_object *j = json_tokener_parse(request);
    assert(user == &update && op_integer(j, "upgradeId") == 7 && !strcmp(op_string(j, "tag"), "v2"));
    json_object_put(j);
    ++update.begun;
    return update.result;
}
static int update_poll(const char **failure, void *user) {
    assert(user == &update);
    *failure = update.failure;
    return update.result;
}
static void update_cancel(void *user) { assert(user == &update); ++update.cancelled; }
static void expect_report(fastp2p_client *c, const char *state, const char *reason) {
    uint8_t *body = NULL;
    uint16_t main, sub;
    size_t len;
    assert(op_frame_take(&c->ws_tx, &main, &sub, &body, &len) == 1 && main == 6 && sub == 10);
    json_object *j = op_json(body, len);
    assert(op_integer(j, "upgradeId") == 7 && !strcmp(op_string(j, "state"), state));
    assert(!strcmp(op_string(j, "reason"), reason));
    json_object_put(j);
    free(body);
    assert(!op_buffer_size(&c->ws_tx));
}
static void test_update_handler(void) {
    static const char order[] = "{\"source\":\"github\",\"tag\":\"v2\",\"upgradeId\":7}";
    const uint8_t *data = (const uint8_t *)order;
    fastp2p_update_handler handler = {.struct_size = sizeof(handler), .release_tag = "v1", .asset = "a",
        .enabled = update_enabled, .begin = update_begin, .poll = update_poll};
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c && fastp2p_client_set_update_handler(c, &handler, &update) == FASTP2P_EINVAL);
    handler.cancel = update_cancel;
    c->running = c->login_ok = c->report_ok = c->ws_connected = 1;
    c->ws = (CURL *)c; /* queue frames only */
    control_message(c, 3, 18, data, strlen(order));
    assert(!op_buffer_size(&c->ws_tx)); /* no handler, no answer */
    assert(fastp2p_client_set_update_handler(c, &handler, &update) == FASTP2P_ESTATE);
    c->running = 0;
    assert(!fastp2p_client_set_update_handler(c, &handler, &update));
    c->running = 1;
    update.result = -1;
    control_message(c, 3, 18, data, strlen(order));
    assert(update.begun == 1 && !c->updating);
    expect_report(c, "failed", "policy");
    update.result = FASTP2P_UPDATE_RUNNING;
    control_message(c, 3, 18, data, strlen(order));
    assert(update.begun == 2 && c->updating);
    expect_report(c, "downloading", "");
    tick_update(c);
    assert(c->updating && !op_buffer_size(&c->ws_tx));
    control_message(c, 3, 18, data, strlen(order));
    assert(update.begun == 2);
    expect_report(c, "failed", "busy");
    update.result = FASTP2P_UPDATE_RESTART;
    update.failure = "verify";
    tick_update(c);
    assert(!c->updating && !c->upgrade_stop_at);
    expect_report(c, "failed", "verify");
    control_message(c, 3, 18, data, strlen(order));
    assert(update.begun == 2); /* once a minute */
    expect_report(c, "failed", "busy");
    update.failure = NULL;
    for (int supervised = 0; supervised < 2; ++supervised) {
        c->updating = 1;
        c->upgrade_stop_at = 0;
        update.result = supervised ? FASTP2P_UPDATE_SUPERVISED : FASTP2P_UPDATE_RESTART;
        tick_update(c);
        expect_report(c, "installing", "");
        assert(!c->updating && !c->upgrade_stop_at == supervised);
    }
    assert(!update.cancelled);
    op_buffer_clear(&c->ws_tx);
    free(c);
}

/* Reproduce the tray's local control snapshot with no relay grant. */
static int snapshot_presence(fastp2p_client *c) {
    json_object *status = json_object_new_object();
    report_network(c, status);
    json_object *peer = json_object_array_get_idx(op_get(status, "peers"), 0);
    assert(peer && !strcmp(op_string(peer, "name"), "FastRemote"));
    json_object *online = op_get(peer, "gatewayOnline");
    int result = online ? json_object_get_boolean(online) : -1;
    json_object_put(status);
    return result;
}

static void test_peer_presence(void) {
    fastp2p_client *c = calloc(1, sizeof(*c));
    fp_sdwan s = {.address = 1, .peer_count = 1};
    assert(c);
    c->running = c->login_ok = c->report_ok = c->ws_connected = 1;
    c->state = FASTP2P_ONLINE;
    c->sdwan = &s;
    c->ws = (CURL *)c; /* queue frames only */
    strcpy(s.peers[0].node, "FastRemote");
    const char missing[] = "{\"peerNode\":\"FastRemote\"}";
    const char offline[] = "{\"peerNode\":\"FastRemote\",\"online\":0}";
    const char online[] = "{\"peerNode\":\"FastRemote\",\"online\":1}";
    const char push[] = "{\"node\":\"FastRemote\"}";
    const char error[] = "{\"error\":1,\"detail\":\"peer offline\",\"peer\":\"FastRemote\"}";
    assert(snapshot_presence(c) == -1);
    control_message(c, 7, 1, (const uint8_t *)missing, strlen(missing));
    assert(snapshot_presence(c) == -1 && !op_buffer_size(&c->ws_tx));
    tick_peer_presence(c, mono());
    assert(!op_buffer_size(&c->ws_tx));
    s.peers[0].presence_at = 0;
    tick_peer_presence(c, mono() + NS);
    assert(s.peers[0].lookup_inflight && op_buffer_size(&c->ws_tx));
    op_buffer_clear(&c->ws_tx);
    tick_peer_presence(c, mono() + 2 * NS);
    assert(!op_buffer_size(&c->ws_tx));
    control_message(c, 7, 1, (const uint8_t *)offline, strlen(offline));
    assert(snapshot_presence(c) == 0);
    tick_peer_presence(c, mono() + 20 * NS);
    assert(!op_buffer_size(&c->ws_tx));
    control_message(c, 3, PUSH_ONLINE, (const uint8_t *)push, strlen(push));
    assert(snapshot_presence(c) == 1);
    control_message(c, 3, 0, (const uint8_t *)error, strlen(error));
    assert(snapshot_presence(c) == 0);
    control_message(c, 7, 1, (const uint8_t *)online, strlen(online));
    assert(snapshot_presence(c) == 1);
    c->ws = NULL;
    close_gateway(c);
    c->login_ok = 1;
    assert(snapshot_presence(c) == -1);

    /* One working direct path plus five unreachable peers. Read-only UI
     * refreshes do not trigger lookups, and the next tick reaches peer 5. */
    c->ws = (CURL *)c;
    c->report_ok = c->ws_connected = 1;
    c->apps[0].used = c->apps[0].synced = 1;
    strcpy(c->apps[0].peer, s.peers[0].node);
    tunnel *t = &c->tunnels[0];
    strcpy(t->peer, c->apps[0].peer);
    t->state = T_ACTIVE;
    t->keyed = t->key_acked = 1;
    t->transport = FASTP2P_TRANSPORT_TCP;
    fp_route_stats quiet = {0};
    members[0] = (fp_mesh_status){.kind = FP_ROUTE_DIRECT, .traffic = &quiet};
    s.peer_count = 6;
    for (unsigned i = 1; i < s.peer_count; ++i) {
        snprintf(s.peers[i].node, sizeof(s.peers[i].node), "test-peer-%u", i);
    }
    c->presence_cursor = 0;
    uint64_t now = mono() + 30 * NS;
    for (int i = 0; i < 10; ++i)
        assert(snapshot_presence(c) == -1);
    assert(!op_buffer_size(&c->ws_tx));
    tick_peer_presence(c, now);
    assert(!s.peers[0].lookup_inflight && !s.peers[5].lookup_inflight);
    for (unsigned i = 1; i <= 4; ++i)
        assert(s.peers[i].lookup_inflight);
    op_buffer_clear(&c->ws_tx);
    tick_peer_presence(c, now + 900 * MS);
    assert(!op_buffer_size(&c->ws_tx));
    tick_peer_presence(c, now + NS);
    assert(!s.peers[0].lookup_inflight && s.peers[5].lookup_inflight);
    members[0] = (fp_mesh_status){0};
    op_buffer_clear(&c->ws_tx);
    free(c);
}

/* A punch for sessions that also tries the private address of the peer, as in
 * two networks behind one router. Once at the listening port of the peer, once
 * at the extra socket that the peer opened for it. */
static void test_private_proof(void) {
    op_ipv4_if ifs[OP_LOCAL_IPV4_MAX];
    if (!op_local_private_ipv4s(ifs, OP_LOCAL_IPV4_MAX)) {
        puts("no private address on this computer: private punches not tested");
        return;
    }
    for (int extra = 0; extra < 2; ++extra) {
        static const uint8_t secret[FP_SESSION_SECRET] = "for both ends";
        static const char *const names[] = {"node-alpha", "node-bravo"};
        fastp2p_client *c[2];
        op_addr at;
        for (int i = 0; i < 2; ++i) {
            assert((c[i] = calloc(1, sizeof(*c[i]))));
            c[i]->listener[0] = c[i]->listener[1] = c[i]->udp_listener[0] = c[i]->udp_listener[1] = -1;
            strcpy(c[i]->node, names[i]);
            assert((c[i]->hub = fp_hub_new(client_sdwan_wakeup, c[i])));
            fp_services_add(&c[i]->services, fp_hub_ops(), c[i]->hub);
            fp_peers_options o = {.services = &c[i]->services, .self = c[i]->node, .listeners = c[i]->udp_listener};
            assert((c[i]->peers = fp_peers_new(&o)));
            assert(!fp_peers_set_key(c[i]->peers, test_key('a' + i)));
            tunnel *t = &c[i]->tunnels[0];
            t->state = T_PUNCH;
            t->id = 77;
            t->transport = FASTP2P_TRANSPORT_QUIC;
            t->initiator = !i;
            t->server = i;
            t->fd = t->cgn_sidecar_fd = t->cgn_udp_sidecar_fd = -1;
            t->priv_sidecar_mode = 1;
            fp_punch p = {.peer = names[!i], .key = test_public('a' + !i), .id = t->id, .secret = secret, .initiator = !i};
            assert((t->attempt = fp_attempt_new(c[i]->peers, &p, mono())));
            fp_attempt_agree(t->attempt, 0, mono());
        }
        tunnel *a = &c[0]->tunnels[0], *b = &c[1]->tunnels[0];
        op_socket fd = socket_bound(1, NULL, 0, BIND_DEFAULT);
        assert(fd >= 0 && !op_addr_socketname(fd, &at));
        if (extra)
            b->cgn_udp_sidecar_fd = fd;
        else
            c[1]->udp_listener[OP_FAM_V4] = fd;
        a->peer_priv_addrs[0].u.in.sin_family = AF_INET;
        a->peer_priv_addrs[0].u.in.sin_addr.s_addr = htonl(ifs[0].addr);
        a->peer_priv_addrs[0].len = sizeof(at.u.in);
        a->peer_priv_count = 1;
        a->peer_priv_listen_port = op_addr_port(&at);
        a->cgn_sidecar_due_at = 1;
        for (uint64_t end = mono() + 3 * NS; mono() < end &&
             (fp_attempt_result(a->attempt) != 1 || fp_attempt_result(b->attempt) != 1); op_sleep_ms(2)) {
            uint8_t data[2048];
            op_addr from = {.len = sizeof(from.u.storage)};
            op_ssize n;
            tick_cgn_sidecar(c[0], 0, mono());
            assert(a->side_way);
            tick_cgn_sidecar(c[1], 0, mono());
            while (!extra && (n = op_recvfrom(fd, data, sizeof(data), MSG_DONTWAIT, &from.u.sa, &from.len)) > 0)
                dispatch_udp_listener(c[1], OP_FAM_V4, &from, data, (size_t)n, mono());
            fp_peers_receive(c[0]->peers, mono());
            fp_peers_service(c[0]->peers, mono());
            fp_peers_receive(c[1]->peers, mono());
            fp_peers_service(c[1]->peers, mono());
        }
        assert(fp_attempt_result(a->attempt) == 1 && fp_attempt_result(b->attempt) == 1);
        assert(!b->side_way == !extra && b->cgn_udp_sidecar_fd == -1);
        /* The listening socket is in use: no new punch may borrow it. */
        assert(udp_listener_shared_busy(c[1], -1, OP_FAM_V4) == !extra);
        for (int i = 0; i < 2; ++i) {
            tunnel *t = &c[i]->tunnels[0];
            close_cgn_sidecar(t);
            fp_attempt_free(t->attempt);
            fp_peers_free(c[i]->peers);
            fp_hub_free(c[i]->hub);
            if (c[i]->udp_listener[OP_FAM_V4] >= 0)
                op_close(c[i]->udp_listener[OP_FAM_V4]);
            free(c[i]);
        }
    }
}
/* Each socket opens the way step by step, goes no further than its limit, and is
 * ordinary again once the peer has answered or the time is over. */
static void test_opening_ttl(void) {
    static const int limits[] = {8, 7, 6, 8, 5, 7, 4};
    tunnel *t = calloc(1, sizeof(*t));
    op_addr peer = {0};
    peer.len = (op_socklen)sizeof(peer.u.storage);
    op_socket in = socket_bound(1, "127.0.0.1", 0, 0);
    assert(t && in >= 0 && !op_addr_socketname(in, &peer));
    t->fd = socket_bound(1, "127.0.0.1", 0, 0);
    t->udp_candidate_count = 8;
    int ordinary = socket_default_ip_ttl(t->fd), expected = 0;
    for (unsigned i = 0; i < 8; ++i)
        assert((t->udp_candidates[i] = socket_bound(1, "127.0.0.1", 0, 0)) >= 0);
    json_object *message = json_object_new_object();
    udp_low_ttl_start(t, &peer, message, 1);
    for (unsigned i = 0; i < 8; ++i) {
        int ttl = 0;
        socklen_t n = sizeof(ttl);
        assert(!getsockopt(t->udp_candidates[i], IPPROTO_IP, IP_TTL, &ttl, &n));
        assert(ttl == (i < 7 ? limits[i] : ordinary));
        expected += i < 7 ? limits[i] - UDP_LOW_TTL_FIRST : 0;
        udp_low_ttl_end(t, i + 1);
        assert(!getsockopt(t->udp_candidates[i], IPPROTO_IP, IP_TTL, &ttl, &n) && ttl == ordinary);
    }
    int got = 0;
    char b[64];
    /* Even here they take a moment, and none may follow. */
    for (uint64_t end = mono() + 2 * NS, quiet = 0; mono() < end && (!quiet || mono() < quiet);)
        if (recv(in, b, sizeof(b), MSG_DONTWAIT) > 0)
            ++got;
        else if (got < expected)
            op_sleep_ms(1);
        else if (!quiet)
            quiet = mono() + 20 * MS;
    assert(got == expected);
    for (unsigned i = 0; i < 8; ++i)
        op_close(t->udp_candidates[i]);
    op_close(t->fd);
    op_close(in);
    json_object_put(message);
    free(t);
}
int main(void) {
    test_opening_ttl();
    test_private_proof();
    test_peer_presence();
    test_update_handler();
    test_gateway_stream_recovery();
    test_reports();
    test_admission();
    test_filtered_egress_and_path_preference();
    fastp2p_client *on_demand = calloc(1, sizeof(*on_demand));
    tunnel *setup = &on_demand->tunnels[0];
    setup->state = T_PROBE;
    for (int i = 0; i < 3; ++i)
        assert(!setup_yield(on_demand, true, 1000));
    assert(setup_yield(on_demand, true, 1000));
    for (int i = 0; i < 5; ++i) {
        assert(!setup_yield(on_demand, false, 10));
        assert(!setup_yield(on_demand, true, 300000));
    }
    setup->state = T_FREE;
    for (int i = 0; i < 3; ++i)
        assert(!setup_yield(on_demand, true, 10));
    assert(setup_yield(on_demand, true, 10));
    on_demand->login_ok = 1;
    for (int i = 0; i < 5; ++i)
        assert(!setup_yield(on_demand, true, 10));
    free(on_demand);
    test_udp_verification();
    test_egress();
    test_mixed_tcp_mapping();
    test_mixed_tcp_connect();
    test_udp_role();
    test_udp_nomination(0);
    test_udp_nomination(1);
    assert(try_tcp("198.51.100.10"));
    assert(!try_tcp("203.0.113.8"));
    int tcp = try_tcp("203.0.113.7");
    assert(tcp);
    fastp2p_client *c = calloc(1, sizeof(*c));
    assert(c);
    tunnel *t = &c->tunnels[0];
    t->state = T_UDP_DIRECT;
    t->id = UINT64_C(0x123456789abcde);
    t->server = 1;
    t->transport = FASTP2P_TRANSPORT_QUIC;
    t->peer_ready[OP_FAM_V4] = 1;
    t->deadline = mono() + 10 * NS;
    t->fd = t->probes[0].fd = t->probes[1].fd = -1;
    address_copy(t->peer_text[OP_FAM_V4], "198.51.100.10");
    op_addr dst, alternate, unknown;
    op_socket rx = socket_bound(1, "127.0.0.1", 0, 0);
    op_socket tx = socket_bound(1, "127.0.0.1", 0, 0);
    assert(rx >= 0 && tx >= 0);
    c->udp_listener[OP_FAM_V4] = rx;
    t->udp_direct_port = socket_port(rx);
    assert(!op_addr_from_text(&dst, "127.0.0.1", t->udp_direct_port));
    assert(!op_addr_from_text(&alternate, "203.0.113.7", 54840));
    assert(!op_addr_from_text(&unknown, "203.0.113.8", 54840));
    uint8_t id[8], buf[2048];
    op_put64(id, t->id);
    opq *dial = opq_dial_listener(tx, &dst.u.sa, dst.len, id, NULL);
    assert(dial && !opq_step(dial));
    op_addr observed = {0};
    observed.len = sizeof(observed.u.storage);
    op_pollfd pfd = {rx, POLLIN, 0};
    assert(op_poll(&pfd, 1, 1500) > 0);
    op_ssize n = op_recvfrom(rx, buf, sizeof(buf), MSG_DONTWAIT, &observed.u.sa, &observed.len);
    assert(n >= 1200 && opq_initial_tunnel_id(buf, (size_t)n, id) && op_u64(id) == t->id);
    json_object *j = json_tokener_parse(
        "{\"symBase\":12345,\"symCount\":128,\"udpPoolBlades\":[\"203.0.113.7\",12345,0]}");
    assert(j);
    learn_sym_window_client(c, t, j);
    json_object_put(j);
    assert(t->peer_udp_blade_count == 1);
    dispatch_udp_listener(c, OP_FAM_V4, &unknown, buf, (size_t)n, mono());
    assert(!t->quic);
    ++t->id;
    dispatch_udp_listener(c, OP_FAM_V4, &alternate, buf, (size_t)n, mono());
    assert(!t->quic);
    --t->id;
    dispatch_udp_listener(c, OP_FAM_V4, &alternate, buf, (size_t)n, t->deadline);
    assert(!t->quic);
    dispatch_udp_listener(c, OP_FAM_V4, &alternate, buf, (size_t)n, mono());
    int accepted = t->quic && t->state == T_QUIC && t->remote_port == 54840 &&
                   op_addr_equal(&t->peer_addr, &alternate);
    assert(accepted);
    if (t->quic)
        opq_free(t->quic);
    opq_free(dial);
    op_close(rx);
    op_close(tx);
    free(c);
    return 0;
}
