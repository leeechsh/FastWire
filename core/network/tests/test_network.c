#include "fp_network.h"
#include <assert.h>
#include <string.h>

static fp_net_table routes(void) {
    fp_net_table table = {0};
    assert(!fp_net_add(&table, 0x0a000001, 32, FP_SDWAN_LOCAL, 0));
    assert(!fp_net_add(&table, 0x0a000002, 32, 0, 0));
    assert(!fp_net_add(&table, 0x0a000003, 32, 1, 0));
    return table;
}

static void test_lookup(void) {
    fp_net_table t = {0};
    const uint32_t ip = 0x0a010203;
    assert(fp_net_owner(&t, ip) == FP_SDWAN_NO_ROUTE);
    assert(!fp_net_add(&t, 0x0a000000, 8, 1, 1));
    assert(fp_net_owner(&t, ip) == 1);
    assert(!fp_net_add(&t, 0x0a010200, 24, 0, 1));
    assert(fp_net_owner(&t, ip) == 0);
    assert(fp_net_add(&t, 0x0a010200, 24, 1, 1));
    assert(fp_net_add(&t, ip, 33, 0, 1));
    assert(fp_net_add(&t, ip, 24, 0, 1));
    fp_net_skip(&t, 0);
    assert(fp_net_owner(&t, ip) == 1);
    fp_net_skip(&t, 1);
    assert(fp_net_owner(&t, ip) == FP_SDWAN_NO_ROUTE);
    fp_net_reset_skips(&t);
    assert(fp_net_owner(&t, ip) == 0);
}

static void test_packets(void) {
    fp_net_table t = routes();
    fp_net_packet r;
    uint8_t ip[24] = {0x46,0,0,24,0,0,0,0,2,17,0,0,10,0,0,1,10,0,0,2,1,1,0,0};
    assert(fp_net_inspect(&t, 2, FP_NET_LOCAL, ip, 20, &r) == FP_NET_MALFORMED);
    assert(fp_net_inspect(&t, 2, FP_NET_LOCAL, ip, 24, &r) == FP_NET_OK);
    assert(r.from == FP_SDWAN_LOCAL && r.to == 0);
    assert(fp_net_inspect(&t, 2, FP_NET_NATIVE, ip, 24, &r) == FP_NET_BAD_SOURCE);
    ip[15] = 3;
    assert(fp_net_inspect(&t, 2, FP_NET_LOCAL, ip, 24, &r) == FP_NET_BAD_SOURCE);
    assert(fp_net_inspect(&t, 2, FP_NET_RELAY, ip, 24, &r) == FP_NET_BAD_DEST);
    assert(fp_net_inspect(&t, 2, FP_NET_NATIVE, ip, 24, &r) == FP_NET_OK);
    assert(fp_net_hop(r.from, true, FP_SDWAN_LOCAL) == 1);
    assert(fp_net_hop(r.from, true, 0) == 0 && fp_net_hop(r.from, false, 0) == 1);
    assert(!fp_net_forward(&r, false, ip, sizeof(ip)) && ip[8] == 2);
    assert(fp_net_forward(&r, true, ip, sizeof(ip)) && ip[8] == 1);
    unsigned sum = 0;
    for (unsigned i = 0; i < sizeof(ip); i += 2)
        sum += ((unsigned)ip[i] << 8) | ip[i+1];
    assert((sum & 65535) + (sum >> 16) == 65535);
    assert(!fp_net_forward(&r, true, ip, sizeof(ip)));
    ip[19] = 1;
    assert(fp_net_inspect(&t, 2, FP_NET_RELAY, ip, 24, &r) == FP_NET_OK);
    ip[19] = 9;
    assert(fp_net_inspect(&t, 2, FP_NET_NATIVE, ip, 24, &r) == FP_NET_BAD_DEST);
    uint8_t syn[44] = {0x45,0,0,44,0,0,0,0,64,6};
    syn[32] = 0x60;
    syn[33] = 2;
    syn[40] = 2;
    syn[41] = 4;
    syn[42] = 5;
    syn[43] = 180;
    fp_sdwan_clamp_tcp_mss(syn, sizeof(syn), 1240);
    assert(syn[42] == 4 && syn[43] == 216 && syn[37] == 220);
}

int main(void) {
    test_lookup();
    test_packets();
    return 0;
}
