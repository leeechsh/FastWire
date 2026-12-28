/* Link only against the public SDK. This also checks the export lists. */
#include "fastp2p_service.h"
#include "fastp2p_session.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>

static int empty(void *ctx, uint8_t *data, size_t capacity) {
    (void)ctx;
    (void)data;
    (void)capacity;
    return 0;
}

static int reject(void *ctx, const uint8_t *data, size_t length) {
    (void)ctx;
    (void)data;
    (void)length;
    return -1;
}

static void service(void) {
    static const char config[] = "{\"network\":{\"ServerHost\":\"127.0.0.1\",\"Token\":1,\"Node\":\"client-a\"},"
                                 "\"apps\":[{\"AppName\":\"a\",\"PeerNode\":\"client-b\",\"Protocol\":\"tcp\",\"SrcPort\":%u,"
                                 "\"DstHost\":\"127.0.0.1\",\"DstPort\":22}]}";
    char text[512];
    fastp2p_client *c = NULL;
    fastp2p_rule_update *rules = NULL;
    unsigned port = 20000;
    while (port < 60000 && !fastp2p_port_available("127.0.0.1", 0, (uint16_t)port))
        ++port;
    snprintf(text, sizeof(text), config, port);
    assert(!fastp2p_config_validate(text) && fastp2p_config_validate("{") == FASTP2P_EINVAL);
    assert(!fastp2p_client_create_json("{\"network\":{\"ServerHost\":\"127.0.0.1\",\"Token\":1,"
                                       "\"Node\":\"client-a\"}}", NULL, NULL, NULL, NULL, &c));
    assert(!fastp2p_client_set_gateway_retry(c, 1) && !fastp2p_client_set_peer_presence(c, 1));

    /* An aborted update leaves nothing behind; a committed one listens. */
    assert(!strcmp(fastp2p_client_forward_state(c, 0, (uint16_t)port), "stopped"));
    assert(fastp2p_client_rules_prepare(c, text, &rules) == FASTP2P_ESTATE && !rules);
    /* As an embedded library the client leaves the system firewall alone. */
    assert(!fastp2p_client_set_embedded(c, 0));
    assert(!fastp2p_client_start(c)); /* never stepped, so nothing is sent */
    assert(fastp2p_client_set_gateway_retry(c, 1) == FASTP2P_ESTATE);
    assert(!fastp2p_client_rules_prepare(c, text, &rules));
    fastp2p_client_rules_abort(rules);
    assert(fastp2p_port_available("127.0.0.1", 0, (uint16_t)port));
    assert(!fastp2p_client_rules_prepare(c, text, &rules));
    fastp2p_client_rules_commit(rules);
    assert(!strcmp(fastp2p_client_forward_state(c, 0, (uint16_t)port), "listening"));
    assert(!fastp2p_port_available("127.0.0.1", 0, (uint16_t)port));

    assert(!fastp2p_client_set_network_option(c, "AutoPortMapping", "true"));
    assert(!fastp2p_client_set_network_option(c, "UDPSTUNServers", NULL));
    assert(fastp2p_client_set_network_option(c, "UDPSTUNServers", "[") == FASTP2P_EINVAL);
    assert(fastp2p_client_set_network_option(c, "Token", "2") == FASTP2P_EINVAL);
    assert(fastp2p_client_set_mesh(c, "[]") == FASTP2P_EINVAL && !fastp2p_client_set_mesh(c, NULL));
    fastp2p_client_drop_peer(c, "client-b");
    assert(fastp2p_client_ping(c, NULL) == FASTP2P_ESTATE);
    assert(fastp2p_client_relay_maintenance(c, "client-b", "renew") == FASTP2P_ESTATE);

    fastp2p_access_config access = {0};
    assert(!fastp2p_access_add(&access, FASTP2P_ACCESS_TCP, "8080:client-b:80"));
    assert(fastp2p_access_add(&access, FASTP2P_ACCESS_TCP, "8080:client-b:81"));
    assert(!fastp2p_access_allow(&access, false, "client-b:22") && access.inbound_count == 1);

    char *report = fastp2p_client_report(c, FASTP2P_REPORT_NETWORK | FASTP2P_REPORT_RELAY_EVENTS);
    assert(report && strstr(report, "\"client-b\"") && strstr(report, "\"events\""));
    fastp2p_free(report);
    report = fastp2p_client_report(NULL, FASTP2P_REPORT_NETWORK);
    assert(report && strstr(report, "\"peers\":[]"));
    fastp2p_free(report);
    uint8_t key[32], signature[64];
    assert(fastp2p_device_sign(NULL, "m", 1, key, signature) == FASTP2P_EINVAL);
    fastp2p_client_destroy(c);
}

int main(void) {
    service();
    fastp2p_config cfg = {.struct_size = sizeof(cfg), .abi_version = FASTP2P_ABI_VERSION,
                          .gateway_host = "127.0.0.1", .node = "client-a", .token = 1};
    fastp2p_client *client = NULL;
    assert(fastp2p_abi_version() == FASTP2P_ABI_VERSION);
    assert(!fastp2p_client_create(&cfg, &client));
    uint8_t seed[32] = {0};
    assert(fastp2p_client_set_enrollment_seed(client, seed, 32) == FASTP2P_EINVAL);
    memset(seed, 'x', sizeof(seed));
    assert(fastp2p_client_set_enrollment_seed(client, seed, 31) == FASTP2P_EINVAL);
    assert(!fastp2p_client_set_enrollment_seed(client, seed, sizeof(seed)));
    assert(fastp2p_client_probe_peer(client, "") == FASTP2P_EINVAL);
    assert(fastp2p_client_probe_peer(client, "peer") == FASTP2P_ESTATE);
    char json[4096] = "unchanged";
    size_t n;
    assert(fastp2p_client_snapshot(client, NULL, 0, &n) == FASTP2P_ELIMIT);
    assert(n > 1 && n < sizeof(json));
    assert(fastp2p_client_snapshot(client, json, n - 1, &n) == FASTP2P_ELIMIT);
    assert(!strcmp(json, "unchanged"));
    assert(!fastp2p_client_snapshot(client, json, n, &n));
    assert(strlen(json) + 1 == n && strstr(json, "gatewayOnline") && strstr(json, "peers"));
    assert(!strstr(json, "token") && !strstr(json, "xxxx") && !strstr(json, "client-a"));
    assert(!fastp2p_client_set_ip_io(client, empty, reject, NULL));
    uint32_t addr = 42;
    assert(!fastp2p_client_ip_state(client, &addr) && !addr);
    assert(!fastp2p_client_set_ip_io(client, NULL, NULL, NULL));
    fastp2p_client_destroy(client);
    return 0;
}
