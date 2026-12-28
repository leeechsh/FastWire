#ifndef FASTP2P_SERVICE_H
#define FASTP2P_SERVICE_H
/* For a program that runs the device's whole network: the mesh, its forwards and
 * local access without a TUN, remote configuration, diagnostics and updates.
 * fastp2p.h covers creating and driving a client, fastp2p_session.h application
 * sessions. JSON sections have the format of the client configuration file.
 *
 * Call everything on the thread that steps the client. Unless noted, functions
 * must not be called from an event callback. The configuration handler may call
 * those under "Live configuration". */
#include <stdbool.h>
#include "fastp2p.h"
#ifdef __cplusplus
extern "C" {
#endif

/* Releases strings returned by this header. NULL is allowed. */
FASTP2P_API void fastp2p_free(void *);

/* Before start. */

/* Check a whole configuration without opening sockets. FASTP2P_OK when valid. */
FASTP2P_API int fastp2p_config_validate(const char *json_utf8);
/* Let start succeed while the gateway name does not resolve, and keep trying. */
FASTP2P_API int fastp2p_client_set_gateway_retry(fastp2p_client *, int enabled);
/* Ask the gateway which unconnected mesh peers are online, for display. Costs
 * a little traffic while idle, so it is off by default. */
FASTP2P_API int fastp2p_client_set_peer_presence(fastp2p_client *, int enabled);

/* Live configuration. */

/* Replace the forward and SOCKS5 rules in two steps: prepare opens the new
 * listeners and leaves the running rules alone, so the caller can save the
 * configuration in between. json_utf8 is a whole configuration. Every prepared
 * update must be committed or aborted; unchanged rules keep their connections.
 * The client must be started; before that this returns FASTP2P_ESTATE. */
typedef struct fastp2p_rule_update fastp2p_rule_update;
FASTP2P_API int fastp2p_client_rules_prepare(fastp2p_client *, const char *json_utf8,
                                             fastp2p_rule_update **out);
FASTP2P_API void fastp2p_client_rules_commit(fastp2p_rule_update *);
FASTP2P_API void fastp2p_client_rules_abort(fastp2p_rule_update *);
/* Replace one setting of the "network" section: UDPSTUNServers, TCPSTUNServers,
 * TCPNatProbe or AutoPortMapping. NULL is the same as an absent setting. A
 * refused value leaves the old one in use. */
FASTP2P_API int fastp2p_client_set_network_option(fastp2p_client *, const char *name,
                                                  const char *json_utf8);
/* Replace the mesh with this "sdwan" section, or leave the mesh with NULL. */
FASTP2P_API int fastp2p_client_set_mesh(fastp2p_client *, const char *json_utf8);
/* End every session with a peer that lost its access. NULL means all peers. */
FASTP2P_API void fastp2p_client_drop_peer(fastp2p_client *, const char *peer);

/* Mesh access without a TUN: loopback SOCKS5 and port listeners, and inbound
 * grants per peer. Open before start, destroy the client before close. */
enum { FASTP2P_ACCESS_LISTENERS = 16 };
typedef enum { FASTP2P_ACCESS_SOCKS, FASTP2P_ACCESS_TCP, FASTP2P_ACCESS_UDP } fastp2p_access_kind;
typedef struct {
    fastp2p_access_kind kind;
    uint16_t port, target; /* Loopback port, and the peer's port unless SOCKS. */
    char host[32];         /* Mesh IPv4 address or exact peer name. */
} fastp2p_access_rule;
typedef struct {
    fastp2p_access_rule rules[FASTP2P_ACCESS_LISTENERS];
    unsigned count;
    struct {
        char peer[32];
        uint16_t port;
        bool udp;
    } inbound[FASTP2P_ACCESS_LISTENERS];
    unsigned inbound_count;
} fastp2p_access_config;
typedef struct fastp2p_access fastp2p_access;
/* spec is PORT for SOCKS, else PORT:PEER:PORT. Nonzero if invalid or duplicate. */
FASTP2P_API int fastp2p_access_add(fastp2p_access_config *, fastp2p_access_kind, const char *spec);
/* spec is PEER:PORT. Lets that peer reach the same loopback port of this device. */
FASTP2P_API int fastp2p_access_allow(fastp2p_access_config *, bool udp, const char *spec);
FASTP2P_API fastp2p_access *fastp2p_access_open(fastp2p_client *, const fastp2p_access_config *);
/* The bound port of a rule, or zero. */
FASTP2P_API uint16_t fastp2p_access_port(const fastp2p_access *, unsigned index);
FASTP2P_API int fastp2p_access_listening(const fastp2p_access *, const fastp2p_access_rule *);
/* Add (before NULL), remove (after NULL) or replace a port listener. persist is
 * called once the new listener is open and before any connection is closed; a
 * nonzero result undoes the change. Returns -1 if refused, -2 if not saved. */
FASTP2P_API int fastp2p_access_change_forward(fastp2p_access *, const fastp2p_access_rule *before,
                                              const fastp2p_access_rule *after,
                                              int (*persist)(void *), void *user);
/* Call before each step. */
FASTP2P_API void fastp2p_access_pump(fastp2p_access *);
FASTP2P_API void fastp2p_access_close(fastp2p_access *);

/* Diagnostics. */

/* NULL if this system can create the mesh's TUN interface, else the reason. */
FASTP2P_API const char *fastp2p_mesh_check(void);
/* Whether a forward could listen here now. NULL bind_ip = all IPv4 addresses. */
FASTP2P_API int fastp2p_port_available(const char *bind_ip, int udp, uint16_t port);
/* "stopped", "listening", "relay" or "direct" for a configured forward. */
FASTP2P_API const char *fastp2p_client_forward_state(const fastp2p_client *, int udp, uint16_t port);
/* Measure the direct paths to a peer, or to all with NULL. The next report has
 * the result. ESTATE = no direct path, EIO = some probes could not be sent. */
FASTP2P_API int fastp2p_client_ping(fastp2p_client *, const char *peer);
/* Exercise the standby relay path through a node: "renew", "drain5", "drain12"
 * or "dedicated12". ESTATE = client not ready, ELIMIT = path busy or already
 * under maintenance, EIO = no such path. */
FASTP2P_API int fastp2p_client_relay_maintenance(fastp2p_client *, const char *peer,
                                                 const char *action);
enum {
    FASTP2P_REPORT_NETWORK = 1u,     /* Adapter state and peers. */
    FASTP2P_REPORT_SITES = 2u,       /* Adds private relay addresses to the peers. */
    FASTP2P_REPORT_RELAY_EVENTS = 4u /* Recent node relay events. */
};
/* A JSON object with the chosen parts, to be released with fastp2p_free. The
 * client may be NULL, which gives an empty network. NULL on failure. */
FASTP2P_API char *fastp2p_client_report(const fastp2p_client *, unsigned parts);

/* Sign with the device key stored at path, created there if missing. The
 * caller decides which messages are safe to sign. Size zero only returns the
 * public key and leaves signature alone. */
FASTP2P_API int fastp2p_device_sign(const char *path, const void *message, size_t size,
                                    uint8_t public_key[32], uint8_t signature[64]);

/* Release updates. The gateway can ask for one; the program finds, verifies and
 * installs it. Without a handler such requests are ignored. The callbacks run
 * in step or stop and must not call the client. */
enum {
    FASTP2P_UPDATE_RUNNING = 0,
    FASTP2P_UPDATE_RESTART = 1,   /* Installed or failed. On success the client stops itself. */
    FASTP2P_UPDATE_SUPERVISED = 2 /* As above, but something else restarts the program. */
};
typedef struct {
    size_t struct_size;
    const char *release_tag, *asset; /* Reported at login. Must outlive the client. */
    int (*enabled)(void *user);      /* Whether requests would be accepted, reported at login. */
    int (*begin)(const char *request_json, void *user); /* Zero if accepted. */
    /* Polled after begin. Once finished, *failure is NULL or a static reason. */
    int (*poll)(const char **failure, void *user);
    void (*cancel)(void *user); /* The client stops before the update finished. */
} fastp2p_update_handler;
/* Set before start. The structure is copied; NULL removes it. */
FASTP2P_API int fastp2p_client_set_update_handler(fastp2p_client *, const fastp2p_update_handler *,
                                                  void *user);

#ifdef __cplusplus
}
#endif
#endif
