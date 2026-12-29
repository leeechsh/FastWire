#ifndef FP_PEERS_H
#define FP_PEERS_H
#include "conn.h"
#include "relay.h"

/* Everything between a punch and the services: it proves the addresses that
 * punching found, keeps the sockets that work, and has one connection per
 * peer that uses them. Punching itself, and the gateway, are the client's.
 *
 * An attempt lives from the signaling of one punch until shortly after its
 * first success. Each address it tries is a way. Several may succeed, for
 * example one over the internet and one inside a shared network: all of them
 * become carriers of the connection.
 *
 * A punch uses UDP or TCP, which the gateway tells both ends. TCP is for
 * networks that stop UDP. Its paths are used until there is one over UDP.
 *
 * Relay sites belong to the peer, not to a punch. They are ways too, open from
 * the first punch until some time after the last use. So nobody need
 * wait for a direct path, and has another when that dies.
 *
 * All functions belong to the owner thread. Times are monotonic ns. */
typedef struct fp_peers fp_peers;
typedef struct fp_attempt fp_attempt;

typedef struct {
    const fp_services *services;
    const char *self;            /* node name, may change while no peer exists */
    const op_socket *listeners;  /* one shared UDP socket per family, or -1 */
    void (*note)(void *user, uint64_t punch, const char *text);
    void *user;
} fp_peers_options;
fp_peers *fp_peers_new(const fp_peers_options *);
void fp_peers_free(fp_peers *);
/* The Ed25519 key of this device, which connections made from now on prove.
 * Before the first attempt. */
int fp_peers_set_key(fp_peers *, EVP_PKEY *key);
/* Set before the first attempt and taken away after fp_peers_end(). */
void fp_peers_set_relays(fp_peers *, fp_relays *);
/* The sites that the gateway permits with this peer, best first. They replace
 * the earlier ones. Nothing happens if we have nothing to do with the peer. */
#define FP_PEER_SITES 3
typedef struct {
    const char *url;
    uint8_t permit[FP_PERMIT_SIZE];
} fp_peers_site;
void fp_peers_permit(fp_peers *, const char *peer, const fp_peers_site *, unsigned count, uint64_t lifetime, uint64_t now);
/* Peers whose permits are to be renewed now. Each is named again after some
 * time if there was no answer. cursor starts at 0. */
bool fp_peers_next_permit(fp_peers *, unsigned *cursor, char peer[32], uint64_t now);

/* End every connection and tell the peers. No attempt may be in use. */
void fp_peers_end(fp_peers *, int code, const char *reason, uint64_t now);
/* Whether there is a connection, also one that is being set up or restored. */
bool fp_peers_connected(const fp_peers *, const char *peer, uint64_t now);

/* No path to a peer answers, though it is in use: the gateway may be cut
 * off as well. */
bool fp_peers_cut(const fp_peers *, uint64_t now);
/* A punch would help: the connection has not come back by itself, or it could
 * have a better path and the last try is long enough ago. */
bool fp_peers_seeks(const fp_peers *, const char *peer, uint64_t now);
/* It uses a relay now, or TCP although both ends have UDP. */
bool fp_peers_improvable(const fp_peers *, const char *peer, uint64_t now);
/* The next punch with this peer should use TCP. The gateway may choose it
 * anyway, if UDP does not get through at one of the ends. */
bool fp_peers_tcp(const fp_peers *, const char *peer, uint64_t now);
/* Whether UDP gets through at all where we are. */
void fp_peers_set_udp(fp_peers *, bool works);
/* Where it is connected to directly, and with which socket. False: it is not. */
typedef struct {
    op_socket fd;
    op_addr remote;
    bool tcp;
} fp_peers_direct;
bool fp_peers_address(const fp_peers *, const char *peer, fp_peers_direct *);
/* The URL of the relay site that the connection uses now, or NULL. */
const char *fp_peers_site_url(const fp_peers *, const char *peer);
/* A connection works over a direct path across the internet. */
bool fp_peers_internet(const fp_peers *, uint64_t now);
/* The network has changed: try again soon. */
void fp_peers_moved(fp_peers *);
/* All of these peers. cursor starts at 0. */
bool fp_peers_next_seek(const fp_peers *, unsigned *cursor, char peer[32], uint64_t now);

typedef struct {
    const char *peer;
    /* The public key of the peer, who has to prove it before any service is
     * reached. If we are connected to a device with another key under this
     * name, that connection ends. */
    const uint8_t *key;
    uint64_t id; /* of the punch */
    /* New for each punch. Only the two ends and the gateway know it, and it
     * tells which address belongs to the punch, not who is there. */
    const uint8_t *secret;
    bool initiator;   /* becomes the client of a new connection */
    bool tcp;         /* what both ends punch with */
    bool peer_no_udp; /* the peer says that UDP does not get through there */
} fp_punch;
/* NULL: a punch with this id exists, or no memory. */
fp_attempt *fp_attempt_new(fp_peers *, const fp_punch *, uint64_t now);
/* It only tries a shared network, so it tells nothing about the internet. */
void fp_attempt_local(fp_attempt *);
/* Our connection to this peer when the punch began, 0: none. Each end names
 * it to the other. If both name the same, the punch adds paths to it. If not,
 * one end has lost its own: what is left of it ends, and the punch makes a new
 * one. Until agree(), ways can be proven but not used. */
uint64_t fp_attempt_connection(const fp_attempt *);
void fp_attempt_agree(fp_attempt *, uint64_t connection, uint64_t now);
/* Prove an address and take the socket, or use the shared one of that family
 * if fd is -1. Returns a handle, or 0 after closing fd. */
uint32_t fp_attempt_dial(fp_attempt *, op_socket fd, int family, const op_addr *to, bool lan, uint64_t now);
/* The same for a connected TCP socket. Several may be tried at once. It is
 * closed if the peer is not there. early: what was read from it before. */
uint32_t fp_attempt_stream(fp_attempt *, op_socket fd, const void *early, size_t size, uint64_t now);
/* It is still open, and not in use yet: wait before trying others. */
bool fp_attempt_waits(const fp_attempt *, uint32_t way);
/* Give up a way that is not proven. The socket, or -1 if it is shared or the
 * way is gone. */
op_socket fp_attempt_undial(fp_attempt *, uint32_t way);
/* Whether the peer of this punch made the packet. */
bool fp_attempt_match(const fp_attempt *, const uint8_t *packet, size_t size);
/* A packet read from the socket before dial() took it. */
void fp_attempt_packet(fp_attempt *, uint32_t way, const op_addr *from, const uint8_t *packet, size_t size, uint64_t now);
/* 1 a way works, 0 not yet, -1 it cannot succeed any more. Relays do not count. */
int fp_attempt_result(const fp_attempt *);
/* Done with it. After success the other ways get a moment to finish. If one
 * of its sockets is bound to `port`, it becomes the shared one of `family`:
 * it is returned and must be put into listeners[family]. -1 otherwise. */
op_socket fp_attempt_leave(fp_attempt *, uint16_t port, int family, uint64_t now);
/* Failed or no longer wanted. */
void fp_attempt_free(fp_attempt *);

/* Offer each packet from a shared socket. False: not one of these. */
bool fp_peers_packet(fp_peers *, int family, const op_addr *from, const uint8_t *packet, size_t size, uint64_t now);
/* Once per step, after the shared sockets were read: take what has arrived. */
void fp_peers_receive(fp_peers *, uint64_t now);
/* And later, once the services have what they want to send. */
void fp_peers_service(fp_peers *, uint64_t now);
/* When to call it again, 0 for at once. */
uint64_t fp_peers_deadline(fp_peers *, uint64_t now);
/* Sockets to wait for. */
typedef struct {
    op_socket fd;
    bool read, write;
} fp_peers_wait;
unsigned fp_peers_waits(const fp_peers *, fp_peers_wait *out, unsigned capacity);
bool fp_peers_uses_listener(const fp_peers *, int family);
bool fp_peers_uses_port(const fp_peers *, uint16_t port);
#endif
