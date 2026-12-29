#ifndef FP_MESH_H
#define FP_MESH_H
#include "link.h"
#include "sdwan.h"

/* The virtual network, one of the services of a link. It takes IP packets of
 * this host to the member that owns the destination, and those of the members
 * to this host. Who owns what is in the configuration. That a member is who it
 * claims to be is proven by the link. Links are made at once and
 * kept, or when a packet needs one if the network is OnDemand.
 *
 * Network devices, system routes and DNS are not its business. All functions
 * belong to the owner thread. Times are monotonic ns. */
typedef struct fp_mesh fp_mesh;
typedef struct {
    /* A packet for this host, which may be changed. Runs inside QUIC. */
    void (*deliver)(void *user, uint8_t *packet, size_t size);
    /* Packets are dropped, and why. May come with each of them. */
    void (*note)(void *user, const char *why);
    void *user;
} fp_mesh_host;

fp_mesh *fp_mesh_new(const fp_mesh_host *);
void fp_mesh_free(fp_mesh *);
const fp_service *fp_mesh_ops(void);
/* The network as configured now, or NULL. It must live until the next call.
 * Members that stay keep their packets, statistics and links. */
void fp_mesh_apply(fp_mesh *, fp_sdwan *);
/* A packet of this host. */
void fp_mesh_send(fp_mesh *, uint8_t *packet, size_t size, uint64_t now);
/* Connect to a member before the first packet. -1: no such member. */
int fp_mesh_wake(fp_mesh *, const char *peer, uint64_t now);
/* The gateway saw it come online: ask again at once. */
void fp_mesh_online(fp_mesh *, const char *peer);
/* Once per step. */
void fp_mesh_step(fp_mesh *, uint64_t now);
/* A link has something to send that came after its turn: step again at once. */
bool fp_mesh_more(const fp_mesh *);

typedef struct {
    fp_route_kind kind; /* FP_ROUTE_NONE: no link */
    bool waiting;       /* for a link */
    bool kept;          /* it is to have one all the time */
    uint64_t rtt;       /* ns, 0: not known */
    const fp_route_stats *traffic;
    const char *failure; /* the last one, or NULL */
    uint64_t failure_at;
} fp_mesh_status;
/* peer: index in the configuration. */
bool fp_mesh_get(const fp_mesh *, unsigned peer, fp_mesh_status *, uint64_t now);
#endif
