#ifndef FP_SESSION_H
#define FP_SESSION_H
#include "fastp2p_session.h"
#include "quic.h"
#include <openssl/evp.h>
#include <stdbool.h>

/* Application sessions over one QUIC connection.
 *
 * The hub outlives its client: handles keep it alive, so a late release is
 * safe. One lock covers all state. Application threads only touch queues and
 * flags. Functions below run on the owner thread, and only they touch QUIC. */
typedef struct fp_session_hub fp_session_hub;
typedef struct fp_session_link fp_session_link;

fp_session_hub *fp_hub_new(void (*wake)(void *), void *user);
void fp_hub_free(fp_session_hub *);
/* The Ed25519 key that sessions prove. Before going online. */
int fp_hub_set_key(fp_session_hub *, EVP_PKEY *);
/* While offline no call wakes the owner. Going offline closes everything. */
void fp_hub_online(fp_session_hub *, bool online);
bool fp_hub_stop_requested(fp_session_hub *);
void fp_hub_request_stop(fp_session_hub *);
void fp_hub_wake(fp_session_hub *);

/* Start of a step: match new sessions to links and apply deadlines. */
void fp_hub_service(fp_session_hub *, uint64_t now);
/* End of a step: run notify callbacks, without the lock. */
void fp_hub_dispatch(fp_session_hub *);
/* Next peer after *cursor that a session waits for and no link serves. */
bool fp_hub_wanted(fp_session_hub *, unsigned *cursor, char peer[32]);
/* Whether a session waits for a link to this peer. */
bool fp_hub_waits(fp_session_hub *, const char *peer);
/* Whether sessions with this peer may go over a relay: 1 or 0, or -1 without a
 * session. One that must not and is open decides for all. One that waits does so
 * only if it is alone. */
int fp_hub_relay(fp_session_hub *, const char *peer);
void fp_hub_fail(fp_session_hub *, const char *peer, int code, const char *reason);

/* The gateway says that this peer has this key. Sessions that wait for it but
 * expect another one end. True: there were such, and nobody else waits. */
bool fp_hub_known(fp_session_hub *, const char *peer, const uint8_t key[32]);

/* q must be ready, and its handshake must have proved that the peer has key.
 * Free the link before q. self and peer are node names as the gateway knows
 * them. */
fp_session_link *fp_link_new(fp_session_hub *, opq *q, const char *self, const char *peer, const uint8_t key[32],
                             bool server);
void fp_link_free(fp_session_link *, int code, const char *reason);
/* Before freeing a link that failed: sessions whose request the peer has not
 * answered wait for the next link instead of ending. */
void fp_link_requeue(fp_session_link *);
/* route: changes whenever traffic moves to another way of the same kind. */
void fp_link_service(fp_session_link *, fastp2p_path_kind path, uint32_t route, uint64_t now);
/* The longest silence, in ns, that any session on the link wants to outlive. */
uint64_t fp_link_grace(fp_session_link *);
/* Whether the link is without a working path, and how long it has been silent.
 * Sessions change to RECOVERING and back, or end when their time is over. */
void fp_link_recover(fp_session_link *, bool recovering, uint64_t silent);
bool fp_link_busy(fp_session_link *);
#endif
