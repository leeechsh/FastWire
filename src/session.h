#ifndef FP_SESSION_H
#define FP_SESSION_H
#include "fastp2p_session.h"
#include "link.h"
#include <openssl/evp.h>
#include <stdbool.h>

/* Application sessions, one of the services of a link.
 *
 * The hub outlives its client: handles keep it alive, so a late release is
 * safe. One lock covers all state. Application threads only touch queues and
 * flags. Functions below run on the owner thread, and only they touch QUIC. */
typedef struct fp_session_hub fp_session_hub;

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
/* Sessions as a service of every link. The hub is its user. */
const fp_service *fp_hub_ops(void);
#endif
