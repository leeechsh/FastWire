#ifndef FP_SITE_LIVENESS_H
#define FP_SITE_LIVENESS_H

#include <stdbool.h>
#include <stdint.h>

/* Tell a silently dead relay connection from a peer that went offline. An
 * unanswered peer probe only starts a check. Any data from the relay ends it,
 * and silence until the deadline condemns the connection. Times are ns. */
#define FP_SITE_QUIET UINT64_C(1000000000)
#define FP_SITE_CHECK UINT64_C(2000000000)
typedef struct {
    uint64_t heard, limit, dead_at; /* dead_at is zero outside a check */
} fp_site_liveness;

/* Returns true if this answered a check: the relay is there, the peer is not. */
static inline bool fp_site_liveness_heard(fp_site_liveness *l, uint64_t now) {
    bool answered = l->dead_at != 0;
    l->heard = now;
    l->dead_at = 0;
    return answered;
}

static inline void fp_site_liveness_suspect(fp_site_liveness *l, uint64_t now, uint64_t rtt) {
    if (l->dead_at || now < l->heard + FP_SITE_QUIET)
        return;
    l->limit = 4 * rtt > FP_SITE_CHECK ? 4 * rtt : FP_SITE_CHECK;
    l->dead_at = now + l->limit;
}

/* A stalled socket accepted data again, so the relay side is still
 * acknowledging. The ping may wait behind a slow uplink: allow it more time. */
static inline void fp_site_liveness_progress(fp_site_liveness *l, uint64_t now) {
    if (l->dead_at)
        l->dead_at = now + l->limit;
}

static inline bool fp_site_liveness_checking(const fp_site_liveness *l) {
    return l->dead_at != 0;
}

static inline bool fp_site_liveness_dead(const fp_site_liveness *l, uint64_t now) {
    return l->dead_at && now >= l->dead_at;
}

#endif
