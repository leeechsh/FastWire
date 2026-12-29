#ifndef FP_PATHSET_H
#define FP_PATHSET_H

#include <stdbool.h>
#include <stdint.h>

/* Decides which of several ways to one peer to use, and when to give up.
 * Policy only: the owner sends the packets, authenticates the answers, moves
 * the connection and tells the time (monotonic ns). One instance per peer,
 * one thread.
 *
 * A carrier is one working way to the peer, such as a punched socket. Its
 * handle is never used twice. A carrier counts as alive only while probes
 * make the round trip, so a cut in one direction is noticed too. */
#define FP_PATHSET_MAX 8

typedef struct {
    uint32_t handle; /* 0: free */
    int rank;        /* higher is better */
    uint64_t proven, answered; /* the last answer: when it came, when its probe left */
    uint64_t probed, since;    /* last probe; when it became the current one */
    uint64_t alive_since, rejected, blocked_until;
    uint64_t rtt[2], rtt_at;   /* worst round trip, this and the previous 5 s */
    unsigned fails, forced;    /* refused by the connection; left because it was silent */
    bool kick;
} fp_carrier_state;

typedef struct {
    fp_carrier_state c[FP_PATHSET_MAX];
    bool client, busy, quiet, moving_now;
    uint32_t last, current, moving;
    uint64_t grace, proven, busy_at, gone_at;
    uint64_t fresh; /* silence before this was our own delay, not the path's */
    uint64_t due, force_at, upgrade_at;
} fp_pathset;

/* Only the client moves the connection. Grace: how long to keep trying after
 * the last proof of any carrier. Below about 2.4 s it ends with the first
 * recovery, before any new path can be found. */
void fp_pathset_init(fp_pathset *, bool client, uint64_t grace);
void fp_pathset_grace(fp_pathset *, uint64_t grace);
/* Without services nothing is probed and nothing is lost. */
void fp_pathset_busy(fp_pathset *, bool busy, uint64_t now);
/* Busy, but only to keep the ways open: probes are rare, enough for a NAT to
 * keep its mapping, and all time limits are longer by as much. */
void fp_pathset_quiet(fp_pathset *, bool quiet, uint64_t now);

/* A carrier that just made a round trip, taking rtt. The first ever becomes
 * the current one. 0: no room. */
uint32_t fp_pathset_add(fp_pathset *, int rank, uint64_t rtt, uint64_t now);
/* The carrier is closed. This is not a verdict on the peer's authorization:
 * for that, end the connection instead. */
void fp_pathset_remove(fp_pathset *, uint32_t carrier, uint64_t now);

/* An authenticated answer that came in over carrier. False: old or misplaced. */
bool fp_pathset_answer(fp_pathset *, uint32_t carrier, uint64_t token, uint64_t now);

typedef enum {
    FP_PATHSET_NOTHING,
    FP_PATHSET_PROBE, /* send token over carrier; the peer returns it the same way */
    FP_PATHSET_MOVE,  /* move the connection to carrier, maybe the current one */
    FP_PATHSET_DROP   /* already forgotten here: close it */
} fp_pathset_do;
typedef struct {
    fp_pathset_do what;
    uint32_t carrier;
    uint64_t token;
    bool now; /* MOVE: do not wait for validation, the current carrier is dead */
} fp_pathset_action;
/* Call until it returns false, after every event and at every deadline. */
bool fp_pathset_next(fp_pathset *, uint64_t now, fp_pathset_action *);
uint64_t fp_pathset_deadline(fp_pathset *, uint64_t now); /* UINT64_MAX: none */

/* The outcome of the latest MOVE: for one with now set, whether it was
 * started, else whether the new carrier was validated. */
void fp_pathset_moved(fp_pathset *, bool ok, uint64_t now);
/* The connection cannot use a carrier although its probes are answered, for
 * example because only small packets pass. */
void fp_pathset_reject(fp_pathset *, uint32_t carrier, uint64_t now);
/* Server: the client moved the connection here. */
void fp_pathset_follow(fp_pathset *, uint32_t carrier, uint64_t now);

typedef enum { FP_PATHSET_UP, FP_PATHSET_RECOVERING, FP_PATHSET_LOST } fp_pathset_state;
typedef struct {
    fp_pathset_state state;
    bool suspect;    /* no carrier is alive: check the gateway connection */
    bool seek;       /* find a new carrier, but keep the old ones */
    uint64_t silent; /* since the last proof of any carrier */
} fp_pathset_status;
fp_pathset_status fp_pathset_get(const fp_pathset *, uint64_t now);

#endif
