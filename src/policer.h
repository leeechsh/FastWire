#ifndef FP_POLICER_H
#define FP_POLICER_H
#include <stdbool.h>
#include <stdint.h>

/* Some firewalls let a host send only so many UDP packets a second. Beyond
 * that they drop everything until the second is over. Congestion control does
 * not cope: it sees a fast path that is dead now and then, and speeds up
 * again. Everything on the connection stands still each time.
 *
 * This finds such a limit and keeps below it. The sign is a silence: packets
 * under way, no acknowledgement for a while, then the path works again and
 * those packets are lost. One silence may be anything. Two within seconds, after
 * about as many packets, are a limit. And the last second before the latter must
 * have a hole, which the former left: a picture sends as many packets every
 * second anyway, but evenly.
 *
 * The limit is the host's, so it stays when the connection moves to another
 * path. Often a silence even ends that way: the engine takes the path for dead.
 *
 * All zero: nothing is known. Times are monotonic ns. */
enum { FP_POLICER_SLOTS = 256 };
typedef struct {
    double rate;    /* packets a second, 0: no limit */
    double ceiling; /* about where the limit is */
    double tokens;
    uint64_t tokens_at;
    double step; /* the next raise */
    uint64_t first_at, raise_at, beyond_at, beyond_wait;
    bool used_up; /* since the last raise: more was waiting than could leave */
    bool raised;  /* and nobody knows yet whether that was too much */
    double loss;  /* before it */
    uint64_t raised_sent, raised_lost; /* the packets when that was last looked at */

    struct { uint64_t at, sent; } ring[FP_POLICER_SLOTS];
    unsigned count;
    uint64_t acked, heard;                     /* when acknowledgements last made progress */
    uint64_t heard_rtt, heard_lost, heard_flying; /* at that time */
    bool quiet;                                /* for a while already */
    bool quiet_hole;                           /* nothing left during a part of the second before */
    double quiet_rate;                         /* packets in it */
    uint64_t judge_by, hit_at, hit_lost, hit_flying; /* a silence that just ended */
    double hit_rate, last_rate;
    bool hit_hole;
    uint64_t last_at;
} fp_policer;

typedef struct {
    uint64_t sent, lost, flying; /* packets */
    uint64_t acked;              /* anything that changes with every acknowledgement */
    uint64_t rtt;
} fp_policer_sample;
/* Often, at least once before anything is sent. */
void fp_policer_look(fp_policer *, const fp_policer_sample *, uint64_t now);
/* The connection uses another path. */
void fp_policer_moved(fp_policer *, uint64_t now);
/* Whether one more packet may leave now. If not, *due says when. */
bool fp_policer_room(fp_policer *, uint64_t now, uint64_t *due);
/* Also for packets that did not ask. The next ones pay for them. */
void fp_policer_sent(fp_policer *);
#endif
