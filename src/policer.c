#include "policer.h"

#define MS UINT64_C(1000000)
#define SECOND UINT64_C(1000000000)
#define STEP (10 * MS)            /* of the ring, which so covers more than two seconds */
#define QUIET (30 * MS)           /* perhaps the start of a silence */
#define SILENCE (200 * MS)        /* at least */
#define HOLE (150 * MS)           /* what is left of it, as a round trip more is sent */
#define SILENCE_KNOWN (50 * MS)   /* when there is a limit: it may be a little lower still */
#define SILENCE_MAX (5 * SECOND)  /* longer: the path was gone */
#define FLYING_MIN 32u            /* packets that must have been under way */
#define RATE_MIN 1000.            /* less than this is no such limit */
#define PAIR (15 * SECOND)        /* between two silences */
#define BELOW .9                  /* of what was too many */
#define RAISE (10 * SECOND)
#define TRIAL (2 * SECOND)
#define BEYOND (60 * SECOND)      /* before the old ceiling is tried again */
#define BEYOND_MAX (1920 * SECOND)

/* Packets sent up to that time. */
static double sent_until(const fp_policer *p, uint64_t at, uint64_t now, uint64_t sent) {
    uint64_t after_at = now, after = sent;
    unsigned kept = p->count < FP_POLICER_SLOTS ? p->count : FP_POLICER_SLOTS;
    for (unsigned k = 1; k <= kept; ++k) {
        unsigned i = (p->count - k) % FP_POLICER_SLOTS;
        if (p->ring[i].at <= at) {
            double part = after_at > p->ring[i].at ? (double)(at - p->ring[i].at) / (double)(after_at - p->ring[i].at) : 0;
            return (double)p->ring[i].sent + (part < 1 ? part : 1) * (double)(after - p->ring[i].sent);
        }
        after_at = p->ring[i].at;
        after = p->ring[i].sent;
    }
    return (double)after;
}
/* After a raise that is just too much, the silences are too short to stand out.
 * But they lose more than the path did before. */
static double loss_since(fp_policer *p, const fp_policer_sample *s) {
    uint64_t sent = s->sent - p->raised_sent, lost = s->lost - p->raised_lost;
    p->raised_sent = s->sent;
    p->raised_lost = s->lost;
    return sent ? (double)lost / (double)sent : 0;
}
static void limit(fp_policer *p, double ceiling, const fp_policer_sample *s, uint64_t now) {
    (void)loss_since(p, s);
    if (!p->rate)
        p->first_at = now;
    if (!p->beyond_wait)
        p->beyond_wait = BEYOND;
    else if (p->raised) /* in vain */
        p->beyond_wait = p->beyond_wait * 2 < BEYOND_MAX ? p->beyond_wait * 2 : BEYOND_MAX;
    p->ceiling = ceiling;
    p->rate = ceiling * BELOW;
    p->beyond_at = now + p->beyond_wait;
    p->raise_at = now + RAISE;
    p->step = .1;
    p->used_up = p->raised = false;
    p->tokens = 0;
    p->tokens_at = now;
}
/* The first raise stays below the ceiling. If even that was too much, so was the
 * ceiling. */
static double lowered(const fp_policer *p) { return p->rate < p->ceiling ? p->ceiling * .95 : p->ceiling; }
static void judge(fp_policer *p, const fp_policer_sample *s, uint64_t now) {
    double rate = p->hit_rate;
    if (rate < RATE_MIN)
        return;
    if (p->rate) {
        /* A path that died while little was sent says nothing about the limit,
         * nor does a second that began before there was one. */
        if (rate > p->rate / 2 && p->hit_at >= p->first_at + SECOND)
            limit(p, p->raised ? lowered(p) : rate < p->rate ? rate : p->rate, s, now);
        return;
    }
    bool pair = p->hit_hole && p->last_at && now - p->last_at < PAIR && rate < p->last_rate * 1.5 && p->last_rate < rate * 1.5;
    if (pair)
        limit(p, rate < p->last_rate ? rate : p->last_rate, s, now);
    p->last_at = now;
    p->last_rate = rate;
}
void fp_policer_look(fp_policer *p, const fp_policer_sample *s, uint64_t now) {
    if (!p->count || now - p->ring[(p->count - 1) % FP_POLICER_SLOTS].at >= STEP) {
        p->ring[p->count % FP_POLICER_SLOTS].at = now;
        p->ring[p->count++ % FP_POLICER_SLOTS].sent = s->sent;
    }
    if (p->judge_by && s->lost - p->hit_lost >= p->hit_flying / 2) {
        p->judge_by = 0;
        judge(p, s, now);
    } else if (now >= p->judge_by) { /* late, but not lost */
        p->judge_by = 0;
    }
    if (s->acked != p->acked || !s->flying) {
        uint64_t silent = now - p->heard, least = p->rate ? SILENCE_KNOWN : SILENCE;
        least = 4 * s->rtt > least ? 4 * s->rtt : least;
        if (s->acked != p->acked && p->heard && silent >= least && silent < SILENCE_MAX &&
            p->heard_flying >= FLYING_MIN && !p->judge_by) {
            p->hit_at = p->heard;
            p->hit_rate = p->quiet_rate;
            p->hit_hole = p->quiet_hole;
            p->hit_lost = p->heard_lost;
            p->hit_flying = p->heard_flying;
            p->judge_by = now + 2 * s->rtt + 20 * MS; /* the losses show by then */
        }
        p->acked = s->acked;
        p->heard = now;
        p->heard_rtt = s->rtt;
        p->heard_lost = s->lost;
        p->heard_flying = 0;
        p->quiet = false;
    }
    if (!p->quiet && now - p->heard >= QUIET) {
        /* Now, while the ring still has it. What got through left one round
         * trip before the last sign of life. */
        uint64_t end = p->heard > p->heard_rtt + SECOND ? p->heard - p->heard_rtt : SECOND;
        p->quiet = true;
        p->quiet_rate = sent_until(p, end, now, s->sent) - sent_until(p, end - SECOND, now, s->sent);
        p->quiet_hole = false;
        for (uint64_t from = end - SECOND; from + HOLE <= end && !p->quiet_hole; from += STEP)
            p->quiet_hole = sent_until(p, from + HOLE, now, s->sent) - sent_until(p, from, now, s->sent) < .02 * p->quiet_rate;
    }
    /* Those that left right after the last sign of life belong to the silence. */
    if (now - p->heard < QUIET || s->flying > p->heard_flying)
        p->heard_flying = s->flying;
    if (p->raised && now >= p->raise_at - RAISE + TRIAL) {
        p->raised = false;
        if (loss_since(p, s) > p->loss + .01)
            limit(p, lowered(p), s, now);
        else if (p->rate > p->ceiling)
            p->ceiling = p->rate;
    }
    if (p->rate && p->used_up && now >= p->raise_at) {
        p->raise_at = now + RAISE;
        p->loss = loss_since(p, s);
        if (now >= p->beyond_at) {
            p->rate *= 1 + p->step;
            p->step *= 2;
            p->raised = true;
            p->used_up = false;
        }
    }
}
void fp_policer_moved(fp_policer *p, uint64_t now) {
    /* Without a silence this is a new network, perhaps one without a limit. But
     * a silence makes the engine move, and soon after move back. */
    if (p->rate && now - p->heard < SILENCE && now - (p->beyond_at - p->beyond_wait) >= PAIR) {
        p->beyond_wait = 0;
        p->beyond_at = now;
    }
}
bool fp_policer_room(fp_policer *p, uint64_t now, uint64_t *due) {
    if (!p->rate)
        return true;
    /* No more than 5 ms at once. */
    double most = p->rate / 200 < 16 ? 16 : p->rate / 200;
    p->tokens += (double)(now - p->tokens_at) * p->rate / 1e9;
    p->tokens = p->tokens < most ? p->tokens : most;
    p->tokens_at = now;
    if (p->tokens >= 1)
        return true;
    p->used_up = true;
    *due = now + (uint64_t)((1 - p->tokens + most / 4) * 1e9 / p->rate); /* a few at a time */
    return false;
}
void fp_policer_sent(fp_policer *p) {
    if (p->rate && p->tokens > -p->rate / 10)
        p->tokens -= 1;
}
