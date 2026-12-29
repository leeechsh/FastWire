#include "fp_pathset.h"

#include <stddef.h>

#define MS UINT64_C(1000000)
#define SECOND (1000 * MS)
#define PROBE_CURRENT (200 * MS)
#define PROBE_STANDBY SECOND
#define PROBE_HURRY (50 * MS)
#define PROBE_QUIET (15 * SECOND) /* NATs forget a mapping after 30 s, or later */
#define SILENT_MIN (400 * MS)
#define SILENT_MAX (3 * SECOND)
#define STALE (2 * SECOND)       /* silent for this much longer: look for a new carrier */
#define KICK SECOND
#define FORCE_GAP SECOND         /* each move uses up a connection ID */
#define UPGRADE_GAP (10 * SECOND)
#define HOLD (3 * SECOND)        /* a better carrier must be alive this long */
#define SETTLED (60 * SECOND)
#define DEAD (30 * SECOND)
#define DEAD_CROWDED (5 * SECOND)
#define STALL (300 * MS)
#define RTT_SPAN (5 * SECOND)
#define TOKEN_AGE (10 * SECOND)
#define TOKEN_CARRIER UINT64_C(0xffff) /* the rest of a token is the time it was sent */

typedef fp_carrier_state carrier;

static uint64_t max(uint64_t a, uint64_t b) { return a > b ? a : b; }
static uint64_t after(uint64_t now, uint64_t then) { return now > then ? now - then : 0; }

static carrier *find(const fp_pathset *ps, uint32_t handle) {
    for (unsigned i = 0; handle && i < FP_PATHSET_MAX; ++i)
        if (ps->c[i].handle == handle)
            return (carrier *)&ps->c[i];
    return NULL;
}
static uint64_t worst_rtt(const carrier *c) { return max(c->rtt[0], c->rtt[1]); }
static uint64_t pace(const fp_pathset *ps, bool current) {
    return ps->quiet ? PROBE_QUIET : current ? PROBE_CURRENT : PROBE_STANDBY;
}
/* How much later than usual an answer may come. */
static uint64_t slack(const fp_pathset *ps) { return ps->quiet ? PROBE_QUIET : 0; }
/* Longer than the gap that two lost probes leave, with the hurried ones
 * that follow. A standby is probed less often. */
static uint64_t limit(const fp_pathset *ps, const carrier *c) {
    uint64_t n = max(SILENT_MIN, 300 * MS + 2 * worst_rtt(c));
    return (n < SILENT_MAX ? n : SILENT_MAX) + (c->handle == ps->current ? 0 : PROBE_STANDBY) + slack(ps);
}
static uint64_t basis(const fp_pathset *ps, const carrier *c) {
    return max(c->proven, max(c->since, ps->fresh));
}
static uint64_t silent(const fp_pathset *ps, const carrier *c, uint64_t now) {
    return now < c->blocked_until ? limit(ps, c) + after(now, c->rejected)
                                  : after(now, basis(ps, c));
}
static bool alive(const fp_pathset *ps, const carrier *c, uint64_t now) {
    return silent(ps, c, now) < limit(ps, c);
}
static bool stale(const fp_pathset *ps, const carrier *c, uint64_t now) {
    return silent(ps, c, now) >= limit(ps, c) + STALE;
}
static bool any_alive(const fp_pathset *ps, uint64_t now) {
    for (unsigned i = 0; i < FP_PATHSET_MAX; ++i)
        if (ps->c[i].handle && alive(ps, &ps->c[i], now))
            return true;
    return false;
}
/* The answer to the last regular probe is late by then. */
static uint64_t overdue(const fp_pathset *ps, const carrier *c) { return pace(ps, true) + 50 * MS + worst_rtt(c) / 4; }

static uint64_t interval(const fp_pathset *ps, const carrier *c, uint64_t now) {
    const carrier *cur = find(ps, ps->current);
    if (cur && silent(ps, cur, now) < overdue(ps, cur))
        return ps->quiet && silent(ps, c, now) >= overdue(ps, c) ? PROBE_STANDBY : pace(ps, c == cur);
    /* Ask everywhere at once: the answers decide where to go. */
    bool long_gone = cur ? stale(ps, cur, now) : after(now, ps->gone_at) >= STALE;
    return long_gone ? PROBE_CURRENT : PROBE_HURRY;
}

/* Called late: the probes left late too, so silence says nothing. */
static void wake(fp_pathset *ps, uint64_t now) {
    if (ps->due && now > ps->due && now - ps->due > STALL)
        ps->fresh = now;
    ps->due = 0;
}

void fp_pathset_init(fp_pathset *ps, bool client, uint64_t grace) {
    *ps = (fp_pathset){.client = client, .grace = grace};
}
void fp_pathset_grace(fp_pathset *ps, uint64_t grace) { ps->grace = grace; }

void fp_pathset_busy(fp_pathset *ps, bool busy, uint64_t now) {
    if (busy && !ps->busy) {
        ps->busy_at = ps->fresh = now;
        for (unsigned i = 0; i < FP_PATHSET_MAX; ++i)
            ps->c[i].kick = false;
    }
    ps->busy = busy;
    ps->due = 0;
}

void fp_pathset_quiet(fp_pathset *ps, bool quiet, uint64_t now) {
    if (ps->quiet && !quiet) /* what was not asked was not answered */
        ps->fresh = ps->busy_at = now;
    ps->quiet = quiet;
    ps->due = 0;
}

static void make_current(fp_pathset *ps, carrier *c, uint64_t now) {
    ps->current = c->handle;
    c->since = now;
    c->kick = false;
}

uint32_t fp_pathset_add(fp_pathset *ps, int rank, uint64_t rtt, uint64_t now) {
    carrier *c = NULL;
    for (unsigned i = 0; !c && i < FP_PATHSET_MAX; ++i)
        if (!ps->c[i].handle)
            c = &ps->c[i];
    if (!c || ps->last == UINT32_MAX)
        return 0;
    *c = (carrier){.handle = ++ps->last, .rank = rank, .proven = now, .answered = now, .probed = now,
                   .alive_since = now, .rtt = {rtt, 0}, .rtt_at = now};
    ps->proven = now;
    if (ps->last == 1)
        make_current(ps, c, now);
    return c->handle;
}

static void forget(fp_pathset *ps, carrier *c, uint64_t now) {
    if (c->handle == ps->moving)
        ps->moving = 0;
    if (c->handle == ps->current) {
        ps->current = 0;
        ps->gone_at = now;
    }
    *c = (carrier){0};
}
void fp_pathset_remove(fp_pathset *ps, uint32_t handle, uint64_t now) {
    carrier *c = find(ps, handle);
    if (c)
        forget(ps, c, now);
}

bool fp_pathset_answer(fp_pathset *ps, uint32_t handle, uint64_t token, uint64_t now) {
    carrier *c = find(ps, handle);
    uint64_t sent = token & ~TOKEN_CARRIER;
    /* Every answer is newer than the last, so a copy proves nothing. */
    if (!c || (token & TOKEN_CARRIER) != (handle & TOKEN_CARRIER) || sent <= c->answered ||
        sent > now || now - sent > TOKEN_AGE)
        return false;
    wake(ps, now);
    uint64_t quiet = after(now, basis(ps, c));
    if (quiet >= limit(ps, c))
        c->alive_since = now;
    if (ps->busy && handle == ps->current && quiet >= KICK + slack(ps))
        c->kick = true;
    if (handle == ps->current && now - c->since >= SETTLED)
        c->forced = 0;
    if (now - c->rtt_at >= RTT_SPAN) {
        c->rtt[1] = now - c->rtt_at < 2 * RTT_SPAN ? c->rtt[0] : 0;
        c->rtt[0] = 0;
        c->rtt_at = now;
    }
    c->rtt[0] = max(c->rtt[0], now - sent);
    c->answered = sent;
    c->proven = ps->proven = now;
    return true;
}

/* The best carrier that has answered since the current one was last heard: they
 * may all have died together. If the current one was closed or rejected, the
 * others are not in doubt. */
static carrier *escape(const fp_pathset *ps, const carrier *cur, uint64_t now) {
    uint64_t heard = !cur || now < cur->blocked_until ? 0 : cur->proven;
    carrier *best = NULL;
    for (unsigned i = 0; i < FP_PATHSET_MAX; ++i) {
        const carrier *c = &ps->c[i];
        if (!c->handle || c == cur || !alive(ps, c, now) ||
            c->answered + TOKEN_CARRIER < heard) /* tokens round down */
            continue;
        if (!best || (!c->fails && best->fails) ||
            (!c->fails == !best->fails &&
             (c->rank > best->rank || (c->rank == best->rank && c->answered > best->answered))))
            best = (carrier *)c;
    }
    return best;
}

static bool move(fp_pathset *ps, const carrier *c, bool at_once, uint64_t now, fp_pathset_action *out) {
    ps->moving = c->handle;
    ps->moving_now = at_once;
    if (at_once)
        ps->force_at = now + FORCE_GAP;
    else
        ps->upgrade_at = now + UPGRADE_GAP;
    *out = (fp_pathset_action){.what = FP_PATHSET_MOVE, .carrier = c->handle, .now = at_once};
    return true;
}

static bool decide(fp_pathset *ps, uint64_t now, fp_pathset_action *out) {
    carrier *cur = find(ps, ps->current);
    if (!cur || !alive(ps, cur, now)) {
        carrier *c = now >= ps->force_at ? escape(ps, cur, now) : NULL;
        if (!c)
            return false;
        if (cur) { /* it has to prove itself again, for longer each time */
            cur->alive_since = now;
            cur->forced += cur->forced < 4;
        }
        return move(ps, c, true, now, out);
    }
    /* Back after an outage. Everything in flight is lost and the timers of
     * the connection have backed off, so start afresh on the same carrier. */
    if (cur->kick && now >= ps->force_at) {
        cur->kick = false;
        return move(ps, cur, true, now, out);
    }
    if (ps->moving || now < ps->upgrade_at)
        return false;
    carrier *best = NULL;
    for (unsigned i = 0; i < FP_PATHSET_MAX; ++i) {
        carrier *c = &ps->c[i];
        if (c->handle && c->rank > (best ? best->rank : cur->rank) && alive(ps, c, now) &&
            now - c->alive_since >= HOLD << c->forced)
            best = c;
    }
    return best && move(ps, best, false, now, out);
}

bool fp_pathset_next(fp_pathset *ps, uint64_t now, fp_pathset_action *out) {
    *out = (fp_pathset_action){0};
    if (!ps->busy)
        return false;
    wake(ps, now);
    if (ps->client && decide(ps, now, out))
        return true;
    unsigned count = 0;
    for (unsigned i = 0; i < FP_PATHSET_MAX; ++i)
        count += ps->c[i].handle != 0;
    for (unsigned i = 0; i < FP_PATHSET_MAX; ++i) {
        carrier *c = &ps->c[i];
        if (!c->handle)
            continue;
        if (c->handle != ps->current && c->handle != ps->moving && now >= c->blocked_until &&
            silent(ps, c, now) >= (count > FP_PATHSET_MAX / 2 ? DEAD_CROWDED : DEAD) + slack(ps)) {
            *out = (fp_pathset_action){.what = FP_PATHSET_DROP, .carrier = c->handle};
            forget(ps, c, now);
            return true;
        }
        if (after(now, c->probed) >= interval(ps, c, now)) {
            c->probed = now;
            *out = (fp_pathset_action){.what = FP_PATHSET_PROBE, .carrier = c->handle,
                                       .token = (now & ~TOKEN_CARRIER) | (c->handle & TOKEN_CARRIER)};
            return true;
        }
    }
    return false;
}

uint64_t fp_pathset_deadline(fp_pathset *ps, uint64_t now) {
    uint64_t at = UINT64_MAX;
    if (!ps->busy)
        return at;
    /* While something is wrong the probes are frequent enough to serve as the
     * clock for every other decision. */
    for (unsigned i = 0; i < FP_PATHSET_MAX; ++i) {
        const carrier *c = &ps->c[i];
        if (!c->handle)
            continue;
        uint64_t next = c->probed + interval(ps, c, now);
        if ((c->handle == ps->current || ps->quiet) && basis(ps, c) + overdue(ps, c) > now &&
            basis(ps, c) + overdue(ps, c) < next)
            next = basis(ps, c) + overdue(ps, c);
        at = next < at ? next : at;
    }
    uint64_t end = max(ps->proven, ps->busy_at) + ps->grace + slack(ps);
    if (end > now && end < at)
        at = end;
    ps->due = at == UINT64_MAX ? 0 : at;
    return at;
}

void fp_pathset_moved(fp_pathset *ps, bool ok, uint64_t now) {
    carrier *c = find(ps, ps->moving);
    ps->moving = 0;
    if (!c)
        return;
    if (ok) {
        if (!ps->moving_now) { /* a full-sized packet made the round trip */
            c->proven = ps->proven = now;
            c->fails = 0;
        }
        make_current(ps, c, now);
    } else if (!ps->moving_now) {
        fp_pathset_reject(ps, c->handle, now);
    }
}
void fp_pathset_reject(fp_pathset *ps, uint32_t handle, uint64_t now) {
    carrier *c = find(ps, handle);
    if (!c)
        return;
    c->rejected = now;
    c->blocked_until = now + (c->fails < 6 ? SECOND << c->fails : 60 * SECOND);
    ++c->fails;
}
void fp_pathset_follow(fp_pathset *ps, uint32_t handle, uint64_t now) {
    carrier *c = find(ps, handle);
    if (c && !ps->client && handle != ps->current)
        make_current(ps, c, now);
}

static bool any(const fp_pathset *ps) {
    for (unsigned i = 0; i < FP_PATHSET_MAX; ++i)
        if (ps->c[i].handle)
            return true;
    return false;
}
fp_pathset_status fp_pathset_get(const fp_pathset *ps, uint64_t now) {
    fp_pathset_status s = {.silent = after(now, max(ps->proven, ps->busy_at))};
    if (!ps->busy)
        return s;
    const carrier *cur = find(ps, ps->current);
    s.suspect = !any_alive(ps, now);
    /* A closed current carrier is no outage while another one can take over. */
    if (cur ? stale(ps, cur, now) : s.suspect || after(now, ps->gone_at) >= STALE)
        s.state = s.suspect && s.silent >= ps->grace + slack(ps) ? FP_PATHSET_LOST : FP_PATHSET_RECOVERING;
    /* With nothing left there is nothing to wait for. */
    s.seek = s.suspect && (s.state != FP_PATHSET_UP || !any(ps));
    return s;
}
