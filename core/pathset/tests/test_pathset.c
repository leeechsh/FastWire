/* Two ends over simulated ways, with a simulated clock. Each end is called
 * only on events and at the deadlines that it asked for. */
#include "fp_pathset.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "%s:%d: %s (at %llu ms)\n", __FILE__, __LINE__, #x, (unsigned long long)(now / MS)); \
    exit(EXIT_FAILURE); } } while (0)
#define MS UINT64_C(1000000)
enum { LAN = 3, DIRECT = 2, RELAY = 1, WAYS = 40, EVENTS = 4096 };

static uint64_t now;
static unsigned seed;
static unsigned roll(unsigned n) {
    seed = seed * 1103515245u + 12345u;
    return (seed >> 16 & 0x7fff) % n;
}

/* cut: bit 0 loses what the client sends, bit 1 what the server sends. */
typedef struct { unsigned cut, delay, loss, narrow; uint32_t handle[2]; } way;
typedef struct { uint64_t at; int kind, to, way; uint64_t token; } event;
enum { ASK = 1, ANSWER, FOLLOW, RESULT };
static way ways[WAYS];
static int way_count;
static event events[EVENTS];
static unsigned event_count;
static fp_pathset end[2];
static uint64_t wake_at[2];
static unsigned moves, forced, probes, drops, move_id;
static int refuse; /* the connection has no ID to spare */

static void later(unsigned ms, int kind, int to, int w, uint64_t token) {
    CHECK(event_count < EVENTS);
    events[event_count++] = (event){now + ms * MS, kind, to, w, token};
}
static bool passes(int from, int w) { return !(ways[w].cut & (1u << from)) && roll(1000) >= ways[w].loss; }
static int way_of(int e, uint32_t handle) {
    for (int w = 0; handle && w < way_count; ++w)
        if (ways[w].handle[e] == handle)
            return w;
    return -1;
}
static int on(int e) { return way_of(e, end[e].current); }

static void serve(int e) {
    fp_pathset_action a;
    for (unsigned n = 0; fp_pathset_next(&end[e], now, &a); ++n) {
        CHECK(n < 100);
        int w = way_of(e, a.carrier);
        CHECK(w >= 0);
        if (a.what == FP_PATHSET_PROBE) {
            ++probes;
            if (passes(e, w))
                later(ways[w].delay, ASK, !e, w, a.token);
        } else if (a.what == FP_PATHSET_DROP) {
            ++drops;
            CHECK(on(e) != w);
            ways[w].handle[e] = 0;
        } else {
            CHECK(!e && a.what == FP_PATHSET_MOVE);
            ++moves;
            ++move_id;
            if (a.now) {
                ++forced;
                fp_pathset_moved(&end[0], !refuse, now);
                if (!refuse && !(ways[w].cut & 1))
                    later(ways[w].delay, FOLLOW, 1, w, 0);
            } else {
                bool ok = !ways[w].cut && !ways[w].narrow;
                later(ok ? 2 * ways[w].delay : 1500, RESULT, 0, w, (uint64_t)move_id << 1 | ok);
                if (ok)
                    later(3 * ways[w].delay, FOLLOW, 1, w, 0);
            }
        }
    }
    wake_at[e] = fp_pathset_deadline(&end[e], now);
    CHECK(wake_at[e] > now);
}
static void run(unsigned ms) {
    for (uint64_t stop = now + ms * MS; now < stop; now += MS) {
        for (unsigned i = 0; i < event_count;) {
            if (events[i].at > now) {
                ++i;
                continue;
            }
            event v = events[i];
            events[i] = events[--event_count];
            uint32_t h = ways[v.way].handle[v.to];
            if (v.kind == ASK) { /* the owner answers on the same way */
                if (h && passes(v.to, v.way))
                    later(ways[v.way].delay, ANSWER, !v.to, v.way, v.token);
                continue;
            }
            if (v.kind == ANSWER && h)
                fp_pathset_answer(&end[v.to], h, v.token, now);
            else if (v.kind == FOLLOW && h)
                fp_pathset_follow(&end[1], h, now);
            else if (v.kind == RESULT && v.token >> 1 == move_id) /* a newer move aborts it */
                fp_pathset_moved(&end[0], v.token & 1, now);
            serve(v.to);
        }
        for (int e = 0; e < 2; ++e)
            if (now >= wake_at[e])
                serve(e);
    }
}
static int add(int rank, unsigned delay) {
    CHECK(way_count < WAYS);
    int w = way_count++;
    ways[w] = (way){.delay = delay};
    for (int e = 0; e < 2; ++e) {
        ways[w].handle[e] = fp_pathset_add(&end[e], rank, 2 * delay * MS, now);
        CHECK(ways[w].handle[e]);
        serve(e);
    }
    return w;
}
static void begin(void) {
    memset(ways, 0, sizeof(ways));
    way_count = 0;
    event_count = moves = forced = probes = drops = 0;
    seed = 7;
    refuse = 0;
    now = 1000 * 1000 * MS;
    for (int e = 0; e < 2; ++e) {
        fp_pathset_init(&end[e], !e, 15000 * MS);
        fp_pathset_busy(&end[e], true, now);
        wake_at[e] = UINT64_MAX;
    }
}
static fp_pathset_status status(int e) { return fp_pathset_get(&end[e], now); }
static bool up(void) { return !status(0).state && !status(1).state; }
/* How long until the condition holds, in ms. */
#define UNTIL(cond, most) __extension__({ unsigned n_ = 0; while (!(cond)) { CHECK(n_ < (most)); run(1); ++n_; } n_; })

static void steady(void) {
    begin();
    add(DIRECT, 20);
    run(60000);
    CHECK(!moves && up() && !status(0).suspect && !status(0).seek);
    CHECK(probes >= 550 && probes <= 620); /* five a second from each end */
    fp_pathset_busy(&end[0], false, now);
    fp_pathset_busy(&end[1], false, now);
    probes = 0;
    ways[0].cut = 3;
    run(1);
    serve(0), serve(1);
    CHECK(wake_at[0] == UINT64_MAX);
    run(40000);
    CHECK(!probes && up());
    ways[0].cut = 0; /* busy again: the idle time is no silence */
    fp_pathset_busy(&end[0], true, now);
    fp_pathset_busy(&end[1], true, now);
    serve(0), serve(1);
    run(5000);
    CHECK(!moves && up() && !status(0).suspect);
}
/* Any cut is noticed in both directions and the standby takes over. */
static void cuts(void) {
    for (unsigned cut = 1; cut < 4; ++cut) {
        begin();
        int d = add(DIRECT, 5), r = add(RELAY, 40);
        run(5000);
        CHECK(on(0) == d && !moves);
        ways[d].cut = cut;
        unsigned took = UNTIL(on(0) == r && on(1) == r, 1000);
        CHECK(took >= 180 && took <= 460); /* 400 since the last answer */
        CHECK(forced == 1);
        run(1000);
        CHECK(up() && !status(0).suspect && !status(0).seek);
        ways[d].cut = 0;
        took = UNTIL(on(0) == d, 20000); /* first it must prove stable */
        CHECK(took >= 3000 && moves == 2 && forced == 1);
        run(100);
        CHECK(on(1) == d);
    }
}
/* One carrier only. It comes back, and the connection starts afresh. */
static void outage(void) {
    begin();
    int d = add(DIRECT, 20);
    run(3000);
    ways[d].cut = 3;
    unsigned suspect = UNTIL(status(0).suspect, 1000);
    CHECK(suspect <= 450 && !status(0).seek && up());
    unsigned seek = UNTIL(status(0).seek, 3000);
    CHECK(suspect + seek >= 2200 && suspect + seek <= 2700);
    CHECK(status(0).state == FP_PATHSET_RECOVERING);
    run(8000);
    CHECK(status(0).state == FP_PATHSET_RECOVERING && status(1).state == FP_PATHSET_RECOVERING);
    ways[d].cut = 0;
    CHECK(UNTIL(up(), 1000) <= 300);
    CHECK(UNTIL(moves == 1, 50) == 0 && forced == 1 && on(0) == d);
    run(3000);
    CHECK(moves == 1 && !status(0).seek);
    /* A hiccup of less than a second needs no fresh start. */
    ways[d].cut = 3;
    run(700);
    ways[d].cut = 0;
    run(3000);
    CHECK(moves == 1 && up());
}
static void grace(void) {
    begin();
    int d = add(DIRECT, 20);
    run(3000);
    ways[d].cut = 3;
    unsigned took = UNTIL(status(0).state == FP_PATHSET_LOST, 20000);
    CHECK(took >= 14700 && took <= 15000);
    begin(); /* a carrier found in time saves it */
    d = add(DIRECT, 20);
    run(3000);
    ways[d].cut = 3;
    run(14000);
    int fresh = add(DIRECT, 20);
    run(200);
    CHECK(up() && on(0) == fresh && on(1) == fresh && forced == 1);
    run(40000);
    CHECK(drops == 2 && up()); /* the dead one was given up, at both ends */
    begin(); /* no patience */
    d = add(DIRECT, 20);
    fp_pathset_grace(&end[0], 0);
    run(3000);
    CHECK(up());
    ways[d].cut = 3;
    CHECK(UNTIL(status(0).state == FP_PATHSET_LOST, 3000) >= 2000);
}
/* Repeated punching must not run out of room because of dead carriers. */
static void crowded(void) {
    begin();
    int d = add(DIRECT, 5);
    for (int i = 0; i < 20; ++i) {
        run(3000);
        ways[d].cut = 3;
        d = add(DIRECT, 5); /* fails if there is no room */
    }
    run(1000);
    CHECK(on(0) == d && on(1) == d && up());
}
/* The socket closes: no need to wait for silence. */
static void closed(void) {
    begin();
    int d = add(DIRECT, 5), r = add(RELAY, 40);
    run(5000);
    for (int e = 0; e < 2; ++e) {
        fp_pathset_remove(&end[e], ways[d].handle[e], now);
        ways[d].handle[e] = 0;
        serve(e);
    }
    CHECK(on(0) == r && up());
    run(100);
    CHECK(on(1) == r && forced == 1);
    for (int e = 0; e < 2; ++e) {
        fp_pathset_remove(&end[e], ways[r].handle[e], now);
        ways[r].handle[e] = 0;
        serve(e);
        CHECK(status(e).seek && status(e).state == FP_PATHSET_RECOVERING && wake_at[e] != UINT64_MAX);
    }
    run(1000);
    int n = add(DIRECT, 5); /* not the first ever, so it needs a move */
    run(50);
    CHECK(up() && on(0) == n && on(1) == n && forced == 2);
    fp_pathset_remove(&end[0], ways[n].handle[0], now);
    ways[n].handle[0] = 0;
    serve(0);
    UNTIL(status(0).state == FP_PATHSET_LOST, 15100);
}
/* Loss and sudden delay alone must not chase the connection around. */
static void rough(void) {
    unsigned wrong = 0;
    for (unsigned rtt = 5; rtt <= 200; rtt += 13) {
        begin();
        seed = rtt;
        int d = add(DIRECT, rtt);
        add(RELAY, rtt + 20);
        ways[d].loss = 50; /* each way */
        run(120000);
        wrong += forced;
        CHECK(up());
    }
    printf("5%% loss each way, 32 minutes: %u needless moves\n", wrong);
    CHECK(wrong <= 2);
    begin();
    int d = add(DIRECT, 10);
    run(5000);
    ways[d].delay = 150; /* a queue fills */
    run(10000);
    CHECK(up() && !moves && !status(0).suspect);
    ways[d].delay = 900;
    run(20000);
    CHECK(up() && !status(0).suspect);
    ways[d].cut = 3; /* a slow path is given more time, but not forever */
    CHECK(UNTIL(status(0).suspect, 6000) <= 4900); /* answers on their way still arrive */
}
/* A carrier that keeps failing is trusted later each time. */
static void flapping(void) {
    begin();
    int d = add(DIRECT, 5), r = add(RELAY, 40);
    run(3000);
    for (int i = 0; i < 60; ++i) {
        ways[d].cut = 3;
        run(1000);
        ways[d].cut = 0;
        run(5000);
        CHECK(up());
    }
    printf("6 minutes of flapping: %u moves\n", moves);
    CHECK(moves <= 6);
    CHECK(on(0) == r);
    run(60000);
    CHECK(on(0) == d);
}
/* Better carriers win once stable, and one at a time. */
static void upgrade(void) {
    begin();
    int r = add(RELAY, 40);
    run(2000);
    int d = add(DIRECT, 10);
    run(2800);
    CHECK(on(0) == r);
    run(400);
    CHECK(on(0) == d && on(1) == d && moves == 1 && !forced);
    int l = add(LAN, 1);
    CHECK(UNTIL(on(0) == l, 11000) >= 9000);
    run(20000);
    CHECK(moves == 2);
    /* Only small packets pass: validation fails, retries become rare. */
    begin();
    add(RELAY, 40);
    d = add(DIRECT, 10);
    ways[d].narrow = 1;
    run(300000);
    CHECK(on(0) != d && up() && moves >= 4 && moves <= 12);
    ways[d].narrow = 0;
    run(62000);
    CHECK(on(0) == d);
    /* The connection reports the same about the current one. */
    fp_pathset_reject(&end[0], ways[d].handle[0], now);
    serve(0);
    CHECK(UNTIL(on(0) != d, 200) <= 100);
}
/* The current carrier dies while a better one is still being validated. */
static void overlap(void) {
    begin();
    int r = add(RELAY, 40), d = add(DIRECT, 100);
    UNTIL(moves == 1, 5000);
    CHECK(on(0) == r);
    ways[r].cut = 3;
    run(1000);
    CHECK(on(0) == d && up());
    /* No connection ID to spare: keep asking, slowly. */
    begin();
    r = add(RELAY, 40), d = add(DIRECT, 5);
    run(5000);
    CHECK(on(0) == d);
    moves = 0;
    refuse = 1;
    ways[d].cut = 3;
    run(5000);
    CHECK(on(0) == d && moves >= 4 && moves <= 5 && status(0).state == FP_PATHSET_RECOVERING);
    refuse = 0;
    run(1100);
    CHECK(on(0) == r && up());
}
/* Our own process was stopped. That is not silence of the path. */
static void stall(void) {
    begin();
    int d = add(DIRECT, 20);
    add(RELAY, 40);
    run(3000);
    event_count = 0;
    now += 8000 * MS;
    run(3000);
    CHECK(!moves && up() && on(0) == d);
    event_count = 0;
    now += 16000 * MS;
    CHECK(status(0).silent > 15000 * MS);
}
static void answers(void) {
    fp_pathset p;
    fp_pathset_action a, b;
    now = 5000 * MS;
    fp_pathset_init(&p, true, 15000 * MS);
    CHECK(!fp_pathset_next(&p, now, &a) && fp_pathset_deadline(&p, now) == UINT64_MAX);
    fp_pathset_busy(&p, true, now);
    uint32_t one = fp_pathset_add(&p, DIRECT, 20 * MS, now), two = fp_pathset_add(&p, RELAY, 20 * MS, now);
    now += 300 * MS; /* an answer is late: ask everywhere */
    CHECK(fp_pathset_next(&p, now, &a) && a.what == FP_PATHSET_PROBE && a.carrier == one);
    CHECK(fp_pathset_next(&p, now, &b) && b.what == FP_PATHSET_PROBE && b.carrier == two);
    CHECK(!fp_pathset_answer(&p, one, a.token, now - MS)); /* from the future */
    CHECK(!fp_pathset_answer(&p, two, a.token, now));      /* other carrier */
    CHECK(!fp_pathset_answer(&p, 9, a.token, now));
    now += 20 * MS;
    CHECK(fp_pathset_answer(&p, one, a.token, now));
    CHECK(!fp_pathset_answer(&p, one, a.token, now));      /* a copy */
    now += 11000 * MS;
    CHECK(!fp_pathset_answer(&p, two, b.token, now));      /* too old */
    for (int i = 0; i < FP_PATHSET_MAX - 2; ++i)
        CHECK(fp_pathset_add(&p, RELAY, 0, now));
    CHECK(!fp_pathset_add(&p, RELAY, 0, now));
    fp_pathset_remove(&p, two, now);
    CHECK(fp_pathset_add(&p, RELAY, 0, now) == FP_PATHSET_MAX + 1); /* never a used handle */
    fp_pathset_follow(&p, 5, now); /* only a server follows */
    CHECK(p.current == one);
}
/* Nothing is sent, but the way stays open at a low price. A cut is still noticed. */
static void quiet(void) {
    begin();
    int d = add(DIRECT, 20), r = add(RELAY, 40);
    run(5000);
    for (int e = 0; e < 2; ++e)
        fp_pathset_quiet(&end[e], true, now), fp_pathset_grace(&end[e], 45000 * MS);
    serve(0), serve(1);
    probes = moves = 0;
    run(600000);
    CHECK(on(0) == d && up() && !moves && !drops && !status(0).suspect && !status(0).seek);
    CHECK(probes >= 150 && probes <= 170); /* two ends, two ways, four a minute */
    ways[d].loss = ways[r].loss = 100;     /* of 1000: lost probes are asked again, and nothing is torn down */
    run(600000);
    CHECK(up() && !status(0).suspect && probes < 2000);
    ways[d].loss = ways[r].loss = 0;
    run(40000);
    ways[d].cut = 3;
    unsigned took = UNTIL(on(0) == r, 17000);
    printf("a cut while quiet: %u ms\n", took);
    ways[d].cut = 0;
    run(120000);
    CHECK(up());
    /* Something is to be sent after an unnoticed cut: that counts at once. */
    int cur = on(0);
    run(1000);
    ways[cur].cut = 3;
    run(10);
    for (int e = 0; e < 2; ++e)
        fp_pathset_quiet(&end[e], false, now);
    serve(0), serve(1);
    took = UNTIL(on(0) != cur && on(0) >= 0, 1500);
    printf("a cut found when it is needed: %u ms\n", took);
    /* Everything is gone for good. */
    for (int e = 0; e < 2; ++e)
        fp_pathset_quiet(&end[e], true, now);
    ways[d].cut = ways[r].cut = 3;
    serve(0), serve(1);
    UNTIL(status(0).state == FP_PATHSET_LOST, 65000);
}
/* Whatever happens, once a way works again both ends must settle on it. */
static void storm(void) {
    unsigned worst = 0, tried = 0;
    for (unsigned round = 1; round <= 300; ++round) {
        begin();
        seed = round * 7919;
        int n = 1 + (int)roll(4);
        for (int i = 0; i < n; ++i)
            add(1 + (int)roll(3), 1 + roll(120));
        for (int i = 0; i < 12; ++i) {
            way *w = &ways[roll((unsigned)n)];
            w->cut = roll(4);
            w->loss = roll(3) ? 0 : roll(200);
            w->delay = 1 + roll(300);
            run(roll(3000));
        }
        for (int i = 0; i < n; ++i)
            ways[i].cut = 3, ways[i].loss = 0;
        run(roll(8000));
        int back = -1;
        for (int i = 0; i < n; ++i)
            if (ways[i].handle[0] && ways[i].handle[1])
                back = i;
        if (back < 0 || status(0).state == FP_PATHSET_LOST || status(1).state == FP_PATHSET_LOST)
            continue;
        ++tried;
        ways[back].cut = 0;
        unsigned took = UNTIL(on(0) == back && on(1) == back && up(), 5000);
        worst = took > worst ? took : worst;
    }
    printf("%u random storms: settled within %u ms\n", tried, worst);
    CHECK(tried > 200);
}
int main(void) {
    steady();
    cuts();
    outage();
    grace();
    crowded();
    closed();
    rough();
    flapping();
    upgrade();
    overlap();
    stall();
    answers();
    quiet();
    storm();
    puts("pathset: ok");
    return 0;
}
