/* A sender and a path in simulated time. The path may drop all beyond so many
 * packets a second, die for a while, or lose a few packets at random. */
#include "policer.h"
#include <stdio.h>
#include <stdlib.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAILED %s:%d: %s\n", __FILE__, __LINE__, #x); exit(1); } } while (0)

enum { RTT = 10, MOST = 1 << 16 };
static struct { uint8_t what[MOST]; unsigned ms[MOST]; } way; /* 0 lost, 1 arrives */
static fp_policer p;
static uint64_t ms, sent, head, acked, lost, stopped_until;
static unsigned limit_at, offset, inside, stalls, seed;
static uint64_t moved;
static bool moves; /* to another path in each silence, like the engine */
static uint64_t arrived, progress, standing; /* ms without an acknowledgement while sending */

static void begin(unsigned packets, unsigned phase) {
    p = (fp_policer){0};
    ms = 1000, sent = head = acked = lost = stopped_until = arrived = standing = 0;
    limit_at = packets, offset = phase, inside = stalls = 0, seed = 1;
    progress = ms;
    moves = false;
}
/* speed: packets a ms if nothing holds it. Like a window that never learns. */
static void run(uint64_t time, unsigned speed, unsigned loss) {
    for (uint64_t end = ms + time; ms < end; ++ms) {
        uint64_t due;
        for (; head < sent && way.ms[head % MOST] <= ms; ++head) {
            if (way.what[head % MOST])
                ++acked, ++arrived, progress = ms;
            else
                ++lost;
        }
        /* What is lost shows once something later arrives. */
        uint64_t seen = ms - progress > RTT ? 0 : 1;
        static uint64_t shown;
        shown = seen || shown > lost ? lost : shown;
        if (moves && ms - progress == 700) { /* nothing is under way there */
            fp_policer_moved(&p, ms * 1000000);
            lost += sent - head;
            head = sent;
            shown = lost;
            ++moved;
            progress = ms;
        }
        if (ms - progress > 100) {
            stalls += !standing;
            ++standing;
        } else {
            standing = 0;
        }
        for (int part = 0; part < 4; ++part) {
            uint64_t now = ms * 1000000 + (uint64_t)part * 250000;
            uint64_t flying = sent - acked - shown;
            fp_policer_look(&p, &(fp_policer_sample){sent, shown, flying, acked + moved, RTT * 1000000}, now);
            for (unsigned i = 0; i < speed / 4 && flying < 1000 && fp_policer_room(&p, now, &due); ++i, ++flying) {
                fp_policer_sent(&p);
                if ((ms + offset) % 1000 == 0 && part == 0 && i == 0)
                    inside = 0;
                seed = seed * 1103515245u + 12345u;
                way.what[sent % MOST] = ms >= stopped_until && (!limit_at || inside < limit_at) && (seed >> 16) % 1000 >= loss;
                ++inside;
                way.ms[sent++ % MOST] = (unsigned)(ms + RTT);
            }
            if (flying >= 1000 && ms - progress > 100 && ms % 200 == 0 && part == 0) { /* a probe */
                way.what[sent % MOST] = ms >= stopped_until && (!limit_at || inside < limit_at);
                way.ms[sent++ % MOST] = (unsigned)(ms + RTT);
            }
        }
        if ((ms + offset) % 1000 == 999)
            inside = 0;
    }
}
int main(void) {
    static const unsigned limits[] = {12000, 3000, 25000, 6000};
    for (unsigned phase = 0, i = 0; phase < 1000; phase += 35, ++i) {
        const unsigned most = limits[i % 4];
        begin(most, phase);
        moves = i / 4 % 2;
        run(10000, 40, 0);
        CHECK(p.rate > .7 * most && p.rate < 1.06 * most); /* a little loss does no harm */
        unsigned before = stalls;
        uint64_t had = arrived;
        run(50000, 40, 0);
        CHECK(stalls == before && arrived - had > 50 * .78 * most);
        run(1740000, 40, 0); /* half an hour in all */
        printf("limit of %u a second, from %u ms%s: %u stops, then %.0f a second, %u stops in half an hour\n", most, phase,
               moves ? ", moving" : "", before, p.rate, stalls);
        CHECK(stalls <= before + 8 && p.rate < 1.06 * most && p.rate > .75 * most);
    }
    begin(12000, 300);
    run(5000, 8, 0); /* below it at first */
    CHECK(!p.rate);
    run(4000, 40, 0);
    CHECK(p.rate > .7 * 12000 && p.rate < 1.06 * 12000 && stalls <= 4);
    puts("a limit that is met later: ok");
    begin(0, 0);
    run(60000, 40, 20);
    CHECK(!p.rate && !stalls);
    puts("some loss is no limit: ok");
    begin(0, 0);
    for (int i = 0; i < 5; ++i) {
        run(20000, 40, 0);
        stopped_until = ms + 1000;
    }
    run(5000, 40, 0);
    CHECK(!p.rate);
    puts("a path that dies now and then has no limit: ok");
    begin(0, 0);
    for (int i = 0; i < 6; ++i) {
        run(3000, 4, 0);
        stopped_until = ms + 700;
    }
    run(3000, 4, 0);
    CHECK(!p.rate);
    puts("a picture that stops now and then has no limit: ok");
    begin(0, 0); /* twice in a row after as many packets, which looks like one */
    for (int i = 0; i < 2; ++i) {
        run(i ? 1200 : 500, 40, 0); /* 500 ms of sending each time */
        stopped_until = ms + 700;
    }
    run(3000, 40, 0);
    CHECK(p.rate);
    double low = p.rate;
    run(180000, 40, 0);
    printf("taken for a limit of %.0f, three minutes later %.0f: ok\n", low, p.rate);
    CHECK(p.rate > 2 * low || p.rate > 40000); /* it sends no more than that */
    begin(0, 0);
    run(20000, 40, 0);
    uint64_t full = arrived;
    begin(100000, 0);
    run(20000, 40, 0);
    CHECK(arrived == full && !p.rate);
    puts("a limit that nobody reaches: ok");
    begin(12000, 0);
    run(20000, 40, 0);
    CHECK(p.rate);
    limit_at = 0; /* another network */
    fp_policer_moved(&p, ms * 1000000);
    run(60000, 40, 0);
    CHECK(p.rate > 30000);
    puts("a limit that is left behind: ok");
    return 0;
}
