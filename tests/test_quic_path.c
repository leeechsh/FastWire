/* One QUIC connection that moves between two paths, in one thread and without
 * sockets, so that a test decides about each packet. These cases guard the
 * changes that scripts/build-deps.py makes to ngtcp2. */
#include "quic.h"
#include "keys.h"
#include "platform.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAILED %s:%d: %s\n", __FILE__, __LINE__, #x); exit(1); } } while (0)

enum { CLIENT, SERVER, SLOTS = 65536 };
typedef struct { uint64_t at; uint32_t id; size_t size; uint8_t data[1500]; } packet;
typedef struct { packet *queue; unsigned head, tail; } way; /* one direction of one path */
static way ways[2][2];                                      /* [fast or slow][sender] */
static uint64_t delay[2];
static opq *ends[2];
static int (*lost)(int from, size_t size);
static size_t waiting; /* the server has about this much to send */
static int input;      /* the client sends small datagrams */
static uint8_t names[2][2];
static uint64_t us(void) { return op_monotonic_ns() / 1000; }

static int put(void *user, uint32_t id, const uint8_t *data, size_t size) {
    int which = (int)((uint8_t *)user - names[0]), from = which / 2, slow = which % 2;
    way *w = &ways[slow][from];
    CHECK(size <= sizeof(w->queue->data) && w->tail - w->head < SLOTS);
    if (lost && lost(from, size))
        return 0;
    packet *p = &w->queue[w->tail++ % SLOTS];
    *p = (packet){.at = us() + delay[slow], .id = id, .size = size};
    memcpy(p->data, data, size);
    return 0;
}
static opq_path path(int end, int slow, uint32_t id) {
    return (opq_path){.id = id, .mtu = 1200, .send = put, .user = &names[end][slow]};
}
static uint64_t arrived; /* bytes at the client */
static void run(uint64_t time, int (*until)(void)) {
    static uint8_t block[65536];
    for (uint64_t end = us() + time; us() < end && !(until && until());) {
        for (int slow = 0; slow < 2; ++slow)
            for (int from = 0; from < 2; ++from)
                for (way *w = &ways[slow][from]; w->head != w->tail && w->queue[w->head % SLOTS].at <= us(); ++w->head) {
                    packet *p = &w->queue[w->head % SLOTS];
                    opq_path at = path(!from, slow, p->id);
                    CHECK(opq_path_receive(ends[!from], &at, p->data, p->size) >= 0);
                }
        /* The server always has more to send. */
        if (opq_ready(ends[SERVER]) && opq_pending(ends[SERVER]) < waiting)
            (void)opq_write(ends[SERVER], block, sizeof(block));
        if (input && !opq_dgram_queued(ends[CLIENT]))
            (void)opq_write_datagram(ends[CLIENT], block, 20);
        for (int i = 0; i < 2; ++i)
            CHECK(!opq_step(ends[i]));
        for (size_t n; (n = opq_read(ends[CLIENT], block, sizeof(block))) > 0;)
            arrived += n;
        while (opq_read_datagram(ends[SERVER], block, sizeof(block)))
            ;
        usleep(20);
    }
}
static int both_ready(void) { return opq_ready(ends[CLIENT]) && opq_ready(ends[SERVER]) && arrived; }
static void begin(uint64_t fast_us, uint64_t slow_us) {
    delay[0] = fast_us, delay[1] = slow_us;
    lost = NULL;
    arrived = 0;
    waiting = SIZE_MAX;
    input = 0;
    for (int i = 0; i < 2; ++i) {
        opq_path first = path(i, 0, 1);
        for (int k = 0; k < 2; ++k)
            CHECK(ways[i][k].queue = malloc(SLOTS * sizeof(packet)));
        CHECK(ends[i] = opq_new_routed(&first, i, test_key(i ? 's' : 'c'), test_public(i ? 'c' : 's')));
    }
    run(5000000, both_ready);
    CHECK(both_ready());
}
static void finish(void) {
    for (int i = 0; i < 2; ++i) {
        opq_free(ends[i]);
        for (int k = 0; k < 2; ++k) {
            free(ways[i][k].queue);
            ways[i][k] = (way){0};
        }
    }
}
static uint32_t at(int end) { return opq_path_current(ends[end])->id; }
static uint32_t target;
static int moved(void) { return at(CLIENT) == target && at(SERVER) == target; }
static uint64_t goal;
static int more(void) { return arrived >= goal; }

/* While a packet is on its way through the slow path, hundreds pass through
 * the fast one: their numbers and connection ids must not outrun it. */
static void slow_path(void) {
    begin(100, 150000);
    run(300000, NULL);
    for (target = 2; target < 8; ++target) {
        opq_path to = path(CLIENT, target % 2 == 0, target);
        CHECK(!opq_path_migrate(ends[CLIENT], &to, 0));
        run(3000000, moved);
        CHECK(moved() && opq_path_result(ends[CLIENT], target) == 1);
        run(400000, NULL);
    }
    puts("the slow path is found to work: ok");
    finish();
}
/* The server may send little on a path that is not proven, and then stops its
 * timer. If the acknowledgements get lost too, nothing but that timer can make
 * it send again. */
static int full;
/* All but the second full packet. That one proves the path to the server, while
 * the first one, which also does, acknowledges data as well. */
static int acknowledgement(int from, size_t size) { return from == CLIENT && (size < 1200 || full++ != 1); }
static int server_moved(void) { return at(SERVER) == target; }
static void lost_acknowledgements(void) {
    begin(20000, 20000);
    full = 0;
    waiting = 100000; /* so that flow control does not stop it below */
    run(300000, NULL);
    input = 1;
    target = 2;
    opq_path to = path(CLIENT, 1, target);
    CHECK(!opq_path_migrate(ends[CLIENT], &to, 1));
    run(1000000, server_moved);
    CHECK(server_moved());
    waiting = 1000000;
    /* Each small packet lets it send a little more, until its window is full. */
    run(10000, NULL);
    lost = acknowledgement;
    input = 0;
    run(300000, NULL);
    lost = NULL;
    goal = arrived + 200000;
    run(5000000, more);
    CHECK(more());
    puts("the server goes on after lost acknowledgements: ok");
    finish();
}
int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    lost_acknowledgements();
    slow_path();
    return 0;
}
