#ifndef TEST_WIRES_H
#define TEST_WIRES_H
/* Two simulated carriers between two ends in one process: delay, loss, rate,
 * and cuts in each direction. Include it after conn.c, whose packet kinds it
 * knows. */
#include <fcntl.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAILED %s:%d: %s\n", __FILE__, __LINE__, #x); exit(1); } } while (0)
static uint64_t us(void) { return op_monotonic_ns() / 1000; }
static void nap(unsigned ms) { usleep(ms * 1000); }
#define WAIT(cond, ms) do { uint64_t until_ = us() + (ms) * 1000u; while (!(cond) && us() < until_) nap(1); CHECK(cond); } while (0)

enum { DIRECT = 1, RELAY = 2, SLOTS = 16384 };
typedef struct { uint64_t at; int to, size; uint8_t data[1500]; } packet;
typedef struct {
    int end[2], mid[2]; /* endpoint side, middle side */
    int stream;         /* ordered and reliable, like a relay over TCP */
    _Atomic unsigned delay_us, loss_permille, largest, cut, mbps, oversized, forge, forged, echo, divert;
    _Atomic int stop;
    packet *queue;
    pthread_t thread;
} wire;
static wire wires[3];
static ssize_t frame_in(int fd, int stream, uint8_t *data) {
    uint8_t head[2];
    if (!stream)
        return recv(fd, data, 1500, 0);
    if (recv(fd, head, 2, MSG_PEEK) != 2)
        return -1;
    int size = head[0] << 8 | head[1], have = 0;
    CHECK(size > 0 && size <= 1500);
    if (ioctl(fd, FIONREAD, &have) || have < size + 2)
        return -1;
    CHECK(recv(fd, head, 2, 0) == 2 && recv(fd, data, (size_t)size, 0) == size);
    return size;
}
/* 0 sent, 1 busy. A frame is written whole or not at all. */
static int frame_out(int fd, int stream, const uint8_t *data, size_t size) {
    if (!stream)
        return send(fd, data, size, 0) == (ssize_t)size ? 0 : 1;
    uint8_t b[1502] = {(uint8_t)(size >> 8), (uint8_t)size};
    memcpy(b + 2, data, size);
    for (size_t at = 0; at < size + 2;) {
        ssize_t n = send(fd, b + at, size + 2 - at, 0);
        if (n > 0)
            at += (size_t)n;
        else if (!at)
            return 1;
        else
            poll(&(struct pollfd){fd, POLLOUT, 0}, 1, 1);
    }
    return 0;
}
static void *wire_run(void *arg) {
    wire *w = arg;
    unsigned head = 0, tail = 0, seed = 7;
    uint64_t busy[2] = {0}, last[2] = {0};
    while (!w->stop) {
        struct pollfd p[2] = {{w->mid[0], POLLIN, 0}, {w->mid[1], POLLIN, 0}};
        poll(p, 2, head != tail ? 0 : 1);
        for (int from = 0; from < 2; ++from)
            for (int n = 0; n < 64 && tail - head < SLOTS; ++n) {
                packet *q = &w->queue[tail % SLOTS];
                ssize_t size = frame_in(w->mid[from], w->stream, q->data);
                if (size <= 0)
                    break;
                q->size = (int)size;
                seed = seed * 1103515245u + 12345u;
                int lost = (seed >> 16) % 1000 < w->loss_permille;
                if (size > (ssize_t)w->largest) {
                    ++w->oversized;
                    continue;
                }
                if (w->cut & (1u << from) || (lost && !w->stream))
                    continue;
                if (w->echo && q->size > 4 && (q->data[0] == PING || q->data[0] == PONG)) {
                    /* Nothing arrives, but heartbeats come back to the sender
                     * and old ones reach the receiver again. */
                    static uint8_t old[2][64][SIGNAL_SIZE];
                    static unsigned count[2];
                    frame_out(w->mid[from], w->stream, q->data, (size_t)size);
                    if (w->echo == 1)
                        memcpy(old[from][count[from]++ % 64], q->data, SIGNAL_SIZE);
                    else if (count[from]) /* one each, or they would multiply */
                        frame_out(w->mid[!from], w->stream, old[from][count[from]++ % 64], SIGNAL_SIZE);
                }
                if (w->echo == 2)
                    continue;
                uint64_t now = us(), queued = w->stream ? 400000 : 50000;
                if (w->mbps) {
                    busy[from] = busy[from] > now * 1000 ? busy[from] : now * 1000;
                    if (busy[from] > (now + queued) * 1000 && !w->stream)
                        continue;
                    busy[from] += (uint64_t)size * 8000 / w->mbps;
                    now = busy[from] / 1000;
                }
                q->at = now + w->delay_us + (lost ? 3 * w->delay_us : 0);
                if (w->stream && q->at < last[from])
                    q->at = last[from]; /* everything behind a lost segment waits */
                last[from] = q->at;
                q->to = !from;
                ++tail;
            }
        for (; head != tail && w->queue[head % SLOTS].at <= us(); ++head) {
            packet *q = &w->queue[head % SLOTS];
            if (w->cut & (2u >> q->to))
                continue;
            if (w->divert && q->data[0] == DATA && ++w->divert % 50 == 0) { /* not copied, but moved elsewhere */
                frame_out(wires[RELAY].mid[q->to], wires[RELAY].stream, q->data, (size_t)q->size);
                continue;
            }
            while (frame_out(w->mid[q->to], w->stream, q->data, (size_t)q->size) && w->stream && !w->stop)
                usleep(50);
            if (w->forge && q->size > 4 && q->data[0] == DATA && !(q->data[4] & 0x80)) {
                q->data[3] = (uint8_t)(q->data[3] + 1 + w->forged++ % 8); /* seen before, now under one of the next ids */
                if (w->forged & 1)
                    q->data[q->size - 1] ^= 1;
                frame_out(w->mid[q->to], w->stream, q->data, (size_t)q->size);
            }
        }
    }
    return NULL;
}
static void wire_up(int kind, int stream, unsigned delay_ms, unsigned mbps, unsigned largest) {
    wire *w = &wires[kind];
    memset(w, 0, sizeof(*w));
    w->queue = malloc(SLOTS * sizeof(packet));
    w->stream = stream;
    w->delay_us = delay_ms * 1000;
    w->mbps = mbps;
    w->largest = largest;
    for (int i = 0; i < 2; ++i) {
        int s[2], size = 1 << 20;
        CHECK(!socketpair(AF_UNIX, stream ? SOCK_STREAM : SOCK_DGRAM, 0, s));
        for (int k = 0; k < 2; ++k) {
            setsockopt(s[k], SOL_SOCKET, SO_RCVBUF, &size, sizeof(size));
            setsockopt(s[k], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size));
            fcntl(s[k], F_SETFL, O_NONBLOCK);
        }
        w->end[i] = s[0];
        w->mid[i] = s[1];
    }
    pthread_create(&w->thread, NULL, wire_run, w);
}
static void wire_down(int kind) {
    wire *w = &wires[kind];
    w->stop = 1;
    pthread_join(w->thread, NULL);
    for (int i = 0; i < 2; ++i) {
        close(w->end[i]);
        close(w->mid[i]);
    }
    free(w->queue);
}
#endif
