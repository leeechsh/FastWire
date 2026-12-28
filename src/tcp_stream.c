#include "tcp_stream.h"
#include "wire.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define HEAD 2
#define UNSENT 32768 /* in the system, not counting what is on its way */
#define TUNE_EVERY UINT64_C(200000000)

struct fp_stream {
    op_socket fd;
    bool over;
    unsigned buffer;
    uint64_t tuned;
    size_t in_at, in_end, out_at, out_end;
    uint8_t in[32768], out[16384];
};

fp_stream *fp_stream_new(op_socket fd, const void *early, size_t size) {
    fp_stream *s = size <= FP_STREAM_EARLY ? malloc(sizeof(*s)) : NULL;
    if (!s) {
        op_close(fd);
        return NULL;
    }
    s->fd = fd;
    s->over = false;
    s->buffer = 0;
    s->tuned = 0;
    s->in_at = s->out_at = s->out_end = 0;
    if ((s->in_end = size))
        memcpy(s->in, early, size);
    int one = 1;
    (void)op_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    op_tcp_set_notsent_lowat(fd, UNSENT);
    return s;
}
void fp_stream_free(fp_stream *s) {
    if (!s)
        return;
    (void)fp_stream_flush(s, 0);
    /* Closing with something unread would throw away what we sent. */
    (void)op_shutdown_write(s->fd);
    for (int i = 0; i < 8 && op_recv(s->fd, s->in, sizeof(s->in), MSG_DONTWAIT) > 0; ++i) {}
    op_close(s->fd);
    free(s);
}
op_socket fp_stream_socket(const fp_stream *s) { return s->fd; }

int fp_stream_send(fp_stream *s, const uint8_t *packet, size_t size) {
    if (!size || size > FP_STREAM_PACKET)
        return 2;
    if (s->over)
        return 0;
    if (HEAD + size > sizeof(s->out) - s->out_end) {
        if (fp_stream_flush(s, 0) < 0)
            return 0;
        memmove(s->out, s->out + s->out_at, s->out_end - s->out_at);
        s->out_end -= s->out_at;
        s->out_at = 0;
        if (HEAD + size > sizeof(s->out) - s->out_end)
            return 1;
    }
    op_put16(s->out + s->out_end, (uint16_t)size);
    memcpy(s->out + s->out_end + HEAD, packet, size);
    s->out_end += HEAD + size;
    return 0;
}
int fp_stream_flush(fp_stream *s, uint64_t now) {
    if (now && now - s->tuned >= TUNE_EVERY) {
        s->tuned = now;
        (void)op_tcp_tune_sdwan_sndbuf(s->fd, &s->buffer);
    }
    while (!s->over && s->out_at < s->out_end) {
        /* Only asking respects the limit on all systems. */
        op_pollfd p = {.fd = s->fd, .events = POLLOUT};
        if (op_poll(&p, 1, 0) <= 0)
            return 1;
        op_ssize n = op_send(s->fd, s->out + s->out_at, s->out_end - s->out_at, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n > 0)
            s->out_at += (size_t)n;
        else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS))
            return 1;
        else if (!n || errno != EINTR)
            s->over = true;
    }
    if (s->over)
        return -1;
    s->out_at = s->out_end = 0;
    return 0;
}
int fp_stream_read(fp_stream *s, const uint8_t **packet) {
    for (;;) {
        size_t have = s->in_end - s->in_at;
        size_t size = have >= HEAD ? op_u16(s->in + s->in_at) : 0;
        if (s->over || (have >= HEAD && (!size || size > FP_STREAM_PACKET))) {
            s->over = true;
            return -1;
        }
        if (size && have >= HEAD + size) {
            *packet = s->in + s->in_at + HEAD;
            s->in_at += HEAD + size;
            return (int)size;
        }
        memmove(s->in, s->in + s->in_at, have);
        s->in_at = 0;
        s->in_end = have;
        op_ssize n = op_recv(s->fd, s->in + have, sizeof(s->in) - have, MSG_DONTWAIT);
        if (n > 0)
            s->in_end += (size_t)n;
        else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return 0;
        else if (!n || errno != EINTR)
            s->over = true;
    }
}
