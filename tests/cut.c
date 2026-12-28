/* For tests/realnet.py: cut a program off from its peer without rights
 * over the network. Preloaded, it watches outgoing UDP. After SIGUSR1, nothing
 * more leaves for the addresses that got something from the same socket in the
 * last seconds. New sockets and new addresses work, as after a change of
 * network. The gateway in CUT_KEEP (IPv4) stays reachable. With CUT_ALL set, no
 * UDP leaves at all, from the start, as in a network that blocks it.
 *
 *   cc -shared -fPIC -o cut.so tests/cut.c -ldl     LD_PRELOAD=./cut.so
 *   cc -dynamiclib -o cut.so tests/cut.c            DYLD_INSERT_LIBRARIES=./cut.so */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <pthread.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum { FLOWS = 4096, RECENT = 3 };
typedef struct {
    int fd, dead;
    long at;
    in_port_t port;
    struct in6_addr to;
} flow;
static flow flows[FLOWS];
static unsigned next;
static volatile sig_atomic_t cut;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static int all;
static struct in6_addr spared;
#ifdef __APPLE__
#define REAL(name) name
#define OURS(name) cut_##name
#define INTERPOSE(name) \
    __attribute__((used, section("__DATA,__interpose"))) static const void *const pair_##name[] = { \
        (const void *)cut_##name, (const void *)name}
#else
#define REAL(name) ((__typeof__(&name))dlsym(RTLD_NEXT, #name))
#define OURS(name) name
#endif

static void on_cut(int number) {
    (void)number;
    cut = 1;
}
static int address(const struct sockaddr *sa, struct in6_addr *to, in_port_t *port) {
    if (sa->sa_family == AF_INET6) {
        *to = ((const struct sockaddr_in6 *)sa)->sin6_addr;
        *port = ((const struct sockaddr_in6 *)sa)->sin6_port;
        return 1;
    }
    if (sa->sa_family != AF_INET)
        return 0;
    memset(to, 0, sizeof(*to));
    to->s6_addr[10] = to->s6_addr[11] = 0xff;
    memcpy(to->s6_addr + 12, &((const struct sockaddr_in *)sa)->sin_addr, 4);
    *port = ((const struct sockaddr_in *)sa)->sin_port;
    return 1;
}
__attribute__((constructor)) static void begin(void) {
    struct sockaddr_storage storage = {.ss_family = AF_INET};
    struct sockaddr_in *gateway = (struct sockaddr_in *)&storage;
    const char *text = getenv("CUT_KEEP");
    in_port_t port;
    if (text && inet_pton(AF_INET, text, &gateway->sin_addr) == 1)
        address((struct sockaddr *)&storage, &spared, &port);
    all = getenv("CUT_ALL") != NULL;
    signal(SIGUSR1, on_cut);
}
/* Whether this packet must not leave. */
static int dead(int fd, const struct sockaddr *sa) {
    struct sockaddr_storage peer;
    struct in6_addr to;
    in_port_t port;
    int kind = 0;
    socklen_t size = sizeof(kind);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &kind, &size) || kind != SOCK_DGRAM)
        return 0;
    if (all)
        return 1;
    size = sizeof(peer);
    if (!sa && !getpeername(fd, (struct sockaddr *)&peer, &size))
        sa = (struct sockaddr *)&peer;
    if (!sa || !address(sa, &to, &port) || !memcmp(&to, &spared, sizeof(to)))
        return 0;
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    pthread_mutex_lock(&lock);
    flow *f = NULL;
    for (unsigned i = 0; i < FLOWS; ++i) {
        flow *o = &flows[i];
        if (cut && o->at && now.tv_sec - o->at <= RECENT)
            o->dead = 1;
        if (o->at && o->fd == fd && o->port == port && !memcmp(&o->to, &to, sizeof(to)))
            f = o;
    }
    cut = 0;
    if (!f) {
        while (flows[next % FLOWS].dead)
            ++next;
        f = &flows[next++ % FLOWS];
        *f = (flow){.fd = fd, .port = port, .to = to};
    }
    if (!f->dead)
        f->at = now.tv_sec;
    int result = f->dead;
    pthread_mutex_unlock(&lock);
    return result;
}
int OURS(close)(int fd) {
    pthread_mutex_lock(&lock);
    for (unsigned i = 0; i < FLOWS; ++i)
        if (flows[i].at && flows[i].fd == fd)
            flows[i] = (flow){0};
    pthread_mutex_unlock(&lock);
    return REAL(close)(fd);
}
ssize_t OURS(sendto)(int fd, const void *data, size_t size, int flags, const struct sockaddr *to, socklen_t length) {
    return dead(fd, to) ? (ssize_t)size : REAL(sendto)(fd, data, size, flags, to, length);
}
ssize_t OURS(send)(int fd, const void *data, size_t size, int flags) {
    return dead(fd, NULL) ? (ssize_t)size : REAL(send)(fd, data, size, flags);
}
ssize_t OURS(sendmsg)(int fd, const struct msghdr *m, int flags) {
    if (!dead(fd, m->msg_name))
        return REAL(sendmsg)(fd, m, flags);
    ssize_t size = 0;
    for (size_t i = 0; i < (size_t)m->msg_iovlen; ++i)
        size += (ssize_t)m->msg_iov[i].iov_len;
    return size;
}
#ifdef __APPLE__
INTERPOSE(close);
INTERPOSE(sendto);
INTERPOSE(send);
INTERPOSE(sendmsg);
#else
int sendmmsg(int fd, struct mmsghdr *m, unsigned count, int flags) {
    unsigned i = 0;
    for (; i < count; ++i) {
        ssize_t n = sendmsg(fd, &m[i].msg_hdr, flags);
        if (n < 0)
            return i ? (int)i : -1;
        m[i].msg_len = (unsigned)n;
    }
    return (int)i;
}
#endif
