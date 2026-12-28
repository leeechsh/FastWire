#include "local_io.h"
#include <limits.h>
#ifndef _WIN32
#include <fcntl.h>
#include <time.h>
#include <unistd.h>
#endif

#ifdef _WIN32
uint64_t local_clock_ns(void) {
    LARGE_INTEGER counter, frequency;
    QueryPerformanceCounter(&counter);
    QueryPerformanceFrequency(&frequency);
    return (uint64_t)(counter.QuadPart / frequency.QuadPart) * UINT64_C(1000000000) +
           (uint64_t)((counter.QuadPart % frequency.QuadPart) * UINT64_C(1000000000) /
                      (uint64_t)frequency.QuadPart);
}
int local_init(void) {
    static int ready;
    WSADATA data;
    if (!ready && !WSAStartup(MAKEWORD(2, 2), &data))
        ready = 1;
    return ready ? 0 : -1;
}
static local_socket prepared(SOCKET fd) {
    u_long enabled = 1;
    if (fd == INVALID_SOCKET)
        return LOCAL_INVALID;
    if (ioctlsocket(fd, FIONBIO, &enabled)) {
        closesocket(fd);
        return LOCAL_INVALID;
    }
    return (local_socket)fd;
}
local_socket local_open(void) {
    return prepared(WSASocketW(AF_UNIX, SOCK_STREAM, 0, NULL, 0,
                               WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT));
}
local_socket local_accept(local_socket listener) {
    SOCKET fd = accept((SOCKET)listener, NULL, NULL);
    if (fd != INVALID_SOCKET)
        SetHandleInformation((HANDLE)fd, HANDLE_FLAG_INHERIT, 0);
    return prepared(fd);
}
int local_bind(local_socket fd, const struct sockaddr *address, size_t length) {
    return bind((SOCKET)fd, address, (int)length) ? -1 : 0;
}
int local_listen(local_socket fd, int backlog) { return listen((SOCKET)fd, backlog) ? -1 : 0; }
int local_poll(local_pollfd *fds, unsigned count, int timeout_ms) {
    return WSAPoll(fds, count, timeout_ms);
}
local_ssize local_send(local_socket fd, const void *data, size_t length) {
    return length > INT_MAX ? -1 : send((SOCKET)fd, data, (int)length, 0);
}
local_ssize local_recv(local_socket fd, void *data, size_t length) {
    return length > INT_MAX ? -1 : recv((SOCKET)fd, data, (int)length, 0);
}
int local_close(local_socket fd) { return closesocket((SOCKET)fd) ? -1 : 0; }
#else
uint64_t local_clock_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * UINT64_C(1000000000) + (uint64_t)t.tv_nsec;
}
int local_init(void) { return 0; }
static local_socket prepared(int fd) {
    if (fd < 0)
        return LOCAL_INVALID;
    int flags = fcntl(fd, F_GETFL, 0);
    int failed = flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0 ||
                 fcntl(fd, F_SETFD, FD_CLOEXEC) < 0;
#ifdef SO_NOSIGPIPE
    int one = 1;
    failed = failed || setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
    if (failed) {
        close(fd);
        return LOCAL_INVALID;
    }
    return fd;
}
local_socket local_open(void) { return prepared(socket(AF_UNIX, SOCK_STREAM, 0)); }
local_socket local_accept(local_socket listener) { return prepared(accept((int)listener, NULL, NULL)); }
int local_bind(local_socket fd, const struct sockaddr *address, size_t length) {
    return bind((int)fd, address, (socklen_t)length);
}
int local_listen(local_socket fd, int backlog) { return listen((int)fd, backlog); }
int local_poll(local_pollfd *fds, unsigned count, int timeout_ms) { return poll(fds, count, timeout_ms); }
local_ssize local_send(local_socket fd, const void *data, size_t length) {
#ifdef MSG_NOSIGNAL
    return send((int)fd, data, length, MSG_NOSIGNAL);
#else
    return send((int)fd, data, length, 0);
#endif
}
local_ssize local_recv(local_socket fd, void *data, size_t length) { return recv((int)fd, data, length, 0); }
int local_close(local_socket fd) { return close((int)fd); }
#endif
