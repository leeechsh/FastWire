#ifndef FASTPEER_LOCAL_IO_H
#define FASTPEER_LOCAL_IO_H
/* The clock and local stream sockets of the control channel. Networking belongs
 * to the engine; nothing here leaves this device. */
#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <basetsd.h>
typedef SSIZE_T local_ssize;
typedef WSAPOLLFD local_pollfd;
#else
#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/types.h>
typedef ssize_t local_ssize;
typedef struct pollfd local_pollfd;
#endif
typedef intptr_t local_socket;
#define LOCAL_INVALID ((local_socket) - 1)

uint64_t local_clock_ns(void);
int local_init(void);
/* Nonblocking and not inherited by child processes. */
local_socket local_open(void);
local_socket local_accept(local_socket listener);
int local_bind(local_socket, const struct sockaddr *, size_t length);
int local_listen(local_socket, int backlog);
int local_poll(local_pollfd *, unsigned count, int timeout_ms);
local_ssize local_send(local_socket, const void *, size_t);
local_ssize local_recv(local_socket, void *, size_t);
int local_close(local_socket);
#endif
