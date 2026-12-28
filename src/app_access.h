#ifndef FP_APP_ACCESS_H
#define FP_APP_ACCESS_H
#include <stdbool.h>
#include "fastp2p_service.h"
#include "platform.h"
#include "wire.h"

enum { FP_ACCESS_FLOWS = 128 };

/* Internal bridge to the native forwarding sockets and current topology. */
typedef struct {
    uint32_t local, remote;
    char peer[32];
} fp_access_target;
int fp_access_lookup(const fastp2p_client *, const char *host, fp_access_target *);
int fp_access_source(const fastp2p_client *, uint32_t src, uint32_t dst, fp_access_target *,
                     bool udp, uint16_t port, bool *granted);
int fp_access_connected(op_socket);
int fp_access_prepare_relay(fastp2p_client *, const char *peer);
struct curl_waitfd;
typedef unsigned (*fp_access_wait_fn)(void *, struct curl_waitfd *, unsigned);
int fp_access_bind(fastp2p_client *, fastp2p_ip_read_fn, fastp2p_ip_write_fn,
                   fp_access_wait_fn, void *);
op_socket fp_access_listener(int udp, uint16_t port);
int fp_forward_flush(op_socket, op_buffer *);
#endif
