#ifndef FP_RELAY_UDP_H
#define FP_RELAY_UDP_H
#include "platform.h"
#include <curl/curl.h>
#include <stdbool.h>
#include <stdint.h>

/* The way to a relay site over UDP, see docs/site-relay.zh-CN.md. The site
 * tells about it on the WSS connection, which goes on to carry everything
 * whenever this does not work. Knows nothing about channels but their number.
 * Owner thread, monotonic ns. */
#define FP_RELAY_UDP_PACKET 1384 /* larger ones need WSS */
#define FP_RELAY_UDP_ID 8
#define FP_RELAY_UDP_KEY 32

typedef struct {
    bool told; /* there is one */
    op_addr to;
    uint8_t id[FP_RELAY_UDP_ID], key[FP_RELAY_UDP_KEY], token[8];
    op_socket fd; /* another one for each attempt */
    bool up, blocked, broken, more;
    bool left; /* was up: the site must hear STOP. The owner resets it. */
    unsigned failures, tries, bad;
    uint64_t retry, began, up_at, next, last, asked; /* asked: the first HELLO that has no answer yet, or 0 */
    uint64_t heard, spoke, rtt;                      /* spoke: first packet since heard */
    uint32_t seq, answered;
    uint32_t sent, received, at_last;
    struct {
        uint64_t at;
        uint32_t sent;
    } hellos[8];
    struct {
        uint32_t sent, arrived, theirs, received;
    } base; /* where the current count of lost packets began */
} fp_relay_udp;

typedef void fp_relay_udp_receive(void *user, uint32_t number, const uint8_t *packet, size_t size, uint64_t now);

/* Zeroed is a valid state with no such way. */
void fp_relay_udp_set(fp_relay_udp *, const op_addr *to, const uint8_t id[FP_RELAY_UDP_ID],
                      const uint8_t key[FP_RELAY_UDP_KEY]);
void fp_relay_udp_close(fp_relay_udp *);
/* Reads, asks, and finds out whether it works. */
void fp_relay_udp_service(fp_relay_udp *, uint64_t now, fp_relay_udp_receive *, void *user);
/* Only while up. 0 sent or lost, 1 busy. */
int fp_relay_udp_send(fp_relay_udp *, uint32_t number, const uint8_t *packet, size_t size, uint64_t now);
/* Paths are silent: ask now. */
void fp_relay_udp_check(fp_relay_udp *, uint64_t now);
/* It was asked and has been silent for longer than an answer takes. */
bool fp_relay_udp_doubted(const fp_relay_udp *, uint64_t now);
uint64_t fp_relay_udp_deadline(const fp_relay_udp *);
bool fp_relay_udp_wait(const fp_relay_udp *, struct curl_waitfd *out);
#endif
