#ifndef FP_RELAY_H
#define FP_RELAY_H
#include "platform.h"
#include <curl/curl.h>
#include <openssl/evp.h>
#include <stdbool.h>
#include <stdint.h>

/* Private relay sites, see docs/site-relay.zh-CN.md. One connection per site
 * carries a channel for each peer. The site passes on packets that it cannot
 * read or make, to nobody but the two devices of a permit.
 *
 * A channel knows nothing about punches, connections or sessions. All
 * functions belong to the owner thread. Times are monotonic ns. */
typedef struct fp_relays fp_relays;
typedef struct fp_channel fp_channel;

#define FP_PERMIT_SIZE 172
#define FP_RELAY_URL 256
#define FP_RELAY_PACKET 1500

/* key is the Ed25519 one that the permits name. ca: a PEM file instead of the
 * certificates of the system, or NULL. */
fp_relays *fp_relays_new(CURLM *, EVP_PKEY *key, const char *ca);
/* Sends what is queued if it goes at once. Close the channels before. */
void fp_relays_free(fp_relays *);
/* A finished transfer of the multi handle. False: not one of these. */
bool fp_relays_done(fp_relays *, const CURLMsg *, uint64_t now);
/* Start of a step: connect and read. End of a step: write. */
void fp_relays_receive(fp_relays *, uint64_t now);
void fp_relays_send(fp_relays *, uint64_t now);
/* Paths are silent: ask every site now whether it is still there. */
void fp_relays_check(fp_relays *, uint64_t now);
/* When to call them again, 0 for at once. */
uint64_t fp_relays_deadline(const fp_relays *, uint64_t now);
unsigned fp_relays_waits(const fp_relays *, struct curl_waitfd *out, unsigned capacity);

typedef enum {
    FP_CHANNEL_WAITING, /* the site has not answered, or the connection is gone */
    FP_CHANNEL_PRESENT, /* the peer has the channel open too */
    FP_CHANNEL_ABSENT,
    FP_CHANNEL_REFUSED  /* it needs another permit */
} fp_channel_state;
/* receive must not open or close channels. until: when the permit ends.
 * NULL: not a usable URL, or no memory. */
fp_channel *fp_channel_open(fp_relays *, const char *url, const uint8_t permit[FP_PERMIT_SIZE], uint64_t until,
                            void (*receive)(void *user, const uint8_t *packet, size_t size, uint64_t now), void *user);
void fp_channel_renew(fp_channel *, const uint8_t permit[FP_PERMIT_SIZE], uint64_t until);
void fp_channel_close(fp_channel *);
fp_channel_state fp_channel_get(const fp_channel *);
/* As in fp_carrier: 0 sent or lost, 1 busy, 2 too large. */
int fp_channel_send(fp_channel *, const uint8_t *packet, size_t size);
#endif
