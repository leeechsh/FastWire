#ifndef FP_PROOF_H
#define FP_PROOF_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* The last step of every punch: a round trip that shows that both directions
 * between two addresses work, and that this peer is at the other one. It holds
 * no socket and no clock. Each address pair has a proof of its own.
 *
 * Packets have the size of the smallest QUIC packet a connection needs, so a
 * path that only passes small ones is never proven. */
#define FP_PROOF_SIZE 1204
#define FP_PROOF_SECRET 32
#define FP_PROOF_TIMES 16 /* packets whose answer still tells the delay */
typedef struct {
    uint8_t key[32];
    uint64_t id; /* of the punch, as the gateway named it to both ends */
    bool initiator;
    bool seen;    /* the peer is at that address */
    bool done;    /* and it hears us */
    uint64_t rtt; /* once done */
    uint64_t base, theirs, sent[FP_PROOF_TIMES];
    unsigned count;
} fp_proof;

void fp_proof_init(fp_proof *, const uint8_t secret[FP_PROOF_SECRET], uint64_t id, bool initiator);
void fp_proof_write(fp_proof *, uint8_t out[FP_PROOF_SIZE], uint64_t now);
/* The punch that a packet names. 0: this is not a proof. */
uint64_t fp_proof_id(const uint8_t *packet, size_t size);
/* Made by the other end of the same punch. */
bool fp_proof_valid(const fp_proof *, const uint8_t *packet, size_t size);
/* -1 not valid, 0 taken, 1 taken and the peer waits for an answer */
int fp_proof_read(fp_proof *, const uint8_t *packet, size_t size, uint64_t now);
#endif
