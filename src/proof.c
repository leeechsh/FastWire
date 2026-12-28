#include "proof.h"
#include "secure.h"
#include "wire.h"
#include <openssl/crypto.h>
#include <openssl/hmac.h>
#include <string.h>

/* Type, version, 0x80, flags, punch, own number, number of the peer, padding.
 * The first bytes follow the header in conn.c. The type tells whether the
 * packet answers one of the peer. */
enum { HELLO = 0x23, ANSWER = 0x24, VERSION = 1 };
enum { INITIATOR = 1, SETTLED = 2 }; /* flags. SETTLED: the sender needs no answer */
#define BODY 28
#define TAG 16
#define NUMBERS ((uint64_t)(FP_PROOF_TIMES - 1))

static bool tag(const uint8_t key[32], const void *data, size_t size, uint8_t out[32]) {
    unsigned n = 0;
    return HMAC(EVP_sha256(), key, 32, data, size, out, &n) && n == 32;
}
void fp_proof_init(fp_proof *p, const uint8_t secret[FP_PROOF_SECRET], uint64_t id, bool initiator) {
    static const char label[] = "FastWire punch proof";
    *p = (fp_proof){.id = id, .initiator = initiator};
    /* Without a key nothing is ever valid: the numbers stay unknown. */
    if (!tag(secret, label, sizeof(label), p->key))
        fp_random(p->key, sizeof(p->key));
    fp_random((uint8_t *)&p->base, sizeof(p->base));
    p->base = (p->base | FP_PROOF_TIMES) & ~NUMBERS; /* never 0 */
}
void fp_proof_write(fp_proof *p, uint8_t out[FP_PROOF_SIZE], uint64_t now) {
    uint8_t mac[32] = {0};
    unsigned slot = p->count++ % FP_PROOF_TIMES;
    p->sent[slot] = now;
    memset(out, 0, FP_PROOF_SIZE);
    out[0] = p->theirs ? ANSWER : HELLO;
    out[1] = VERSION;
    out[2] = 0x80;
    out[3] = (uint8_t)((p->initiator ? INITIATOR : 0) | (p->done ? SETTLED : 0));
    op_put64(out + 4, p->id);
    op_put64(out + 12, p->base | slot);
    op_put64(out + 20, p->theirs);
    if (!tag(p->key, out, BODY, mac))
        memset(out, 0, BODY);
    memcpy(out + BODY, mac, TAG);
}
uint64_t fp_proof_id(const uint8_t *d, size_t size) {
    return size == FP_PROOF_SIZE && (d[0] == HELLO || d[0] == ANSWER) && d[1] == VERSION && d[2] == 0x80
               ? op_u64(d + 4) : 0;
}
bool fp_proof_valid(const fp_proof *p, const uint8_t *d, size_t size) {
    uint8_t mac[32];
    return p->id && fp_proof_id(d, size) == p->id && !(d[3] & INITIATOR) == p->initiator && op_u64(d + 12) &&
           tag(p->key, d, BODY, mac) && !CRYPTO_memcmp(mac, d + BODY, TAG);
}
int fp_proof_read(fp_proof *p, const uint8_t *d, size_t size, uint64_t now) {
    if (!fp_proof_valid(p, d, size))
        return -1;
    uint64_t echo = op_u64(d + 20);
    unsigned slot = (unsigned)(echo & NUMBERS);
    p->seen = true;
    p->theirs = op_u64(d + 12);
    if (!p->done && (echo & ~NUMBERS) == p->base && (p->count >= FP_PROOF_TIMES || slot < p->count)) {
        p->done = true;
        p->rtt = now > p->sent[slot] ? now - p->sent[slot] : 1;
    }
    return !(d[3] & SETTLED);
}
