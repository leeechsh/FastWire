#ifndef TEST_KEYS_H
#define TEST_KEYS_H
#include <openssl/evp.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
/* Device keys for tests: one for each letter, kept until the end. */
static EVP_PKEY *test_key(char name) {
    static EVP_PKEY *keys[128];
    uint8_t seed[32];
    memset(seed, name, sizeof(seed));
    EVP_PKEY **k = &keys[(unsigned char)name & 127];
    if (!*k && !(*k = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, sizeof(seed))))
        abort();
    return *k;
}
static const uint8_t *test_public(char name) {
    static uint8_t keys[128][32];
    uint8_t *k = keys[(unsigned char)name & 127];
    size_t size = 32;
    if (EVP_PKEY_get_raw_public_key(test_key(name), k, &size) != 1)
        abort();
    return k;
}
#endif
