#include "secure.h"
#include <openssl/rand.h>
#include <stdlib.h>

void fp_random(void *out, size_t len) {
    if (len > 2147483647u || RAND_bytes(out, (int)len) != 1)
        abort();
}
