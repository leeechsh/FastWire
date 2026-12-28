#ifndef FASTP2P_SECURE_H
#define FASTP2P_SECURE_H
#include <stddef.h>

/* Random bytes from OpenSSL. Ends the process if there are none. */
void fp_random(void *out, size_t len);
#endif
