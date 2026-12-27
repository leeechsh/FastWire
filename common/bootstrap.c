#include "bootstrap.h"
#include "bootstrap_profile.h"
#include <string.h>

const char *fastp2p_default_gateway(void) { return (const char *)fastp2p_bootstrap_profile; }

/* Host names do not differ by case. */
static int same_host(const char *a, const char *b) {
    for (; *a && *b; ++a, ++b) {
        char x = *a >= 'A' && *a <= 'Z' ? (char)(*a + 32) : *a;
        char y = *b >= 'A' && *b <= 'Z' ? (char)(*b + 32) : *b;
        if (x != y)
            return 0;
    }
    return *a == *b;
}

const char *fastp2p_builtin_ca(const char *host, unsigned port) {
    if (!host || !fastp2p_bootstrap_ca[0] || port != fastp2p_bootstrap_port)
        return NULL;
    if (same_host(host, fastp2p_bootstrap_host))
        return fastp2p_bootstrap_ca;
    return NULL;
}

const char *fastp2p_builtin_ca_hash(void) { return fastp2p_bootstrap_ca_hash; }

const char *fastp2p_builtin_tls_host(const char *host, unsigned port) {
    return fastp2p_bootstrap_tls_host[0] && port == fastp2p_bootstrap_port &&
                   host && same_host(host, fastp2p_bootstrap_host)
               ? fastp2p_bootstrap_tls_host : NULL;
}

const char *fastp2p_builtin_tls_ca(void) { return fastp2p_bootstrap_tls_ca; }
