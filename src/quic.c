#include "platform.h"
#include "quic.h"
#include "policer.h"
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/ssl.h>
#include <openssl/rand.h>

#define CONNECTION_WINDOW (16u * 1024u * 1024u)
#define OPQ_MTU_DEFAULT 1380u
#define OPQ_MTU_FALLBACK 1200u
#define DATAGRAM_HEAD 44u /* what a packet needs around one datagram */
enum { LARGE_DATAGRAM = 1, MTU_PROBE = 3 }; /* names for the callbacks of ngtcp2 */
#define OPQ_MTU_PROBE_MIN UINT64_C(50000000)
#define OPQ_MTU_PROBE_MAX UINT64_C(30000000000)
#define OPQ_DGRAM_MAX 1400u
/* QUIC v2 (RFC 9369) only. */
#define OPQ_VERSION NGTCP2_PROTO_VER_V2
#define OPQ_STEP_BURST 128
/* Datagrams that come before the session is attached. */
#define EARLY_DATAGRAMS 64u
#if defined(_MSC_VER)
#define OPQ_TLS __declspec(thread)
#else
#define OPQ_TLS __thread
#endif
static OPQ_TLS int opq_rx_auth_ok;
static OPQ_TLS uint8_t opq_rx_nonce[12];
static OPQ_TLS uint8_t opq_rx_nonce_len;
struct qdgram {
    uint16_t len;
    uint8_t data[OPQ_DGRAM_MAX];
};
#define OPQ_RATE_SPAN UINT64_C(1000000000)
#define OPQ_RATE_STEP UINT64_C(50000000)
#define OPQ_RATE_SLOTS 24u
#define OPQ_ROUTES 8u
struct opq {
    ngtcp2_crypto_conn_ref ref;
    ngtcp2_conn *conn;
    SSL_CTX *tls_context;
    SSL *tls;
    ngtcp2_crypto_ossl_ctx *native_tls;
    int server, failed, ready, more_tx;
    uint64_t last_rx_ns;
    uint8_t seen_nonces[32][12];
    uint8_t seen_nonce_pos, seen_nonce_count;
    size_t tx_mtu;
    uint8_t big_dg_lost_streak;
    uint64_t big_dg_since; /* first large datagram without an ACK since */
    uint64_t mtu_probe_at, mtu_probe_wait;
    struct qdgram *early; /* a ring */
    unsigned early_head, early_count;
    uint8_t blocked_packet[1500];
    size_t blocked_len;
    uint32_t blocked_route;
    const opq_session_ops *ops;
    void *ops_user;
    uint64_t uni_limit;
    struct rate_sample { uint64_t at, delivered, waited; } rate[OPQ_RATE_SLOTS];
    unsigned rate_count;
    uint64_t waited_ns, wait_since; /* data was ready, but could not be sent */
    fp_policer policer;
    uint64_t hold_until;
    /* To ngtcp2 every path is a pair of made-up addresses. Packets leave
     * through its callback: no socket belongs to the connection. */
    struct opq_route { opq_path path; uint64_t used; } routes[OPQ_ROUTES];
    int path_result, refused;
    uint32_t route_current, route_last, path_result_id;
    uint64_t route_clock; /* orders the uses of the routes */
    char error[160];
};
static int quic_env_flag(const char *name, int def_val) {
    const char *v = getenv(name);
    if (!v || !*v)
        return def_val;
    if (!strcmp(v, "0") || !strcmp(v, "false") || !strcmp(v, "off"))
        return 0;
    return 1;
}
static int quic_mtu_1380_enabled(void) {
    return quic_env_flag("FASTP2P_QUIC_MTU_1380", 1);
}
static int quic_bbr_enabled(void) {
    return quic_env_flag("FASTP2P_QUIC_BBR", 1);
}
static uint64_t now_ns(void) {
    return op_monotonic_ns();
}
static int fail(opq *q, const char *message, int code) {
    snprintf(q->error, sizeof(q->error), "%s: %s", message,
             code ? ngtcp2_strerror(code) : strerror(errno));
    q->failed = 1;
    return -1;
}
static ngtcp2_conn *get_conn(ngtcp2_crypto_conn_ref *ref) {
    return ((opq *)ref->user_data)->conn;
}
static int qrandom(uint8_t *data, size_t len) {
    return len > INT_MAX || RAND_bytes(data, (int)len) != 1 ? -1 : 0;
}
static void random_bytes(uint8_t *dst, size_t len, const ngtcp2_rand_ctx *ctx) {
    (void)ctx;
    if (qrandom(dst, len))
        abort();
}
static int new_cid(ngtcp2_conn *conn, ngtcp2_cid *cid, uint8_t *token, size_t len, void *user) {
    (void)conn;
    (void)user;
    cid->datalen = len;
    if (qrandom(cid->data, len) || qrandom(token, NGTCP2_STATELESS_RESET_TOKENLEN))
        return NGTCP2_ERR_CALLBACK_FAILURE;
    return 0;
}
static int handshake_done(ngtcp2_conn *conn, void *user) {
    (void)conn;
    ((opq *)user)->ready = 1;
    return 0;
}
static int stream_open(ngtcp2_conn *conn, int64_t sid, void *user) {
    opq *q = user;
    void *stream = NULL;
    return ngtcp2_is_bidi_stream(sid) || !q->ops || q->ops->opened(q->ops_user, sid, &stream) ||
                   ngtcp2_conn_set_stream_user_data(conn, sid, stream)
               ? NGTCP2_ERR_CALLBACK_FAILURE : 0;
}
/* The initial limit is reported here too, and is always 0. */
static int uni_streams_granted(ngtcp2_conn *conn, uint64_t max, void *user) {
    (void)conn;
    ((opq *)user)->uni_limit = max;
    return 0;
}
static int stream_writable(ngtcp2_conn *conn, int64_t sid, uint64_t max, void *user, void *stream) {
    (void)conn;
    (void)sid;
    (void)max;
    opq *q = user;
    if (q->ops && stream)
        q->ops->writable(q->ops_user, stream);
    return 0;
}
static int stream_close_cb(ngtcp2_conn *conn, uint32_t flags, int64_t sid, uint64_t app_error_code, void *user,
                           void *stream) {
    (void)flags;
    (void)app_error_code;
    opq *q = user;
    if (!q->ops)
        return 0;
    if (stream)
        q->ops->closed(q->ops_user, stream);
    if (!ngtcp2_conn_is_local_stream(conn, sid))
        ngtcp2_conn_extend_max_streams_uni(conn, 1);
    return 0;
}
static int receive_stream(ngtcp2_conn *conn, uint32_t flags, int64_t sid, uint64_t offset, const uint8_t *data,
                          size_t len, void *user, void *stream) {
    opq *q = user;
    (void)sid;
    (void)offset;
    if (!q->ops || (flags & NGTCP2_STREAM_DATA_FLAG_0RTT))
        return NGTCP2_ERR_CALLBACK_FAILURE;
    /* Unread data of one stream must not hold up the others. The window of
     * each stream still bounds what a peer can make us hold. */
    ngtcp2_conn_extend_max_offset(conn, len);
    return stream && q->ops->data(q->ops_user, stream, data, len, (flags & NGTCP2_STREAM_DATA_FLAG_FIN) != 0)
               ? NGTCP2_ERR_CALLBACK_FAILURE : 0;
}
static int acknowledged(ngtcp2_conn *conn, int64_t sid, uint64_t offset, uint64_t len, void *user, void *stream) {
    opq *q = user;
    (void)conn;
    (void)sid;
    if (q->ops && stream)
        q->ops->acked(q->ops_user, stream, offset + len);
    return 0;
}
static int receive_datagram(ngtcp2_conn *conn, uint32_t flags, const uint8_t *data, size_t len, void *user) {
    opq *q = user;
    (void)conn;
    if ((flags & NGTCP2_DATAGRAM_FLAG_0RTT) || !len || len > OPQ_DGRAM_MAX)
        return 0;
    if (q->ops) {
        q->ops->datagram(q->ops_user, data, len);
        return 0;
    }
    if (!q->early && !(q->early = malloc(EARLY_DATAGRAMS * sizeof(*q->early))))
        return 0;
    if (q->early_count == EARLY_DATAGRAMS) {
        q->early_head = (q->early_head + 1u) % EARLY_DATAGRAMS;
        --q->early_count;
    }
    struct qdgram *d = &q->early[(q->early_head + q->early_count++) % EARLY_DATAGRAMS];
    d->len = (uint16_t)len;
    memcpy(d->data, data, len);
    return 0;
}
static int ack_datagram_cb(ngtcp2_conn *conn, uint64_t id, void *user) {
    opq *q = user;
    (void)conn;
    if (id == MTU_PROBE) {
        q->tx_mtu = OPQ_MTU_DEFAULT;
        q->mtu_probe_at = 0;
    }
    if (id) {
        q->big_dg_lost_streak = 0;
        q->big_dg_since = 0;
    }
    return 0;
}
static int lost_datagram_cb(ngtcp2_conn *conn, uint64_t id, void *user) {
    opq *q = user;
    (void)conn;
    /* A probe undoes a wrong guess. */
    if (id == LARGE_DATAGRAM && q->tx_mtu > OPQ_MTU_FALLBACK && ++q->big_dg_lost_streak >= 12u) {
        q->tx_mtu = OPQ_MTU_FALLBACK;
        q->big_dg_lost_streak = 0;
    }
    return 0;
}
/* No certificates. Each end shows the raw public key of
 * its device (RFC 7250), and the handshake fails unless it is the one that the
 * other end expects. Resumption is off: each handshake proves both keys. */
static int raw_keys(SSL_CTX *context, EVP_PKEY *key) {
    static const unsigned char raw[] = {TLSEXT_cert_type_rpk};
    SSL_CTX_set_verify(context, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
    SSL_CTX_set_session_cache_mode(context, SSL_SESS_CACHE_OFF);
    return SSL_CTX_set1_client_cert_type(context, raw, sizeof(raw)) == 1 &&
           SSL_CTX_set1_server_cert_type(context, raw, sizeof(raw)) == 1 &&
           SSL_CTX_set_num_tickets(context, 0) == 1 && SSL_CTX_dane_enable(context) > 0 &&
           SSL_CTX_use_PrivateKey(context, key) == 1 ? 0 : -1;
}
static int expect_key(SSL *tls, const uint8_t peer[32]) {
    EVP_PKEY *key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, peer, 32);
    int ok = key && SSL_dane_enable(tls, NULL) > 0 && SSL_add_expected_rpk(tls, key) == 1;
    EVP_PKEY_free(key);
    return ok ? 0 : -1;
}
static int select_alpn(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                       const unsigned char *in, unsigned int inlen, void *argument) {
    (void)ssl;
    (void)argument;
    static const unsigned char protocol[] = "\x09" "fastp2pv2";
    unsigned char *selected = NULL;
    if (SSL_select_next_proto(&selected, outlen, protocol, sizeof(protocol) - 1, in, inlen) !=
        OPENSSL_NPN_NEGOTIATED)
        return SSL_TLSEXT_ERR_ALERT_FATAL;
    *out = selected;
    return SSL_TLSEXT_ERR_OK;
}
static int opq_decrypt_cb(uint8_t *dest, const ngtcp2_crypto_aead *aead,
                          const ngtcp2_crypto_aead_ctx *aead_ctx, const uint8_t *ciphertext,
                          size_t ciphertextlen, const uint8_t *nonce, size_t noncelen,
                          const uint8_t *aad, size_t aadlen) {
    int rv = ngtcp2_crypto_decrypt_cb(dest, aead, aead_ctx, ciphertext, ciphertextlen, nonce,
                                      noncelen, aad, aadlen);
    if (rv == 0) {
        opq_rx_auth_ok = 1;
        if (nonce && noncelen >= 12u) {
            memcpy(opq_rx_nonce, nonce, 12u);
            opq_rx_nonce_len = 12u;
        }
    }
    return rv;
}
static int opq_nonce_record(opq *q, const uint8_t *nonce, uint8_t len) {
    if (!q || !nonce || len < 12u)
        return 0;
    for (uint8_t i = 0; i < q->seen_nonce_count; ++i)
        if (!memcmp(q->seen_nonces[i], nonce, 12u))
            return 0;
    memcpy(q->seen_nonces[q->seen_nonce_pos], nonce, 12u);
    q->seen_nonce_pos = (uint8_t)((q->seen_nonce_pos + 1u) & 31u);
    if (q->seen_nonce_count < 32u)
        ++q->seen_nonce_count;
    return 1;
}
static struct opq_route *route_by_id(opq *q, uint32_t id) {
    for (unsigned i = 0; id && i < OPQ_ROUTES; ++i)
        if (q->routes[i].path.id == id)
            return &q->routes[i];
    return NULL;
}
static uint32_t route_id(const struct sockaddr *a) {
    uint32_t id = 0;
    if (a && a->sa_family == AF_INET6)
        memcpy(&id, &((const struct sockaddr_in6 *)a)->sin6_addr.s6_addr[8], sizeof(id));
    return id;
}
/* 100::/64 is the discard prefix: never a real endpoint. */
static ngtcp2_path route_path(uint32_t id, struct sockaddr_in6 ends[2]) {
    memset(ends, 0, 2 * sizeof(*ends));
    for (int i = 0; i < 2; ++i) {
        ends[i].sin6_family = AF_INET6;
        ends[i].sin6_port = htons(1);
        ends[i].sin6_addr.s6_addr[0] = 1;
        memcpy(&ends[i].sin6_addr.s6_addr[8], &id, sizeof(id));
        ends[i].sin6_addr.s6_addr[15] = (uint8_t)(i + 1);
    }
    return (ngtcp2_path){{(struct sockaddr *)&ends[0], sizeof(ends[0])},
                         {(struct sockaddr *)&ends[1], sizeof(ends[1])}, NULL};
}
/* Its own slot, else a free one, else the one unused for longest. Free slots
 * were never used, so they sort first. */
static struct opq_route *route_store(opq *q, const opq_path *path) {
    struct opq_route *r = route_by_id(q, path->id);
    if (!r)
        for (unsigned i = 0; i < OPQ_ROUTES; ++i)
            if ((!q->routes[i].path.id || q->routes[i].path.id != q->route_current) &&
                (!r || q->routes[i].used < r->used))
                r = &q->routes[i];
    r->path = *path;
    r->used = ++q->route_clock;
    return r;
}
/* After any call that may have moved the connection to another path. */
static void route_sync(opq *q) {
    const ngtcp2_path *np = q->conn ? ngtcp2_conn_get_path(q->conn) : NULL;
    uint32_t id = np ? route_id(np->remote.addr) : 0;
    if (!id || id == q->route_current)
        return;
    q->route_current = id;
    /* Start at the size every path carries. probe_mtu raises it again. */
    q->tx_mtu = OPQ_MTU_FALLBACK;
    q->mtu_probe_at = 0;
    q->big_dg_since = 0;
    fp_policer_moved(&q->policer, now_ns());
}
static int path_validated(ngtcp2_conn *conn, uint32_t flags, const ngtcp2_path *path,
                          const ngtcp2_path *old, ngtcp2_path_validation_result res, void *user) {
    opq *q = user;
    (void)conn;
    (void)flags;
    (void)old;
    /* Starting a move aborts the one before it, whose id no longer matches. */
    if (q->path_result_id && route_id(path->remote.addr) == q->path_result_id)
        q->path_result = res == NGTCP2_PATH_VALIDATION_RESULT_SUCCESS ? 1 : -1;
    return 0;
}
static int init_conn(opq *q, const ngtcp2_pkt_hd *first) {
    ngtcp2_callbacks cb = {
        .client_initial = ngtcp2_crypto_client_initial_cb,
        .recv_client_initial = ngtcp2_crypto_recv_client_initial_cb,
        .recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb,
        .handshake_completed = handshake_done,
        .stream_open = stream_open,
        .stream_close = stream_close_cb,
        .recv_stream_data = receive_stream,
        .acked_stream_data_offset = acknowledged,
        .extend_max_local_streams_uni = uni_streams_granted,
        .extend_max_stream_data = stream_writable,
        .recv_datagram = receive_datagram,
        .ack_datagram = ack_datagram_cb,
        .lost_datagram = lost_datagram_cb,
        .encrypt = ngtcp2_crypto_encrypt_cb,
        .decrypt = opq_decrypt_cb,
        .hp_mask = ngtcp2_crypto_hp_mask_cb,
        .recv_retry = ngtcp2_crypto_recv_retry_cb,
        .rand = random_bytes,
        .get_new_connection_id = new_cid,
        .update_key = ngtcp2_crypto_update_key_cb,
        .delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb,
        .delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb,
        .get_path_challenge_data = ngtcp2_crypto_get_path_challenge_data_cb,
        .version_negotiation = ngtcp2_crypto_version_negotiation_cb,
        .path_validation = path_validated,
    };
    ngtcp2_settings settings;
    ngtcp2_transport_params params;
    ngtcp2_cid dcid, scid;
    struct sockaddr_in6 ends[2];
    ngtcp2_path path = route_path(q->route_current, ends);
    ngtcp2_settings_default(&settings);
    static const uint32_t versions[] = {OPQ_VERSION};
    settings.preferred_versions = versions;
    settings.preferred_versionslen = 1;
    settings.initial_ts = now_ns();
    if (quic_bbr_enabled())
        settings.cc_algo = NGTCP2_CC_ALGO_BBR;
    settings.no_pmtud = 1;
    /* Peers are punched direct paths; the 333 ms default only delays the
     * first retransmit. */
    settings.initial_rtt = 100 * NGTCP2_MILLISECONDS;
    /* Each write says how large its packet may be. ngtcp2 would cut the probes
     * of a wider path down to any smaller limit. */
    settings.max_tx_udp_payload_size = OPQ_MTU_DEFAULT;
    settings.no_tx_udp_payload_size_shaping = 1;
    ngtcp2_transport_params_default(&params);
    params.initial_max_data = CONNECTION_WINDOW;
    params.initial_max_stream_data_uni = OPQ_UNI_WINDOW;
    params.max_idle_timeout = 60 * NGTCP2_SECONDS;
    params.max_udp_payload_size = 2048;
    /* Every migration uses up a connection ID, and new ones cannot arrive
     * while all paths are dead. The default leaves a single spare. */
    params.active_connection_id_limit = 8;
    params.max_ack_delay = 5 * NGTCP2_MILLISECONDS;
    params.max_datagram_frame_size = OPQ_DGRAM_MAX;
    scid.datalen = 16;
    if (qrandom(scid.data, scid.datalen))
        return -1;
    int rv;
    if (q->server) {
        dcid = first->scid;
        params.original_dcid = first->dcid;
        params.original_dcid_present = 1;
        rv = ngtcp2_conn_server_new(&q->conn, &dcid, &scid, &path, first->version, &cb, &settings,
                                    &params, NULL, q);
    } else {
        dcid.datalen = NGTCP2_MIN_INITIAL_DCIDLEN;
        if (qrandom(dcid.data, dcid.datalen))
            return -1;
        rv = ngtcp2_conn_client_new(&q->conn, &dcid, &scid, &path, OPQ_VERSION, &cb,
                                    &settings, &params, NULL, q);
    }
    if (rv)
        return fail(q, "QUIC connection", rv);
    ngtcp2_conn_set_tls_native_handle(q->conn, q->native_tls);
    return 0;
}
static int path_usable(const opq_path *path) {
    return path && path->id && path->send && path->mtu >= OPQ_MTU_FALLBACK;
}
opq *opq_new(const opq_path *first, int server, EVP_PKEY *key, const uint8_t peer_key[32]) {
    static const unsigned char alpn[] = "\x09" "fastp2pv2";
    opq *q = key && peer_key && path_usable(first) ? calloc(1, sizeof(*q)) : NULL;
    if (!q)
        return NULL;
    q->server = server;
    q->tx_mtu = OPQ_MTU_FALLBACK;
    q->ref.get_conn = get_conn;
    q->ref.user_data = q;
    q->route_current = q->route_last = first->id;
    (void)route_store(q, first);
    q->tls_context = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    if (!q->tls_context || !SSL_CTX_set_min_proto_version(q->tls_context, TLS1_3_VERSION) ||
        raw_keys(q->tls_context, key))
        goto error;
    if (server)
        SSL_CTX_set_alpn_select_cb(q->tls_context, select_alpn, NULL);
    q->tls = SSL_new(q->tls_context);
    if (!q->tls || expect_key(q->tls, peer_key) || ngtcp2_crypto_ossl_ctx_new(&q->native_tls, q->tls))
        goto error;
    SSL_set_app_data(q->tls, &q->ref);
    if (server) {
        SSL_set_accept_state(q->tls);
        if (ngtcp2_crypto_ossl_configure_server_session(q->tls))
            goto error;
    } else {
        SSL_set_connect_state(q->tls);
        if (SSL_set_alpn_protos(q->tls, alpn, sizeof(alpn) - 1) ||
            ngtcp2_crypto_ossl_configure_client_session(q->tls) || init_conn(q, NULL))
            goto error;
    }
    return q;
error:
    opq_free(q);
    return NULL;
}
static int is_fatal_quic_read_err(int rv) {
    return rv == NGTCP2_ERR_DROP_CONN || rv == NGTCP2_ERR_DRAINING ||
           rv == NGTCP2_ERR_CLOSING || rv == NGTCP2_ERR_CRYPTO ||
           rv == NGTCP2_ERR_CALLBACK_FAILURE || rv == NGTCP2_ERR_NOMEM;
}
/* The connection ends here. Without a word the other end would wait, or even
 * take the connection for open: a client is done before the server checked it. */
static void routed_failed(opq *q, int rv, uint32_t id) {
    const ngtcp2_ccerr *said = ngtcp2_conn_get_ccerr(q->conn);
    int alert = rv == NGTCP2_ERR_CRYPTO ? ngtcp2_conn_get_tls_alert(q->conn)
              : rv == NGTCP2_ERR_DRAINING && said->type == NGTCP2_CCERR_TYPE_TRANSPORT &&
                (said->error_code & ~UINT64_C(0xff)) == NGTCP2_CRYPTO_ERROR ? (int)(said->error_code & 0xff)
              : 0;
    if ((alert >= SSL_AD_BAD_CERTIFICATE && alert <= SSL_AD_CERTIFICATE_UNKNOWN) || alert == SSL_AD_UNKNOWN_CA ||
        alert == SSL_AD_CERTIFICATE_REQUIRED)
        q->refused = rv == NGTCP2_ERR_CRYPTO ? OPQ_PEER_REFUSED : OPQ_REFUSED_BY_PEER;
    const struct opq_route *route = route_by_id(q, id);
    if (rv != NGTCP2_ERR_CRYPTO || !route || !route->path.user)
        return;
    uint8_t packet[OPQ_MTU_FALLBACK];
    struct sockaddr_in6 ends[2];
    ngtcp2_path path = route_path(id, ends);
    ngtcp2_pkt_info pi = {0};
    ngtcp2_ccerr error;
    ngtcp2_ccerr_default(&error);
    ngtcp2_ccerr_set_tls_alert(&error, (uint8_t)alert, NULL, 0);
    ngtcp2_ssize n = ngtcp2_conn_write_connection_close(q->conn, &path, &pi, packet, sizeof(packet), &error, now_ns());
    for (int i = 0; n > 0 && i < 3; ++i) /* nobody repeats it later */
        (void)route->path.send(route->path.user, id, packet, (size_t)n);
}
int opq_refused(const opq *q) { return q->refused; }
void opq_path_remove(opq *q, const void *user) {
    for (unsigned i = 0; q && user && i < OPQ_ROUTES; ++i) {
        struct opq_route *r = &q->routes[i];
        if (r->path.user != user)
            continue;
        if (r->path.id != q->route_current) {
            memset(r, 0, sizeof(*r));
        } else { /* packets are lost until the connection moves */
            r->path.send = NULL;
            r->path.user = NULL;
        }
    }
}
int opq_path_migrate(opq *q, const opq_path *path, int immediate) {
    if (!q || q->server || !q->ready || q->failed || !path_usable(path) ||
        path->id <= q->route_last)
        return -1;
    struct sockaddr_in6 ends[2];
    ngtcp2_path np = route_path(path->id, ends);
    uint32_t was = q->path_result_id;
    int was_result = q->path_result;
    q->path_result = 0;
    q->path_result_id = path->id;
    int rv = immediate ? ngtcp2_conn_initiate_immediate_migration(q->conn, &np, now_ns())
                       : ngtcp2_conn_initiate_migration(q->conn, &np, now_ns());
    if (rv) { /* no connection ID to spare, or the handshake is not confirmed */
        q->path_result_id = was;
        q->path_result = was_result;
        return -1;
    }
    q->route_last = path->id;
    (void)route_store(q, path);
    route_sync(q);
    return 0;
}
int opq_path_result(const opq *q, uint32_t id) {
    return q && id && q->path_result_id == id ? q->path_result : 0;
}
const opq_path *opq_path_current(const opq *q) {
    const struct opq_route *r = q ? route_by_id((opq *)q, q->route_current) : NULL;
    return r ? &r->path : NULL;
}
int opq_path_receive(opq *q, const opq_path *from, const uint8_t *packet, size_t length) {
    if (!q || q->failed || !path_usable(from) || !packet || !length ||
        !(packet[0] & 0x40))
        return 0;
    /* A client chose every id itself. The handshake stays on its first path. */
    if (from->id != q->route_current && (!q->ready || (!q->server && !route_by_id(q, from->id))))
        return 0;
    const struct opq_route *known = route_by_id(q, from->id);
    if (known && known->path.user != from->user)
        return 0;
    if (!q->conn) {
        ngtcp2_pkt_hd first;
        if (length < 1200 || ngtcp2_pkt_decode_hd_long(&first, packet, length) < 0 ||
            first.version != OPQ_VERSION || first.type != NGTCP2_PKT_INITIAL)
            return 0;
        if (init_conn(q, &first))
            return -1;
    }
    struct sockaddr_in6 ends[2];
    ngtcp2_path path = route_path(from->id, ends);
    ngtcp2_pkt_info pi = {0};
    opq_rx_auth_ok = 0;
    opq_rx_nonce_len = 0;
    int rv = ngtcp2_conn_read_pkt(q->conn, &path, &pi, packet, length, now_ns());
    int fresh = opq_rx_auth_ok && opq_nonce_record(q, opq_rx_nonce, opq_rx_nonce_len);
    opq_rx_auth_ok = 0;
    opq_rx_nonce_len = 0;
    if (rv && is_fatal_quic_read_err(rv)) {
        routed_failed(q, rv, from->id);
        return fail(q, "QUIC packet", rv);
    }
    if (rv)
        return 0;
    /* A server learns an id only from a packet that the peer really sent. */
    if (fresh && q->ready && !(packet[0] & 0x80u)) {
        q->last_rx_ns = now_ns();
        (void)route_store(q, from);
    }
    route_sync(q);
    return fresh;
}
/* 0 sent or lost, 1 busy, 2 too large for this path. */
static int send_packet_to(opq *q, uint32_t id, const uint8_t *data, size_t len) {
    const struct opq_route *r = route_by_id(q, id);
    int rv = r && r->path.send ? r->path.send(r->path.user, id, data, len) : 0;
    if (rv == 2 && q->tx_mtu <= OPQ_MTU_FALLBACK)
        return 0;
    if (rv == 2)
        q->tx_mtu = OPQ_MTU_FALLBACK;
    return rv;
}
size_t opq_max_datagram(const opq *q) {
    if (!q || !q->conn || !q->ready)
        return 0;
    const ngtcp2_transport_params *rp = ngtcp2_conn_get_remote_transport_params(q->conn);
    if (!rp || rp->max_datagram_frame_size <= 8u)
        return 0;
    size_t peer = (rp->max_datagram_frame_size > OPQ_DGRAM_MAX ? OPQ_DGRAM_MAX : (size_t)rp->max_datagram_frame_size) - 4u;
    return peer < q->tx_mtu - DATAGRAM_HEAD ? peer : q->tx_mtu - DATAGRAM_HEAD;
}
static uint32_t packet_route(const opq *q, const ngtcp2_path *path) {
    uint32_t id = path->remote.addrlen ? route_id(path->remote.addr) : 0;
    return id ? id : q->route_current;
}
/* A path starts at the smallest size, and falls back to it. Offer one full-size
 * datagram now and then. Its ACK proves that the path carries large packets.
 * Receivers ignore type 0x1f. */
static int probe_mtu(opq *q, uint64_t now) {
    if (!q->ops || !q->ready || q->tx_mtu != OPQ_MTU_FALLBACK || !quic_mtu_1380_enabled())
        return 0;
    const struct opq_route *route = route_by_id(q, q->route_current);
    if (!route || route->path.mtu < OPQ_MTU_DEFAULT)
        return 0;
    if (!q->mtu_probe_at) {
        q->mtu_probe_wait = OPQ_MTU_PROBE_MIN;
        q->mtu_probe_at = now + q->mtu_probe_wait;
    }
    if (now < q->mtu_probe_at)
        return 0;
    uint8_t body[OPQ_MTU_DEFAULT - DATAGRAM_HEAD] = {0x1f};
    ngtcp2_vec vec = {body, sizeof(body)};
    ngtcp2_path_storage path;
    ngtcp2_path_storage_zero(&path);
    ngtcp2_pkt_info pi = {0};
    int accepted = 0;
    ngtcp2_ssize n = ngtcp2_conn_writev_datagram(q->conn, &path.path, &pi, q->blocked_packet, OPQ_MTU_DEFAULT,
                                                 &accepted, 0, MTU_PROBE, &vec, 1, now);
    if (n < 0)
        return fail(q, "QUIC probe", (int)n);
    if (accepted) {
        q->mtu_probe_wait = q->mtu_probe_wait * 2 < OPQ_MTU_PROBE_MAX ? q->mtu_probe_wait * 2 : OPQ_MTU_PROBE_MAX;
        q->mtu_probe_at = now + q->mtu_probe_wait;
    }
    if (!n)
        return 0;
    /* An interface that refuses this size is one more lost probe. */
    (void)send_packet_to(q, packet_route(q, &path.path), q->blocked_packet, (size_t)n);
    return 0;
}
static struct rate_sample rate_now(const opq *q, uint64_t now) {
    ngtcp2_conn_info i = {0};
    ngtcp2_conn_get_conn_info(q->conn, &i);
    uint64_t gone = i.bytes_in_flight + i.bytes_lost;
    return (struct rate_sample){now, i.bytes_sent > gone ? i.bytes_sent - gone : 0,
                                q->waited_ns + (q->wait_since ? now - q->wait_since : 0)};
}
static void sample_rate(opq *q, uint64_t now) {
    if (q->wait_since)
        q->waited_ns += now - q->wait_since;
    q->wait_since = 0;
    if (q->ops && (!q->rate_count || now - q->rate[(q->rate_count - 1) % OPQ_RATE_SLOTS].at >= OPQ_RATE_STEP))
        q->rate[q->rate_count++ % OPQ_RATE_SLOTS] = rate_now(q, now);
}
/* The window over RTT says nothing here: it also grows while the
 * application sends little. Count what really arrived instead. */
static void measure_rate(const opq *q, uint64_t now, opq_stats *out) {
    if (!q->rate_count)
        return;
    struct rate_sample end = rate_now(q, now), after = end, from = end;
    uint64_t start = now > OPQ_RATE_SPAN ? now - OPQ_RATE_SPAN : 0;
    unsigned kept = q->rate_count < OPQ_RATE_SLOTS ? q->rate_count : OPQ_RATE_SLOTS;
    for (unsigned k = 1; k <= kept && from.at > start; ++k) {
        after = from;
        from = q->rate[(q->rate_count - k) % OPQ_RATE_SLOTS];
    }
    if (from.at < start) { /* the window starts between two samples */
        double part = (double)(start - from.at) / (double)(after.at - from.at);
        if (after.delivered > from.delivered)
            from.delivered += (uint64_t)(part * (double)(after.delivered - from.delivered));
        from.waited += (uint64_t)(part * (double)(after.waited - from.waited));
        from.at = start;
    }
    uint64_t span = now - from.at;
    if (span < 2 * OPQ_RATE_STEP || end.delivered < from.delivered)
        return;
    out->delivery_bps = (uint64_t)((double)(end.delivered - from.delivered) * 8e9 / (double)span);
    out->waiting_percent = (unsigned)((end.waited - from.waited) * 100 / span);
}
static void look_at_policer(opq *q, uint64_t now) {
    ngtcp2_conn_info i = {0};
    ngtcp2_conn_get_conn_info(q->conn, &i);
    if (!q->ready || i.latest_rtt == UINT64_MAX)
        return;
    /* Each acknowledgement brings a new round-trip time. What is neither in
     * flight nor lost will not do: that also grows with probes. */
    fp_policer_look(&q->policer, &(fp_policer_sample){.sent = i.pkt_sent, .lost = i.pkt_lost,
                    .flying = i.bytes_in_flight / OPQ_MTU_FALLBACK, .acked = i.latest_rtt, .rtt = i.smoothed_rtt}, now);
}
static int flush_packets(opq *q) {
    q->more_tx = 0;
    if (!q->conn)
        return 0;
    uint64_t now = now_ns();
    sample_rate(q, now);
    look_at_policer(q, now);
    q->hold_until = 0;
    uint64_t due = ngtcp2_conn_get_expiry(q->conn);
    if (due <= now) {
        uint64_t pto = ngtcp2_conn_get_pto(q->conn);
        int rv = ngtcp2_conn_handle_expiry(q->conn, now);
        if (rv)
            return fail(q, "QUIC timer", rv);
        /* Timeout probes carry the next datagram. If only large ones wait, a
         * narrow path drops every probe too, and nothing would ever move.
         * Judged at the time the timer was due: if this thread stalled, the
         * ACKs may be waiting to be read. */
        if (q->tx_mtu > OPQ_MTU_FALLBACK && q->big_dg_since && due > q->big_dg_since + 2 * pto &&
            due > q->last_rx_ns + pto) {
            q->tx_mtu = OPQ_MTU_FALLBACK;
            q->big_dg_since = 0;
        }
    }
    /* A stalled path must not hold up the one that replaced it. */
    if (q->blocked_len && q->blocked_route != q->route_current)
        q->blocked_len = 0; /* recovered as a loss */
    if (q->blocked_len) {
        if (send_packet_to(q, q->blocked_route, q->blocked_packet, q->blocked_len) == 1) {
            q->wait_since = now;
            return 0;
        }
        q->blocked_len = 0;
    }
    if (probe_mtu(q, now))
        return -1;
    int emitted = 0;
    bool session = q->ops && q->ready;
    while (emitted < OPQ_STEP_BURST) {
        ngtcp2_path_storage path;
        ngtcp2_path_storage_zero(&path);
        ngtcp2_pkt_info pi = {0};
        ngtcp2_ssize accepted = -1, n;
        opq_item item = {0};
        op_ssize taken = -1;
        bool picked = session && q->ops->pick(q->ops_user, &item, opq_max_datagram(q));
        if (picked && !fp_policer_room(&q->policer, now, &q->hold_until)) {
            q->ops->sent(q->ops_user, &item, -1, 0);
            session = false;
            q->wait_since = now;
            continue;
        }
        if (picked) {
            ngtcp2_vec vecs[OPQ_ITEM_VECS];
            for (unsigned k = 0; k < item.count; ++k)
                vecs[k] = (ngtcp2_vec){(uint8_t *)item.vec[k].data, item.vec[k].size};
            bool large = item.datagram && vecs[0].len > OPQ_MTU_FALLBACK - DATAGRAM_HEAD;
            if (item.datagram) {
                int dg_accepted = 0;
                n = ngtcp2_conn_writev_datagram(q->conn, &path.path, &pi, q->blocked_packet, q->tx_mtu, &dg_accepted, 0,
                                                large ? LARGE_DATAGRAM : 0, vecs, 1, now_ns());
                if (dg_accepted)
                    taken = 1;
            } else {
                /* Only datagrams report the loss of large packets so far, so
                 * keep streams at the size every path carries. */
                n = ngtcp2_conn_writev_stream(q->conn, &path.path, &pi, q->blocked_packet, OPQ_MTU_FALLBACK, &accepted,
                                              item.fin ? NGTCP2_WRITE_STREAM_FLAG_FIN : 0, item.sid, vecs, item.count,
                                              now_ns());
                if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED || n == NGTCP2_ERR_STREAM_SHUT_WR ||
                    n == NGTCP2_ERR_STREAM_NOT_FOUND) {
                    q->ops->sent(q->ops_user, &item, -1, 1);
                    continue;
                }
                taken = (op_ssize)accepted;
            }
            if (n < 0)
                return fail(q, "QUIC session", (int)n);
            if (!n || !item.datagram)
                q->ops->sent(q->ops_user, &item, taken, 0);
            if (!n) { /* the congestion window is full; acknowledgements may still leave */
                session = false;
                q->wait_since = now;
                continue;
            }
            if (large && taken > 0 && !q->big_dg_since)
                q->big_dg_since = now_ns();
        } else {
            session = false;
            n = ngtcp2_conn_writev_stream(q->conn, &path.path, &pi, q->blocked_packet, OPQ_MTU_FALLBACK, &accepted, 0,
                                          -1, NULL, 0, now_ns());
            if (n < 0)
                return fail(q, "QUIC packet", (int)n);
            if (!n)
                break;
        }
        uint32_t to = packet_route(q, &path.path);
        route_sync(q);
        fp_policer_sent(&q->policer);
        int rv = send_packet_to(q, to, q->blocked_packet, (size_t)n);
        /* Too big for the interface: offer it again at the lower limit. */
        if (picked && item.datagram)
            q->ops->sent(q->ops_user, &item, rv == 2 ? -1 : taken, 0);
        if (rv == 1) {
            q->wait_since = now;
            q->blocked_len = (size_t)n;
            q->blocked_route = to;
            break;
        }
        ++emitted;
    }
    q->more_tx = emitted == OPQ_STEP_BURST && !q->blocked_len;
    return 0;
}
int opq_step(opq *q) { return !q || q->failed ? -1 : flush_packets(q); }
int opq_has_more_tx(const opq *q) {
    return q && q->more_tx;
}
uint64_t opq_expiry(const opq *q) {
    if (!q || !q->conn || q->failed)
        return UINT64_MAX;
    uint64_t at = ngtcp2_conn_get_expiry(q->conn);
    return q->hold_until && q->hold_until < at ? q->hold_until : at;
}
int opq_ready(const opq *q) {
    return q && q->ready;
}
int opq_session_attach(opq *q, const opq_session_ops *ops, void *user) {
    if (!q || q->failed || !q->ready || !q->conn || q->ops || !ops)
        return -1;
    q->ops = ops;
    q->ops_user = user;
    ngtcp2_conn_extend_max_streams_uni(q->conn, OPQ_UNI_STREAMS);
    /* The peer was ready first. Its datagrams may even have come in one packet
     * with the end of the handshake. */
    for (; q->early_count; --q->early_count, q->early_head = (q->early_head + 1u) % EARLY_DATAGRAMS)
        ops->datagram(user, q->early[q->early_head].data, q->early[q->early_head].len);
    free(q->early);
    q->early = NULL;
    return 0;
}
void opq_session_detach(opq *q) {
    if (q) {
        q->ops = NULL;
        q->ops_user = NULL;
    }
}
bool opq_session_open(const opq *q) { return q && q->ready && q->uni_limit; }
int opq_open_stream(opq *q, void *stream, int64_t *sid) {
    return !q || q->failed || !q->conn || !q->ready || !q->uni_limit ||
                   ngtcp2_conn_open_uni_stream(q->conn, sid, stream) ? -1 : 0;
}
void opq_stream_credit(opq *q, int64_t sid, uint64_t bytes) {
    if (q && !q->failed && q->conn && bytes)
        (void)ngtcp2_conn_extend_max_stream_offset(q->conn, sid, bytes);
}
void opq_stream_abort(opq *q, int64_t sid) {
    if (!q || q->failed || !q->conn || sid <= 0)
        return;
    if (ngtcp2_conn_is_local_stream(q->conn, sid))
        (void)ngtcp2_conn_shutdown_stream_write(q->conn, 0, sid, 0);
    else
        (void)ngtcp2_conn_shutdown_stream_read(q->conn, 0, sid, 0);
}
int opq_get_stats(const opq *q, opq_stats *out) {
    if (!q || !q->conn || !out)
        return -1;
    ngtcp2_conn_info info = {0};
    ngtcp2_conn_get_conn_info(q->conn, &info);
    int measured = info.latest_rtt && info.latest_rtt != UINT64_MAX;
    *out = (opq_stats){
        .rtt_ns = measured ? info.smoothed_rtt : 0,
        .rtt_min_ns = measured ? info.min_rtt : 0,
        .rtt_var_ns = measured ? info.rttvar : 0,
        .sent = info.pkt_sent, .lost = info.pkt_lost,
        .bytes_sent = info.bytes_sent, .bytes_received = info.bytes_recv,
    };
    measure_rate(q, now_ns(), out);
    return 0;
}
void opq_get_pace(const opq *q, uint64_t *rtt_ns, uint64_t *window) {
    ngtcp2_conn_info info = {0};
    if (q && q->conn)
        ngtcp2_conn_get_conn_info(q->conn, &info);
    *rtt_ns = info.latest_rtt && info.latest_rtt != UINT64_MAX ? info.smoothed_rtt : 0;
    *window = info.cwnd;
}
int opq_export(const opq *q, const char *label, uint8_t *out, size_t size) {
    return q && q->tls && q->ready && !q->failed &&
           SSL_export_keying_material(q->tls, out, size, label, strlen(label), NULL, 0, 0) == 1 ? 0 : -1;
}
const char *opq_error(const opq *q) {
    return q ? q->error : "QUIC initialization failed";
}
void opq_free(opq *q) {
    if (!q)
        return;
    if (q->conn)
        ngtcp2_conn_del(q->conn);
    if (q->tls) {
        SSL_set_app_data(q->tls, NULL);
        SSL_free(q->tls);
    }
    if (q->native_tls)
        ngtcp2_crypto_ossl_ctx_del(q->native_tls);
    if (q->tls_context)
        SSL_CTX_free(q->tls_context);
    free(q->early);
    free(q);
}
