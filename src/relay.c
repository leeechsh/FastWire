#include "relay.h"
#include "relay_udp.h"
#include "secure.h"
#include "wire.h"
#include <openssl/crypto.h>
#include <stdlib.h>
#include <string.h>
#ifdef __linux__
#include <unistd.h>
#endif
#ifdef __ANDROID__
#include <dirent.h>
#include <stdio.h>
#endif

#define SECOND UINT64_C(1000000000)
#define MS UINT64_C(1000000)
#define DIAL_TIME (15 * SECOND)
#define ANSWER_TIME (5 * SECOND) /* for the challenge, and for the first answer after the proof */
#define QUIET (1500 * MS)        /* packets went out and nothing came back: ask */
#define IDLE_PING (15 * SECOND)  /* nothing went out either */
#define PONG_TIME (1500 * MS)
#define STABLE (30 * SECOND)
#define UNUSED_TIME (30 * SECOND)
#define BURST 128
enum { NUMBER = 4, CHALLENGE = 36, PROOF = 4 + 64 + 4 + FP_PERMIT_SIZE, CONTROL = 4 + 1 + 4 };
enum { OPEN = 1, CLOSE = 2, PRESENT = 3, ABSENT = 4, REFUSED = 5, ENTRY = 6, STOP = 7 };
/* Heartbeats are smaller than any QUIC packet and overtake those: a queue that
 * is always full must not look like a path that is dead. */
#define HEARTBEAT 28
#define FIRST_QUEUE 64  /* also control messages */
#define PACKET_QUEUE 64 /* more would only add delay */
#define UNSENT 16384    /* bytes the system may hold back */

typedef struct {
    uint16_t size;
    uint8_t bytes[PROOF];
} small;
typedef struct {
    uint16_t size;
    uint8_t bytes[NUMBER + FP_RELAY_PACKET];
} large;
typedef enum { DOWN, DIALING, GREETING, UP } site_state;
typedef struct site {
    struct site *next;
    fp_relays *owner;
    char url[FP_RELAY_URL];
    fp_channel *channels;
    CURL *ws;
    curl_socket_t fd;
    site_state state;
    uint64_t retry, deadline, up_at, unused; /* unused: since when no channel needs it, 0 if one does */
    uint64_t heard, spoke, pinged;           /* spoke: first packet since heard. pinged: 0 outside a check */
    unsigned failures;
    uint32_t last; /* channel number */
    uint32_t vouched; /* the channel whose permit went into the proof, until the site answers */
    bool more, stalled, owed; /* owed: the ping waits for the end of a message */
    small first[FIRST_QUEUE];
    large packets[PACKET_QUEUE];
    unsigned first_at, first_count, packet_at, packet_count;
    size_t offset; /* what the site has of the message being sent */
    bool sending_first;
    size_t used;
    uint8_t rx[NUMBER + FP_RELAY_PACKET];
    fp_relay_udp udp; /* carries the packets while it is up */
} site;
struct fp_channel {
    fp_channel *next;
    site *site;
    uint32_t number;
    fp_channel_state state;
    uint8_t permit[FP_PERMIT_SIZE];
    uint64_t until;
    bool stale; /* the permit was not accepted */
    void (*receive)(void *, const uint8_t *, size_t, uint64_t);
    void *user;
};
struct fp_relays {
    CURLM *multi;
    EVP_PKEY *key;
    char *ca;
#ifdef __ANDROID__
    struct curl_blob system; /* the certificates of the system */
#endif
    site *sites;
    uint64_t now; /* of this step */
};

/* ---- queues ---- */
static uint8_t *first_new(site *s, uint16_t size) {
    if (s->first_count == FIRST_QUEUE)
        return NULL;
    small *m = &s->first[(s->first_at + s->first_count++) % FIRST_QUEUE];
    m->size = size;
    return m->bytes;
}
static bool control(site *s, uint8_t kind, uint32_t number, const uint8_t *permit) {
    uint8_t *b = first_new(s, (uint16_t)(CONTROL + (permit ? FP_PERMIT_SIZE : 0)));
    if (!b)
        return false;
    op_put32(b, 0);
    b[4] = kind;
    op_put32(b + 5, number);
    if (permit)
        memcpy(b + CONTROL, permit, FP_PERMIT_SIZE);
    return true;
}

/* ---- connection ---- */
static void drop(site *s) {
    if (s->ws) {
        curl_multi_remove_handle(s->owner->multi, s->ws);
        curl_easy_cleanup(s->ws);
        s->ws = NULL;
    }
    fp_relay_udp_close(&s->udp);
    s->fd = CURL_SOCKET_BAD;
    s->state = DOWN;
    s->first_at = s->first_count = s->packet_at = s->packet_count = 0;
    s->offset = s->used = 0;
    s->spoke = s->pinged = 0;
    s->vouched = 0;
    s->more = s->stalled = s->sending_first = s->owed = false;
    for (fp_channel *c = s->channels; c; c = c->next)
        c->state = c->stale ? FP_CHANNEL_REFUSED : FP_CHANNEL_WAITING;
}
/* silent: most likely our own network changed, so one that has worked for a
 * while is dialed again at once. */
static void failed(site *s, bool silent, uint64_t now) {
    bool again = silent && s->state == UP && now - s->up_at >= STABLE;
    uint32_t jitter;
    fp_random(&jitter, sizeof(jitter));
    if (s->vouched)
        for (fp_channel *c = s->channels; c; c = c->next)
            c->stale |= c->number == s->vouched && !silent; /* the site said nothing but goodbye */
    drop(s);
    s->failures = again ? 0 : s->failures;
    s->retry = now + (again ? jitter % (SECOND / 4) : (SECOND << s->failures) + jitter % (SECOND / 2));
    if (!again && s->failures < 5)
        ++s->failures;
}
#ifdef __ANDROID__
/* A directory with one PEM file each, under names that OpenSSL no longer
 * uses. Since Android 14 updates come with the first one. */
static void system_certificates(struct curl_blob *out) {
    static const char *const places[] = {"/apex/com.android.conscrypt/cacerts", "/system/etc/security/cacerts"};
    char *all = NULL;
    size_t used = 0;
    for (size_t i = 0; i < sizeof(places) / sizeof(*places) && !used; ++i) {
        DIR *d = opendir(places[i]);
        for (struct dirent *e; d && used < 4u << 20 && (e = readdir(d));) {
            char path[512];
            FILE *f = *e->d_name != '.' && snprintf(path, sizeof(path), "%s/%s", places[i], e->d_name) < (int)sizeof(path)
                          ? fopen(path, "rb") : NULL;
            for (size_t got = 1; f && got && used < 4u << 20;) {
                char *more = realloc(all, used + 16385);
                if (!more)
                    break;
                all = more;
                got = fread(all + used, 1, 16384, f);
                used += got;
            }
            if (f) {
                fclose(f);
                if (used)
                    all[used++] = '\n';
            }
        }
        if (d)
            closedir(d);
    }
    *out = (struct curl_blob){.data = all, .len = used, .flags = CURL_BLOB_NOCOPY};
}
#endif
static bool trust(CURL *ws, fp_relays *r) {
    if (r->ca)
        return curl_easy_setopt(ws, CURLOPT_CAINFO, r->ca) == CURLE_OK;
#if defined(__ANDROID__)
    if (!r->system.len)
        system_certificates(&r->system);
    return r->system.len && curl_easy_setopt(ws, CURLOPT_CAINFO_BLOB, &r->system) == CURLE_OK;
#elif defined(__linux__)
    static const char *const paths[] = {"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt",
                                        "/etc/ssl/cert.pem", "/etc/ssl/certs/ca-bundle.crt"};
    for (size_t i = 0; i < sizeof(paths) / sizeof(*paths); ++i)
        if (!access(paths[i], R_OK))
            return curl_easy_setopt(ws, CURLOPT_CAINFO, paths[i]) == CURLE_OK;
    return true;
#elif defined(_WIN32) || defined(__APPLE__)
    return curl_easy_setopt(ws, CURLOPT_SSL_OPTIONS, (long)CURLSSLOPT_NATIVE_CA) == CURLE_OK;
#else
    return true;
#endif
}
static bool dial(site *s, uint64_t now) {
    CURL *ws = s->ws = curl_easy_init();
#define SET(name, value) curl_easy_setopt(ws, CURLOPT_##name, value) == CURLE_OK
    if (!ws || !(SET(URL, s->url) && SET(PROTOCOLS_STR, "wss") && SET(CONNECT_ONLY, 2L) && SET(NOSIGNAL, 1L) &&
                 SET(PROXY, "") && SET(CONNECTTIMEOUT_MS, 10000L) && SET(TIMEOUT_MS, (long)(DIAL_TIME / MS)) &&
                 SET(SSL_VERIFYPEER, 1L) && SET(SSL_VERIFYHOST, 2L) &&
                 SET(SSLVERSION, (long)CURL_SSLVERSION_TLSv1_3)) ||
        !trust(ws, s->owner) || curl_multi_add_handle(s->owner->multi, ws) != CURLM_OK)
        return false;
#undef SET
    s->state = DIALING;
    s->deadline = now + DIAL_TIME + SECOND;
    return true;
}

/* ---- the site ---- */
static bool wanted(const fp_channel *c, uint64_t now) { return !c->stale && now < c->until; }
static bool greet(site *s, const uint8_t *challenge, uint64_t now) {
    static const char label[] = "FastWire site proof v1"; /* with its zero */
    fp_channel *c = s->channels;
    while (c && !wanted(c, now))
        c = c->next;
    uint8_t text[sizeof(label) + CHALLENGE + FP_RELAY_URL];
    size_t url = strlen(s->url), size = 64;
    uint8_t *b = c ? first_new(s, PROOF) : NULL;
    EVP_MD_CTX *md = b ? EVP_MD_CTX_new() : NULL;
    memcpy(text, label, sizeof(label));
    memcpy(text + sizeof(label), challenge, CHALLENGE);
    memcpy(text + sizeof(label) + CHALLENGE, s->url, url);
    bool ok = md && EVP_DigestSignInit(md, NULL, NULL, NULL, s->owner->key) == 1 &&
              EVP_DigestSign(md, b + 4, &size, text, sizeof(label) + CHALLENGE + url) == 1 && size == 64;
    EVP_MD_CTX_free(md);
    if (!ok)
        return false;
    memcpy(b, "FWR1", 4);
    op_put32(b + 68, c->number);
    memcpy(b + 72, c->permit, FP_PERMIT_SIZE);
    s->state = UP;
    s->up_at = now;
    s->vouched = c->number;
    s->deadline = now + ANSWER_TIME;
    for (fp_channel *o = s->channels; o; o = o->next)
        if (o != c && wanted(o, now) && !control(s, OPEN, o->number, o->permit))
            return false;
    return true;
}
static fp_channel *by_number(const site *s, uint32_t number) {
    fp_channel *c = s->channels;
    while (c && c->number != number)
        c = c->next;
    return c;
}
static void deliver(void *user, uint32_t number, const uint8_t *packet, size_t size, uint64_t now) {
    fp_channel *c = by_number(user, number); /* or it was closed a moment ago */
    if (c && c->state == FP_CHANNEL_PRESENT)
        c->receive(c->user, packet, size, now);
}
/* The site takes UDP too: port, size of the address, address, flow, key. */
static bool entry(site *s, const uint8_t *data, size_t size) {
    op_addr to = {0};
    if (size < 3 || size != 3u + data[2] + FP_RELAY_UDP_ID + FP_RELAY_UDP_KEY || !op_u16(data))
        return false;
    const uint8_t *at = data + 3, *id = at + data[2];
    if (data[2] == 4) {
        to.len = sizeof(to.u.in);
        to.u.in.sin_family = AF_INET;
        memcpy(&to.u.in.sin_addr, at, 4);
    } else if (data[2] == 16) {
        to.len = sizeof(to.u.in6);
        to.u.in6.sin6_family = AF_INET6;
        memcpy(&to.u.in6.sin6_addr, at, 16);
    } else if (data[2]) {
        return false;
    } else if (op_addr_peername((op_socket)s->fd, &to)) {
        return true; /* WSS will do */
    }
    op_addr_set_port(&to, op_u16(data));
    fp_relay_udp_set(&s->udp, &to, id, id + FP_RELAY_UDP_ID);
    return true;
}
static bool message(site *s, const uint8_t *data, size_t size, uint64_t now) {
    if (s->state == GREETING)
        return size == CHALLENGE && !memcmp(data, "FPC1", 4) && greet(s, data, now);
    if (size <= NUMBER)
        return false;
    uint32_t number = op_u32(data);
    if (number) {
        deliver(s, number, data + NUMBER, size - NUMBER, now);
        return true;
    }
    if (size < CONTROL)
        return false;
    number = op_u32(data + 5);
    if (data[4] == ENTRY)
        return entry(s, data + CONTROL, size - CONTROL);
    fp_channel *c = by_number(s, number);
    if (number == s->vouched) {
        s->vouched = 0;
        s->deadline = 0;
        s->failures = 0;
    }
    if (!c)
        return true;
    if (data[4] == PRESENT)
        c->state = FP_CHANNEL_PRESENT;
    else if (data[4] == ABSENT)
        c->state = FP_CHANNEL_ABSENT;
    else if (data[4] == REFUSED) {
        c->state = FP_CHANNEL_REFUSED;
        c->stale = true;
    }
    return true;
}
/* False: the connection is of no use any more. */
static bool read_all(site *s, uint64_t now) {
    s->more = false;
    for (int i = 0; i < BURST; ++i) {
        const struct curl_ws_frame *meta = NULL;
        size_t n = 0;
        CURLcode rc = curl_ws_recv(s->ws, s->rx + s->used, sizeof(s->rx) - s->used, &n, &meta);
        if (rc == CURLE_AGAIN)
            return true;
        if (rc != CURLE_OK || !meta || (meta->flags & CURLWS_CLOSE))
            return false;
        s->heard = now;
        s->spoke = s->pinged = 0;
        s->owed = false;
        if (meta->flags & (CURLWS_PONG | CURLWS_PING)) /* libcurl answers a ping */
            continue;
        if (!(meta->flags & CURLWS_BINARY))
            return false;
        s->used += n;
        if (meta->bytesleft || (meta->flags & CURLWS_CONT)) {
            if (s->used == sizeof(s->rx))
                return false;
            continue;
        }
        if (!message(s, s->rx, s->used, now))
            return false;
        s->used = 0;
    }
    s->more = true;
    return true;
}
/* Asking first keeps the queue here instead of in the system, where it could
 * not be overtaken. */
static bool writable(const site *s) {
    op_pollfd p = {.fd = s->fd, .events = POLLOUT};
    return op_poll(&p, 1, 0) > 0;
}
static bool ask(site *s, uint64_t now) {
    s->pinged = now;
    if ((s->owed = s->offset > 0))
        return true;
    size_t sent = 0;
    CURLcode rc = curl_ws_send(s->ws, "", 0, &sent, 0, CURLWS_PING);
    return rc == CURLE_OK || rc == CURLE_AGAIN;
}
static bool write_all(site *s, uint64_t now) {
    for (int i = 0; s->first_count || s->packet_count; ++i) {
        if (i % 8 == 0 && !writable(s)) {
            s->stalled = true;
            return true;
        }
        if (!s->offset)
            s->sending_first = s->first_count > 0;
        const small *f = &s->first[s->first_at];
        const large *p = &s->packets[s->packet_at];
        const uint8_t *b = s->sending_first ? f->bytes : p->bytes;
        size_t size = s->sending_first ? f->size : p->size, left = size - s->offset, sent = 0;
        CURLcode rc = curl_ws_send(s->ws, b + s->offset, left, &sent, s->offset ? 0 : (curl_off_t)size,
                                   CURLWS_BINARY | CURLWS_OFFSET);
        if (sent > left || (rc != CURLE_OK && rc != CURLE_AGAIN))
            return false;
        if (sent && s->stalled && s->pinged)
            s->pinged = now; /* the site takes data, our ping is behind it */
        s->stalled = sent != left;
        s->offset += sent;
        if (sent != left)
            return true;
        s->offset = 0;
        if (s->owed && !ask(s, now))
            return false;
        if (s->sending_first) {
            s->first_at = (s->first_at + 1) % FIRST_QUEUE;
            --s->first_count;
        } else {
            s->packet_at = (s->packet_at + 1) % PACKET_QUEUE;
            --s->packet_count;
        }
        if (!s->spoke)
            s->spoke = now;
    }
    return true;
}
static uint64_t ask_at(const site *s) {
    uint64_t idle = s->heard + IDLE_PING, quiet = s->spoke ? s->spoke + QUIET : UINT64_MAX;
    return quiet < idle ? quiet : idle;
}
static bool needed(const site *s, uint64_t now) {
    for (const fp_channel *c = s->channels; c; c = c->next)
        if (wanted(c, now))
            return true;
    return false;
}
static void service(site *s, uint64_t now) {
    if (!needed(s, now)) {
        if (!s->unused)
            s->unused = now;
    } else {
        s->unused = 0;
        if (s->state == DOWN && now >= s->retry && !dial(s, now))
            failed(s, false, now);
    }
    if (s->state == DOWN)
        return;
    if (s->unused && now - s->unused >= UNUSED_TIME) {
        drop(s);
        return;
    }
    if (s->state >= GREETING && !read_all(s, now)) {
        failed(s, false, now);
        return;
    }
    if (s->deadline && now >= s->deadline) {
        failed(s, true, now);
        return;
    }
    if (s->state != UP)
        return;
    fp_relay_udp_service(&s->udp, now, deliver, s);
    if (s->udp.left && control(s, STOP, s->udp.seq, NULL))
        s->udp.left = false;
    /* What silences UDP may have silenced this connection too. */
    if (fp_relay_udp_doubted(&s->udp, now) && !s->pinged && now - s->heard >= SECOND / 2 && !ask(s, now))
        failed(s, false, now);
    else if (s->pinged && now - s->pinged >= PONG_TIME)
        failed(s, true, now);
    else if (!s->pinged && now >= ask_at(s) && !ask(s, now))
        failed(s, false, now);
}

/* ---- all of them ---- */
fp_relays *fp_relays_new(CURLM *multi, EVP_PKEY *key, const char *ca) {
#ifdef _WIN32
    /* Schannel cannot do this. Direct paths still work. */
    const curl_version_info_data *v = curl_version_info(CURLVERSION_NOW);
    if (v && v->ssl_version && strstr(v->ssl_version, "Schannel"))
        return NULL;
#endif
    fp_relays *r = multi && key ? calloc(1, sizeof(*r)) : NULL;
    if (!r)
        return NULL;
    r->multi = multi;
    if (ca && *ca) {
        size_t size = strlen(ca) + 1;
        if (!(r->ca = malloc(size))) {
            free(r);
            return NULL;
        }
        memcpy(r->ca, ca, size);
    }
    EVP_PKEY_up_ref(key);
    r->key = key;
    return r;
}
void fp_relays_free(fp_relays *r) {
    if (!r)
        return;
    while (r->sites) {
        site *s = r->sites;
        r->sites = s->next;
        if (s->state == UP)
            (void)write_all(s, 0);
        drop(s);
        free(s);
    }
    EVP_PKEY_free(r->key);
    free(r->ca);
#ifdef __ANDROID__
    free(r->system.data);
#endif
    free(r);
}
bool fp_relays_done(fp_relays *r, const CURLMsg *m, uint64_t now) {
    for (site *s = r ? r->sites : NULL; s; s = s->next) {
        if (!s->ws || m->msg != CURLMSG_DONE || m->easy_handle != s->ws)
            continue;
        if (m->data.result != CURLE_OK || curl_easy_getinfo(s->ws, CURLINFO_ACTIVESOCKET, &s->fd) != CURLE_OK ||
            s->fd == CURL_SOCKET_BAD) {
            failed(s, false, now);
        } else {
            op_tcp_set_notsent_lowat((op_socket)s->fd, UNSENT);
            s->state = GREETING;
            s->heard = now;
            s->deadline = now + ANSWER_TIME;
        }
        return true;
    }
    return false;
}
void fp_relays_receive(fp_relays *r, uint64_t now) {
    if (r)
        r->now = now;
    for (site **at = r ? &r->sites : NULL; at && *at;) {
        site *s = *at;
        service(s, now);
        if (s->state != DOWN || s->channels) {
            at = &s->next;
            continue;
        }
        *at = s->next;
        free(s);
    }
}
void fp_relays_send(fp_relays *r, uint64_t now) {
    for (site *s = r ? r->sites : NULL; s; s = s->next)
        if (s->state == UP && !write_all(s, now))
            failed(s, false, now);
}
void fp_relays_check(fp_relays *r, uint64_t now) {
    for (site *s = r ? r->sites : NULL; s; s = s->next) {
        fp_relay_udp_check(&s->udp, now);
        if (s->state == UP && !s->pinged && now - s->heard >= SECOND / 2 && !ask(s, now))
            failed(s, false, now);
    }
}
uint64_t fp_relays_deadline(const fp_relays *r, uint64_t now) {
    uint64_t at = UINT64_MAX;
#define SOONER(t) do { uint64_t next = (t); at = next < at ? next : at; } while (0)
    for (const site *s = r ? r->sites : NULL; s; s = s->next) {
        if (s->more)
            return 0;
        if (s->state == DOWN) {
            if (needed(s, now))
                SOONER(s->retry);
            continue;
        }
        if (s->unused)
            SOONER(s->unused + UNUSED_TIME);
        if (s->deadline)
            SOONER(s->deadline);
        if (s->state == UP) {
            SOONER(s->pinged ? s->pinged + PONG_TIME : ask_at(s));
            SOONER(fp_relay_udp_deadline(&s->udp));
        }
    }
#undef SOONER
    return at;
}
unsigned fp_relays_waits(const fp_relays *r, struct curl_waitfd *out, unsigned capacity) {
    unsigned count = 0;
    for (const site *s = r ? r->sites : NULL; s && count < capacity; s = s->next) {
        if (s->fd != CURL_SOCKET_BAD)
            out[count++] = (struct curl_waitfd){
                .fd = s->fd,
                .events = (short)(CURL_WAIT_POLLIN | (s->first_count || s->packet_count ? CURL_WAIT_POLLOUT : 0))};
        if (count < capacity && fp_relay_udp_wait(&s->udp, &out[count]))
            ++count;
    }
    return count;
}

/* ---- channels ---- */
static bool valid_url(const char *url) {
    size_t size = url ? strlen(url) : 0;
    if (size < 8 || size >= FP_RELAY_URL || strncmp(url, "wss://", 6) || strpbrk(url, "@?#\\ \t\r\n"))
        return false;
    const char *path = strchr(url + 6, '/');
    return path && path > url + 6;
}
fp_channel *fp_channel_open(fp_relays *r, const char *url, const uint8_t permit[FP_PERMIT_SIZE], uint64_t until,
                            void (*receive)(void *, const uint8_t *, size_t, uint64_t), void *user) {
    if (!r || !valid_url(url))
        return NULL;
    site *s = r->sites;
    while (s && strcmp(s->url, url))
        s = s->next;
    fp_channel *c = calloc(1, sizeof(*c));
    if (!c)
        return NULL;
    if (!s) {
        if (!(s = calloc(1, sizeof(*s)))) {
            free(c);
            return NULL;
        }
        strcpy(s->url, url);
        s->owner = r;
        s->fd = CURL_SOCKET_BAD;
        s->next = r->sites;
        r->sites = s;
    }
    *c = (fp_channel){.next = s->channels, .site = s, .until = until, .receive = receive, .user = user};
    c->number = ++s->last ? s->last : ++s->last;
    memcpy(c->permit, permit, sizeof(c->permit));
    s->channels = c;
    s->unused = 0;
    if (s->state == UP && !control(s, OPEN, c->number, c->permit))
        c->stale = true; /* ask again later */
    return c;
}
void fp_channel_renew(fp_channel *c, const uint8_t permit[FP_PERMIT_SIZE], uint64_t until) {
    site *s = c->site;
    memcpy(c->permit, permit, sizeof(c->permit));
    c->until = until;
    c->stale = false;
    if (c->state == FP_CHANNEL_REFUSED)
        c->state = FP_CHANNEL_WAITING;
    if (s->state == UP && !control(s, OPEN, c->number, c->permit))
        c->stale = true;
}
void fp_channel_close(fp_channel *c) {
    site *s = c->site;
    if (s->state == UP)
        (void)control(s, CLOSE, c->number, NULL); /* else the permit ends it */
    fp_channel **at = &s->channels;
    while (*at != c)
        at = &(*at)->next;
    *at = c->next;
    free(c);
}
fp_channel_state fp_channel_get(const fp_channel *c) { return c->stale ? FP_CHANNEL_REFUSED : c->state; }
int fp_channel_send(fp_channel *c, const uint8_t *packet, size_t size) {
    site *s = c->site;
    uint8_t *b;
    if (size > FP_RELAY_PACKET)
        return 2;
    if (!size || c->state != FP_CHANNEL_PRESENT)
        return 0;
    if (s->udp.up && size <= FP_RELAY_UDP_PACKET)
        return fp_relay_udp_send(&s->udp, c->number, packet, size, s->owner->now);
    if (size <= HEARTBEAT) {
        if (!(b = first_new(s, (uint16_t)(NUMBER + size))))
            return 0;
    } else {
        if (s->packet_count == PACKET_QUEUE)
            return 1;
        large *m = &s->packets[(s->packet_at + s->packet_count++) % PACKET_QUEUE];
        m->size = (uint16_t)(NUMBER + size);
        b = m->bytes;
    }
    op_put32(b, c->number);
    memcpy(b + NUMBER, packet, size);
    return 0;
}
