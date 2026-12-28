#ifndef FP_FORWARD_H
#define FP_FORWARD_H
#include "link.h"
#include "lookup.h"
#include "platform.h"
#include <curl/curl.h>
#include <json-c/json.h>
#include <stdbool.h>

/* Port forwards and SOCKS5, one of the services of a link. A rule listens
 * here, and each connection or UDP source becomes a flow that the peer, its
 * exit, connects to the target. Links are made when a flow needs one.
 *
 * Everything belongs to the owner thread. Times are monotonic ns. */
typedef struct fp_forwards fp_forwards;
typedef enum { FP_FORWARD_TCP, FP_FORWARD_UDP, FP_FORWARD_SOCKS } fp_forward_kind;
#define FP_FORWARD_RULES 64
#define FP_FORWARD_FLOWS 512
#define FP_FORWARD_SPARE 32 /* that are about to end */
#define FP_FORWARD_WAITS (FP_FORWARD_RULES + 2 * (FP_FORWARD_FLOWS + FP_FORWARD_SPARE))

typedef struct {
    fp_forward_kind kind;
    const char *name, *peer;
    const char *bind_ip;         /* NULL or empty: 127.0.0.1 */
    uint16_t port;
    const char *host;            /* not for SOCKS */
    uint16_t target;
    const char *user, *password; /* SOCKS only. Both or none */
    const char *relay_node;      /* only reported, see docs */
    bool direct_only;
} fp_forward_rule;

/* resolve: for the names that peers ask for. note: code is a fastp2p_result. */
fp_forwards *fp_forwards_new(fp_lookup_fn resolve, void (*note)(void *, uint64_t rule, int code, const char *),
                             void *user);
void fp_forwards_free(fp_forwards *);
const fp_service *fp_forwards_ops(void);
/* Whether peers may use this device as an exit. They may by default. */
void fp_forwards_serve(fp_forwards *, bool);

/* listen: false only checks and stores the rule. The peer's name was checked. */
int fp_forwards_add(fp_forwards *, const fp_forward_rule *, bool listen, uint64_t *id);
/* The rules as the gateway has them: equal ones keep their connections. With
 * others false, rules on other ports stay too. */
void fp_forwards_apply(fp_forwards *, const fp_forward_rule *, unsigned count, bool others);
void fp_forwards_remove(fp_forwards *, fp_forward_kind, uint16_t port);
/* The gateway renamed a peer. Rules follow. */
void fp_forwards_rename(fp_forwards *, const char *old, const char *name);
/* All rules so far come from the configuration. */
void fp_forwards_mark_profile(fp_forwards *);

/* Replaces the configured rules by those of another set that does not listen.
 * All listeners are ready before anything changes. commit and abort end it. */
typedef struct fp_forwards_update fp_forwards_update;
enum { FP_FORWARDS_PORTS = 1, FP_FORWARDS_SOCKS = 2 };
int fp_forwards_prepare(fp_forwards *, fp_forwards *next, unsigned scope, const char *self, fp_forwards_update **);
void fp_forwards_commit(fp_forwards_update *);
void fp_forwards_abort(fp_forwards_update *);

int fp_forwards_start(fp_forwards *); /* opens what does not listen yet */
void fp_forwards_stop(fp_forwards *); /* closes all. The rules stay */
/* Once per step, before the links. */
void fp_forwards_step(fp_forwards *, uint64_t now);
/* When to step again without any event: now if there is more to do. */
uint64_t fp_forwards_deadline(fp_forwards *, uint64_t now);
/* What to wait for, and afterwards the same entries with their results. */
unsigned fp_forwards_waits(fp_forwards *, struct curl_waitfd *, unsigned max);
void fp_forwards_ready(fp_forwards *, const struct curl_waitfd *, unsigned count);

/* "stopped", "listening", "relay" or "direct". */
const char *fp_forwards_state(const fp_forwards *, bool udp, uint16_t port);
json_object *fp_forwards_report(const fp_forwards *);
/* The peer of rule i, NULL behind the last. link: "relay" or "direct", or NULL
 * while there is no connection. rtt in ns, 0: not known. */
const char *fp_forwards_peer(const fp_forwards *, unsigned i, const char **link, uint64_t *rtt);
unsigned fp_forwards_count(const fp_forwards *); /* rules */
bool fp_forwards_can_listen(bool udp, const char *bind_ip, uint16_t port);
#endif
