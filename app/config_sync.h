#ifndef FASTP2P_CONFIG_SYNC_H
#define FASTP2P_CONFIG_SYNC_H
#include "fastp2p.h"
#include <json-c/json.h>
#define FP_CONFIG_RELOAD 75
/* Receives short progress notes for the event log. Set once at startup. */
void fp_config_sync_set_log(void (*log)(fastp2p_client *client, const char *message));
int fp_config_sync_persist_node(const char *node);
/* Borrowed until the next configuration change on the owning thread. */
json_object *fp_config_sync_apps(void);
const char *fp_config_sync_apply_apps(fastp2p_client *, json_object *profile, json_object *apps);
int fp_config_sync_bind(fastp2p_client *,const char *path,json_object *active);
void fp_config_sync_online(uint16_t public_port);
int fp_config_sync_tick(void);
int fp_config_sync_failed(void);
void fp_config_sync_close(void);
#endif
