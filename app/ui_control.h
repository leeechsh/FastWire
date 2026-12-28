#ifndef FASTP2P_UI_CONTROL_H
#define FASTP2P_UI_CONTROL_H
#include "fastp2p_service.h"
#include <json-c/json.h>
/* All entry points run on the client's owning thread. */
int fp_ui_begin(const char *profile, const char *socket_path, int system);
int fp_ui_wanted(void);
/* Zero selects the native TUN. Positive values select a loopback SOCKS5 listener. */
int fp_ui_socks_port(void);
void fp_ui_access_failed(void);
void fp_ui_set_access(fastp2p_access *access);
void fp_ui_failed(void);
void fp_ui_login_result(int denied);
void fp_ui_tick(fastp2p_client *client, int wait);
void fp_ui_close(void);
#endif
