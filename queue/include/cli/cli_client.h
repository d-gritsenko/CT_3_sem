#ifndef CLI_CLIENT_H
#define CLI_CLIENT_H

#include <signal.h>

#include "common/client_ipc.h"
#include "common/config.h"

typedef struct DsCliClient DsCliClient;

DsCliClient *ds_cli_client_create(DsClientConn *conn, const struct server_config *cfg,
                                  volatile sig_atomic_t *running_flag);
int ds_cli_client_run(DsCliClient *self);
void ds_cli_client_destroy(DsCliClient *self);

#endif
