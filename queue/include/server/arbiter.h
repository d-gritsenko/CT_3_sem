#ifndef SERVER_ARBITER_H
#define SERVER_ARBITER_H

#include <signal.h>

#include "common/config.h"

typedef struct DsArbiter DsArbiter;

DsArbiter *ds_arbiter_create(int unix_listen_fd, int tcp_listen_fd,
                             const struct server_config *cfg,
                             volatile sig_atomic_t *running_flag);
int ds_arbiter_run(DsArbiter *self, int ready_fd);
void ds_arbiter_destroy(DsArbiter *self);

#endif
