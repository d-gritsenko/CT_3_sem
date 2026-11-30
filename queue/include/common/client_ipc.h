#ifndef CLIENT_IPC_H
#define CLIENT_IPC_H

#include <stdint.h>

#include "common/crypto.h"
#include "common/protocol.h"

int ipc_wait_reply(int msqid, long reply_type, struct qmsg *rep, int max_tries);
int ipc_send_retry(int msqid, const struct qmsg *msg);

int client_ipc_fetch_pubkey(int msqid, long sender_id, uint64_t session_token,
                            long reply_type, const char *peer,
                            unsigned char out_pk[E2E_PK_BYTES], int *out_not_found);

int client_ipc_send_pubkey_set(int msqid, long sender_id, uint64_t session_token,
                               const unsigned char pk[E2E_PK_BYTES]);

void client_ipc_send_logout(int msqid, long sender_id, uint64_t session_token, long reply_type);

int client_ipc_send_heartbeat(int msqid, long sender_id, uint64_t session_token, int nowait);

void client_ipc_send_ack(int msqid, long sender_id, uint64_t session_token,
                         long msg_id, const char *target_name, const char *sender_name);

#endif
