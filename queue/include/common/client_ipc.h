#ifndef CLIENT_IPC_H
#define CLIENT_IPC_H

#include <stdint.h>

#include "common/crypto.h"
#include "common/protocol.h"

typedef struct DsClientConn DsClientConn;

struct ds_tls_client_opts {
    const char *ca_file;
    const char *pin_hex;
    int allow_tofu;
    int trust_new;
    char server_fp[65];
    int tofu_status;
    char err_buf[160];
};

DsClientConn *ds_conn_connect(const char *endpoint);
DsClientConn *ds_conn_connect_timeout(const char *endpoint, int timeout_ms);
DsClientConn *ds_conn_connect_tls(const char *endpoint, int timeout_ms,
                                  struct ds_tls_client_opts *tls_opts);
const char *ds_conn_endpoint(const DsClientConn *conn);
int ds_conn_is_tcp(const DsClientConn *conn);
int ds_conn_is_tls(const DsClientConn *conn);

static inline const char *ds_conn_tofu_server_id(const DsClientConn *conn) {
    return (conn != NULL && ds_conn_is_tcp(conn)) ? ds_conn_endpoint(conn) : NULL;
}
void ds_conn_close(DsClientConn *conn);
void ds_conn_destroy(DsClientConn *conn);
int ds_conn_is_closed(DsClientConn *conn);

int ds_conn_send(DsClientConn *conn, const struct qmsg *msg, const void *payload);
int ds_conn_request(DsClientConn *conn, struct qmsg *req, const void *send_payload,
                    struct qmsg *rep, uint8_t **rep_payload, int timeout_ms);
int ds_conn_recv_event(DsClientConn *conn, struct qmsg *out_msg,
                       uint8_t **out_payload, int timeout_ms);

int client_ipc_fetch_pubkey(DsClientConn *conn, long sender_id, uint64_t session_token,
                            const char *peer, unsigned char out_pk[E2E_PK_BYTES],
                            int *out_not_found);

int client_ipc_send_pubkey_set(DsClientConn *conn, long sender_id, uint64_t session_token,
                               const unsigned char pk[E2E_PK_BYTES]);

void client_ipc_send_logout(DsClientConn *conn, long sender_id, uint64_t session_token);

int client_ipc_send_heartbeat(DsClientConn *conn, long sender_id, uint64_t session_token);

void client_ipc_send_ack(DsClientConn *conn, long sender_id, uint64_t session_token,
                         long msg_id, const char *target_name, const char *sender_name);

static inline const char *ds_reply_text(const struct qmsg *rep, const uint8_t *payload) {
    if (payload != NULL && rep != NULL && rep->payload_len > 0) {
        return (const char *)payload;
    }
    return (rep != NULL) ? rep->text : "";
}

#endif
