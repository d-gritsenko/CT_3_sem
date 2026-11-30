#define _DEFAULT_SOURCE

#include "common/client_ipc.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <sys/msg.h>
#include <unistd.h>

int ipc_wait_reply(int msqid, long reply_type, struct qmsg *rep, int max_tries) {
    if (msqid < 0 || reply_type <= 0 || rep == NULL || max_tries <= 0) {
        return -1;
    }
    for (int i = 0; i < max_tries; i++) {
        ssize_t n = msgrcv(msqid, rep, MSG_SIZE, reply_type, IPC_NOWAIT);
        if (n >= 0) {
            return 0;
        }
        if (errno == ENOMSG) {
            usleep(10000);
            continue;
        }
        if (errno == EINTR) {
            continue;
        }
        return -1;
    }
    return -1;
}

int ipc_send_retry(int msqid, const struct qmsg *msg) {
    if (msqid < 0 || msg == NULL) {
        return -1;
    }
    for (int i = 0; i < 10; i++) {
        if (msgsnd(msqid, msg, MSG_SIZE, IPC_NOWAIT) == 0) {
            return 0;
        }
        if (errno == EAGAIN) {
            usleep(2000);
            continue;
        }
        if (errno == EINTR) {
            continue;
        }
        return -1;
    }
    return -1;
}

int client_ipc_fetch_pubkey(int msqid, long sender_id, uint64_t session_token,
                            long reply_type, const char *peer,
                            unsigned char out_pk[E2E_PK_BYTES], int *out_not_found) {
    if (out_not_found != NULL) {
        *out_not_found = 0;
    }
    if (msqid < 0 || sender_id <= 0 || peer == NULL || peer[0] == '\0' ||
        strncasecmp(peer, "user", 4) == 0) {
        return 0;
    }

    drain_type(msqid, reply_type);

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.mtype = ARBITER_TYPE;
    req.cmd = CMD_PUBKEY_GET;
    req.sender_id = sender_id;
    req.session_token = session_token;
    req.reply_type = reply_type;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, peer);

    if (msgsnd(msqid, &req, MSG_SIZE, IPC_NOWAIT) < 0) {
        return 0;
    }

    struct qmsg rep;
    if (ipc_wait_reply(msqid, reply_type, &rep, 200) < 0) {
        return 0;
    }
    rep.text[MAX_TEXT - 1] = '\0';

    if (rep.target_id == -2 && out_not_found != NULL) {
        *out_not_found = 1;
    }
    if (out_pk == NULL) {
        return (rep.target_id >= 0) ? 1 : 0;
    }
    return (rep.target_id > 0 && e2e_hex_to_pk(rep.text, out_pk) == 0) ? 1 : 0;
}

int client_ipc_send_pubkey_set(int msqid, long sender_id, uint64_t session_token,
                               const unsigned char pk[E2E_PK_BYTES]) {
    if (msqid < 0 || sender_id <= 0 || pk == NULL) {
        return -1;
    }
    struct qmsg pkreq;
    memset(&pkreq, 0, sizeof(pkreq));
    pkreq.mtype = ARBITER_TYPE;
    pkreq.cmd = CMD_PUBKEY_SET;
    pkreq.sender_id = sender_id;
    pkreq.session_token = session_token;
    pkreq.reply_type = 0;
    e2e_pk_to_hex(pk, pkreq.text);
    return msgsnd(msqid, &pkreq, MSG_SIZE, IPC_NOWAIT);
}

void client_ipc_send_logout(int msqid, long sender_id, uint64_t session_token, long reply_type) {
    if (msqid < 0 || sender_id <= 0) {
        return;
    }
    struct qmsg msg;
    memset(&msg, 0, sizeof(msg));
    msg.mtype = ARBITER_TYPE;
    msg.cmd = CMD_LOGOUT;
    msg.sender_id = sender_id;
    msg.session_token = session_token;
    msg.reply_type = reply_type;
    msgsnd(msqid, &msg, MSG_SIZE, IPC_NOWAIT);
}

int client_ipc_send_heartbeat(int msqid, long sender_id, uint64_t session_token, int nowait) {
    if (msqid < 0 || sender_id <= 0) {
        return -1;
    }
    struct qmsg hb;
    memset(&hb, 0, sizeof(hb));
    hb.mtype = ARBITER_TYPE;
    hb.cmd = CMD_HEARTBEAT;
    hb.sender_id = sender_id;
    hb.session_token = session_token;
    return msgsnd(msqid, &hb, MSG_SIZE, nowait ? IPC_NOWAIT : 0);
}

void client_ipc_send_ack(int msqid, long sender_id, uint64_t session_token,
                         long msg_id, const char *target_name, const char *sender_name) {
    if (msqid < 0 || sender_id <= 0 || msg_id <= 0 ||
        target_name == NULL || target_name[0] == '\0' ||
        sender_name == NULL || sender_name[0] == '\0') {
        return;
    }
    struct qmsg ack;
    memset(&ack, 0, sizeof(ack));
    ack.mtype = ARBITER_TYPE;
    ack.cmd = CMD_ACK;
    ack.sender_id = sender_id;
    ack.session_token = session_token;
    ack.msg_id = msg_id;
    snprintf(ack.name, sizeof(ack.name), "%.*s", MAX_NAME - 1, target_name);
    snprintf(ack.sender_name, sizeof(ack.sender_name), "%.*s", MAX_NAME - 1, sender_name);
    msgsnd(msqid, &ack, MSG_SIZE, IPC_NOWAIT);
}
