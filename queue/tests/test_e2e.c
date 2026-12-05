#define _POSIX_C_SOURCE 200809L

#include "common/client_ipc.h"
#include "common/config.h"
#include "common/crypto.h"
#include "common/protocol.h"
#include "common/tls_util.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_checks = 0;
static int g_fails = 0;

#define E2E_ASSERT(cond)                                                       \
    do {                                                                       \
        g_checks++;                                                            \
        if (!(cond)) {                                                         \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            g_fails++;                                                         \
            return 1;                                                          \
        }                                                                      \
    } while (0)

static int pick_ephemeral_port(void) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return -1;
    }
    socklen_t len = sizeof(addr);
    if (getsockname(fd, (struct sockaddr *)&addr, &len) != 0) {
        close(fd);
        return -1;
    }
    int port = (int)ntohs(addr.sin_port);
    close(fd);
    return port;
}

static int file_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0;
}

static void rm_tree_best_effort(const char *dir) {
    char cmd[512];
    int n = snprintf(cmd, sizeof(cmd), "rm -rf '%s'", dir);
    if (n > 0 && (size_t)n < sizeof(cmd)) {
        int rc = system(cmd);
        (void)rc;
    }
}

static int auth_user(DsClientConn *conn, int32_t cmd, const char *name, const char *pass,
                     long *out_id, uint64_t *out_tok) {
    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = cmd;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, name);
    snprintf(req.text, sizeof(req.text), "%.*s", MAX_PASS - 1, pass);

    struct qmsg rep;
    uint8_t *pay = NULL;
    if (ds_conn_request(conn, &req, NULL, &rep, &pay, 5000) < 0) {
        free(pay);
        return -1;
    }
    free(pay);
    if (rep.target_id <= 0) {
        return -1;
    }
    *out_id = rep.target_id;
    *out_tok = rep.session_token;
    return 0;
}

struct tls_req_stress_arg {
    DsClientConn *conn;
    long user_id;
    uint64_t tok;
    int failed;
};

static void *tls_req_stress_worker(void *arg) {
    struct tls_req_stress_arg *a = (struct tls_req_stress_arg *)arg;
    for (int i = 0; i < 15; i++) {
        struct qmsg req, rep;
        memset(&req, 0, sizeof(req));
        req.cmd = CMD_WHO;
        req.sender_id = a->user_id;
        req.session_token = a->tok;
        uint8_t *pay = NULL;
        if (ds_conn_request(a->conn, &req, NULL, &rep, &pay, 3000) < 0 || rep.target_id < 0) {
            free(pay);
            a->failed = 1;
            return NULL;
        }
        free(pay);
    }
    return NULL;
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    if (e2e_init() != 0 || ds_tls_init() != 0) {
        fprintf(stderr, "crypto/tls init failed\n");
        return 1;
    }

    int port = pick_ephemeral_port();
    E2E_ASSERT(port > 0);

    char tmpl[] = "/tmp/ds_test_e2e_XXXXXX";
    char *tmp = mkdtemp(tmpl);
    E2E_ASSERT(tmp != NULL);

    char srv_dir[256];
    char home_dir[256];
    char conf_path[512];
    char sock_path[512];
    char lock_path[512];
    char crt_path[512];
    char key_path[512];
    snprintf(srv_dir, sizeof(srv_dir), "%s/srv", tmp);
    snprintf(home_dir, sizeof(home_dir), "%s/home", tmp);
    snprintf(conf_path, sizeof(conf_path), "%s/ds.conf", tmp);
    snprintf(sock_path, sizeof(sock_path), "%s/ds.sock", srv_dir);
    snprintf(lock_path, sizeof(lock_path), "%s/ds.lock", srv_dir);
    snprintf(crt_path, sizeof(crt_path), "%s/server.crt", srv_dir);
    snprintf(key_path, sizeof(key_path), "%s/server.key", srv_dir);

    E2E_ASSERT(mkdir(srv_dir, 0700) == 0);
    E2E_ASSERT(mkdir(home_dir, 0700) == 0);

    FILE *cf = fopen(conf_path, "w");
    E2E_ASSERT(cf != NULL);
    fprintf(cf,
            "socket_path = %s\n"
            "lock_path = %s\n"
            "db_path = %s/ds.db\n"
            "log_path = %s/ds.log\n"
            "uploads_dir = %s/uploads\n"
            "backlog_file = %s/backlog.bin\n"
            "tcp_bind = 127.0.0.1\n"
            "tcp_port = %d\n"
            "tcp_tls = 1\n"
            "allow_debug_users = 0\n"
            "seed_demo_users = 0\n",
            sock_path, lock_path, srv_dir, srv_dir, srv_dir, srv_dir, port);
    fclose(cf);

    setenv("HOME", home_dir, 1);
    setenv("DEEPSPEAK_CONF", conf_path, 1);

    pid_t srv_pid = fork();
    E2E_ASSERT(srv_pid >= 0);
    if (srv_pid == 0) {
        execl("./bin/extraq", "extraq", "arbiter", (char *)NULL);
        _exit(127);
    }

    int ready = 0;
    for (int i = 0; i < 60; i++) {
        if (file_exists(lock_path) && file_exists(sock_path) && file_exists(crt_path)) {
            ready = 1;
            break;
        }
        struct timespec ts = { 0, 50000000L };
        nanosleep(&ts, NULL);
    }
    if (!ready) {
        kill(srv_pid, SIGTERM);
        waitpid(srv_pid, NULL, 0);
        rm_tree_best_effort(tmp);
        fprintf(stderr, "arbiter did not become ready\n");
        return 1;
    }

    int rc = 1;
    DsClientConn *c_alice = NULL;
    DsClientConn *c_bob = NULL;
    DsClientConn *c_eve = NULL;
    DsClientConn *c_plain = NULL;

    char tls_ep[128];
    char plain_ep[128];
    char unix_ep[540];
    snprintf(tls_ep, sizeof(tls_ep), "tls://127.0.0.1:%d", port);
    snprintf(plain_ep, sizeof(plain_ep), "tcp://127.0.0.1:%d", port);
    snprintf(unix_ep, sizeof(unix_ep), "unix://%s", sock_path);

    struct stat key_st;
    if (stat(key_path, &key_st) != 0 || (key_st.st_mode & 0777) != 0600) {
        fprintf(stderr, "FAIL: server.key mode expected 0600\n");
        goto cleanup;
    }

    /* 1. Wrong TLS pin must fail */
    struct ds_tls_client_opts bad_opts;
    memset(&bad_opts, 0, sizeof(bad_opts));
    bad_opts.pin_hex = "0000000000000000000000000000000000000000000000000000000000000000";
    if (ds_conn_connect_tls(tls_ep, 3000, &bad_opts) != NULL) {
        fprintf(stderr, "FAIL: wrong pin accepted\n");
        goto cleanup;
    }
    g_checks++;

    /* 2. Alice connects over TLS 1.3 (TOFU new pin) */
    struct ds_tls_client_opts opts_a;
    memset(&opts_a, 0, sizeof(opts_a));
    opts_a.allow_tofu = 1;
    c_alice = ds_conn_connect_tls(tls_ep, 5000, &opts_a);
    if (c_alice == NULL || !ds_conn_is_tls(c_alice) || opts_a.tofu_status != E2E_TOFU_NEW) {
        fprintf(stderr, "FAIL: alice TLS connect failed (%s)\n", opts_a.err_buf);
        goto cleanup;
    }
    g_checks++;

    /* 2b. CA-verified + positive pin_hex + canonical server_id check */
    {
        struct ds_tls_client_opts ca_opts;
        memset(&ca_opts, 0, sizeof(ca_opts));
        ca_opts.ca_file = crt_path;
        DsClientConn *c_ca = ds_conn_connect_tls(tls_ep, 3000, &ca_opts);
        if (c_ca == NULL || ca_opts.tofu_status != E2E_TOFU_MATCH) {
            if (c_ca) ds_conn_destroy(c_ca);
            fprintf(stderr, "FAIL: CA-verified TLS connect failed (%s)\n", ca_opts.err_buf);
            goto cleanup;
        }
        ds_conn_destroy(c_ca);

        char tcps_ep[128];
        snprintf(tcps_ep, sizeof(tcps_ep), "tcps://127.0.0.1:%d", port);
        struct ds_tls_client_opts pin_opts;
        memset(&pin_opts, 0, sizeof(pin_opts));
        pin_opts.pin_hex = opts_a.server_fp;
        DsClientConn *c_pin = ds_conn_connect_tls(tcps_ep, 3000, &pin_opts);
        if (c_pin == NULL || pin_opts.tofu_status != E2E_TOFU_MATCH ||
            ds_conn_tofu_server_id(c_pin) == NULL ||
            strcmp(ds_conn_tofu_server_id(c_pin), ds_conn_tofu_server_id(c_alice)) != 0) {
            if (c_pin) ds_conn_destroy(c_pin);
            fprintf(stderr, "FAIL: positive pin_hex or canonical server_id check failed\n");
            goto cleanup;
        }
        ds_conn_destroy(c_pin);
    }
    g_checks++;

    /* 3. Bob connects over TLS 1.3 (TOFU matched) */
    struct ds_tls_client_opts opts_b;
    memset(&opts_b, 0, sizeof(opts_b));
    opts_b.allow_tofu = 1;
    c_bob = ds_conn_connect_tls(tls_ep, 5000, &opts_b);
    if (c_bob == NULL || opts_b.tofu_status != E2E_TOFU_MATCH) {
        fprintf(stderr, "FAIL: bob TLS TOFU match failed\n");
        goto cleanup;
    }
    g_checks++;

    /* 4. Plaintext tcp:// client request rejected by TLS arbiter */
    c_plain = ds_conn_connect_timeout(plain_ep, 3000);
    if (c_plain != NULL) {
        struct qmsg preq, prep;
        memset(&preq, 0, sizeof(preq));
        preq.cmd = CMD_REGISTER;
        snprintf(preq.name, sizeof(preq.name), "plainbad");
        snprintf(preq.text, sizeof(preq.text), "pass12345");
        uint8_t *ppay = NULL;
        if (ds_conn_request(c_plain, &preq, NULL, &prep, &ppay, 2000) == 0 && prep.target_id > 0) {
            free(ppay);
            fprintf(stderr, "FAIL: plaintext request succeeded on TLS listener\n");
            goto cleanup;
        }
        free(ppay);
        ds_conn_destroy(c_plain);
        c_plain = NULL;
    }
    g_checks++;

    /* 5. Eve connects over local unix:// */
    c_eve = ds_conn_connect_timeout(unix_ep, 3000);
    if (c_eve == NULL || ds_conn_is_tls(c_eve) || ds_conn_is_tcp(c_eve)) {
        fprintf(stderr, "FAIL: eve unix connect failed\n");
        goto cleanup;
    }
    g_checks++;

    /* 6. Register Alice, Bob, Eve and set E2EE pubkeys */
    long id_a = 0, id_b = 0, id_e = 0;
    uint64_t tok_a = 0, tok_b = 0, tok_e = 0;
    if (auth_user(c_alice, CMD_REGISTER, "alicee2e", "pass12345", &id_a, &tok_a) != 0 ||
        auth_user(c_bob, CMD_REGISTER, "bobe2e", "pass12345", &id_b, &tok_b) != 0 ||
        auth_user(c_eve, CMD_REGISTER, "evee2e", "pass12345", &id_e, &tok_e) != 0) {
        fprintf(stderr, "FAIL: user registration failed\n");
        goto cleanup;
    }
    g_checks++;

    unsigned char pk_a[E2E_PK_BYTES], sk_a[E2E_SK_BYTES];
    unsigned char pk_b[E2E_PK_BYTES], sk_b[E2E_SK_BYTES];
    if (e2e_load_or_create_keypair("alicee2e", pk_a, sk_a, NULL) != 0 ||
        e2e_load_or_create_keypair("bobe2e", pk_b, sk_b, NULL) != 0 ||
        client_ipc_send_pubkey_set(c_alice, id_a, tok_a, pk_a) != 0 ||
        client_ipc_send_pubkey_set(c_bob, id_b, tok_b, pk_b) != 0) {
        fprintf(stderr, "FAIL: pubkey setup failed\n");
        goto cleanup;
    }
    g_checks++;

    /* 7. user* lookup returns not_found=1 when allow_debug_users=0 */
    int nf = 0;
    if (client_ipc_fetch_pubkey(c_alice, id_a, tok_a, "user123", NULL, &nf) != 0 || nf != 1) {
        fprintf(stderr, "FAIL: expected user123 not_found=1 (got nf=%d)\n", nf);
        goto cleanup;
    }
    g_checks++;

    /* 8. Alice uploads E2EE blob to Bob and sends encrypted marker message */
    const uint8_t sample[] = "secret-e2e-attachment-bytes";
    uint8_t *enc_blob = NULL;
    size_t enc_len = 0;
    if (e2e_encrypt_blob(sample, sizeof(sample) - 1, pk_b, sk_a, &enc_blob, &enc_len) != 0) {
        fprintf(stderr, "FAIL: e2e_encrypt_blob\n");
        goto cleanup;
    }

    struct qmsg freq, frep;
    memset(&freq, 0, sizeof(freq));
    freq.cmd = CMD_FILE_SEND;
    freq.sender_id = id_a;
    freq.session_token = tok_a;
    freq.target_id = 1; /* blob-only E2EE upload */
    freq.payload_len = (uint32_t)enc_len;
    snprintf(freq.name, sizeof(freq.name), "bobe2e");
    snprintf(freq.text, sizeof(freq.text), "encrypted.bin");

    uint8_t *frep_pay = NULL;
    if (ds_conn_request(c_alice, &freq, enc_blob, &frep, &frep_pay, 5000) < 0 || frep.target_id <= 0) {
        free(enc_blob);
        free(frep_pay);
        fprintf(stderr, "FAIL: CMD_FILE_SEND failed (%s)\n", frep.text);
        goto cleanup;
    }
    free(enc_blob);
    char stored_name[96];
    snprintf(stored_name, sizeof(stored_name), "%.*s", (int)sizeof(stored_name) - 1, frep.text);
    free(frep_pay);
    g_checks++;

    char marker[256];
    char enc_marker[MAX_TEXT];
    format_file_marker(marker, sizeof(marker), 1, stored_name, (long)(sizeof(sample) - 1), "secret.txt");
    if (e2e_encrypt_dm(marker, pk_b, sk_a, enc_marker, sizeof(enc_marker)) != 0) {
        fprintf(stderr, "FAIL: e2e_encrypt_dm\n");
        goto cleanup;
    }

    struct qmsg creq, crep;
    memset(&creq, 0, sizeof(creq));
    creq.cmd = CMD_CHAT;
    creq.sender_id = id_a;
    creq.session_token = tok_a;
    snprintf(creq.name, sizeof(creq.name), "bobe2e");
    snprintf(creq.text, sizeof(creq.text), "%.*s", MAX_TEXT - 1, enc_marker);
    uint8_t *crep_pay = NULL;
    if (ds_conn_request(c_alice, &creq, NULL, &crep, &crep_pay, 5000) < 0 || crep.msg_id <= 0) {
        free(crep_pay);
        fprintf(stderr, "FAIL: CMD_CHAT failed\n");
        goto cleanup;
    }
    long dm_msg_id = crep.msg_id;
    free(crep_pay);
    g_checks++;

    /* 9. Eve MUST be denied download via ACL */
    struct qmsg get_req, get_rep;
    memset(&get_req, 0, sizeof(get_req));
    get_req.cmd = CMD_FILE_GET;
    get_req.sender_id = id_e;
    get_req.session_token = tok_e;
    snprintf(get_req.text, sizeof(get_req.text), "%.*s", MAX_TEXT - 1, stored_name);
    uint8_t *eve_pay = NULL;
    if (ds_conn_request(c_eve, &get_req, NULL, &get_rep, &eve_pay, 5000) == 0 && get_rep.target_id >= 0) {
        free(eve_pay);
        fprintf(stderr, "FAIL: eve bypassed file ACL!\n");
        goto cleanup;
    }
    free(eve_pay);
    g_checks++;

    /* 10. Eve MUST NOT be able to forge a [[FILE:...]] marker nor delete Alice's file */
    struct qmsg forge_req, forge_rep;
    memset(&forge_req, 0, sizeof(forge_req));
    forge_req.cmd = CMD_CHAT;
    forge_req.sender_id = id_e;
    forge_req.session_token = tok_e;
    snprintf(forge_req.name, sizeof(forge_req.name), "bobe2e");
    snprintf(forge_req.text, sizeof(forge_req.text), "[[FILE:%s|10|x]]", stored_name);
    uint8_t *fpay = NULL;
    if (ds_conn_request(c_eve, &forge_req, NULL, &forge_rep, &fpay, 5000) == 0 && forge_rep.target_id >= 0) {
        free(fpay);
        fprintf(stderr, "FAIL: forged marker allowed in CMD_CHAT!\n");
        goto cleanup;
    }
    free(fpay);

    struct qmsg del_req, del_rep;
    memset(&del_req, 0, sizeof(del_req));
    del_req.cmd = CMD_MSG_DELETE;
    del_req.sender_id = id_e;
    del_req.session_token = tok_e;
    del_req.msg_id = dm_msg_id;
    snprintf(del_req.name, sizeof(del_req.name), "bobe2e");
    snprintf(del_req.text, sizeof(del_req.text), "%.*s", MAX_TEXT - 1, stored_name);
    uint8_t *dpay = NULL;
    ds_conn_request(c_eve, &del_req, NULL, &del_rep, &dpay, 5000);
    free(dpay);
    g_checks++;

    /* 11. Bob downloads & decrypts Alice's file (still intact!) */
    memset(&get_req, 0, sizeof(get_req));
    get_req.cmd = CMD_FILE_GET;
    get_req.sender_id = id_b;
    get_req.session_token = tok_b;
    snprintf(get_req.text, sizeof(get_req.text), "%.*s", MAX_TEXT - 1, stored_name);
    uint8_t *bob_blob = NULL;
    if (ds_conn_request(c_bob, &get_req, NULL, &get_rep, &bob_blob, 5000) < 0 ||
        get_rep.target_id < 0 || bob_blob == NULL) {
        free(bob_blob);
        fprintf(stderr, "FAIL: bob download failed after eve attack\n");
        goto cleanup;
    }
    uint8_t *plain_out = NULL;
    size_t plain_len = 0;
    if (e2e_decrypt_blob(bob_blob, get_rep.payload_len, pk_a, sk_b, &plain_out, &plain_len) != 0 ||
        plain_len != sizeof(sample) - 1 || memcmp(plain_out, sample, plain_len) != 0) {
        free(bob_blob);
        free(plain_out);
        fprintf(stderr, "FAIL: bob blob decrypt mismatch\n");
        goto cleanup;
    }
    free(bob_blob);
    free(plain_out);
    g_checks++;

    /* 12. Alice deletes her own DM message+attachment -> file removed from disk/ACL */
    memset(&del_req, 0, sizeof(del_req));
    del_req.cmd = CMD_MSG_DELETE;
    del_req.sender_id = id_a;
    del_req.session_token = tok_a;
    del_req.msg_id = dm_msg_id;
    snprintf(del_req.name, sizeof(del_req.name), "bobe2e");
    snprintf(del_req.text, sizeof(del_req.text), "%.*s", MAX_TEXT - 1, stored_name);
    dpay = NULL;
    if (ds_conn_request(c_alice, &del_req, NULL, &del_rep, &dpay, 5000) < 0 || del_rep.target_id <= 0) {
        free(dpay);
        fprintf(stderr, "FAIL: alice own delete failed\n");
        goto cleanup;
    }
    free(dpay);

    bob_blob = NULL;
    if (ds_conn_request(c_bob, &get_req, NULL, &get_rep, &bob_blob, 5000) == 0 && get_rep.target_id >= 0) {
        free(bob_blob);
        fprintf(stderr, "FAIL: deleted file still downloadable!\n");
        goto cleanup;
    }
    free(bob_blob);
    g_checks++;

    /* 13. CA verification MUST NOT fall back to TOFU even if allow_tofu=1 */
    char wrong_crt[512], wrong_key[512], tls_err[160];
    snprintf(wrong_crt, sizeof(wrong_crt), "%s/wrong.crt", tmp);
    snprintf(wrong_key, sizeof(wrong_key), "%s/wrong.key", tmp);
    if (ds_tls_ensure_self_signed_cert(wrong_crt, wrong_key, tls_err, sizeof(tls_err)) != 0) {
        fprintf(stderr, "FAIL: generate wrong CA cert\n");
        goto cleanup;
    }
    struct ds_tls_client_opts ca_opts;
    memset(&ca_opts, 0, sizeof(ca_opts));
    ca_opts.ca_file = wrong_crt;
    ca_opts.allow_tofu = 1;
    DsClientConn *c_ca = ds_conn_connect_tls(tls_ep, 3000, &ca_opts);
    if (c_ca != NULL) {
        ds_conn_destroy(c_ca);
        fprintf(stderr, "FAIL: untrusted CA cert fell back to TOFU!\n");
        goto cleanup;
    }
    g_checks++;

    /* 14. CMD_STORE is rejected */
    struct qmsg sreq, srep;
    memset(&sreq, 0, sizeof(sreq));
    sreq.cmd = CMD_STORE;
    sreq.sender_id = id_a;
    sreq.session_token = tok_a;
    snprintf(sreq.name, sizeof(sreq.name), "bobe2e");
    snprintf(sreq.text, sizeof(sreq.text), "[[FILE:fake|1|x]]");
    uint8_t *spay = NULL;
    if (ds_conn_request(c_alice, &sreq, NULL, &srep, &spay, 3000) < 0 || srep.target_id >= 0) {
        free(spay);
        fprintf(stderr, "FAIL: CMD_STORE was accepted!\n");
        goto cleanup;
    }
    free(spay);
    g_checks++;

    /* 15. Database and WAL file permissions must be 0600 even in foreground arbiter */
    char db_p[512], wal_p[512];
    snprintf(db_p, sizeof(db_p), "%s/ds.db", srv_dir);
    snprintf(wal_p, sizeof(wal_p), "%s/ds.db-wal", srv_dir);
    struct stat db_st;
    if (stat(db_p, &db_st) != 0 || (db_st.st_mode & 0777) != 0600) {
        fprintf(stderr, "FAIL: ds.db mode expected 0600\n");
        goto cleanup;
    }
    if (stat(wal_p, &db_st) == 0 && (db_st.st_mode & 0777) != 0600) {
        fprintf(stderr, "FAIL: ds.db-wal mode expected 0600\n");
        goto cleanup;
    }
    g_checks++;

    /* 16. Room ownership transfers to offline member when owner leaves empty-in-memory room */
    struct qmsg jreq, jrep;
    memset(&jreq, 0, sizeof(jreq));
    jreq.cmd = CMD_ROOM_JOIN;
    jreq.sender_id = id_a;
    jreq.session_token = tok_a;
    snprintf(jreq.name, sizeof(jreq.name), "ownerroom");
    uint8_t *jpay = NULL;
    if (ds_conn_request(c_alice, &jreq, NULL, &jrep, &jpay, 3000) < 0 || jrep.target_id <= 0) {
        free(jpay);
        fprintf(stderr, "FAIL: alice join ownerroom\n");
        goto cleanup;
    }
    free(jpay);

    jreq.sender_id = id_b;
    jreq.session_token = tok_b;
    jpay = NULL;
    if (ds_conn_request(c_bob, &jreq, NULL, &jrep, &jpay, 3000) < 0 || jrep.target_id <= 0) {
        free(jpay);
        fprintf(stderr, "FAIL: bob join ownerroom\n");
        goto cleanup;
    }
    free(jpay);

    /* Bob disconnects so only Alice is online in ownerroom */
    ds_conn_destroy(c_bob);
    c_bob = NULL;
    {
        struct timespec wts = { 0, 100000000L };
        nanosleep(&wts, NULL);
    }

    struct qmsg lreq, lrep;
    memset(&lreq, 0, sizeof(lreq));
    lreq.cmd = CMD_ROOM_LEAVE;
    lreq.sender_id = id_a;
    lreq.session_token = tok_a;
    snprintf(lreq.name, sizeof(lreq.name), "ownerroom");
    uint8_t *lpay = NULL;
    if (ds_conn_request(c_alice, &lreq, NULL, &lrep, &lpay, 3000) < 0 || lrep.target_id <= 0) {
        free(lpay);
        fprintf(stderr, "FAIL: alice leave ownerroom\n");
        goto cleanup;
    }
    free(lpay);

    /* Bob logs back in and changes topic: proves Bob inherited ownership while offline */
    c_bob = ds_conn_connect_tls(tls_ep, 5000, &opts_b);
    if (c_bob == NULL || auth_user(c_bob, CMD_LOGIN, "bobe2e", "pass12345", &id_b, &tok_b) != 0) {
        fprintf(stderr, "FAIL: bob relogin for ownerroom check\n");
        goto cleanup;
    }
    struct qmsg treq, trep;
    memset(&treq, 0, sizeof(treq));
    treq.cmd = CMD_ROOM_TOPIC;
    treq.sender_id = id_b;
    treq.session_token = tok_b;
    snprintf(treq.name, sizeof(treq.name), "ownerroom");
    snprintf(treq.text, sizeof(treq.text), "New topic by new owner");
    uint8_t *tpay = NULL;
    if (ds_conn_request(c_bob, &treq, NULL, &trep, &tpay, 3000) < 0 || trep.target_id <= 0) {
        free(tpay);
        fprintf(stderr, "FAIL: bob did not inherit ownership (%s)\n", trep.text);
        goto cleanup;
    }
    free(tpay);
    g_checks++;

    /* 17b. Concurrent multi-thread requests + >96 KiB TLS partial-write/read E2EE transfer */
    {
        struct tls_req_stress_arg sargs[2];
        pthread_t sth[2];
        for (int i = 0; i < 2; i++) {
            sargs[i].conn = c_alice;
            sargs[i].user_id = id_a;
            sargs[i].tok = tok_a;
            sargs[i].failed = 0;
            if (pthread_create(&sth[i], NULL, tls_req_stress_worker, &sargs[i]) != 0) {
                fprintf(stderr, "FAIL: pthread_create tls stress\n");
                goto cleanup;
            }
        }
        struct tls_req_stress_arg m_arg = { c_alice, id_a, tok_a, 0 };
        tls_req_stress_worker(&m_arg);
        for (int i = 0; i < 2; i++) {
            pthread_join(sth[i], NULL);
            if (sargs[i].failed) {
                fprintf(stderr, "FAIL: concurrent TLS worker request failed\n");
                goto cleanup;
            }
        }
        if (m_arg.failed) {
            fprintf(stderr, "FAIL: main thread concurrent TLS request failed\n");
            goto cleanup;
        }

        const size_t big_sz = 100U * 1024U;
        uint8_t *big_plain = malloc(big_sz);
        if (big_plain == NULL) goto cleanup;
        for (size_t i = 0; i < big_sz; i++) {
            big_plain[i] = (uint8_t)((i * 131U) ^ 0x5AU);
        }
        uint8_t *big_enc = NULL;
        size_t big_enc_len = 0;
        if (e2e_encrypt_blob(big_plain, big_sz, pk_b, sk_a, &big_enc, &big_enc_len) != 0) {
            free(big_plain);
            fprintf(stderr, "FAIL: large E2EE encrypt\n");
            goto cleanup;
        }
        struct qmsg bfreq, bfrep;
        memset(&bfreq, 0, sizeof(bfreq));
        bfreq.cmd = CMD_FILE_SEND;
        bfreq.sender_id = id_a;
        bfreq.session_token = tok_a;
        bfreq.target_id = 1;
        bfreq.payload_len = (uint32_t)big_enc_len;
        snprintf(bfreq.name, sizeof(bfreq.name), "bobe2e");
        snprintf(bfreq.text, sizeof(bfreq.text), "big.bin");
        uint8_t *bfpay = NULL;
        if (ds_conn_request(c_alice, &bfreq, big_enc, &bfrep, &bfpay, 5000) < 0 || bfrep.target_id <= 0) {
            free(big_plain); free(big_enc); free(bfpay);
            fprintf(stderr, "FAIL: large TLS upload\n");
            goto cleanup;
        }
        free(big_enc);
        free(bfpay);

        struct qmsg bgreq, bgrep;
        memset(&bgreq, 0, sizeof(bgreq));
        bgreq.cmd = CMD_FILE_GET;
        bgreq.sender_id = id_b;
        bgreq.session_token = tok_b;
        snprintf(bgreq.text, sizeof(bgreq.text), "%.*s", MAX_TEXT - 1, bfrep.text);
        uint8_t *bgpay = NULL;
        if (ds_conn_request(c_bob, &bgreq, NULL, &bgrep, &bgpay, 5000) < 0 ||
            bgrep.target_id < 0 || bgpay == NULL) {
            free(big_plain); free(bgpay);
            fprintf(stderr, "FAIL: large TLS download\n");
            goto cleanup;
        }
        uint8_t *big_dec = NULL;
        size_t big_dec_len = 0;
        if (e2e_decrypt_blob(bgpay, bgrep.payload_len, pk_a, sk_b, &big_dec, &big_dec_len) != 0 ||
            big_dec_len != big_sz || memcmp(big_dec, big_plain, big_sz) != 0) {
            free(big_plain); free(bgpay); free(big_dec);
            fprintf(stderr, "FAIL: large TLS E2EE roundtrip mismatch\n");
            goto cleanup;
        }
        free(big_plain);
        free(bgpay);
        free(big_dec);
    }
    g_checks++;

    /* 17c. Non-member cannot query CMD_ROOM_INFO */
    {
        struct qmsg ireq, irep;
        memset(&ireq, 0, sizeof(ireq));
        ireq.cmd = CMD_ROOM_INFO;
        ireq.sender_id = id_e;
        ireq.session_token = tok_e;
        snprintf(ireq.name, sizeof(ireq.name), "ownerroom");
        uint8_t *ipay = NULL;
        if (ds_conn_request(c_eve, &ireq, NULL, &irep, &ipay, 3000) < 0 || irep.target_id >= 0) {
            free(ipay);
            fprintf(stderr, "FAIL: non-member allowed CMD_ROOM_INFO (%ld)\n", irep.target_id);
            goto cleanup;
        }
        free(ipay);
    }
    g_checks++;

    /* 17d. Filename with '..' uploads/downloads cleanly and file is unlinked when both DM peers delete */
    {
        const uint8_t dpay[] = "dotdot-payload";
        struct qmsg dfreq, dfrep;
        memset(&dfreq, 0, sizeof(dfreq));
        dfreq.cmd = CMD_FILE_SEND;
        dfreq.sender_id = id_a;
        dfreq.session_token = tok_a;
        dfreq.target_id = 1;
        dfreq.payload_len = (uint32_t)(sizeof(dpay) - 1);
        snprintf(dfreq.name, sizeof(dfreq.name), "evee2e");
        snprintf(dfreq.text, sizeof(dfreq.text), "evil..name.bin");
        uint8_t *dfp = NULL;
        if (ds_conn_request(c_alice, &dfreq, dpay, &dfrep, &dfp, 3000) < 0 || dfrep.target_id <= 0 ||
            strstr(dfrep.text, "..") != NULL) {
            free(dfp);
            fprintf(stderr, "FAIL: dotdot upload rejected or unsafe name (%s)\n", dfrep.text);
            goto cleanup;
        }
        char saved_dot[96];
        snprintf(saved_dot, sizeof(saved_dot), "%.*s", (int)sizeof(saved_dot) - 1, dfrep.text);
        free(dfp);

        struct qmsg dgreq, dgrep;
        memset(&dgreq, 0, sizeof(dgreq));
        dgreq.cmd = CMD_FILE_GET;
        dgreq.sender_id = id_e;
        dgreq.session_token = tok_e;
        snprintf(dgreq.text, sizeof(dgreq.text), "%s", saved_dot);
        uint8_t *dgp = NULL;
        if (ds_conn_request(c_eve, &dgreq, NULL, &dgrep, &dgp, 3000) < 0 || dgrep.target_id <= 0 ||
            dgp == NULL || dgrep.payload_len != sizeof(dpay) - 1 ||
            memcmp(dgp, dpay, sizeof(dpay) - 1) != 0) {
            free(dgp);
            fprintf(stderr, "FAIL: dotdot download failed\n");
            goto cleanup;
        }
        free(dgp);

        char upath[512];
        snprintf(upath, sizeof(upath), "%s/uploads/%s", srv_dir, saved_dot);
        if (!file_exists(upath)) {
            fprintf(stderr, "FAIL: uploaded file missing on disk before delete\n");
            goto cleanup;
        }

        struct qmsg delc_req, delc_rep;
        memset(&delc_req, 0, sizeof(delc_req));
        delc_req.cmd = CMD_DELETE_CHAT;
        delc_req.sender_id = id_a;
        delc_req.session_token = tok_a;
        snprintf(delc_req.name, sizeof(delc_req.name), "evee2e");
        uint8_t *delcp = NULL;
        if (ds_conn_request(c_alice, &delc_req, NULL, &delc_rep, &delcp, 3000) < 0 || delc_rep.target_id <= 0) {
            free(delcp);
            fprintf(stderr, "FAIL: alice delete chat with eve\n");
            goto cleanup;
        }
        free(delcp);

        delc_req.sender_id = id_e;
        delc_req.session_token = tok_e;
        snprintf(delc_req.name, sizeof(delc_req.name), "alicee2e");
        delcp = NULL;
        if (ds_conn_request(c_eve, &delc_req, NULL, &delc_rep, &delcp, 3000) < 0 || delc_rep.target_id <= 0) {
            free(delcp);
            fprintf(stderr, "FAIL: eve delete chat with alice\n");
            goto cleanup;
        }
        free(delcp);

        if (file_exists(upath)) {
            fprintf(stderr, "FAIL: uploaded file was not unlinked after mutual DM delete!\n");
            goto cleanup;
        }
    }
    g_checks++;

    /* 17e. Pre-auth connection sending oversized frame prefix (>8192 B) is dropped immediately */
    {
        int raw_fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (raw_fd < 0) {
            fprintf(stderr, "FAIL: socket preauth test\n");
            goto cleanup;
        }
        struct sockaddr_un uaddr;
        memset(&uaddr, 0, sizeof(uaddr));
        uaddr.sun_family = AF_UNIX;
        snprintf(uaddr.sun_path, sizeof(uaddr.sun_path), "%.*s",
                 (int)sizeof(uaddr.sun_path) - 1, sock_path);
        if (connect(raw_fd, (struct sockaddr *)&uaddr, sizeof(uaddr)) != 0) {
            close(raw_fd);
            fprintf(stderr, "FAIL: connect preauth test\n");
            goto cleanup;
        }
        uint8_t big_hdr[9] = { 'D', 'S', 'W', '1', 0x00, 0x01, 0x00, 0x00, 0x41 }; /* len = 65536 > 8192 */
        ssize_t nw = write(raw_fd, big_hdr, sizeof(big_hdr));
        (void)nw;
        struct pollfd pfd = { raw_fd, POLLIN | POLLHUP, 0 };
        int prc = poll(&pfd, 1, 1000);
        uint8_t rbuf[16];
        ssize_t nr = (prc > 0) ? read(raw_fd, rbuf, sizeof(rbuf)) : -1;
        close(raw_fd);
        if (prc <= 0 || nr > 0) {
            fprintf(stderr, "FAIL: server did not drop oversized pre-auth frame (prc=%d, nr=%zd)\n", prc, nr);
            goto cleanup;
        }
    }
    g_checks++;

    /* 18. Malformed short fingerprint in known_certs must trigger mismatch safely without OOB read */
    char kc_path[512];
    snprintf(kc_path, sizeof(kc_path), "%s/.deepspeak/server.known_certs", home_dir);
    FILE *kcf = fopen(kc_path, "w");
    if (kcf == NULL) {
        fprintf(stderr, "FAIL: open known_certs\n");
        goto cleanup;
    }
    fprintf(kcf, "127.0.0.1:%d=short\n", port);
    fclose(kcf);
    struct ds_tls_client_opts mm_opts;
    memset(&mm_opts, 0, sizeof(mm_opts));
    mm_opts.allow_tofu = 1;
    DsClientConn *c_mm = ds_conn_connect_tls(tls_ep, 3000, &mm_opts);
    if (c_mm != NULL) {
        ds_conn_destroy(c_mm);
        fprintf(stderr, "FAIL: malformed known_certs line did not mismatch!\n");
        goto cleanup;
    }
    g_checks++;

    /* 19. CLI client rejects oversized input line and exits quickly on arbiter shutdown even with stdin open */
    int cli_in[2] = { -1, -1 };
    int cli_out[2] = { -1, -1 };
    if (pipe(cli_in) == 0 && pipe(cli_out) == 0) {
        pid_t cli_pid = fork();
        if (cli_pid == 0) {
            dup2(cli_in[0], STDIN_FILENO);
            dup2(cli_out[1], STDOUT_FILENO);
            dup2(cli_out[1], STDERR_FILENO);
            close(cli_in[0]);
            close(cli_in[1]);
            close(cli_out[0]);
            close(cli_out[1]);
            execl("./bin/extraq", "extraq", "client", (char *)NULL);
            _exit(127);
        }
        close(cli_in[0]);
        close(cli_out[1]);

        if (cli_pid > 0) {
            int fl = fcntl(cli_out[0], F_GETFL, 0);
            if (fl >= 0) {
                fcntl(cli_out[0], F_SETFL, fl | O_NONBLOCK);
            }

            char long_line[1400];
            memset(long_line, 'x', sizeof(long_line) - 2);
            long_line[sizeof(long_line) - 2] = '\n';
            long_line[sizeof(long_line) - 1] = '\0';
            ssize_t wr = write(cli_in[1], long_line, sizeof(long_line) - 1);
            (void)wr;

            char out_acc[4096];
            size_t out_len = 0;
            int saw_long_err = 0;
            for (int i = 0; i < 40; i++) {
                char buf[512];
                ssize_t nr = read(cli_out[0], buf, sizeof(buf));
                if (nr > 0) {
                    size_t cp = (size_t)nr;
                    if (out_len + cp >= sizeof(out_acc)) {
                        cp = sizeof(out_acc) - 1 - out_len;
                    }
                    if (cp > 0) {
                        memcpy(out_acc + out_len, buf, cp);
                        out_len += cp;
                        out_acc[out_len] = '\0';
                    }
                    if (strstr(out_acc, "Input line too long") != NULL) {
                        saw_long_err = 1;
                        break;
                    }
                }
                struct timespec ts = { 0, 50000000L };
                nanosleep(&ts, NULL);
            }
            if (!saw_long_err) {
                kill(cli_pid, SIGKILL);
                waitpid(cli_pid, NULL, 0);
                close(cli_in[1]);
                close(cli_out[0]);
                fprintf(stderr, "FAIL: CLI did not report oversized line guard\n");
                goto cleanup;
            }

            /* Close connections cleanly, stop arbiter while keeping CLI stdin open */
            ds_conn_destroy(c_eve); c_eve = NULL;
            ds_conn_destroy(c_bob); c_bob = NULL;
            ds_conn_destroy(c_alice); c_alice = NULL;
            kill(srv_pid, SIGTERM);
            waitpid(srv_pid, NULL, 0);
            srv_pid = -1;

            int cli_exited = 0;
            for (int i = 0; i < 40; i++) {
                int st = 0;
                pid_t wp = waitpid(cli_pid, &st, WNOHANG);
                if (wp == cli_pid) {
                    cli_exited = 1;
                    break;
                }
                struct timespec ts = { 0, 50000000L };
                nanosleep(&ts, NULL);
            }
            close(cli_in[1]);
            close(cli_out[0]);
            if (!cli_exited) {
                kill(cli_pid, SIGKILL);
                waitpid(cli_pid, NULL, 0);
                fprintf(stderr, "FAIL: CLI hung on open stdin after arbiter stopped\n");
                goto cleanup;
            }
            g_checks++;
        } else {
            close(cli_in[1]);
            close(cli_out[0]);
        }
    }

    rc = 0;
    printf("DeepSpeak E2E integration tests: %d checks passed.\n", g_checks);

cleanup:
    if (c_plain) ds_conn_destroy(c_plain);
    if (c_eve) ds_conn_destroy(c_eve);
    if (c_bob) ds_conn_destroy(c_bob);
    if (c_alice) ds_conn_destroy(c_alice);
    if (srv_pid > 0) {
        kill(srv_pid, SIGTERM);
        waitpid(srv_pid, NULL, 0);
    }
    rm_tree_best_effort(tmp);
    return rc;
}
