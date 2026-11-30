#define _DEFAULT_SOURCE

#include "cli/cli_client.h"
#include "common/client_ipc.h"
#include "common/crypto.h"
#include "common/log_util.h"
#include "common/protocol.h"

#include <errno.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <unistd.h>

struct DsCliClient {
    const struct server_config *cfg;
    volatile sig_atomic_t *running;
    int msqid;
    long my_id;
    uint64_t session_token;
    long reply_type;
    long next_msg_id;
    char my_name[MAX_NAME];
    int e2e_ready;
    unsigned char my_pk[E2E_PK_BYTES];
    unsigned char my_sk[E2E_SK_BYTES];
    pthread_mutex_t mtx;
    pthread_mutex_t io_mtx;
    int interactive;
};

static void print_prompt_unlocked(const char *name) {
    if (name != NULL && name[0] != '\0') {
        ds_printf(CLR_BOLD CLR_GREEN "[%s]" CLR_RESET CLR_DIM " > " CLR_RESET, name);
    } else {
        ds_printf(CLR_DIM "[guest] > " CLR_RESET);
    }
    fflush(stdout);
}

static void print_prompt(DsCliClient *self) {
    char cur_name[MAX_NAME];
    pthread_mutex_lock(&self->mtx);
    snprintf(cur_name, sizeof(cur_name), "%.*s", MAX_NAME - 1, self->my_name);
    pthread_mutex_unlock(&self->mtx);

    pthread_mutex_lock(&self->io_mtx);
    print_prompt_unlocked(cur_name);
    pthread_mutex_unlock(&self->io_mtx);
}

static void print_client_banner(DsCliClient *self) {
    pthread_mutex_lock(&self->io_mtx);
    ds_printf(CLR_CYAN "╔══════════════════════════════════════════════════╗\n");
    ds_printf("║" CLR_BOLD "                    DeepSpeak                     " CLR_RESET CLR_CYAN "║\n");
    ds_printf("╠══════════════════════════════════════════════════╣\n");
    ds_printf("║  " CLR_GREEN "#<name> <pass>" CLR_RESET " — register account              " CLR_CYAN "║\n");
    ds_printf("║  " CLR_GREEN "@<name> <pass>" CLR_RESET " — login (user* = debug)         " CLR_CYAN "║\n");
    ds_printf("║  " CLR_GREEN "<name>#<text>" CLR_RESET "  — send message                  " CLR_CYAN "║\n");
    ds_printf("║  " CLR_GREEN "/join <room>" CLR_RESET "   — join/create room              " CLR_CYAN "║\n");
    ds_printf("║  " CLR_GREEN "/leave <room>" CLR_RESET "  — leave room                    " CLR_CYAN "║\n");
    ds_printf("║  " CLR_GREEN "/rooms" CLR_RESET "         — list active rooms             " CLR_CYAN "║\n");
    ds_printf("║  " CLR_GREEN "/r <room> <tx>" CLR_RESET " — send to room                  " CLR_CYAN "║\n");
    ds_printf("║  " CLR_GREEN "/history [u|#r]" CLR_RESET "— load chat history             " CLR_CYAN "║\n");
    ds_printf("║  " CLR_GREEN "/delchat <u|#r>" CLR_RESET "— delete chat or room history   " CLR_CYAN "║\n");
    ds_printf("║  " CLR_GREEN "/sendfile <t> <p>" CLR_RESET "— send file (DM or #room)      " CLR_CYAN "║\n");
    ds_printf("║  " CLR_GREEN "/getfile <id> [p]" CLR_RESET "— download file                " CLR_CYAN "║\n");
    ds_printf("║  " CLR_CYAN "? / /who" CLR_RESET "       — online users                  " CLR_CYAN "║\n");
    ds_printf("║  " CLR_YELLOW "##" CLR_RESET "             — logout                        " CLR_CYAN "║\n");
    ds_printf("║  " CLR_DIM "Ctrl+D" CLR_RESET "         — exit                          " CLR_CYAN "║\n");
    ds_printf("╚══════════════════════════════════════════════════╝\n" CLR_RESET);
    fflush(stdout);
    pthread_mutex_unlock(&self->io_mtx);
}

static void format_cli_body(const char *text, char *out, size_t out_size) {
    char stored[96];
    char orig[96];
    long fsize = 0;

    if (parse_file_marker(text, stored, sizeof(stored), &fsize, orig, sizeof(orig))) {
        char sz_str[32];
        format_file_size(fsize, sz_str, sizeof(sz_str));
        snprintf(out, out_size, "[FILE] %s (%s) — /getfile %s", orig, sz_str, stored);
        return;
    }
    char rauthor[MAX_NAME];
    char rsnip[64];
    const char *rbody = NULL;
    if (parse_reply_prefix(text, rauthor, sizeof(rauthor), rsnip, sizeof(rsnip), &rbody)) {
        snprintf(out, out_size, "[↳ %s: %s] %s", rauthor, rsnip, rbody);
        return;
    }

    copy_utf8_safe(out, out_size, text);
}

static void decrypt_cli_dm(DsCliClient *self, const char *cur_name, long my_id, uint64_t my_tok,
                           const char *peer, const char *raw_text,
                           char *out_buf, size_t out_size) {
    int ready = 0;
    unsigned char my_sk[E2E_SK_BYTES];
    pthread_mutex_lock(&self->mtx);
    ready = self->e2e_ready;
    if (ready) {
        memcpy(my_sk, self->my_sk, E2E_SK_BYTES);
    }
    pthread_mutex_unlock(&self->mtx);

    unsigned char peer_pk[E2E_PK_BYTES];
    if (ready &&
        client_ipc_fetch_pubkey(self->msqid, my_id, my_tok, self->reply_type + 1L, peer, peer_pk, NULL)) {
        if (e2e_tofu_verify(cur_name, peer, peer_pk) == E2E_TOFU_MISMATCH) {
            snprintf(out_buf, out_size,
                     "[! Key changed for %s (TOFU mismatch) — /trust %s to accept]",
                     peer, peer);
        } else if (e2e_decrypt_dm(raw_text, peer_pk, my_sk, out_buf, out_size) != 0) {
            snprintf(out_buf, out_size, "[Decryption failed]");
        }
    } else {
        snprintf(out_buf, out_size, "[Decryption failed]");
    }
    e2e_zero(my_sk, sizeof(my_sk));
}

static void *recv_worker(void *arg) {
    DsCliClient *self = (DsCliClient *)arg;
    struct qmsg msg;

    while (*self->running) {
        char cur_name[MAX_NAME];
        pthread_mutex_lock(&self->mtx);
        long my_id = self->my_id;
        uint64_t my_tok = self->session_token;
        snprintf(cur_name, sizeof(cur_name), "%.*s", MAX_NAME - 1, self->my_name);
        pthread_mutex_unlock(&self->mtx);

        if (my_id <= 0) {
            usleep(50000);
            continue;
        }

        ssize_t n = msgrcv(self->msqid, &msg, MSG_SIZE, my_id, IPC_NOWAIT);
        if (n >= 0) {
            char ts[24];
            if (msg.timestamp > 0) {
                format_timestamp_from((time_t)msg.timestamp, ts, sizeof(ts));
            } else {
                get_timestamp(ts, sizeof(ts));
            }

            if (msg.cmd == CMD_CHAT) {
                msg.sender_name[MAX_NAME - 1] = '\0';
                msg.text[MAX_TEXT - 1] = '\0';
                pthread_mutex_lock(&self->io_mtx);

                char dec_buf[MAX_TEXT];
                const char *show_text = msg.text;
                if (e2e_is_encrypted(msg.text)) {
                    decrypt_cli_dm(self, cur_name, my_id, my_tok, msg.sender_name, msg.text, dec_buf, sizeof(dec_buf));
                    show_text = dec_buf;
                }

                char body[MAX_TEXT + 64];
                format_cli_body(show_text, body, sizeof(body));
                ds_printf("\r\033[K" CLR_DIM "[%s] " CLR_RESET CLR_BOLD CLR_CYAN "%s" CLR_RESET ": %s\n",
                          ts, msg.sender_name, body);
                print_prompt_unlocked(cur_name);
                pthread_mutex_unlock(&self->io_mtx);

                client_ipc_send_ack(self->msqid, my_id, my_tok, msg.msg_id, msg.sender_name, cur_name);
            } else if (msg.cmd == CMD_HISTORY_ITEM) {
                msg.name[MAX_NAME - 1] = '\0';
                msg.sender_name[MAX_NAME - 1] = '\0';
                msg.text[MAX_TEXT - 1] = '\0';
                pthread_mutex_lock(&self->io_mtx);

                char dec_buf[MAX_TEXT];
                const char *show_text = msg.text;
                if (msg.target_id == 0 && e2e_is_encrypted(msg.text)) {
                    decrypt_cli_dm(self, cur_name, my_id, my_tok, msg.name, msg.text, dec_buf, sizeof(dec_buf));
                    show_text = dec_buf;
                }

                int is_out = (msg.sender_id & 1) != 0;
                const char *ed = ((msg.sender_id & 4) != 0) ? " (edited)" : "";
                char body[MAX_TEXT + 64];
                format_cli_body(show_text, body, sizeof(body));
                if (msg.target_id != 0) {
                    ds_printf("\r\033[K" CLR_DIM "[%s] " CLR_RESET CLR_YELLOW "[#%s] " CLR_CYAN "%s" CLR_RESET ": %s%s\n",
                              ts, msg.name, is_out ? "you" : msg.sender_name, body, ed);
                } else if (is_out) {
                    ds_printf("\r\033[K" CLR_DIM "[%s] " CLR_RESET CLR_GREEN "you -> %s" CLR_RESET ": %s%s\n",
                              ts, msg.name, body, ed);
                } else {
                    ds_printf("\r\033[K" CLR_DIM "[%s] " CLR_RESET CLR_CYAN "%s" CLR_RESET ": %s%s\n",
                              ts, msg.sender_name, body, ed);
                }
                print_prompt_unlocked(cur_name);
                pthread_mutex_unlock(&self->io_mtx);
            } else if (msg.cmd == CMD_ACK) {
                msg.sender_name[MAX_NAME - 1] = '\0';
                pthread_mutex_lock(&self->io_mtx);
                if (msg.msg_id == 0) {
                    ds_printf("\r\033[K" CLR_DIM "[%s] " CLR_RESET CLR_BLUE "✓✓ %s read your messages\n" CLR_RESET,
                              ts, msg.sender_name);
                } else {
                    ds_printf("\r\033[K" CLR_DIM "[%s] " CLR_RESET CLR_BLUE "✓ delivered to %s (#%ld)\n" CLR_RESET,
                              ts, msg.sender_name, msg.msg_id);
                }
                print_prompt_unlocked(cur_name);
                pthread_mutex_unlock(&self->io_mtx);
            } else if (msg.cmd == CMD_ROOM_MSG) {
                msg.name[MAX_NAME - 1] = '\0';
                msg.sender_name[MAX_NAME - 1] = '\0';
                msg.text[MAX_TEXT - 1] = '\0';
                pthread_mutex_lock(&self->io_mtx);
                if (strcmp(msg.sender_name, "arbiter") == 0) {
                    ds_printf("\r\033[K" CLR_DIM "[%s] " CLR_RESET CLR_CYAN "[#%s] * %s\n" CLR_RESET,
                              ts, msg.name, msg.text);
                } else {
                    char body[MAX_TEXT + 64];
                    format_cli_body(msg.text, body, sizeof(body));
                    ds_printf("\r\033[K" CLR_DIM "[%s] " CLR_RESET CLR_YELLOW "[#%s] " CLR_CYAN "%s" CLR_RESET ": %s\n",
                              ts, msg.name, msg.sender_name, body);
                }
                print_prompt_unlocked(cur_name);
                pthread_mutex_unlock(&self->io_mtx);

                if (strcmp(msg.sender_name, "arbiter") != 0) {
                    client_ipc_send_ack(self->msqid, my_id, my_tok, msg.msg_id, msg.sender_name, cur_name);
                }
            } else if (msg.cmd == CMD_ROOM_KICK) {
                msg.name[MAX_NAME - 1] = '\0';
                msg.sender_name[MAX_NAME - 1] = '\0';
                pthread_mutex_lock(&self->io_mtx);
                ds_printf("\r\033[K" CLR_DIM "[%s] " CLR_RESET CLR_RED "! You were kicked from #%s by %s\n" CLR_RESET,
                          ts, msg.name, msg.sender_name);
                print_prompt_unlocked(cur_name);
                pthread_mutex_unlock(&self->io_mtx);
            }
        } else {
            if (errno == ENOMSG) {
                usleep(50000);
            } else if (errno == EINTR) {
                continue;
            } else {
                pthread_mutex_lock(&self->io_mtx);
                ds_printf("\r\033[K" CLR_RED "Connection lost (arbiter stopped).\n" CLR_RESET);
                fflush(stdout);
                pthread_mutex_unlock(&self->io_mtx);
                *self->running = 0;
                break;
            }
        }
    }

    return NULL;
}

static void *heartbeat_worker(void *arg) {
    DsCliClient *self = (DsCliClient *)arg;
    int ticks = 0;

    while (*self->running) {
        usleep(100000);
        ticks++;
        if (ticks < self->cfg->heartbeat_interval * 10) {
            continue;
        }
        ticks = 0;

        pthread_mutex_lock(&self->mtx);
        long my_id = self->my_id;
        uint64_t my_tok = self->session_token;
        pthread_mutex_unlock(&self->mtx);

        if (my_id > 0) {
            if (client_ipc_send_heartbeat(self->msqid, my_id, my_tok, 0) < 0 && errno != EINTR) {
                *self->running = 0;
                break;
            }
        }
    }

    return NULL;
}

static void send_logout(DsCliClient *self) {
    pthread_mutex_lock(&self->mtx);
    long my_id = self->my_id;
    uint64_t my_tok = self->session_token;
    self->session_token = 0;
    self->my_id = 0;
    self->my_name[0] = '\0';
    self->e2e_ready = 0;
    e2e_zero(self->my_pk, sizeof(self->my_pk));
    e2e_zero(self->my_sk, sizeof(self->my_sk));
    pthread_mutex_unlock(&self->mtx);

    client_ipc_send_logout(self->msqid, my_id, my_tok, self->reply_type);
}

static int cli_send_and_wait(DsCliClient *self, struct qmsg *req, struct qmsg *rep) {
    drain_type(self->msqid, self->reply_type);
    int rc = msgsnd(self->msqid, req, MSG_SIZE, 0);
    e2e_zero(req, sizeof(*req));
    if (rc < 0) {
        perror("msgsnd");
        return -1;
    }
    if (ipc_wait_reply(self->msqid, self->reply_type, rep, 500) < 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! No response from arbiter.\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 1;
    }
    rep->text[MAX_TEXT - 1] = '\0';
    return 0;
}

static int cli_require_login(DsCliClient *self, long *out_id, uint64_t *out_tok, char *out_name) {
    pthread_mutex_lock(&self->mtx);
    long id = self->my_id;
    uint64_t tok = self->session_token;
    if (out_name != NULL) {
        snprintf(out_name, MAX_NAME, "%.*s", MAX_NAME - 1, self->my_name);
    }
    pthread_mutex_unlock(&self->mtx);

    if (id <= 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Login first\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }
    if (out_id != NULL) *out_id = id;
    if (out_tok != NULL) *out_tok = tok;
    return 1;
}

static int cli_handle_who(DsCliClient *self) {
    long cur_id = 0;
    uint64_t cur_tok = 0;
    if (!cli_require_login(self, &cur_id, &cur_tok, NULL)) {
        return 0;
    }
    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.mtype = ARBITER_TYPE;
    req.cmd = CMD_WHO;
    req.sender_id = cur_id;
    req.session_token = cur_tok;
    req.reply_type = self->reply_type;

    struct qmsg rep;
    int wrc = cli_send_and_wait(self, &req, &rep);
    if (wrc < 0) return -1;
    if (wrc == 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_CYAN "* Online (%ld): %s\n" CLR_RESET,
                  rep.target_id, rep.text[0] != '\0' ? rep.text : "none");
        pthread_mutex_unlock(&self->io_mtx);
    }
    return 0;
}

static int cli_handle_history(DsCliClient *self, const char *line) {
    long cur_id = 0;
    uint64_t cur_tok = 0;
    if (!cli_require_login(self, &cur_id, &cur_tok, NULL)) {
        return 0;
    }
    const char *filter = (strlen(line) > 9) ? (line + 9) : "";
    while (*filter == ' ') {
        filter++;
    }
    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.mtype = ARBITER_TYPE;
    req.cmd = CMD_HISTORY;
    req.sender_id = cur_id;
    req.reply_type = 0;
    req.session_token = cur_tok;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, filter);
    msgsnd(self->msqid, &req, MSG_SIZE, 0);
    return 0;
}

static int cli_handle_delchat(DsCliClient *self, const char *line) {
    long cur_id = 0;
    uint64_t cur_tok = 0;
    if (!cli_require_login(self, &cur_id, &cur_tok, NULL)) {
        return 0;
    }
    const char *target = line + 9;
    while (*target == ' ') {
        target++;
    }
    if (*target == '\0') {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_YELLOW "! Format: /delchat <user|#room>\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }
    int is_room = (*target == '#');
    if (is_room) {
        target++;
    }
    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.mtype = ARBITER_TYPE;
    req.cmd = is_room ? CMD_DELETE_ROOM : CMD_DELETE_CHAT;
    req.sender_id = cur_id;
    req.reply_type = self->reply_type;
    req.session_token = cur_tok;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, target);

    struct qmsg rep;
    int wrc = cli_send_and_wait(self, &req, &rep);
    if (wrc < 0) return -1;
    if (wrc == 0) {
        pthread_mutex_lock(&self->io_mtx);
        if (rep.target_id > 0) {
            ds_printf(CLR_YELLOW "* Deleted %s %s\n" CLR_RESET, is_room ? "room" : "chat", target);
        } else {
            ds_printf(CLR_RED "! Delete failed: %s\n" CLR_RESET, rep.text);
        }
        pthread_mutex_unlock(&self->io_mtx);
    }
    return 0;
}

static int cli_handle_sendfile(DsCliClient *self, const char *line) {
    long cur_id = 0;
    uint64_t cur_tok = 0;
    char cur_name[MAX_NAME];
    if (!cli_require_login(self, &cur_id, &cur_tok, cur_name)) {
        return 0;
    }
    const char *p = line + 10;
    while (*p == ' ') p++;
    const char *sp = strchr(p, ' ');
    if (sp == NULL || sp == p || sp[1] == '\0') {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_YELLOW "! Format: /sendfile <user|#room> <filepath>\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    char target[MAX_NAME];
    size_t tlen = (size_t)(sp - p);
    if (tlen >= MAX_NAME) tlen = MAX_NAME - 1;
    memcpy(target, p, tlen);
    target[tlen] = '\0';

    const char *fpath = sp + 1;
    while (*fpath == ' ') fpath++;

    long fsize = 0;
    char err[64] = "";
    int shmid = shm_alloc_from_file(fpath, self->cfg->ipc_mode, &fsize, err, sizeof(err));
    if (shmid < 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! File error: %s\n" CLR_RESET, err);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    char fname[64];
    sanitize_filename(fpath, fname, sizeof(fname));

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.mtype = ARBITER_TYPE;
    req.cmd = CMD_FILE_SEND;
    req.sender_id = cur_id;
    req.msg_id = self->next_msg_id++;
    req.reply_type = self->reply_type;
    req.session_token = cur_tok;
    req.target_id = shmid;
    req.timestamp = fsize;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, target);
    snprintf(req.sender_name, sizeof(req.sender_name), "%.*s", MAX_NAME - 1, cur_name);
    snprintf(req.text, sizeof(req.text), "%.*s", MAX_TEXT - 1, fname);

    struct qmsg rep;
    int wrc = cli_send_and_wait(self, &req, &rep);
    if (wrc != 0) {
        shmctl(shmid, IPC_RMID, NULL);
        return (wrc < 0) ? -1 : 0;
    }

    pthread_mutex_lock(&self->io_mtx);
    if (rep.target_id < 0) {
        ds_printf(CLR_RED "! Send file failed: %s\n" CLR_RESET, rep.text);
    } else {
        char sz_str[32];
        format_file_size(fsize, sz_str, sizeof(sz_str));
        ds_printf(CLR_GREEN "* File sent to %s: %s (%s)\n" CLR_RESET, target, fname, sz_str);
    }
    pthread_mutex_unlock(&self->io_mtx);
    return 0;
}

static int cli_handle_getfile(DsCliClient *self, const char *line) {
    long cur_id = 0;
    uint64_t cur_tok = 0;
    if (!cli_require_login(self, &cur_id, &cur_tok, NULL)) {
        return 0;
    }
    const char *p = line + 9;
    while (*p == ' ') p++;
    if (*p == '\0') {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_YELLOW "! Format: /getfile <file_id> [dest_path]\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    char file_id[96];
    char dest_path[256];
    const char *sp = strchr(p, ' ');
    if (sp != NULL) {
        size_t flen = (size_t)(sp - p);
        if (flen >= sizeof(file_id)) flen = sizeof(file_id) - 1;
        memcpy(file_id, p, flen);
        file_id[flen] = '\0';
        const char *dp = sp + 1;
        while (*dp == ' ') dp++;
        snprintf(dest_path, sizeof(dest_path), "%.*s", (int)sizeof(dest_path) - 1, dp);
    } else {
        snprintf(file_id, sizeof(file_id), "%.*s", (int)sizeof(file_id) - 1, p);
        mkdir(DOWNLOADS_DIR, 0755);
        snprintf(dest_path, sizeof(dest_path), "%s/%s", DOWNLOADS_DIR, file_id);
    }

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.mtype = ARBITER_TYPE;
    req.cmd = CMD_FILE_GET;
    req.sender_id = cur_id;
    req.reply_type = self->reply_type;
    req.session_token = cur_tok;
    snprintf(req.text, sizeof(req.text), "%.*s", MAX_TEXT - 1, file_id);

    struct qmsg rep;
    int wrc = cli_send_and_wait(self, &req, &rep);
    if (wrc < 0) return -1;
    if (wrc == 0) {
        if (rep.target_id < 0) {
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_RED "! Download failed: %s\n" CLR_RESET, rep.text);
            pthread_mutex_unlock(&self->io_mtx);
        } else if (shm_save_to_file((int)rep.target_id, rep.timestamp, dest_path) == 0) {
            char sz_str[32];
            format_file_size(rep.timestamp, sz_str, sizeof(sz_str));
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_GREEN "* Saved to %s (%s)\n" CLR_RESET, dest_path, sz_str);
            pthread_mutex_unlock(&self->io_mtx);
        } else {
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_RED "! Failed to write %s\n" CLR_RESET, dest_path);
            pthread_mutex_unlock(&self->io_mtx);
        }
    }
    return 0;
}

static int cli_handle_rooms(DsCliClient *self) {
    long cur_id = 0;
    uint64_t cur_tok = 0;
    if (!cli_require_login(self, &cur_id, &cur_tok, NULL)) {
        return 0;
    }
    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.mtype = ARBITER_TYPE;
    req.cmd = CMD_ROOM_LIST;
    req.sender_id = cur_id;
    req.reply_type = self->reply_type;
    req.session_token = cur_tok;

    struct qmsg rep;
    int wrc = cli_send_and_wait(self, &req, &rep);
    if (wrc < 0) return -1;
    if (wrc == 0) {
        pthread_mutex_lock(&self->io_mtx);
        if (rep.target_id <= 0) {
            ds_printf(CLR_CYAN "* No active rooms\n" CLR_RESET);
        } else {
            ds_printf(CLR_CYAN "* Rooms (%ld, * = joined): %s\n" CLR_RESET, rep.target_id, rep.text);
        }
        pthread_mutex_unlock(&self->io_mtx);
    }
    return 0;
}

static int cli_handle_room_join_leave(DsCliClient *self, const char *line, int is_join) {
    long cur_id = 0;
    uint64_t cur_tok = 0;
    if (!cli_require_login(self, &cur_id, &cur_tok, NULL)) {
        return 0;
    }
    const char *rname = line + (is_join ? 6 : 7);
    while (*rname == ' ') rname++;

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.mtype = ARBITER_TYPE;
    req.cmd = is_join ? CMD_ROOM_JOIN : CMD_ROOM_LEAVE;
    req.sender_id = cur_id;
    req.reply_type = self->reply_type;
    req.session_token = cur_tok;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 2, rname);

    struct qmsg rep;
    int wrc = cli_send_and_wait(self, &req, &rep);
    if (wrc < 0) return -1;
    if (wrc == 0) {
        pthread_mutex_lock(&self->io_mtx);
        if (rep.target_id > 0) {
            ds_printf(CLR_GREEN "* Room #%s: %s\n" CLR_RESET, rname, rep.text);
        } else {
            ds_printf(CLR_RED "! Room error: %s\n" CLR_RESET, rep.text);
        }
        pthread_mutex_unlock(&self->io_mtx);
    }
    return 0;
}

static int cli_handle_room_msg(DsCliClient *self, const char *line) {
    const char *p = line + 3;
    while (*p == ' ') p++;
    const char *sp = strchr(p, ' ');
    if (sp == NULL || sp == p || sp[1] == '\0') {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_YELLOW "! Format: /r <room> <message>\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    char rname[MAX_NAME];
    size_t rlen = (size_t)(sp - p);
    if (rlen >= MAX_NAME - 1) rlen = MAX_NAME - 2;
    memcpy(rname, p, rlen);
    rname[rlen] = '\0';
    const char *text = sp + 1;

    long cur_id = 0;
    uint64_t cur_tok = 0;
    if (!cli_require_login(self, &cur_id, &cur_tok, NULL)) {
        return 0;
    }
    long msg_id = self->next_msg_id++;

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.mtype = ARBITER_TYPE;
    req.cmd = CMD_ROOM_MSG;
    req.sender_id = cur_id;
    req.msg_id = msg_id;
    req.reply_type = self->reply_type;
    req.session_token = cur_tok;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 2, rname);
    copy_utf8_safe(req.text, sizeof(req.text), text);

    struct qmsg rep;
    int wrc = cli_send_and_wait(self, &req, &rep);
    if (wrc < 0) return -1;
    if (wrc == 0) {
        pthread_mutex_lock(&self->io_mtx);
        if (rep.target_id >= 0) {
            ds_printf(CLR_DIM "  -> [#%s] sent (online recipients: %ld)\n" CLR_RESET, rname, rep.target_id);
        } else {
            ds_printf(CLR_RED "! Room send failed: %s\n" CLR_RESET, rep.text);
        }
        pthread_mutex_unlock(&self->io_mtx);
    }
    return 0;
}

static void cli_handle_trust(DsCliClient *self, const char *line) {
    const char *peer = line + 7;
    while (*peer == ' ') peer++;

    long cur_id = 0;
    uint64_t cur_tok = 0;
    char cur_name[MAX_NAME];
    if (!cli_require_login(self, &cur_id, &cur_tok, cur_name)) {
        return;
    }
    if (*peer == '\0') {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_YELLOW "! Format: /trust <user>\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return;
    }
    unsigned char peer_pk[E2E_PK_BYTES];
    if (client_ipc_fetch_pubkey(self->msqid, cur_id, cur_tok, self->reply_type, peer, peer_pk, NULL) &&
        e2e_tofu_trust(cur_name, peer, peer_pk) == 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_GREEN "* Trusted new public key for %s\n" CLR_RESET, peer);
        pthread_mutex_unlock(&self->io_mtx);
    } else {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Failed to trust key for %s\n" CLR_RESET, peer);
        pthread_mutex_unlock(&self->io_mtx);
    }
}

static int cli_handle_auth(DsCliClient *self, const char *line) {
    int is_login = (line[0] == '@');
    const char *p = line + 1;

    pthread_mutex_lock(&self->mtx);
    long cur_id = self->my_id;
    pthread_mutex_unlock(&self->mtx);
    if (cur_id > 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Already logged in, use ## first\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    const char *sp = strchr(p, ' ');
    if (sp == NULL || sp == p || sp[1] == '\0') {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_YELLOW "! Format: #<name> <pass> | @<name> <pass>\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    char name[MAX_NAME];
    size_t nlen = (size_t)(sp - p);
    if (nlen >= MAX_NAME) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Invalid username\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }
    memcpy(name, p, nlen);
    name[nlen] = '\0';

    const char *pass = sp + 1;
    if (strchr(name, '#') != NULL || strchr(name, ',') != NULL || strlen(pass) >= MAX_PASS) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Invalid username or password\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.mtype = ARBITER_TYPE;
    req.cmd = is_login ? CMD_LOGIN : CMD_REGISTER;
    req.reply_type = self->reply_type;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, name);
    snprintf(req.text, sizeof(req.text), "%.*s", MAX_PASS - 1, pass);

    struct qmsg rep;
    int wrc = cli_send_and_wait(self, &req, &rep);
    if (wrc < 0) return -1;
    if (wrc > 0) return 0;

    if (rep.target_id > 0) {
        pthread_mutex_lock(&self->mtx);
        self->my_id = rep.target_id;
        self->next_msg_id = 1;
        snprintf(self->my_name, sizeof(self->my_name), "%.*s", MAX_NAME - 1, name);
        self->session_token = rep.session_token;
        pthread_mutex_unlock(&self->mtx);

        if (rep.sender_id == 0) {
            unsigned char pk[E2E_PK_BYTES];
            unsigned char sk[E2E_SK_BYTES];
            if (e2e_load_or_create_keypair(name, pk, sk, NULL) == 0) {
                pthread_mutex_lock(&self->mtx);
                memcpy(self->my_pk, pk, E2E_PK_BYTES);
                memcpy(self->my_sk, sk, E2E_SK_BYTES);
                self->e2e_ready = 1;
                pthread_mutex_unlock(&self->mtx);

                client_ipc_send_pubkey_set(self->msqid, rep.target_id, rep.session_token, pk);
            }
            e2e_zero(pk, sizeof(pk));
            e2e_zero(sk, sizeof(sk));
        }

        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_GREEN "* %s as %s%s (id=%ld)\n" CLR_RESET,
                  is_login ? "Logged in" : "Registered",
                  name,
                  rep.sender_id != 0 ? " [DEBUG]" : "",
                  rep.target_id);
        pthread_mutex_unlock(&self->io_mtx);
    } else {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! %s failed: %s\n" CLR_RESET,
                  is_login ? "Login" : "Registration", rep.text);
        pthread_mutex_unlock(&self->io_mtx);
    }
    return 0;
}

static int cli_handle_dm(DsCliClient *self, char *line, char *sep) {
    pthread_mutex_lock(&self->mtx);
    long cur_id = self->my_id;
    uint64_t cur_tok = self->session_token;
    char cur_name[MAX_NAME];
    snprintf(cur_name, sizeof(cur_name), "%.*s", MAX_NAME - 1, self->my_name);
    pthread_mutex_unlock(&self->mtx);

    if (cur_id <= 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Login first with @<name> <pass> or #<name> <pass>\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    *sep = '\0';
    const char *target_name = line;
    const char *text = sep + 1;

    if (strcmp(target_name, cur_name) == 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Cannot send message to yourself\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }
    if (strcasecmp(target_name, "arbiter") == 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Cannot send message to arbiter\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    long msg_id = self->next_msg_id++;
    char ts[16];
    get_timestamp(ts, sizeof(ts));

    struct qmsg chat;
    memset(&chat, 0, sizeof(chat));
    chat.mtype = ARBITER_TYPE;
    chat.cmd = CMD_CHAT;
    chat.sender_id = cur_id;
    chat.msg_id = msg_id;
    chat.reply_type = self->reply_type;
    chat.session_token = cur_tok;
    snprintf(chat.name, sizeof(chat.name), "%.*s", MAX_NAME - 1, target_name);
    snprintf(chat.sender_name, sizeof(chat.sender_name), "%.*s", MAX_NAME - 1, cur_name);

    int e2e_ok = 0;
    unsigned char my_sk[E2E_SK_BYTES];
    pthread_mutex_lock(&self->mtx);
    e2e_ok = self->e2e_ready;
    if (e2e_ok) {
        memcpy(my_sk, self->my_sk, E2E_SK_BYTES);
    }
    pthread_mutex_unlock(&self->mtx);

    int is_dbg_pair = is_debug_username(cur_name) || is_debug_username(target_name);
    unsigned char peer_pk[E2E_PK_BYTES];
    if (!is_dbg_pair) {
        if (!e2e_ok ||
            !client_ipc_fetch_pubkey(self->msqid, cur_id, cur_tok, self->reply_type, target_name, peer_pk, NULL)) {
            e2e_zero(my_sk, sizeof(my_sk));
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_RED "! Recipient public key unavailable; message not sent in plaintext\n" CLR_RESET);
            pthread_mutex_unlock(&self->io_mtx);
            return 0;
        }
        int tofu = e2e_tofu_verify(cur_name, target_name, peer_pk);
        if (tofu == E2E_TOFU_MISMATCH) {
            e2e_zero(my_sk, sizeof(my_sk));
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_RED "! WARNING: public key for %s changed (TOFU mismatch)! Use /trust %s to accept\n" CLR_RESET,
                      target_name, target_name);
            pthread_mutex_unlock(&self->io_mtx);
            return 0;
        }
        if (e2e_encrypt_dm(text, peer_pk, my_sk, chat.text, sizeof(chat.text)) != 0) {
            e2e_zero(my_sk, sizeof(my_sk));
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_RED "! Message too long for encryption (max ~719 bytes)\n" CLR_RESET);
            pthread_mutex_unlock(&self->io_mtx);
            return 0;
        }
        e2e_zero(my_sk, sizeof(my_sk));
    } else {
        e2e_zero(my_sk, sizeof(my_sk));
        copy_utf8_safe(chat.text, sizeof(chat.text), text);
    }

    struct qmsg rep;
    int wrc = cli_send_and_wait(self, &chat, &rep);
    if (wrc < 0) return -1;
    if (wrc > 0) return 0;

    pthread_mutex_lock(&self->io_mtx);
    if (rep.target_id < 0) {
        ds_printf(CLR_RED "! Send failed: %s\n" CLR_RESET, rep.text);
    } else {
        if (self->interactive) {
            ds_printf("\033[1A\r\033[K");
        }
        if (rep.target_id > 0) {
            ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_GREEN "you -> %s (#%ld)" CLR_RESET ": %s\n",
                      ts, target_name, msg_id, text);
        } else {
            ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_YELLOW "you -> %s (#%ld, offline, saved)" CLR_RESET ": %s\n",
                      ts, target_name, msg_id, text);
        }
    }
    pthread_mutex_unlock(&self->io_mtx);
    return 0;
}

DsCliClient *ds_cli_client_create(int msqid, const struct server_config *cfg,
                                  volatile sig_atomic_t *running_flag) {
    if (msqid < 0 || cfg == NULL || running_flag == NULL) {
        return NULL;
    }
    DsCliClient *self = calloc(1, sizeof(*self));
    if (self == NULL) {
        return NULL;
    }
    self->msqid = msqid;
    self->cfg = cfg;
    self->running = running_flag;
    self->reply_type = REPLY_BASE + (long)getpid() * 2L;
    self->next_msg_id = 1;
    self->interactive = isatty(STDIN_FILENO);
    pthread_mutex_init(&self->mtx, NULL);
    pthread_mutex_init(&self->io_mtx, NULL);
    return self;
}

int ds_cli_client_run(DsCliClient *self) {
    if (self == NULL) {
        return 1;
    }
    pthread_t t_recv;
    pthread_t t_hb;
    if (pthread_create(&t_recv, NULL, recv_worker, self) != 0) {
        perror("pthread_create");
        return 1;
    }
    if (pthread_create(&t_hb, NULL, heartbeat_worker, self) != 0) {
        *self->running = 0;
        pthread_join(t_recv, NULL);
        perror("pthread_create");
        return 1;
    }

    print_client_banner(self);
    print_prompt(self);

    char line[MAX_NAME + MAX_TEXT + 4];
    while (*self->running && fgets(line, sizeof(line), stdin) != NULL) {
        line[strcspn(line, "\n")] = '\0';
        if (line[0] == '\0') {
            print_prompt(self);
            continue;
        }

        int rc = 0;
        if (strcmp(line, "?") == 0 || strcasecmp(line, "/who") == 0) {
            rc = cli_handle_who(self);
        } else if (strcasecmp(line, "/history") == 0 || strncasecmp(line, "/history ", 9) == 0) {
            rc = cli_handle_history(self, line);
        } else if (strncasecmp(line, "/delchat ", 9) == 0) {
            rc = cli_handle_delchat(self, line);
        } else if (strncasecmp(line, "/sendfile ", 10) == 0) {
            rc = cli_handle_sendfile(self, line);
        } else if (strncasecmp(line, "/getfile ", 9) == 0) {
            rc = cli_handle_getfile(self, line);
        } else if (strcasecmp(line, "/rooms") == 0) {
            rc = cli_handle_rooms(self);
        } else if (strncasecmp(line, "/join ", 6) == 0) {
            rc = cli_handle_room_join_leave(self, line, 1);
        } else if (strncasecmp(line, "/leave ", 7) == 0) {
            rc = cli_handle_room_join_leave(self, line, 0);
        } else if (strncasecmp(line, "/r ", 3) == 0) {
            rc = cli_handle_room_msg(self, line);
        } else if (strncasecmp(line, "/trust ", 7) == 0) {
            cli_handle_trust(self, line);
        } else if (strcmp(line, "##") == 0) {
            pthread_mutex_lock(&self->mtx);
            long cur_id = self->my_id;
            pthread_mutex_unlock(&self->mtx);
            if (cur_id > 0) {
                send_logout(self);
                pthread_mutex_lock(&self->io_mtx);
                ds_printf(CLR_YELLOW "* Logged out\n" CLR_RESET);
                pthread_mutex_unlock(&self->io_mtx);
            } else {
                pthread_mutex_lock(&self->io_mtx);
                ds_printf(CLR_RED "! Not logged in\n" CLR_RESET);
                pthread_mutex_unlock(&self->io_mtx);
            }
        } else if (line[0] == '#' || line[0] == '@') {
            rc = cli_handle_auth(self, line);
        } else {
            char *sep = strchr(line, '#');
            if (sep != NULL && sep != line) {
                rc = cli_handle_dm(self, line, sep);
            } else {
                pthread_mutex_lock(&self->io_mtx);
                ds_printf(CLR_YELLOW "! Format: #<name> <pass> | @<name> <pass> | <name>#<message> | /history | /delchat | ? | ##\n" CLR_RESET);
                pthread_mutex_unlock(&self->io_mtx);
            }
        }

        if (rc < 0) {
            break;
        }
        print_prompt(self);
    }

    send_logout(self);
    *self->running = 0;
    pthread_join(t_recv, NULL);
    pthread_join(t_hb, NULL);
    ds_printf("\n");
    return 0;
}

void ds_cli_client_destroy(DsCliClient *self) {
    if (self == NULL) {
        return;
    }
    e2e_zero(self->my_pk, sizeof(self->my_pk));
    e2e_zero(self->my_sk, sizeof(self->my_sk));
    pthread_mutex_destroy(&self->mtx);
    pthread_mutex_destroy(&self->io_mtx);
    free(self);
}
