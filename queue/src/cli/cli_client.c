#define _DEFAULT_SOURCE

#include "cli/cli_client.h"
#include "common/crypto.h"
#include "common/log_util.h"
#include "common/protocol.h"

#include <ctype.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

struct cli_file_meta {
    char stored[96];
    char orig[96];
    char peer[MAX_NAME];
    int is_e2e;
    int is_outgoing;
};

struct cli_msg_meta {
    long msg_id;
    int is_room;
    int is_outgoing;
    char peer[MAX_NAME];
    char sender[MAX_NAME];
    char raw_text[MAX_TEXT];
};

struct cli_room_meta {
    char name[MAX_NAME];
    char owner[MAX_NAME];
    char topic[MAX_TEXT];
    char pinned[MAX_TEXT];
};

struct DsCliClient {
    const struct server_config *cfg;
    volatile sig_atomic_t *running;
    DsClientConn *conn;
    long my_id;
    uint64_t session_token;
    int is_debug;
    int theme_idx;
    long next_msg_id;
    char my_name[MAX_NAME];
    int e2e_ready;
    unsigned char my_pk[E2E_PK_BYTES];
    unsigned char my_sk[E2E_SK_BYTES];
    struct cli_file_meta *files;
    int file_count;
    int file_cap;
    struct cli_msg_meta *msgs;
    int msg_count;
    int msg_cap;
    struct cli_room_meta *rooms;
    int room_count;
    int room_cap;
    uint64_t session_gen;
    _Atomic int conn_lost;
    pthread_mutex_t mtx;
    pthread_mutex_t io_mtx;
    int interactive;
};

static const char *skip_ws(const char *s) {
    while (s != NULL && *s != '\0' && (*s == ' ' || *s == '\t')) {
        s++;
    }
    return s;
}

static int parse_target_arg(const char *tok, char *name_out, size_t name_sz, int *is_room_out) {
    if (tok == NULL || tok[0] == '\0' || name_out == NULL || name_sz == 0) {
        return -1;
    }
    int is_room = (tok[0] == '#') ? 1 : 0;
    const char *raw = is_room ? (tok + 1) : tok;
    if (raw[0] == '\0' || strlen(raw) >= name_sz) {
        return -1;
    }
    snprintf(name_out, name_sz, "%s", raw);
    if (is_room_out != NULL) {
        *is_room_out = is_room;
    }
    return 0;
}

static int split_token(const char *s, char *tok_out, size_t tok_sz, const char **rest_out) {
    s = skip_ws(s);
    if (s == NULL || *s == '\0') {
        return -1;
    }
    const char *sp = s;
    while (*sp != '\0' && *sp != ' ' && *sp != '\t') {
        sp++;
    }
    size_t len = (size_t)(sp - s);
    if (len == 0 || len >= tok_sz) {
        return -1;
    }
    memcpy(tok_out, s, len);
    tok_out[len] = '\0';
    if (rest_out != NULL) {
        *rest_out = skip_ws(sp);
    }
    return 0;
}

static void cli_track_file(DsCliClient *self, const char *stored, const char *orig,
                           const char *peer, int is_e2e, int is_outgoing) {
    if (self == NULL || stored == NULL || stored[0] == '\0') {
        return;
    }
    pthread_mutex_lock(&self->mtx);
    if (self->my_id <= 0) {
        pthread_mutex_unlock(&self->mtx);
        return;
    }
    int idx = -1;
    for (int i = 0; i < self->file_count; i++) {
        if (strcmp(self->files[i].stored, stored) == 0) {
            idx = i;
            break;
        }
    }
    if (idx < 0) {
        if (self->file_count >= self->file_cap) {
            struct cli_file_meta *nb = ds_grow_array(
                self->files, &self->file_cap, self->file_count + 1, 32, sizeof(*self->files));
            if (nb == NULL) {
                pthread_mutex_unlock(&self->mtx);
                return;
            }
            self->files = nb;
        }
        idx = self->file_count++;
    }
    snprintf(self->files[idx].stored, sizeof(self->files[idx].stored), "%s", stored);
    snprintf(self->files[idx].orig, sizeof(self->files[idx].orig), "%s", orig != NULL ? orig : "");
    snprintf(self->files[idx].peer, sizeof(self->files[idx].peer), "%s", peer != NULL ? peer : "");
    self->files[idx].is_e2e = is_e2e;
    self->files[idx].is_outgoing = is_outgoing;
    pthread_mutex_unlock(&self->mtx);
}

static int cli_find_tracked_file(DsCliClient *self, const char *stored,
                                 char *orig_out, size_t orig_sz,
                                 char *peer_out, size_t peer_sz,
                                 int *is_e2e_out, int *is_outgoing_out) {
    if (orig_out != NULL && orig_sz > 0) orig_out[0] = '\0';
    if (peer_out != NULL && peer_sz > 0) peer_out[0] = '\0';
    if (is_e2e_out != NULL) *is_e2e_out = 0;
    if (is_outgoing_out != NULL) *is_outgoing_out = 0;
    if (self == NULL || stored == NULL || stored[0] == '\0') {
        return 0;
    }
    int found = 0;
    pthread_mutex_lock(&self->mtx);
    for (int i = 0; i < self->file_count; i++) {
        if (strcmp(self->files[i].stored, stored) == 0) {
            if (orig_out != NULL && orig_sz > 0) {
                snprintf(orig_out, orig_sz, "%s", self->files[i].orig);
            }
            if (peer_out != NULL && peer_sz > 0) {
                snprintf(peer_out, peer_sz, "%s", self->files[i].peer);
            }
            if (is_e2e_out != NULL) {
                *is_e2e_out = self->files[i].is_e2e;
            }
            if (is_outgoing_out != NULL) {
                *is_outgoing_out = self->files[i].is_outgoing;
            }
            found = 1;
            break;
        }
    }
    pthread_mutex_unlock(&self->mtx);
    return found;
}

static void cli_track_msg(DsCliClient *self, long msg_id, int is_room, int is_outgoing,
                          const char *peer, const char *sender, const char *raw_text) {
    if (self == NULL || msg_id <= 0 || peer == NULL || peer[0] == '\0') {
        return;
    }
    pthread_mutex_lock(&self->mtx);
    if (self->my_id <= 0) {
        pthread_mutex_unlock(&self->mtx);
        return;
    }
    int idx = -1;
    for (int i = 0; i < self->msg_count; i++) {
        if (self->msgs[i].msg_id == msg_id && self->msgs[i].is_room == is_room &&
            strcmp(self->msgs[i].peer, peer) == 0) {
            idx = i;
            break;
        }
    }
    if (idx < 0) {
        if (self->msg_count >= self->msg_cap) {
            struct cli_msg_meta *nb = ds_grow_array(
                self->msgs, &self->msg_cap, self->msg_count + 1, 64, sizeof(*self->msgs));
            if (nb == NULL) {
                pthread_mutex_unlock(&self->mtx);
                return;
            }
            self->msgs = nb;
        }
        idx = self->msg_count++;
    }
    self->msgs[idx].msg_id = msg_id;
    self->msgs[idx].is_room = is_room;
    self->msgs[idx].is_outgoing = is_outgoing;
    snprintf(self->msgs[idx].peer, sizeof(self->msgs[idx].peer), "%.*s", MAX_NAME - 1, peer);
    snprintf(self->msgs[idx].sender, sizeof(self->msgs[idx].sender), "%.*s",
             MAX_NAME - 1, sender != NULL ? sender : "");
    copy_utf8_safe(self->msgs[idx].raw_text, sizeof(self->msgs[idx].raw_text),
                   raw_text != NULL ? raw_text : "");
    pthread_mutex_unlock(&self->mtx);
}

static int cli_lookup_msg(DsCliClient *self, const char *peer, int is_room, long msg_id,
                          struct cli_msg_meta *out) {
    if (self == NULL || peer == NULL || msg_id <= 0 || out == NULL) {
        return 0;
    }
    int found = 0;
    pthread_mutex_lock(&self->mtx);
    for (int i = 0; i < self->msg_count; i++) {
        if (self->msgs[i].msg_id == msg_id && self->msgs[i].is_room == is_room &&
            strcmp(self->msgs[i].peer, peer) == 0) {
            *out = self->msgs[i];
            found = 1;
            break;
        }
    }
    pthread_mutex_unlock(&self->mtx);
    return found;
}

static void cli_update_tracked_msg_text(DsCliClient *self, const char *peer, int is_room,
                                        long msg_id, const char *new_raw) {
    if (self == NULL || peer == NULL || msg_id <= 0 || new_raw == NULL) {
        return;
    }
    pthread_mutex_lock(&self->mtx);
    if (self->my_id <= 0) {
        pthread_mutex_unlock(&self->mtx);
        return;
    }
    for (int i = 0; i < self->msg_count; i++) {
        if (self->msgs[i].msg_id == msg_id && self->msgs[i].is_room == is_room &&
            strcmp(self->msgs[i].peer, peer) == 0) {
            copy_utf8_safe(self->msgs[i].raw_text, sizeof(self->msgs[i].raw_text), new_raw);
            break;
        }
    }
    pthread_mutex_unlock(&self->mtx);
}

static void cli_remove_tracked_msg(DsCliClient *self, const char *peer, int is_room, long msg_id) {
    if (self == NULL || peer == NULL || msg_id <= 0) {
        return;
    }
    pthread_mutex_lock(&self->mtx);
    if (self->my_id <= 0) {
        pthread_mutex_unlock(&self->mtx);
        return;
    }
    for (int i = 0; i < self->msg_count; i++) {
        if (self->msgs[i].msg_id == msg_id && self->msgs[i].is_room == is_room &&
            strcmp(self->msgs[i].peer, peer) == 0) {
            self->msgs[i] = self->msgs[--self->msg_count];
            break;
        }
    }
    pthread_mutex_unlock(&self->mtx);
}

static int cli_update_room_meta(DsCliClient *self, const char *room, const char *owner,
                                long field_type, const char *val) {
    if (self == NULL || room == NULL || room[0] == '\0') {
        return 0;
    }
    int changed = 0;
    pthread_mutex_lock(&self->mtx);
    if (self->my_id <= 0) {
        pthread_mutex_unlock(&self->mtx);
        return 0;
    }
    int idx = -1;
    for (int i = 0; i < self->room_count; i++) {
        if (strcmp(self->rooms[i].name, room) == 0) {
            idx = i;
            break;
        }
    }
    if (idx < 0) {
        if (self->room_count >= self->room_cap) {
            struct cli_room_meta *nb = ds_grow_array(
                self->rooms, &self->room_cap, self->room_count + 1, 16, sizeof(*self->rooms));
            if (nb == NULL) {
                pthread_mutex_unlock(&self->mtx);
                return 0;
            }
            self->rooms = nb;
        }
        idx = self->room_count++;
        memset(&self->rooms[idx], 0, sizeof(self->rooms[idx]));
        snprintf(self->rooms[idx].name, sizeof(self->rooms[idx].name), "%.*s", MAX_NAME - 1, room);
    }
    if (owner != NULL && owner[0] != '\0') {
        snprintf(self->rooms[idx].owner, sizeof(self->rooms[idx].owner), "%.*s", MAX_NAME - 1, owner);
    }
    const char *v = (val != NULL) ? val : "";
    if (field_type == 0) {
        if (strcmp(self->rooms[idx].topic, v) != 0) {
            copy_utf8_safe(self->rooms[idx].topic, sizeof(self->rooms[idx].topic), v);
            changed = (v[0] != '\0');
        }
    } else if (field_type == 1) {
        if (strcmp(self->rooms[idx].pinned, v) != 0) {
            copy_utf8_safe(self->rooms[idx].pinned, sizeof(self->rooms[idx].pinned), v);
            changed = (v[0] != '\0');
        }
    }
    pthread_mutex_unlock(&self->mtx);
    return changed;
}

static int cli_get_room_meta(DsCliClient *self, const char *room, struct cli_room_meta *out) {
    if (self == NULL || room == NULL || out == NULL) {
        return 0;
    }
    int found = 0;
    pthread_mutex_lock(&self->mtx);
    for (int i = 0; i < self->room_count; i++) {
        if (strcmp(self->rooms[i].name, room) == 0) {
            *out = self->rooms[i];
            found = 1;
            break;
        }
    }
    pthread_mutex_unlock(&self->mtx);
    return found;
}

static void cli_remove_room_meta(DsCliClient *self, const char *room) {
    if (self == NULL || room == NULL) {
        return;
    }
    pthread_mutex_lock(&self->mtx);
    if (self->my_id <= 0) {
        pthread_mutex_unlock(&self->mtx);
        return;
    }
    for (int i = 0; i < self->room_count; i++) {
        if (strcmp(self->rooms[i].name, room) == 0) {
            self->rooms[i] = self->rooms[--self->room_count];
            break;
        }
    }
    pthread_mutex_unlock(&self->mtx);
}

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
    ds_printf(CLR_CYAN "╔══════════════════════════════════════════════════════╗\n");
    ds_printf("║" CLR_BOLD "                      DeepSpeak                       " CLR_RESET CLR_CYAN "║\n");
    ds_printf("╠══════════════════════════════════════════════════════╣\n");
    ds_printf("║  " CLR_GREEN "#<name> <pass>" CLR_RESET "      — register account              " CLR_CYAN "║\n");
    ds_printf("║  " CLR_GREEN "@<name> <pass>" CLR_RESET "      — login (user* = debug)         " CLR_CYAN "║\n");
    ds_printf("║  " CLR_GREEN "<name>#<text>" CLR_RESET "       — send DM                       " CLR_CYAN "║\n");
    ds_printf("║  " CLR_GREEN "/join /leave /rooms" CLR_RESET " — manage rooms                  " CLR_CYAN "║\n");
    ds_printf("║  " CLR_GREEN "/r <room> <text>" CLR_RESET "    — send to room                  " CLR_CYAN "║\n");
    ds_printf("║  " CLR_GREEN "/history [u|#r]" CLR_RESET "     — load history                  " CLR_CYAN "║\n");
    ds_printf("║  " CLR_GREEN "/edit /del /reply" CLR_RESET "   — edit, delete, reply messages  " CLR_CYAN "║\n");
    ds_printf("║  " CLR_GREEN "/roominfo /topic /pin /unpin /kick" CLR_RESET " — room moderation" CLR_CYAN "║\n");
    ds_printf("║  " CLR_GREEN "/sendfile /getfile" CLR_RESET "  — attachments (E2EE in DM)      " CLR_CYAN "║\n");
    ds_printf("║  " CLR_GREEN "/enc /trust" CLR_RESET "         — E2EE fingerprint & TOFU       " CLR_CYAN "║\n");
    ds_printf("║  " CLR_GREEN "/theme /settings" CLR_RESET "    — theme, scale, geometry, info  " CLR_CYAN "║\n");
    ds_printf("║  " CLR_CYAN "? / /who / /help" CLR_RESET "    — online users & full help      " CLR_CYAN "║\n");
    ds_printf("║  " CLR_YELLOW "##" CLR_RESET " / " CLR_DIM "Ctrl+D" CLR_RESET "         — logout / exit                 " CLR_CYAN "║\n");
    ds_printf("╚══════════════════════════════════════════════════════╝\n" CLR_RESET);
    fflush(stdout);
    pthread_mutex_unlock(&self->io_mtx);
}

static void cli_handle_help(DsCliClient *self) {
    pthread_mutex_lock(&self->io_mtx);
    ds_printf(CLR_CYAN "=== DeepSpeak CLI Commands ===\n" CLR_RESET);
    ds_printf("  " CLR_GREEN "#<name> <pass>" CLR_RESET "                Register new account\n");
    ds_printf("  " CLR_GREEN "@<name> <pass>" CLR_RESET "                Log in\n");
    ds_printf("  " CLR_GREEN "##" CLR_RESET "                            Log out\n");
    ds_printf("  " CLR_GREEN "? / /who" CLR_RESET "                      List online users\n");
    ds_printf("  " CLR_GREEN "<user>#<text>" CLR_RESET "                 Send DM (E2EE)\n");
    ds_printf("  " CLR_GREEN "/r <#room|room> <text>" CLR_RESET "        Send message to room\n");
    ds_printf("  " CLR_GREEN "/reply <user|#room> <id> <tx>" CLR_RESET " Reply to message #id\n");
    ds_printf("  " CLR_GREEN "/edit <user|#room> <id> <tx>" CLR_RESET "  Edit your message #id\n");
    ds_printf("  " CLR_GREEN "/del <user|#room> <id>" CLR_RESET "        Delete your message #id\n");
    ds_printf("  " CLR_GREEN "/history [user|#room]" CLR_RESET "         Load chat history\n");
    ds_printf("  " CLR_GREEN "/read <user|#room>" CLR_RESET "            Mark chat/room as read\n");
    ds_printf("  " CLR_GREEN "/delchat <user|#room>" CLR_RESET "         Delete chat or leave & clear room\n");
    ds_printf("  " CLR_GREEN "/join <room>" CLR_RESET "                  Join or create room\n");
    ds_printf("  " CLR_GREEN "/leave <room>" CLR_RESET "                 Leave room\n");
    ds_printf("  " CLR_GREEN "/rooms" CLR_RESET "                        List active rooms\n");
    ds_printf("  " CLR_GREEN "/roominfo <#room|room>" CLR_RESET "        Show owner, topic, pin, members\n");
    ds_printf("  " CLR_GREEN "/topic <#room|room> [tx|--clear]" CLR_RESET " Show or change room topic (owner)\n");
    ds_printf("  " CLR_GREEN "/pin <#room|room> <#id|text>" CLR_RESET "  Pin message #id or text (owner)\n");
    ds_printf("  " CLR_GREEN "/unpin <#room|room>" CLR_RESET "           Clear pinned message (owner)\n");
    ds_printf("  " CLR_GREEN "/kick <#room|room> <user>" CLR_RESET "     Kick member from room (owner)\n");
    ds_printf("  " CLR_GREEN "/sendfile <user|#room> <path>" CLR_RESET " Send file (E2EE for DM)\n");
    ds_printf("  " CLR_GREEN "/getfile <file_id> [dest]" CLR_RESET "     Download & decrypt file\n");
    ds_printf("  " CLR_GREEN "/enc <user>" CLR_RESET "                   Show E2EE fingerprint & TOFU status\n");
    ds_printf("  " CLR_GREEN "/trust <user>" CLR_RESET "                 Trust changed peer public key\n");
    ds_printf("  " CLR_GREEN "/theme [0..4|name]" CLR_RESET "            Show or change GUI/user theme\n");
    ds_printf("  " CLR_GREEN "/settings [subcmd]" CLR_RESET "            Show settings; subcommands:\n");
    ds_printf("      theme <0..4|name> | scale <auto|10|12|14|16|18> |\n");
    ds_printf("      geom <x> <y> <w> <h> | reset-geom | color <on|off>\n");
    pthread_mutex_unlock(&self->io_mtx);
}

static int cli_session_valid(DsCliClient *self, long expected_id, uint64_t expected_gen) {
    if (self == NULL || expected_id <= 0) {
        return 0;
    }
    pthread_mutex_lock(&self->mtx);
    int ok = (self->my_id > 0 && self->my_id == expected_id &&
              self->session_gen == expected_gen);
    pthread_mutex_unlock(&self->mtx);
    return ok;
}

static void cli_safe_str(const char *src, char *dst, size_t dst_sz) {
    if (dst == NULL || dst_sz == 0) {
        return;
    }
    copy_utf8_safe(dst, dst_sz, src != NULL ? src : "");
    size_t r = 0;
    size_t w = 0;
    while (dst[r] != '\0') {
        unsigned char b = (unsigned char)dst[r];
        if (b < 0x20 || b == 0x7F) {
            dst[w++] = ' ';
            r++;
        } else if (b == 0xC2 && (unsigned char)dst[r + 1] >= 0x80 &&
                   (unsigned char)dst[r + 1] <= 0x9F) {
            dst[w++] = ' ';
            r += 2;
        } else {
            dst[w++] = dst[r++];
        }
    }
    dst[w] = '\0';
}

static void format_cli_body(DsCliClient *self, int is_room, int is_outgoing,
                            const char *peer, const char *text,
                            char *out, size_t out_size) {
    char stored[96];
    char orig[96];
    long fsize = 0;
    int is_e2e = 0;

    int is_dbg = 0;
    if (self != NULL) {
        pthread_mutex_lock(&self->mtx);
        is_dbg = self->is_debug;
        pthread_mutex_unlock(&self->mtx);
    }
    int is_dbg_pair = is_room || is_dbg || (peer != NULL && is_debug_username(peer));

    if (parse_file_marker_ex(text, stored, sizeof(stored), &fsize, orig, sizeof(orig), &is_e2e)) {
        if (is_dbg_pair) {
            is_e2e = 0;
        }
        cli_track_file(self, stored, orig, !is_room ? peer : "", is_e2e, is_outgoing);
        char safe_orig[96];
        char safe_stored[96];
        cli_safe_str(orig, safe_orig, sizeof(safe_orig));
        cli_safe_str(stored, safe_stored, sizeof(safe_stored));
        char sz_str[32];
        format_file_size(fsize, sz_str, sizeof(sz_str));
        snprintf(out, out_size, "%s %s (%s) — /getfile %s",
                 is_e2e ? "[🔒 FILE]" : "[FILE]", safe_orig, sz_str, safe_stored);
        return;
    }
    char rauthor[MAX_NAME];
    char rsnip[64];
    const char *rbody = NULL;
    if (parse_reply_prefix(text, rauthor, sizeof(rauthor), rsnip, sizeof(rsnip), &rbody)) {
        char safe_rauthor[MAX_NAME];
        char safe_rsnip[64];
        cli_safe_str(rauthor, safe_rauthor, sizeof(safe_rauthor));
        cli_safe_str(rsnip, safe_rsnip, sizeof(safe_rsnip));
        if (parse_file_marker_ex(rbody, stored, sizeof(stored), &fsize, orig, sizeof(orig), &is_e2e)) {
            if (is_dbg_pair) {
                is_e2e = 0;
            }
            cli_track_file(self, stored, orig, !is_room ? peer : "", is_e2e, is_outgoing);
            char safe_orig[96];
            char safe_stored[96];
            cli_safe_str(orig, safe_orig, sizeof(safe_orig));
            cli_safe_str(stored, safe_stored, sizeof(safe_stored));
            char sz_str[32];
            format_file_size(fsize, sz_str, sizeof(sz_str));
            snprintf(out, out_size, "[↳ %s: %s] %s %s (%s) — /getfile %s",
                     safe_rauthor, safe_rsnip,
                     is_e2e ? "[🔒 FILE]" : "[FILE]", safe_orig, sz_str, safe_stored);
        } else {
            int n = snprintf(out, out_size, "[↳ %s: %s] ", safe_rauthor, safe_rsnip);
            if (n > 0 && (size_t)n < out_size) {
                cli_safe_str(rbody, out + n, out_size - (size_t)n);
            }
        }
        return;
    }

    cli_safe_str(text, out, out_size);
}

static void decrypt_cli_dm(DsCliClient *self, const char *cur_name, long my_id, uint64_t my_tok,
                           uint64_t expected_gen, int is_dbg, int is_outgoing, int is_edited,
                           const char *peer, const char *raw_text,
                           char *out_buf, size_t out_size) {
    if (!e2e_is_encrypted(raw_text)) {
        int is_dbg_pair = is_dbg || (peer != NULL && is_debug_username(peer));
        if (is_dbg_pair) {
            copy_utf8_safe(out_buf, out_size, raw_text);
        } else {
            char clean[MAX_TEXT];
            cli_safe_str(raw_text, clean, sizeof(clean));
            snprintf(out_buf, out_size, "[⚠ UNENCRYPTED] %.*s",
                     (int)(out_size > 24 ? out_size - 24 : 0), clean);
        }
        return;
    }

    int ready = 0;
    unsigned char my_sk[E2E_SK_BYTES];
    pthread_mutex_lock(&self->mtx);
    int gen_ok = (self->my_id > 0 && self->my_id == my_id && self->session_gen == expected_gen);
    ready = gen_ok && self->e2e_ready;
    if (ready) {
        memcpy(my_sk, self->my_sk, E2E_SK_BYTES);
    }
    pthread_mutex_unlock(&self->mtx);

    unsigned char peer_pk[E2E_PK_BYTES];
    if (ready && client_ipc_fetch_pubkey(self->conn, my_id, my_tok, peer, peer_pk, NULL)) {
        if (e2e_tofu_verify_for(ds_conn_tofu_server_id(self->conn),
                                cur_name, peer, peer_pk) == E2E_TOFU_MISMATCH) {
            snprintf(out_buf, out_size,
                     "[! Key changed for %s (TOFU mismatch) — /trust %s to accept]",
                     peer, peer);
        } else if (e2e_decrypt_dm_ctx(raw_text, is_edited ? "edit" : "dm", is_outgoing,
                                      peer_pk, my_sk, out_buf, out_size) != 0) {
            snprintf(out_buf, out_size, "[Decryption failed]");
        }
    } else {
        snprintf(out_buf, out_size, "[Decryption failed]");
    }
    e2e_zero(my_sk, sizeof(my_sk));
}

static void cli_send_mark_read_pkt(DsCliClient *self, long my_id, uint64_t my_tok,
                                   const char *peer, int is_room) {
    if (peer == NULL || peer[0] == '\0' || my_id <= 0) {
        return;
    }
    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = CMD_MARK_READ;
    req.sender_id = my_id;
    req.target_id = is_room ? 1 : 0;
    req.session_token = my_tok;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, peer);
    ds_conn_send(self->conn, &req, NULL);
}

static void cli_report_conn_lost(DsCliClient *self) {
    if (self == NULL) {
        return;
    }
    if (__atomic_exchange_n(&self->conn_lost, 1, __ATOMIC_SEQ_CST) == 0 && *self->running) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf("\r\033[K" CLR_RED "Connection lost (arbiter stopped).\n" CLR_RESET);
        fflush(stdout);
        pthread_mutex_unlock(&self->io_mtx);
        *self->running = 0;
    }
}

static void *recv_worker(void *arg) {
    DsCliClient *self = (DsCliClient *)arg;
    struct qmsg msg;
    char last_mark_peer[MAX_NAME] = "";
    int last_mark_is_room = -1;
    time_t last_mark_ts = 0;

    while (*self->running) {
        int rrc = ds_conn_recv_event(self->conn, &msg, NULL, 100);
        if (rrc == 0) {
            continue;
        }
        if (rrc < 0) {
            cli_report_conn_lost(self);
            break;
        }

        char cur_name[MAX_NAME];
        pthread_mutex_lock(&self->mtx);
        long my_id = self->my_id;
        uint64_t my_tok = self->session_token;
        uint64_t my_gen = self->session_gen;
        int is_dbg = self->is_debug;
        snprintf(cur_name, sizeof(cur_name), "%.*s", MAX_NAME - 1, self->my_name);
        pthread_mutex_unlock(&self->mtx);

        if (my_id <= 0) {
            continue;
        }

        char ts[24];
        if (msg.timestamp > 0) {
            format_timestamp_from((time_t)msg.timestamp, ts, sizeof(ts));
        } else {
            get_timestamp(ts, sizeof(ts));
        }

        if (msg.cmd == CMD_CHAT) {
            msg.sender_name[MAX_NAME - 1] = '\0';
            msg.text[MAX_TEXT - 1] = '\0';

            char dec_buf[MAX_TEXT];
            decrypt_cli_dm(self, cur_name, my_id, my_tok, my_gen, is_dbg, 0, 0,
                           msg.sender_name, msg.text, dec_buf, sizeof(dec_buf));
            if (!cli_session_valid(self, my_id, my_gen)) {
                continue;
            }
            cli_track_msg(self, msg.msg_id, 0, 0, msg.sender_name, msg.sender_name, dec_buf);

            char safe_sender[MAX_NAME];
            char body[MAX_TEXT + 64];
            cli_safe_str(msg.sender_name, safe_sender, sizeof(safe_sender));
            format_cli_body(self, 0, 0, msg.sender_name, dec_buf, body, sizeof(body));

            pthread_mutex_lock(&self->io_mtx);
            ds_printf("\r\033[K" CLR_DIM "[%s] " CLR_RESET CLR_BOLD CLR_CYAN "%s" CLR_RESET
                      CLR_DIM " (#%ld)" CLR_RESET ": %s\n",
                      ts, safe_sender, msg.msg_id, body);
            print_prompt_unlocked(cur_name);
            pthread_mutex_unlock(&self->io_mtx);

            if (cli_session_valid(self, my_id, my_gen)) {
                client_ipc_send_ack(self->conn, my_id, my_tok, msg.msg_id, msg.sender_name, cur_name);
            }
        } else if (msg.cmd == CMD_HISTORY_ITEM) {
            msg.name[MAX_NAME - 1] = '\0';
            msg.sender_name[MAX_NAME - 1] = '\0';
            msg.text[MAX_TEXT - 1] = '\0';

            int is_room = (msg.target_id != 0);
            int is_out = (msg.sender_id & 1) != 0;
            int is_unread = (msg.sender_id & 2) != 0;
            int is_edited = (msg.sender_id & 4) != 0;
            const char *ed = is_edited ? " (edited)" : "";

            char dec_buf[MAX_TEXT];
            const char *show_text = msg.text;
            if (!is_room) {
                decrypt_cli_dm(self, cur_name, my_id, my_tok, my_gen, is_dbg, is_out, is_edited,
                               msg.name, msg.text, dec_buf, sizeof(dec_buf));
                show_text = dec_buf;
            }
            if (!cli_session_valid(self, my_id, my_gen)) {
                continue;
            }
            cli_track_msg(self, msg.msg_id, is_room, is_out, msg.name, msg.sender_name, show_text);

            char safe_name[MAX_NAME];
            char safe_sender[MAX_NAME];
            char body[MAX_TEXT + 64];
            cli_safe_str(msg.name, safe_name, sizeof(safe_name));
            cli_safe_str(msg.sender_name, safe_sender, sizeof(safe_sender));
            format_cli_body(self, is_room, is_out, !is_room ? msg.name : "", show_text, body, sizeof(body));

            pthread_mutex_lock(&self->io_mtx);
            if (is_room) {
                ds_printf("\r\033[K" CLR_DIM "[%s] " CLR_RESET CLR_YELLOW "[#%s] " CLR_CYAN "%s" CLR_RESET
                          CLR_DIM " (#%ld)" CLR_RESET ": %s%s\n",
                          ts, safe_name, is_out ? "you" : safe_sender, msg.msg_id, body, ed);
            } else if (is_out) {
                const char *ack_s = !is_unread ? " ✓✓" : " ✓";
                ds_printf("\r\033[K" CLR_DIM "[%s] " CLR_RESET CLR_GREEN "you -> %s" CLR_RESET
                          CLR_DIM " (#%ld)" CLR_RESET ": %s%s" CLR_BLUE "%s" CLR_RESET "\n",
                          ts, safe_name, msg.msg_id, body, ed, ack_s);
            } else {
                ds_printf("\r\033[K" CLR_DIM "[%s] " CLR_RESET CLR_CYAN "%s" CLR_RESET
                          CLR_DIM " (#%ld)" CLR_RESET ": %s%s\n",
                          ts, safe_sender, msg.msg_id, body, ed);
            }
            print_prompt_unlocked(cur_name);
            pthread_mutex_unlock(&self->io_mtx);

            if (!is_out && is_unread && !is_dbg && msg.name[0] != '\0' &&
                cli_session_valid(self, my_id, my_gen)) {
                time_t now_ts = time(NULL);
                if (is_room != last_mark_is_room ||
                    strcmp(last_mark_peer, msg.name) != 0 ||
                    (now_ts - last_mark_ts) > 2) {
                    cli_send_mark_read_pkt(self, my_id, my_tok, msg.name, is_room ? 1 : 0);
                    snprintf(last_mark_peer, sizeof(last_mark_peer), "%.*s", MAX_NAME - 1, msg.name);
                    last_mark_is_room = is_room ? 1 : 0;
                    last_mark_ts = now_ts;
                }
            }
        } else if (msg.cmd == CMD_ACK) {
            msg.sender_name[MAX_NAME - 1] = '\0';
            char safe_sender[MAX_NAME];
            cli_safe_str(msg.sender_name, safe_sender, sizeof(safe_sender));
            pthread_mutex_lock(&self->io_mtx);
            if (msg.msg_id == 0) {
                ds_printf("\r\033[K" CLR_DIM "[%s] " CLR_RESET CLR_BLUE "✓✓ %s read your messages\n" CLR_RESET,
                          ts, safe_sender);
            } else {
                ds_printf("\r\033[K" CLR_DIM "[%s] " CLR_RESET CLR_BLUE "✓ delivered to %s (#%ld)\n" CLR_RESET,
                          ts, safe_sender, msg.msg_id);
            }
            print_prompt_unlocked(cur_name);
            pthread_mutex_unlock(&self->io_mtx);
        } else if (msg.cmd == CMD_ROOM_MSG) {
            msg.name[MAX_NAME - 1] = '\0';
            msg.sender_name[MAX_NAME - 1] = '\0';
            msg.text[MAX_TEXT - 1] = '\0';
            int is_sys = (strcmp(msg.sender_name, "arbiter") == 0);
            if (!cli_session_valid(self, my_id, my_gen)) {
                continue;
            }
            if (!is_sys && msg.msg_id > 0) {
                cli_track_msg(self, msg.msg_id, 1, 0, msg.name, msg.sender_name, msg.text);
            }
            char safe_name[MAX_NAME];
            char safe_sender[MAX_NAME];
            cli_safe_str(msg.name, safe_name, sizeof(safe_name));
            cli_safe_str(msg.sender_name, safe_sender, sizeof(safe_sender));
            pthread_mutex_lock(&self->io_mtx);
            if (is_sys) {
                char safe_text[MAX_TEXT];
                cli_safe_str(msg.text, safe_text, sizeof(safe_text));
                ds_printf("\r\033[K" CLR_DIM "[%s] " CLR_RESET CLR_CYAN "[#%s] * %s\n" CLR_RESET,
                          ts, safe_name, safe_text);
            } else {
                char body[MAX_TEXT + 64];
                format_cli_body(self, 1, 0, "", msg.text, body, sizeof(body));
                ds_printf("\r\033[K" CLR_DIM "[%s] " CLR_RESET CLR_YELLOW "[#%s] " CLR_CYAN "%s" CLR_RESET
                          CLR_DIM " (#%ld)" CLR_RESET ": %s\n",
                          ts, safe_name, safe_sender, msg.msg_id, body);
            }
            print_prompt_unlocked(cur_name);
            pthread_mutex_unlock(&self->io_mtx);

            if (!is_sys && !is_dbg && msg.name[0] != '\0' &&
                cli_session_valid(self, my_id, my_gen)) {
                cli_send_mark_read_pkt(self, my_id, my_tok, msg.name, 1);
            }
        } else if (msg.cmd == CMD_MSG_EDIT) {
            msg.name[MAX_NAME - 1] = '\0';
            msg.sender_name[MAX_NAME - 1] = '\0';
            msg.text[MAX_TEXT - 1] = '\0';
            int is_room = (msg.target_id != 0);

            char dec_buf[MAX_TEXT];
            const char *show_text = msg.text;
            if (!is_room) {
                decrypt_cli_dm(self, cur_name, my_id, my_tok, my_gen, is_dbg, 0, 1,
                               msg.name, msg.text, dec_buf, sizeof(dec_buf));
                show_text = dec_buf;
            }
            if (!cli_session_valid(self, my_id, my_gen)) {
                continue;
            }
            cli_update_tracked_msg_text(self, msg.name, is_room, msg.msg_id, show_text);

            char safe_name[MAX_NAME];
            char safe_sender[MAX_NAME];
            char body[MAX_TEXT + 64];
            cli_safe_str(msg.name, safe_name, sizeof(safe_name));
            cli_safe_str(msg.sender_name, safe_sender, sizeof(safe_sender));
            format_cli_body(self, is_room, 0, !is_room ? msg.name : "", show_text, body, sizeof(body));
            pthread_mutex_lock(&self->io_mtx);
            if (is_room) {
                ds_printf("\r\033[K" CLR_DIM "[%s] " CLR_RESET CLR_YELLOW "[#%s] ✏ %s edited (#%ld): %s\n" CLR_RESET,
                          ts, safe_name, safe_sender, msg.msg_id, body);
            } else {
                ds_printf("\r\033[K" CLR_DIM "[%s] " CLR_RESET CLR_CYAN "✏ %s edited (#%ld): %s\n" CLR_RESET,
                          ts, safe_sender, msg.msg_id, body);
            }
            print_prompt_unlocked(cur_name);
            pthread_mutex_unlock(&self->io_mtx);
        } else if (msg.cmd == CMD_MSG_DELETE) {
            msg.name[MAX_NAME - 1] = '\0';
            msg.sender_name[MAX_NAME - 1] = '\0';
            int is_room = (msg.target_id != 0);
            if (!cli_session_valid(self, my_id, my_gen)) {
                continue;
            }
            cli_remove_tracked_msg(self, msg.name, is_room, msg.msg_id);

            char safe_name[MAX_NAME];
            char safe_sender[MAX_NAME];
            cli_safe_str(msg.name, safe_name, sizeof(safe_name));
            cli_safe_str(msg.sender_name, safe_sender, sizeof(safe_sender));
            pthread_mutex_lock(&self->io_mtx);
            if (is_room) {
                ds_printf("\r\033[K" CLR_DIM "[%s] " CLR_RESET CLR_YELLOW "[#%s] 🗑 %s deleted (#%ld)\n" CLR_RESET,
                          ts, safe_name, safe_sender, msg.msg_id);
            } else {
                ds_printf("\r\033[K" CLR_DIM "[%s] " CLR_RESET CLR_YELLOW "🗑 %s deleted (#%ld)\n" CLR_RESET,
                          ts, safe_sender, msg.msg_id);
            }
            print_prompt_unlocked(cur_name);
            pthread_mutex_unlock(&self->io_mtx);
        } else if (msg.cmd == CMD_ROOM_INFO) {
            msg.name[MAX_NAME - 1] = '\0';
            msg.sender_name[MAX_NAME - 1] = '\0';
            msg.text[MAX_TEXT - 1] = '\0';
            if (!cli_session_valid(self, my_id, my_gen)) {
                continue;
            }
            if (cli_update_room_meta(self, msg.name, msg.sender_name, msg.msg_id, msg.text)) {
                char safe_name[MAX_NAME];
                char safe_text[MAX_TEXT];
                cli_safe_str(msg.name, safe_name, sizeof(safe_name));
                cli_safe_str(msg.text, safe_text, sizeof(safe_text));
                pthread_mutex_lock(&self->io_mtx);
                if (msg.msg_id == 0) {
                    ds_printf("\r\033[K" CLR_DIM "[%s] " CLR_RESET CLR_CYAN "[#%s] * Topic: %s\n" CLR_RESET,
                              ts, safe_name, safe_text);
                } else if (msg.msg_id == 1) {
                    ds_printf("\r\033[K" CLR_DIM "[%s] " CLR_RESET CLR_YELLOW "[#%s] 📌 Pinned: %s\n" CLR_RESET,
                              ts, safe_name, safe_text);
                }
                print_prompt_unlocked(cur_name);
                pthread_mutex_unlock(&self->io_mtx);
            }
        } else if (msg.cmd == CMD_ROOM_KICK) {
            msg.name[MAX_NAME - 1] = '\0';
            msg.sender_name[MAX_NAME - 1] = '\0';
            if (!cli_session_valid(self, my_id, my_gen)) {
                continue;
            }
            cli_remove_room_meta(self, msg.name);
            char safe_name[MAX_NAME];
            char safe_sender[MAX_NAME];
            cli_safe_str(msg.name, safe_name, sizeof(safe_name));
            cli_safe_str(msg.sender_name, safe_sender, sizeof(safe_sender));
            pthread_mutex_lock(&self->io_mtx);
            ds_printf("\r\033[K" CLR_DIM "[%s] " CLR_RESET CLR_RED "! You were kicked from #%s by %s\n" CLR_RESET,
                      ts, safe_name, safe_sender);
            print_prompt_unlocked(cur_name);
            pthread_mutex_unlock(&self->io_mtx);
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

        if (ds_conn_is_closed(self->conn)) {
            cli_report_conn_lost(self);
            break;
        }
        if (my_id > 0) {
            if (client_ipc_send_heartbeat(self->conn, my_id, my_tok) < 0) {
                cli_report_conn_lost(self);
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
    self->session_gen++;
    self->session_token = 0;
    self->my_id = 0;
    self->is_debug = 0;
    self->theme_idx = 0;
    self->my_name[0] = '\0';
    self->e2e_ready = 0;
    e2e_zero(self->my_pk, sizeof(self->my_pk));
    e2e_zero(self->my_sk, sizeof(self->my_sk));
    if (self->msgs != NULL && self->msg_count > 0) {
        for (int i = 0; i < self->msg_count; i++) {
            e2e_zero(self->msgs[i].raw_text, sizeof(self->msgs[i].raw_text));
        }
    }
    self->file_count = 0;
    self->msg_count = 0;
    self->room_count = 0;
    pthread_mutex_unlock(&self->mtx);

    client_ipc_send_logout(self->conn, my_id, my_tok);
}

static int cli_send_and_wait_payload(DsCliClient *self, struct qmsg *req, const void *send_payload,
                                     struct qmsg *rep, uint8_t **rep_payload) {
    int rc = ds_conn_request(self->conn, req, send_payload, rep, rep_payload, 5000);
    e2e_zero(req, sizeof(*req));
    if (rc < 0) {
        if (ds_conn_is_closed(self->conn)) {
            return -1;
        }
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! No response from arbiter.\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 1;
    }
    rep->text[MAX_TEXT - 1] = '\0';
    return 0;
}

static int cli_send_and_wait(DsCliClient *self, struct qmsg *req, struct qmsg *rep) {
    return cli_send_and_wait_payload(self, req, NULL, rep, NULL);
}

static int cli_require_login(DsCliClient *self, long *out_id, uint64_t *out_tok,
                             char *out_name, int *out_debug) {
    pthread_mutex_lock(&self->mtx);
    long id = self->my_id;
    uint64_t tok = self->session_token;
    int is_dbg = self->is_debug;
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
    if (out_debug != NULL) *out_debug = is_dbg;
    return 1;
}

static int cli_prepare_dm_wire(DsCliClient *self, long cur_id, uint64_t cur_tok,
                               const char *cur_name, int is_dbg,
                               const char *target_name, const char *plain_text,
                               int is_edit, unsigned char peer_pk_out[E2E_PK_BYTES],
                               char *wire_out, size_t wire_size) {
    int e2e_ok = 0;
    unsigned char my_sk[E2E_SK_BYTES];
    pthread_mutex_lock(&self->mtx);
    e2e_ok = self->e2e_ready;
    if (e2e_ok) {
        memcpy(my_sk, self->my_sk, E2E_SK_BYTES);
    }
    pthread_mutex_unlock(&self->mtx);

    int is_dbg_pair = is_dbg || is_debug_username(target_name);
    if (!is_dbg_pair) {
        unsigned char pk_buf[E2E_PK_BYTES];
        unsigned char *pk = (peer_pk_out != NULL) ? peer_pk_out : pk_buf;
        if (!e2e_ok ||
            !client_ipc_fetch_pubkey(self->conn, cur_id, cur_tok, target_name, pk, NULL)) {
            e2e_zero(my_sk, sizeof(my_sk));
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_RED "! Recipient public key unavailable; %s not sent in plaintext\n" CLR_RESET,
                      is_edit ? "edit" : "message");
            pthread_mutex_unlock(&self->io_mtx);
            return -1;
        }
        if (e2e_tofu_verify_for(ds_conn_tofu_server_id(self->conn),
                                cur_name, target_name, pk) == E2E_TOFU_MISMATCH) {
            e2e_zero(my_sk, sizeof(my_sk));
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_RED "! WARNING: public key for %s changed (TOFU mismatch)! Use /trust %s to accept\n" CLR_RESET,
                      target_name, target_name);
            pthread_mutex_unlock(&self->io_mtx);
            return -1;
        }
        if (e2e_encrypt_dm_ctx(plain_text, is_edit ? "edit" : "dm", pk, my_sk, wire_out, wire_size) != 0) {
            e2e_zero(my_sk, sizeof(my_sk));
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_RED "! Message too long for encryption (max ~719 bytes)\n" CLR_RESET);
            pthread_mutex_unlock(&self->io_mtx);
            return -1;
        }
    } else {
        copy_utf8_safe(wire_out, wire_size, plain_text);
    }
    e2e_zero(my_sk, sizeof(my_sk));
    return 0;
}

static int cli_handle_who(DsCliClient *self) {
    long cur_id = 0;
    uint64_t cur_tok = 0;
    if (!cli_require_login(self, &cur_id, &cur_tok, NULL, NULL)) {
        return 0;
    }
    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = CMD_WHO;
    req.sender_id = cur_id;
    req.session_token = cur_tok;

    struct qmsg rep;
    uint8_t *payload = NULL;
    int wrc = cli_send_and_wait_payload(self, &req, NULL, &rep, &payload);
    if (wrc < 0) {
        free(payload);
        return -1;
    }
    if (wrc == 0) {
        const char *list = ds_reply_text(&rep, payload);
        char safe_list[MAX_TEXT];
        cli_safe_str(list, safe_list, sizeof(safe_list));
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_CYAN "* Online (%ld): %s\n" CLR_RESET,
                  rep.target_id, safe_list[0] != '\0' ? safe_list : "none");
        pthread_mutex_unlock(&self->io_mtx);
    }
    free(payload);
    return 0;
}

static int cli_handle_history(DsCliClient *self, const char *args) {
    long cur_id = 0;
    uint64_t cur_tok = 0;
    if (!cli_require_login(self, &cur_id, &cur_tok, NULL, NULL)) {
        return 0;
    }
    const char *filter = skip_ws(args);
    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = CMD_HISTORY;
    req.sender_id = cur_id;
    req.session_token = cur_tok;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, filter);
    ds_conn_send(self->conn, &req, NULL);
    return 0;
}

static int cli_handle_read(DsCliClient *self, const char *args) {
    long cur_id = 0;
    uint64_t cur_tok = 0;
    int is_dbg = 0;
    if (!cli_require_login(self, &cur_id, &cur_tok, NULL, &is_dbg)) {
        return 0;
    }
    char name[MAX_NAME];
    int is_room = 0;
    if (parse_target_arg(skip_ws(args), name, sizeof(name), &is_room) != 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_YELLOW "! Format: /read <user|#room>\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }
    if (!is_dbg) {
        cli_send_mark_read_pkt(self, cur_id, cur_tok, name, is_room);
    }
    pthread_mutex_lock(&self->io_mtx);
    ds_printf(CLR_GREEN "* Marked %s%s as read\n" CLR_RESET, is_room ? "#" : "", name);
    pthread_mutex_unlock(&self->io_mtx);
    return 0;
}

static int cli_handle_delchat(DsCliClient *self, const char *args) {
    long cur_id = 0;
    uint64_t cur_tok = 0;
    if (!cli_require_login(self, &cur_id, &cur_tok, NULL, NULL)) {
        return 0;
    }
    char target[MAX_NAME];
    int is_room = 0;
    if (parse_target_arg(skip_ws(args), target, sizeof(target), &is_room) != 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_YELLOW "! Format: /delchat <user|#room>\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }
    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = is_room ? CMD_DELETE_ROOM : CMD_DELETE_CHAT;
    req.sender_id = cur_id;
    req.session_token = cur_tok;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, target);

    struct qmsg rep;
    int wrc = cli_send_and_wait(self, &req, &rep);
    if (wrc < 0) return -1;
    if (wrc == 0) {
        if (rep.target_id > 0 && is_room) {
            cli_remove_room_meta(self, target);
        }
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

static int cli_handle_edit(DsCliClient *self, const char *args) {
    long cur_id = 0;
    uint64_t cur_tok = 0;
    char cur_name[MAX_NAME];
    int is_dbg = 0;
    if (!cli_require_login(self, &cur_id, &cur_tok, cur_name, &is_dbg)) {
        return 0;
    }
    if (is_dbg) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Debug accounts cannot edit persisted messages\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    char target_tok[MAX_NAME + 2];
    char id_tok[32];
    const char *rest = NULL;
    if (split_token(args, target_tok, sizeof(target_tok), &rest) != 0 ||
        split_token(rest, id_tok, sizeof(id_tok), &rest) != 0 ||
        rest == NULL || rest[0] == '\0') {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_YELLOW "! Format: /edit <user|#room> <msg_id> <new_text>\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    char target[MAX_NAME];
    int is_room = 0;
    if (parse_target_arg(target_tok, target, sizeof(target), &is_room) != 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Invalid target\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }
    const char *idp = (id_tok[0] == '#') ? (id_tok + 1) : id_tok;
    long msg_id = strtol(idp, NULL, 10);
    if (msg_id <= 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Invalid message id\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    char final_text[MAX_TEXT];
    struct cli_msg_meta cached;
    if (cli_lookup_msg(self, target, is_room, msg_id, &cached)) {
        char rauthor[MAX_NAME];
        char rsnip[64];
        const char *body_only = cached.raw_text;
        if (parse_reply_prefix(cached.raw_text, rauthor, sizeof(rauthor), rsnip, sizeof(rsnip), &body_only)) {
            size_t plen = (size_t)(body_only - cached.raw_text);
            char combined[MAX_TEXT + 128];
            snprintf(combined, sizeof(combined), "%.*s%s", (int)plen, cached.raw_text, rest);
            copy_utf8_safe(final_text, sizeof(final_text), combined);
        } else {
            copy_utf8_safe(final_text, sizeof(final_text), rest);
        }
    } else {
        copy_utf8_safe(final_text, sizeof(final_text), rest);
    }

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = CMD_MSG_EDIT;
    req.sender_id = cur_id;
    req.session_token = cur_tok;
    req.target_id = is_room ? 1 : 0;
    req.msg_id = msg_id;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, target);

    if (!is_room) {
        if (cli_prepare_dm_wire(self, cur_id, cur_tok, cur_name, is_dbg,
                                target, final_text, 1, NULL, req.text, sizeof(req.text)) != 0) {
            return 0;
        }
    } else {
        copy_utf8_safe(req.text, sizeof(req.text), final_text);
    }

    struct qmsg rep;
    int wrc = cli_send_and_wait(self, &req, &rep);
    if (wrc < 0) return -1;
    if (wrc == 0) {
        if (rep.target_id > 0) {
            cli_update_tracked_msg_text(self, target, is_room, msg_id, final_text);
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_GREEN "* Edited #%ld in %s%s: %s\n" CLR_RESET,
                      msg_id, is_room ? "#" : "", target, rest);
            pthread_mutex_unlock(&self->io_mtx);
        } else {
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_RED "! Edit failed: %s\n" CLR_RESET, rep.text);
            pthread_mutex_unlock(&self->io_mtx);
        }
    }
    return 0;
}

static int cli_handle_del_msg(DsCliClient *self, const char *args) {
    long cur_id = 0;
    uint64_t cur_tok = 0;
    int is_dbg = 0;
    if (!cli_require_login(self, &cur_id, &cur_tok, NULL, &is_dbg)) {
        return 0;
    }
    if (is_dbg) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Debug accounts cannot delete persisted messages\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    char target_tok[MAX_NAME + 2];
    char id_tok[32];
    const char *rest = NULL;
    if (split_token(args, target_tok, sizeof(target_tok), &rest) != 0 ||
        split_token(rest, id_tok, sizeof(id_tok), &rest) != 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_YELLOW "! Format: /del <user|#room> <msg_id>\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    char target[MAX_NAME];
    int is_room = 0;
    if (parse_target_arg(target_tok, target, sizeof(target), &is_room) != 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Invalid target\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }
    const char *idp = (id_tok[0] == '#') ? (id_tok + 1) : id_tok;
    long msg_id = strtol(idp, NULL, 10);
    if (msg_id <= 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Invalid message id\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = CMD_MSG_DELETE;
    req.sender_id = cur_id;
    req.session_token = cur_tok;
    req.target_id = is_room ? 1 : 0;
    req.msg_id = msg_id;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, target);

    struct cli_msg_meta cached;
    if (cli_lookup_msg(self, target, is_room, msg_id, &cached)) {
        const char *del_src = cached.raw_text;
        char rauthor[MAX_NAME];
        char rsnip[64];
        if (parse_reply_prefix(del_src, rauthor, sizeof(rauthor), rsnip, sizeof(rsnip), &del_src)) {
            /* strip reply prefix before file marker */
        }
        char stored[96];
        char orig[96];
        if (parse_file_marker(del_src, stored, sizeof(stored), NULL, orig, sizeof(orig)) &&
            is_safe_stored_name(stored)) {
            snprintf(req.text, sizeof(req.text), "%.*s", MAX_TEXT - 1, stored);
        }
    }

    struct qmsg rep;
    int wrc = cli_send_and_wait(self, &req, &rep);
    if (wrc < 0) return -1;
    if (wrc == 0) {
        if (rep.target_id > 0) {
            cli_remove_tracked_msg(self, target, is_room, msg_id);
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_YELLOW "* Deleted #%ld in %s%s\n" CLR_RESET,
                      msg_id, is_room ? "#" : "", target);
            pthread_mutex_unlock(&self->io_mtx);
        } else {
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_RED "! Delete failed: %s\n" CLR_RESET, rep.text);
            pthread_mutex_unlock(&self->io_mtx);
        }
    }
    return 0;
}

static int cli_handle_reply(DsCliClient *self, const char *args) {
    long cur_id = 0;
    uint64_t cur_tok = 0;
    char cur_name[MAX_NAME];
    int is_dbg = 0;
    if (!cli_require_login(self, &cur_id, &cur_tok, cur_name, &is_dbg)) {
        return 0;
    }

    char target_tok[MAX_NAME + 2];
    char id_tok[32];
    const char *body = NULL;
    if (split_token(args, target_tok, sizeof(target_tok), &body) != 0 ||
        split_token(body, id_tok, sizeof(id_tok), &body) != 0 ||
        body == NULL || body[0] == '\0') {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_YELLOW "! Format: /reply <user|#room> <msg_id> <text>\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    char target[MAX_NAME];
    int is_room = 0;
    if (parse_target_arg(target_tok, target, sizeof(target), &is_room) != 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Invalid target\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }
    const char *idp = (id_tok[0] == '#') ? (id_tok + 1) : id_tok;
    long reply_to_id = strtol(idp, NULL, 10);
    if (reply_to_id <= 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Invalid message id\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    struct cli_msg_meta orig;
    if (!cli_lookup_msg(self, target, is_room, reply_to_id, &orig)) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Message #%ld not in local cache (run /history %s%s first)\n" CLR_RESET,
                  reply_to_id, is_room ? "#" : "", target);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    char snip[64];
    ds_format_reply_snippet(orig.raw_text, snip, sizeof(snip));

    char combined[MAX_TEXT + 128];
    snprintf(combined, sizeof(combined), "[[REPLY:%s|%s]]%s", orig.sender, snip, body);
    char payload_text[MAX_TEXT];
    copy_utf8_safe(payload_text, sizeof(payload_text), combined);

    long msg_id = self->next_msg_id++;
    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = is_room ? CMD_ROOM_MSG : CMD_CHAT;
    req.sender_id = cur_id;
    req.msg_id = msg_id;
    req.session_token = cur_tok;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - (is_room ? 2 : 1), target);
    snprintf(req.sender_name, sizeof(req.sender_name), "%.*s", MAX_NAME - 1, cur_name);

    if (!is_room) {
        if (cli_prepare_dm_wire(self, cur_id, cur_tok, cur_name, is_dbg,
                                target, payload_text, 0, NULL, req.text, sizeof(req.text)) != 0) {
            return 0;
        }
    } else {
        copy_utf8_safe(req.text, sizeof(req.text), payload_text);
    }

    struct qmsg rep;
    int wrc = cli_send_and_wait(self, &req, &rep);
    if (wrc < 0) return -1;
    if (wrc == 0) {
        if (rep.target_id < 0) {
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_RED "! Reply failed: %s\n" CLR_RESET, rep.text);
            pthread_mutex_unlock(&self->io_mtx);
        } else {
            long eff_id = (rep.msg_id > 0) ? rep.msg_id : msg_id;
            cli_track_msg(self, eff_id, is_room, 1, target, cur_name, payload_text);
            char ts[16];
            get_timestamp(ts, sizeof(ts));
            pthread_mutex_lock(&self->io_mtx);
            if (is_room) {
                ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_YELLOW "[#%s] " CLR_GREEN "you (#%ld)" CLR_RESET
                          ": [↳ %s: %s] %s\n",
                          ts, target, eff_id, orig.sender, snip, body);
            } else {
                ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_GREEN "you -> %s (#%ld)" CLR_RESET
                          ": [↳ %s: %s] %s\n",
                          ts, target, eff_id, orig.sender, snip, body);
            }
            pthread_mutex_unlock(&self->io_mtx);
        }
    }
    return 0;
}

static int cli_handle_sendfile(DsCliClient *self, const char *args) {
    long cur_id = 0;
    uint64_t cur_tok = 0;
    char cur_name[MAX_NAME];
    int is_dbg = 0;
    if (!cli_require_login(self, &cur_id, &cur_tok, cur_name, &is_dbg)) {
        return 0;
    }
    char target_tok[MAX_NAME + 2];
    const char *fpath = NULL;
    if (split_token(args, target_tok, sizeof(target_tok), &fpath) != 0 || fpath == NULL || fpath[0] == '\0') {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_YELLOW "! Format: /sendfile <user|#room> <filepath>\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    char target[MAX_NAME];
    int is_room = 0;
    if (parse_target_arg(target_tok, target, sizeof(target), &is_room) != 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Invalid target\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }
    if (!is_room && (strcmp(target, cur_name) == 0 || strcasecmp(target, "arbiter") == 0)) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Invalid recipient '%s'\n" CLR_RESET, target);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    uint8_t *file_buf = NULL;
    long fsize = 0;
    char err[64] = "";
    if (ds_read_file_bytes_limited(fpath, MAX_FILE_SIZE, &file_buf, &fsize, err, sizeof(err)) != 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! File error: %s\n" CLR_RESET, err);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    char fname[64];
    sanitize_filename(fpath, fname, sizeof(fname));

    unsigned char my_sk[E2E_SK_BYTES];
    int e2e_ok = 0;
    pthread_mutex_lock(&self->mtx);
    e2e_ok = self->e2e_ready;
    if (e2e_ok) {
        memcpy(my_sk, self->my_sk, E2E_SK_BYTES);
    }
    pthread_mutex_unlock(&self->mtx);

    int use_e2e = (!is_room && !is_dbg && !is_debug_username(target));
    unsigned char peer_pk[E2E_PK_BYTES];
    uint8_t *upload_buf = file_buf;
    size_t upload_len = (size_t)fsize;

    if (use_e2e) {
        if (!e2e_ok ||
            !client_ipc_fetch_pubkey(self->conn, cur_id, cur_tok, target, peer_pk, NULL)) {
            e2e_zero(file_buf, (size_t)fsize);
            free(file_buf);
            e2e_zero(my_sk, sizeof(my_sk));
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_RED "! Recipient public key unavailable; file not sent in plaintext\n" CLR_RESET);
            pthread_mutex_unlock(&self->io_mtx);
            return 0;
        }
        if (e2e_tofu_verify_for(ds_conn_tofu_server_id(self->conn),
                                cur_name, target, peer_pk) == E2E_TOFU_MISMATCH) {
            e2e_zero(file_buf, (size_t)fsize);
            free(file_buf);
            e2e_zero(my_sk, sizeof(my_sk));
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_RED "! WARNING: public key for %s changed (TOFU mismatch)! Use /trust %s to accept\n" CLR_RESET,
                      target, target);
            pthread_mutex_unlock(&self->io_mtx);
            return 0;
        }
        uint8_t *enc_buf = NULL;
        size_t enc_len = 0;
        if (e2e_encrypt_blob(file_buf, (size_t)fsize, peer_pk, my_sk, &enc_buf, &enc_len) != 0) {
            e2e_zero(file_buf, (size_t)fsize);
            free(file_buf);
            e2e_zero(my_sk, sizeof(my_sk));
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_RED "! Failed to encrypt file\n" CLR_RESET);
            pthread_mutex_unlock(&self->io_mtx);
            return 0;
        }
        e2e_zero(file_buf, (size_t)fsize);
        free(file_buf);
        upload_buf = enc_buf;
        upload_len = enc_len;
    }

    long msg_id = self->next_msg_id++;
    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = CMD_FILE_SEND;
    req.sender_id = cur_id;
    req.target_id = use_e2e ? 1 : 0;
    req.msg_id = msg_id;
    req.session_token = cur_tok;
    req.timestamp = (long)upload_len;
    req.payload_len = (uint32_t)upload_len;
    snprintf(req.name, sizeof(req.name), is_room ? "#%.*s" : "%.*s",
             MAX_NAME - (is_room ? 2 : 1), target);
    snprintf(req.sender_name, sizeof(req.sender_name), "%.*s", MAX_NAME - 1, cur_name);
    snprintf(req.text, sizeof(req.text), "%.*s", MAX_TEXT - 1, use_e2e ? "encrypted.bin" : fname);

    struct qmsg rep;
    int wrc = cli_send_and_wait_payload(self, &req, upload_buf, &rep, NULL);
    e2e_zero(upload_buf, upload_len);
    free(upload_buf);
    if (wrc != 0) {
        e2e_zero(my_sk, sizeof(my_sk));
        return (wrc < 0) ? -1 : 0;
    }

    if (rep.target_id < 0) {
        e2e_zero(my_sk, sizeof(my_sk));
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Send file failed: %s\n" CLR_RESET, rep.text);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    long eff_id = (rep.msg_id > 0) ? rep.msg_id : msg_id;
    if (use_e2e) {
        char marker[MAX_TEXT];
        format_file_marker(marker, sizeof(marker), 1, rep.text, fsize, fname);

        struct qmsg chat;
        memset(&chat, 0, sizeof(chat));
        chat.cmd = CMD_CHAT;
        chat.sender_id = cur_id;
        chat.msg_id = msg_id;
        chat.session_token = cur_tok;
        snprintf(chat.name, sizeof(chat.name), "%.*s", MAX_NAME - 1, target);
        snprintf(chat.sender_name, sizeof(chat.sender_name), "%.*s", MAX_NAME - 1, cur_name);
        if (e2e_encrypt_dm(marker, peer_pk, my_sk, chat.text, sizeof(chat.text)) != 0) {
            e2e_zero(my_sk, sizeof(my_sk));
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_RED "! Failed to encrypt attachment marker\n" CLR_RESET);
            pthread_mutex_unlock(&self->io_mtx);
            return 0;
        }
        e2e_zero(my_sk, sizeof(my_sk));

        struct qmsg crep;
        int cwrc = cli_send_and_wait(self, &chat, &crep);
        if (cwrc != 0) {
            return (cwrc < 0) ? -1 : 0;
        }
        if (crep.target_id < 0) {
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_RED "! Send file failed: %s\n" CLR_RESET, crep.text);
            pthread_mutex_unlock(&self->io_mtx);
            return 0;
        }
        eff_id = (crep.msg_id > 0) ? crep.msg_id : msg_id;
        cli_track_file(self, rep.text, fname, target, 1, 1);
        cli_track_msg(self, eff_id, 0, 1, target, cur_name, marker);
    } else {
        e2e_zero(my_sk, sizeof(my_sk));
        cli_track_msg(self, eff_id, is_room, 1, target, cur_name, rep.text);
    }

    pthread_mutex_lock(&self->io_mtx);
    char sz_str[32];
    format_file_size(fsize, sz_str, sizeof(sz_str));
    ds_printf(CLR_GREEN "* %sFile sent to %s%s (#%ld): %s (%s)\n" CLR_RESET,
              use_e2e ? "[E2EE] " : "", is_room ? "#" : "", target, eff_id, fname, sz_str);
    pthread_mutex_unlock(&self->io_mtx);
    return 0;
}

static int cli_handle_getfile(DsCliClient *self, const char *args) {
    long cur_id = 0;
    uint64_t cur_tok = 0;
    char cur_name[MAX_NAME];
    if (!cli_require_login(self, &cur_id, &cur_tok, cur_name, NULL)) {
        return 0;
    }

    char file_id[96];
    const char *dp = NULL;
    if (split_token(args, file_id, sizeof(file_id), &dp) != 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_YELLOW "! Format: /getfile <file_id> [dest_path]\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    char tracked_orig[96] = "";
    char tracked_peer[MAX_NAME] = "";
    int tracked_e2e = 0;
    int tracked_out = 0;
    cli_find_tracked_file(self, file_id, tracked_orig, sizeof(tracked_orig),
                          tracked_peer, sizeof(tracked_peer), &tracked_e2e, &tracked_out);

    char dest_path[1024];
    if (dp != NULL && *dp != '\0') {
        if (strlen(dp) >= sizeof(dest_path)) {
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_RED "! Destination path too long (max %zu bytes)\n" CLR_RESET,
                      sizeof(dest_path) - 1);
            pthread_mutex_unlock(&self->io_mtx);
            return 0;
        }
        snprintf(dest_path, sizeof(dest_path), "%s", dp);
    } else {
        mkdir(DOWNLOADS_DIR, 0755);
        const char *save_name = (tracked_orig[0] != '\0') ? tracked_orig : file_id;
        char safe_save[96];
        sanitize_filename(save_name, safe_save, sizeof(safe_save));
        if (safe_save[0] == '.') {
            safe_save[0] = '_';
        }
        snprintf(dest_path, sizeof(dest_path), "%s/%s", DOWNLOADS_DIR, safe_save);
    }

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = CMD_FILE_GET;
    req.sender_id = cur_id;
    req.session_token = cur_tok;
    snprintf(req.text, sizeof(req.text), "%.*s", MAX_TEXT - 1, file_id);

    struct qmsg rep;
    uint8_t *file_buf = NULL;
    int wrc = cli_send_and_wait_payload(self, &req, NULL, &rep, &file_buf);
    if (wrc < 0) {
        free(file_buf);
        return -1;
    }
    if (wrc == 0) {
        long fsize = (long)rep.payload_len;
        if (rep.target_id < 0 || file_buf == NULL || fsize <= 0) {
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_RED "! Download failed: %s\n" CLR_RESET,
                      rep.text[0] != '\0' ? rep.text : "empty payload");
            pthread_mutex_unlock(&self->io_mtx);
        } else if (tracked_e2e) {
            int e2e_ok = 0;
            unsigned char my_sk[E2E_SK_BYTES];
            pthread_mutex_lock(&self->mtx);
            e2e_ok = self->e2e_ready;
            if (e2e_ok) {
                memcpy(my_sk, self->my_sk, E2E_SK_BYTES);
            }
            pthread_mutex_unlock(&self->mtx);

            unsigned char peer_pk[E2E_PK_BYTES];
            uint8_t *plain = NULL;
            size_t plain_len = 0;
            int dec_ok = 0;

            if (!e2e_ok || tracked_peer[0] == '\0') {
                pthread_mutex_lock(&self->io_mtx);
                ds_printf(CLR_RED "! Encrypted file sender unknown; run /history first\n" CLR_RESET);
                pthread_mutex_unlock(&self->io_mtx);
            } else if (!client_ipc_fetch_pubkey(self->conn, cur_id, cur_tok, tracked_peer, peer_pk, NULL)) {
                pthread_mutex_lock(&self->io_mtx);
                ds_printf(CLR_RED "! Cannot fetch peer key for %s\n" CLR_RESET, tracked_peer);
                pthread_mutex_unlock(&self->io_mtx);
            } else if (e2e_tofu_verify_for(ds_conn_tofu_server_id(self->conn),
                                           cur_name, tracked_peer, peer_pk) == E2E_TOFU_MISMATCH) {
                pthread_mutex_lock(&self->io_mtx);
                ds_printf(CLR_RED "! WARNING: key mismatch (TOFU) for %s! Use /trust %s\n" CLR_RESET,
                          tracked_peer, tracked_peer);
                pthread_mutex_unlock(&self->io_mtx);
            } else if (e2e_decrypt_blob_dir(file_buf, (size_t)fsize, tracked_out, peer_pk, my_sk,
                                            &plain, &plain_len) != 0) {
                pthread_mutex_lock(&self->io_mtx);
                ds_printf(CLR_RED "! E2EE file decryption failed\n" CLR_RESET);
                pthread_mutex_unlock(&self->io_mtx);
            } else {
                dec_ok = 1;
            }
            e2e_zero(my_sk, sizeof(my_sk));
            e2e_zero(file_buf, (size_t)fsize);

            if (dec_ok) {
                if (ds_write_file_bytes(dest_path, plain, (long)plain_len, 0600) == 0) {
                    char sz_str[32];
                    format_file_size((long)plain_len, sz_str, sizeof(sz_str));
                    pthread_mutex_lock(&self->io_mtx);
                    ds_printf(CLR_GREEN "* [E2EE] Decrypted & saved to %s (%s)\n" CLR_RESET, dest_path, sz_str);
                    pthread_mutex_unlock(&self->io_mtx);
                } else {
                    pthread_mutex_lock(&self->io_mtx);
                    ds_printf(CLR_RED "! Failed to write %s\n" CLR_RESET, dest_path);
                    pthread_mutex_unlock(&self->io_mtx);
                }
            }
            if (plain != NULL) {
                e2e_zero(plain, plain_len);
                free(plain);
            }
        } else if (ds_write_file_bytes(dest_path, file_buf, fsize, 0600) == 0) {
            char sz_str[32];
            format_file_size(fsize, sz_str, sizeof(sz_str));
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_GREEN "* Saved to %s (%s)\n" CLR_RESET, dest_path, sz_str);
            pthread_mutex_unlock(&self->io_mtx);
        } else {
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_RED "! Failed to write %s\n" CLR_RESET, dest_path);
            pthread_mutex_unlock(&self->io_mtx);
        }
    }
    free(file_buf);
    return 0;
}

static int cli_handle_rooms(DsCliClient *self) {
    long cur_id = 0;
    uint64_t cur_tok = 0;
    if (!cli_require_login(self, &cur_id, &cur_tok, NULL, NULL)) {
        return 0;
    }
    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = CMD_ROOM_LIST;
    req.sender_id = cur_id;
    req.session_token = cur_tok;

    struct qmsg rep;
    uint8_t *payload = NULL;
    int wrc = cli_send_and_wait_payload(self, &req, NULL, &rep, &payload);
    if (wrc < 0) {
        free(payload);
        return -1;
    }
    if (wrc == 0) {
        const char *list = ds_reply_text(&rep, payload);
        pthread_mutex_lock(&self->io_mtx);
        if (rep.target_id <= 0) {
            ds_printf(CLR_CYAN "* No active rooms\n" CLR_RESET);
        } else {
            ds_printf(CLR_CYAN "* Rooms (%ld, * = joined): %s\n" CLR_RESET, rep.target_id, list);
        }
        pthread_mutex_unlock(&self->io_mtx);
    }
    free(payload);
    return 0;
}

static int cli_handle_room_join_leave(DsCliClient *self, const char *args, int is_join) {
    long cur_id = 0;
    uint64_t cur_tok = 0;
    if (!cli_require_login(self, &cur_id, &cur_tok, NULL, NULL)) {
        return 0;
    }
    char rname[MAX_NAME];
    int dummy_room = 0;
    if (parse_target_arg(skip_ws(args), rname, sizeof(rname), &dummy_room) != 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_YELLOW "! Format: %s <room>\n" CLR_RESET, is_join ? "/join" : "/leave");
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = is_join ? CMD_ROOM_JOIN : CMD_ROOM_LEAVE;
    req.sender_id = cur_id;
    req.session_token = cur_tok;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 2, rname);

    struct qmsg rep;
    int wrc = cli_send_and_wait(self, &req, &rep);
    if (wrc < 0) return -1;
    if (wrc == 0) {
        if (!is_join && rep.target_id > 0) {
            cli_remove_room_meta(self, rname);
        }
        pthread_mutex_lock(&self->io_mtx);
        char safe_rep[MAX_TEXT];
        cli_safe_str(rep.text, safe_rep, sizeof(safe_rep));
        if (rep.target_id > 0) {
            ds_printf(CLR_GREEN "* Room #%s: %s\n" CLR_RESET, rname, safe_rep);
        } else {
            ds_printf(CLR_RED "! Room error: %s\n" CLR_RESET, safe_rep);
        }
        pthread_mutex_unlock(&self->io_mtx);
    }
    return 0;
}

static int cli_handle_room_msg(DsCliClient *self, const char *args) {
    char rtok[MAX_NAME + 2];
    const char *text = NULL;
    if (split_token(args, rtok, sizeof(rtok), &text) != 0 || text == NULL || text[0] == '\0') {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_YELLOW "! Format: /r <#room|room> <message>\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }
    char rname[MAX_NAME];
    int dummy_room = 0;
    if (parse_target_arg(rtok, rname, sizeof(rname), &dummy_room) != 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Invalid room name\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    long cur_id = 0;
    uint64_t cur_tok = 0;
    char cur_name[MAX_NAME];
    if (!cli_require_login(self, &cur_id, &cur_tok, cur_name, NULL)) {
        return 0;
    }
    long msg_id = self->next_msg_id++;

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = CMD_ROOM_MSG;
    req.sender_id = cur_id;
    req.msg_id = msg_id;
    req.session_token = cur_tok;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 2, rname);
    copy_utf8_safe(req.text, sizeof(req.text), text);

    struct qmsg rep;
    int wrc = cli_send_and_wait(self, &req, &rep);
    if (wrc < 0) return -1;
    if (wrc == 0) {
        if (rep.target_id >= 0) {
            long eff_id = (rep.msg_id > 0) ? rep.msg_id : msg_id;
            cli_track_msg(self, eff_id, 1, 1, rname, cur_name, text);
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_DIM "  -> [#%s] (#%ld) sent (online recipients: %ld)\n" CLR_RESET,
                      rname, eff_id, rep.target_id);
            pthread_mutex_unlock(&self->io_mtx);
        } else {
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_RED "! Room send failed: %s\n" CLR_RESET, rep.text);
            pthread_mutex_unlock(&self->io_mtx);
        }
    }
    return 0;
}

static int cli_handle_roominfo(DsCliClient *self, const char *args) {
    long cur_id = 0;
    uint64_t cur_tok = 0;
    if (!cli_require_login(self, &cur_id, &cur_tok, NULL, NULL)) {
        return 0;
    }
    char rname[MAX_NAME];
    int dummy_room = 0;
    if (parse_target_arg(skip_ws(args), rname, sizeof(rname), &dummy_room) != 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_YELLOW "! Format: /roominfo <#room|room>\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = CMD_ROOM_INFO;
    req.sender_id = cur_id;
    req.session_token = cur_tok;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, rname);

    struct qmsg rep;
    uint8_t *payload = NULL;
    int wrc = cli_send_and_wait_payload(self, &req, NULL, &rep, &payload);
    if (wrc < 0) {
        free(payload);
        return -1;
    }
    if (wrc == 0) {
        if (rep.target_id < 0) {
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_RED "! Room info failed: %s\n" CLR_RESET, rep.text);
            pthread_mutex_unlock(&self->io_mtx);
        } else {
            rep.sender_name[MAX_NAME - 1] = '\0';
            /* Give recv_worker a brief yield if CMD_ROOM_INFO meta packets arrived just prior */
            usleep(10000);
            struct cli_room_meta meta;
            memset(&meta, 0, sizeof(meta));
            cli_get_room_meta(self, rname, &meta);
            const char *owner = (rep.sender_name[0] != '\0') ? rep.sender_name : meta.owner;
            const char *members_str = ds_reply_text(&rep, payload);
            char *copy = strdup(members_str);

            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_CYAN "=== Room #%s ===\n" CLR_RESET, rname);
            ds_printf("  Owner:  ★ %s\n", owner[0] != '\0' ? owner : "unknown");
            ds_printf("  Topic:  %s\n", meta.topic[0] != '\0' ? meta.topic : "(none)");
            ds_printf("  Pinned: %s\n", meta.pinned[0] != '\0' ? meta.pinned : "(none)");
            ds_printf("  Members (%ld):\n", rep.target_id);
            char *saveptr = NULL;
            char *tok = (copy != NULL) ? strtok_r(copy, ",", &saveptr) : NULL;
            while (tok != NULL) {
                int is_on = (tok[0] == '1');
                const char *uname = (tok[0] != '\0' && tok[1] == ' ') ? (tok + 2) : tok;
                if (uname[0] != '\0') {
                    int is_own = (owner[0] != '\0' && strcmp(uname, owner) == 0);
                    ds_printf("    %s%s" CLR_RESET " %s%s\n",
                              is_on ? CLR_GREEN "●" : CLR_DIM "○",
                              "", uname, is_own ? " ★" : "");
                }
                tok = strtok_r(NULL, ",", &saveptr);
            }
            pthread_mutex_unlock(&self->io_mtx);
            free(copy);
        }
    }
    free(payload);
    return 0;
}

static int cli_handle_topic(DsCliClient *self, const char *args) {
    long cur_id = 0;
    uint64_t cur_tok = 0;
    if (!cli_require_login(self, &cur_id, &cur_tok, NULL, NULL)) {
        return 0;
    }
    char rtok[MAX_NAME + 2];
    const char *rest = NULL;
    if (split_token(args, rtok, sizeof(rtok), &rest) != 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_YELLOW "! Format: /topic <#room|room> [new_topic | --clear]\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }
    char rname[MAX_NAME];
    int dummy_room = 0;
    if (parse_target_arg(rtok, rname, sizeof(rname), &dummy_room) != 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Invalid room name\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }
    if (rest == NULL || rest[0] == '\0') {
        return cli_handle_roominfo(self, rname);
    }

    const char *new_topic = (strcmp(rest, "--clear") == 0 || strcmp(rest, "\"\"") == 0) ? "" : rest;
    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = CMD_ROOM_TOPIC;
    req.sender_id = cur_id;
    req.session_token = cur_tok;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, rname);
    copy_utf8_safe(req.text, sizeof(req.text), new_topic);

    struct qmsg rep;
    int wrc = cli_send_and_wait(self, &req, &rep);
    if (wrc < 0) return -1;
    if (wrc == 0) {
        if (rep.target_id > 0) {
            cli_update_room_meta(self, rname, NULL, 0, new_topic);
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_GREEN "* #%s topic %s\n" CLR_RESET,
                      rname, new_topic[0] != '\0' ? "updated" : "cleared");
            pthread_mutex_unlock(&self->io_mtx);
        } else {
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_RED "! Topic update failed: %s\n" CLR_RESET, rep.text);
            pthread_mutex_unlock(&self->io_mtx);
        }
    }
    return 0;
}

static int cli_send_room_pin(DsCliClient *self, long cur_id, uint64_t cur_tok,
                             const char *rname, const char *pin_text) {
    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = CMD_ROOM_PIN;
    req.sender_id = cur_id;
    req.session_token = cur_tok;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, rname);
    if (pin_text != NULL && pin_text[0] != '\0') {
        copy_utf8_safe(req.text, sizeof(req.text), pin_text);
    }

    struct qmsg rep;
    int wrc = cli_send_and_wait(self, &req, &rep);
    if (wrc < 0) return -1;
    if (wrc == 0) {
        if (rep.target_id > 0) {
            cli_update_room_meta(self, rname, NULL, 1, pin_text != NULL ? pin_text : "");
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_GREEN "* #%s %s\n" CLR_RESET, rname,
                      (pin_text != NULL && pin_text[0] != '\0') ? "pinned message updated" : "unpinned");
            pthread_mutex_unlock(&self->io_mtx);
        } else {
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_RED "! Pin failed: %s\n" CLR_RESET, rep.text);
            pthread_mutex_unlock(&self->io_mtx);
        }
    }
    return 0;
}

static int cli_handle_pin(DsCliClient *self, const char *args) {
    long cur_id = 0;
    uint64_t cur_tok = 0;
    if (!cli_require_login(self, &cur_id, &cur_tok, NULL, NULL)) {
        return 0;
    }
    char rtok[MAX_NAME + 2];
    const char *rest = NULL;
    if (split_token(args, rtok, sizeof(rtok), &rest) != 0 || rest == NULL || rest[0] == '\0') {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_YELLOW "! Format: /pin <#room|room> <#msg_id | text>\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }
    char rname[MAX_NAME];
    int dummy_room = 0;
    if (parse_target_arg(rtok, rname, sizeof(rname), &dummy_room) != 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Invalid room name\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    char pin_buf[200];
    if (rest[0] == '#' && isdigit((unsigned char)rest[1])) {
        char *end = NULL;
        long mid = strtol(rest + 1, &end, 10);
        if (end != rest + 1 && *skip_ws(end) == '\0' && mid > 0) {
            struct cli_msg_meta orig;
            if (!cli_lookup_msg(self, rname, 1, mid, &orig)) {
                pthread_mutex_lock(&self->io_mtx);
                ds_printf(CLR_RED "! Message #%ld not in local cache (run /history #%s first)\n" CLR_RESET,
                          mid, rname);
                pthread_mutex_unlock(&self->io_mtx);
                return 0;
            }
            const char *src = orig.raw_text;
            char rauthor[MAX_NAME];
            char rsnip[64];
            if (parse_reply_prefix(src, rauthor, sizeof(rauthor), rsnip, sizeof(rsnip), &src)) {
                /* strip reply prefix */
            }
            char fstored[96];
            char forig[96];
            if (parse_file_marker(src, fstored, sizeof(fstored), NULL, forig, sizeof(forig))) {
                snprintf(pin_buf, sizeof(pin_buf), "%s: [File: %.90s]", orig.sender, forig);
            } else {
                char body_trim[128];
                copy_utf8_safe(body_trim, sizeof(body_trim), src);
                snprintf(pin_buf, sizeof(pin_buf), "%s: %s", orig.sender, body_trim);
            }
            return cli_send_room_pin(self, cur_id, cur_tok, rname, pin_buf);
        }
    }
    copy_utf8_safe(pin_buf, sizeof(pin_buf), rest);
    return cli_send_room_pin(self, cur_id, cur_tok, rname, pin_buf);
}

static int cli_handle_unpin(DsCliClient *self, const char *args) {
    long cur_id = 0;
    uint64_t cur_tok = 0;
    if (!cli_require_login(self, &cur_id, &cur_tok, NULL, NULL)) {
        return 0;
    }
    char rname[MAX_NAME];
    int dummy_room = 0;
    if (parse_target_arg(skip_ws(args), rname, sizeof(rname), &dummy_room) != 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_YELLOW "! Format: /unpin <#room|room>\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }
    return cli_send_room_pin(self, cur_id, cur_tok, rname, "");
}

static int cli_handle_kick(DsCliClient *self, const char *args) {
    long cur_id = 0;
    uint64_t cur_tok = 0;
    if (!cli_require_login(self, &cur_id, &cur_tok, NULL, NULL)) {
        return 0;
    }
    char rtok[MAX_NAME + 2];
    char target[MAX_NAME];
    const char *rest = NULL;
    if (split_token(args, rtok, sizeof(rtok), &rest) != 0 ||
        split_token(rest, target, sizeof(target), &rest) != 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_YELLOW "! Format: /kick <#room|room> <user>\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }
    char rname[MAX_NAME];
    int dummy_room = 0;
    if (parse_target_arg(rtok, rname, sizeof(rname), &dummy_room) != 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Invalid room name\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = CMD_ROOM_KICK;
    req.sender_id = cur_id;
    req.session_token = cur_tok;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, rname);
    snprintf(req.text, sizeof(req.text), "%.*s", MAX_NAME - 1, target);

    struct qmsg rep;
    int wrc = cli_send_and_wait(self, &req, &rep);
    if (wrc < 0) return -1;
    if (wrc == 0) {
        pthread_mutex_lock(&self->io_mtx);
        if (rep.target_id > 0) {
            ds_printf(CLR_YELLOW "* Kicked %s from #%s\n" CLR_RESET, target, rname);
        } else {
            ds_printf(CLR_RED "! Kick failed: %s\n" CLR_RESET, rep.text);
        }
        pthread_mutex_unlock(&self->io_mtx);
    }
    return 0;
}

static void cli_handle_trust(DsCliClient *self, const char *args) {
    const char *peer = skip_ws(args);
    long cur_id = 0;
    uint64_t cur_tok = 0;
    char cur_name[MAX_NAME];
    if (!cli_require_login(self, &cur_id, &cur_tok, cur_name, NULL)) {
        return;
    }
    if (*peer == '\0') {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_YELLOW "! Format: /trust <user>\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return;
    }
    unsigned char peer_pk[E2E_PK_BYTES];
    if (client_ipc_fetch_pubkey(self->conn, cur_id, cur_tok, peer, peer_pk, NULL) &&
        e2e_tofu_trust_for(ds_conn_tofu_server_id(self->conn), cur_name, peer, peer_pk) == 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_GREEN "* Trusted new public key for %s\n" CLR_RESET, peer);
        pthread_mutex_unlock(&self->io_mtx);
    } else {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Failed to trust key for %s\n" CLR_RESET, peer);
        pthread_mutex_unlock(&self->io_mtx);
    }
}

static void cli_handle_enc(DsCliClient *self, const char *args) {
    const char *peer = skip_ws(args);
    long cur_id = 0;
    uint64_t cur_tok = 0;
    char cur_name[MAX_NAME];
    int is_dbg = 0;
    if (!cli_require_login(self, &cur_id, &cur_tok, cur_name, &is_dbg)) {
        return;
    }
    if (*peer == '\0') {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_YELLOW "! Format: /enc <user>\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return;
    }
    if (is_dbg || is_debug_username(peer)) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_YELLOW "* Debug account pairs do not use E2EE.\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return;
    }

    int ready = 0;
    unsigned char my_pk[E2E_PK_BYTES];
    pthread_mutex_lock(&self->mtx);
    ready = self->e2e_ready;
    if (ready) {
        memcpy(my_pk, self->my_pk, E2E_PK_BYTES);
    }
    pthread_mutex_unlock(&self->mtx);
    if (!ready) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! E2EE keys not initialized.\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return;
    }

    unsigned char peer_pk[E2E_PK_BYTES];
    int not_found = 0;
    if (!client_ipc_fetch_pubkey(self->conn, cur_id, cur_tok, peer, peer_pk, &not_found)) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! %s\n" CLR_RESET,
                  not_found ? "User not found." : "Peer public key unavailable.");
        pthread_mutex_unlock(&self->io_mtx);
        return;
    }
    int tofu = e2e_tofu_verify_for(ds_conn_tofu_server_id(self->conn), cur_name, peer, peer_pk);
    char fp[32];
    e2e_fingerprint(my_pk, peer_pk, fp, sizeof(fp));

    pthread_mutex_lock(&self->io_mtx);
    ds_printf(CLR_CYAN "=== End-to-End Encryption with %s ===\n" CLR_RESET, peer);
    ds_printf("  Algorithm:   X25519 + XSalsa20-Poly1305\n");
    ds_printf("  TOFU status: %s\n",
              tofu == E2E_TOFU_MISMATCH
                  ? CLR_RED "KEY CHANGED (MISMATCH) — run /trust to accept" CLR_RESET
                  : (tofu == E2E_TOFU_NEW ? CLR_GREEN "New key pinned (TOFU)" CLR_RESET
                                          : CLR_GREEN "Verified (TOFU match)" CLR_RESET));
    ds_printf("  Fingerprint: %s\n", fp);
    pthread_mutex_unlock(&self->io_mtx);
}

static void cli_load_client_cfg_synced(DsCliClient *self, long cur_id, uint64_t cur_tok,
                                       const char *cur_name, int is_dbg,
                                       struct client_config *cfg) {
    client_config_defaults(cfg);
    if (is_dbg || cur_name[0] == '\0') {
        return;
    }
    client_config_load(cur_name, cfg);

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = CMD_GET_GEOM;
    req.sender_id = cur_id;
    req.session_token = cur_tok;

    struct qmsg rep;
    if (ds_conn_request(self->conn, &req, NULL, &rep, NULL, 1500) == 0 && rep.target_id == 1) {
        rep.text[MAX_TEXT - 1] = '\0';
        struct client_config db_cfg;
        client_config_defaults(&db_cfg);
        if (client_config_unpack_geom(rep.text, &db_cfg) == 0) {
            *cfg = db_cfg;
        }
    }
}

static int cli_save_client_cfg_synced(DsCliClient *self, long cur_id, uint64_t cur_tok,
                                      const char *cur_name, int is_dbg,
                                      const struct client_config *cfg) {
    if (is_dbg) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_YELLOW "! Debug accounts do not persist GUI settings.\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }
    client_config_save(cur_name, cfg);
    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = CMD_SET_GEOM;
    req.sender_id = cur_id;
    req.session_token = cur_tok;
    if (client_config_pack_geom(cfg, req.text, sizeof(req.text)) != 0) {
        return 0;
    }
    struct qmsg rep;
    int wrc = cli_send_and_wait(self, &req, &rep);
    if (wrc < 0) return -1;
    return 0;
}

static int cli_handle_theme(DsCliClient *self, const char *args) {
    long cur_id = 0;
    uint64_t cur_tok = 0;
    int is_dbg = 0;
    if (!cli_require_login(self, &cur_id, &cur_tok, NULL, &is_dbg)) {
        return 0;
    }
    const char *q = skip_ws(args);
    if (*q == '\0') {
        pthread_mutex_lock(&self->mtx);
        int cur_t = self->theme_idx;
        pthread_mutex_unlock(&self->mtx);
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_CYAN "* Themes:\n" CLR_RESET);
        for (int i = 0; i < ds_theme_name_count; i++) {
            ds_printf("  %s [%d] %s\n", (i == cur_t) ? "*" : " ", i, ds_theme_names[i]);
        }
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }
    int idx = ds_theme_find_by_name(q);
    if (idx < 0) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Unknown theme '%s' (use 0..%d or theme name)\n" CLR_RESET,
                  q, ds_theme_name_count - 1);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }
    pthread_mutex_lock(&self->mtx);
    self->theme_idx = idx;
    pthread_mutex_unlock(&self->mtx);

    if (!is_dbg) {
        struct qmsg req;
        memset(&req, 0, sizeof(req));
        req.cmd = CMD_SET_THEME;
        req.sender_id = cur_id;
        req.session_token = cur_tok;
        req.msg_id = idx;
        ds_conn_send(self->conn, &req, NULL);
    }
    pthread_mutex_lock(&self->io_mtx);
    ds_printf(CLR_GREEN "* Theme set to [%d] %s%s\n" CLR_RESET,
              idx, ds_theme_names[idx], is_dbg ? " (session only)" : " (saved)");
    pthread_mutex_unlock(&self->io_mtx);
    return 0;
}

static int cli_handle_settings(DsCliClient *self, const char *args) {
    long cur_id = 0;
    uint64_t cur_tok = 0;
    char cur_name[MAX_NAME];
    int is_dbg = 0;
    if (!cli_require_login(self, &cur_id, &cur_tok, cur_name, &is_dbg)) {
        return 0;
    }

    const char *p = skip_ws(args);
    if (*p == '\0') {
        struct client_config cfg;
        cli_load_client_cfg_synced(self, cur_id, cur_tok, cur_name, is_dbg, &cfg);
        pthread_mutex_lock(&self->mtx);
        int tidx = self->theme_idx;
        int e2e_on = self->e2e_ready;
        pthread_mutex_unlock(&self->mtx);
        const char *tname = (tidx >= 0 && tidx < ds_theme_name_count) ? ds_theme_names[tidx] : "Unknown";

        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_CYAN "=== DeepSpeak Settings ===\n" CLR_RESET);
        ds_printf("  Account:    %s%s (id=%ld)\n", cur_name, is_dbg ? " [DEBUG]" : "", cur_id);
        ds_printf("  E2EE:       %s\n", e2e_on ? "Enabled (X25519 + XSalsa20-Poly1305)" : "Disabled");
        ds_printf("  Theme:      [%d] %s\n", tidx, tname);
        if (cfg.manual_font_size > 0) {
            ds_printf("  GUI Scale:  %dpt\n", cfg.manual_font_size);
        } else {
            ds_printf("  GUI Scale:  Auto\n");
        }
        ds_printf("  GUI Geom:   %s (x=%.3f, y=%.3f, w=%.3f, h=%.3f)\n",
                  cfg.has_geometry ? "saved" : "default",
                  cfg.x_rel, cfg.y_rel, cfg.w_rel, cfg.h_rel);
        const char *ep = ds_conn_endpoint(self->conn);
        ds_printf("  Server:     %s%s, hb=%ds/%ds, flood=%d/%ds\n",
                  (ep != NULL && ep[0] != '\0') ? ep : self->cfg->socket_path,
                  ds_conn_is_tls(self->conn) ? " (TLS 1.3)" : "",
                  self->cfg->heartbeat_interval,
                  self->cfg->heartbeat_timeout, self->cfg->flood_max_msgs,
                  self->cfg->flood_window_sec);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    char sub[32];
    const char *rest = NULL;
    if (split_token(p, sub, sizeof(sub), &rest) != 0) {
        return 0;
    }

    if (strcasecmp(sub, "theme") == 0) {
        return cli_handle_theme(self, rest);
    } else if (strcasecmp(sub, "scale") == 0) {
        if (rest == NULL || rest[0] == '\0') {
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_YELLOW "! Format: /settings scale <auto|10|12|14|16|18>\n" CLR_RESET);
            pthread_mutex_unlock(&self->io_mtx);
            return 0;
        }
        int fs = -1;
        if (strcasecmp(rest, "auto") == 0 || strcmp(rest, "0") == 0) {
            fs = 0;
        } else {
            long v = strtol(rest, NULL, 10);
            if (v == 10 || v == 12 || v == 14 || v == 16 || v == 18) {
                fs = (int)v;
            }
        }
        if (fs < 0) {
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_RED "! Invalid scale (use auto, 10, 12, 14, 16, or 18)\n" CLR_RESET);
            pthread_mutex_unlock(&self->io_mtx);
            return 0;
        }
        struct client_config cfg;
        cli_load_client_cfg_synced(self, cur_id, cur_tok, cur_name, is_dbg, &cfg);
        cfg.has_geometry = 1;
        cfg.manual_font_size = fs;
        if (cli_save_client_cfg_synced(self, cur_id, cur_tok, cur_name, is_dbg, &cfg) < 0) {
            return -1;
        }
        if (!is_dbg) {
            pthread_mutex_lock(&self->io_mtx);
            if (fs == 0) {
                ds_printf(CLR_GREEN "* GUI scale set to Auto\n" CLR_RESET);
            } else {
                ds_printf(CLR_GREEN "* GUI scale set to %dpt\n" CLR_RESET, fs);
            }
            pthread_mutex_unlock(&self->io_mtx);
        }
    } else if (strcasecmp(sub, "reset-geom") == 0) {
        struct client_config cfg;
        client_config_defaults(&cfg);
        cfg.has_geometry = 1;
        if (cli_save_client_cfg_synced(self, cur_id, cur_tok, cur_name, is_dbg, &cfg) < 0) {
            return -1;
        }
        if (!is_dbg) {
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_GREEN "* Window geometry reset to defaults\n" CLR_RESET);
            pthread_mutex_unlock(&self->io_mtx);
        }
    } else if (strcasecmp(sub, "geom") == 0) {
        double xr = 0.0, yr = 0.0, wr = 0.0, hr = 0.0;
        if (rest == NULL || sscanf(rest, "%lf %lf %lf %lf", &xr, &yr, &wr, &hr) != 4 ||
            xr < 0.0 || xr > 0.99 || yr < 0.0 || yr > 0.99 ||
            wr < 0.15 || wr > 1.0 || hr < 0.15 || hr > 1.0) {
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_YELLOW "! Format: /settings geom <x:0..0.99> <y:0..0.99> <w:0.15..1.0> <h:0.15..1.0>\n" CLR_RESET);
            pthread_mutex_unlock(&self->io_mtx);
            return 0;
        }
        struct client_config cfg;
        cli_load_client_cfg_synced(self, cur_id, cur_tok, cur_name, is_dbg, &cfg);
        cfg.has_geometry = 1;
        cfg.x_rel = xr;
        cfg.y_rel = yr;
        cfg.w_rel = wr;
        cfg.h_rel = hr;
        if (cli_save_client_cfg_synced(self, cur_id, cur_tok, cur_name, is_dbg, &cfg) < 0) {
            return -1;
        }
        if (!is_dbg) {
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_GREEN "* Window geometry updated (%.3f, %.3f, %.3f, %.3f)\n" CLR_RESET,
                      xr, yr, wr, hr);
            pthread_mutex_unlock(&self->io_mtx);
        }
    } else if (strcasecmp(sub, "color") == 0) {
        if (rest != NULL && strcasecmp(rest, "on") == 0) {
            pthread_mutex_lock(&self->io_mtx);
            ds_log_set_color(1);
            ds_printf(CLR_GREEN "* CLI colors enabled\n" CLR_RESET);
            pthread_mutex_unlock(&self->io_mtx);
        } else if (rest != NULL && strcasecmp(rest, "off") == 0) {
            pthread_mutex_lock(&self->io_mtx);
            ds_log_set_color(0);
            ds_printf("* CLI colors disabled\n");
            pthread_mutex_unlock(&self->io_mtx);
        } else {
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_YELLOW "! Format: /settings color <on|off>\n" CLR_RESET);
            pthread_mutex_unlock(&self->io_mtx);
        }
    } else {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_YELLOW "! Unknown setting '%s'. Use /settings (no args) or /help\n" CLR_RESET, sub);
        pthread_mutex_unlock(&self->io_mtx);
    }
    return 0;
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
    if (!is_valid_ident(name, MAX_NAME) || strlen(pass) >= MAX_PASS) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Invalid username or password\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = is_login ? CMD_LOGIN : CMD_REGISTER;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, name);
    snprintf(req.text, sizeof(req.text), "%.*s", MAX_PASS - 1, pass);

    struct qmsg rep;
    int wrc = cli_send_and_wait(self, &req, &rep);
    e2e_zero(&req, sizeof(req));
    if (wrc < 0) return -1;
    if (wrc > 0) return 0;

    if (rep.target_id > 0) {
        int is_dbg = (rep.sender_id != 0);
        int theme_id = (int)rep.msg_id;
        if (theme_id < 0 || theme_id >= ds_theme_name_count) {
            theme_id = 0;
        }

        unsigned char pk[E2E_PK_BYTES];
        unsigned char sk[E2E_SK_BYTES];
        int e2e_ok = 0;
        int e2e_failed = 0;
        if (!is_dbg) {
            if (e2e_load_or_create_keypair(name, pk, sk, NULL) == 0) {
                e2e_ok = 1;
            } else {
                e2e_failed = 1;
            }
        }

        pthread_mutex_lock(&self->mtx);
        self->session_gen++;
        self->my_id = rep.target_id;
        self->is_debug = is_dbg;
        self->theme_idx = theme_id;
        self->next_msg_id = 1;
        self->file_count = 0;
        self->msg_count = 0;
        self->room_count = 0;
        snprintf(self->my_name, sizeof(self->my_name), "%.*s", MAX_NAME - 1, name);
        self->session_token = rep.session_token;
        self->e2e_ready = e2e_ok;
        if (e2e_ok) {
            memcpy(self->my_pk, pk, E2E_PK_BYTES);
            memcpy(self->my_sk, sk, E2E_SK_BYTES);
        } else {
            e2e_zero(self->my_pk, sizeof(self->my_pk));
            e2e_zero(self->my_sk, sizeof(self->my_sk));
        }
        pthread_mutex_unlock(&self->mtx);

        if (e2e_ok) {
            client_ipc_send_pubkey_set(self->conn, rep.target_id, rep.session_token, pk);
        }
        e2e_zero(pk, sizeof(pk));
        e2e_zero(sk, sizeof(sk));

        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_GREEN "* %s as %s%s (id=%ld)\n" CLR_RESET,
                  is_login ? "Logged in" : "Registered",
                  name,
                  is_dbg ? " [DEBUG]" : "",
                  rep.target_id);
        if (e2e_failed) {
            ds_printf(CLR_RED "! Warning: could not load/create E2EE keypair; E2EE disabled.\n" CLR_RESET);
        }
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
    long cur_id = 0;
    uint64_t cur_tok = 0;
    char cur_name[MAX_NAME];
    int is_dbg = 0;
    if (!cli_require_login(self, &cur_id, &cur_tok, cur_name, &is_dbg)) {
        return 0;
    }

    *sep = '\0';
    const char *target_name = line;
    const char *text = sep + 1;

    if (!is_valid_ident(target_name, MAX_NAME)) {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Invalid recipient name\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }
    if (text[0] == '\0') {
        pthread_mutex_lock(&self->io_mtx);
        ds_printf(CLR_RED "! Message text cannot be empty\n" CLR_RESET);
        pthread_mutex_unlock(&self->io_mtx);
        return 0;
    }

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
    chat.cmd = CMD_CHAT;
    chat.sender_id = cur_id;
    chat.msg_id = msg_id;
    chat.session_token = cur_tok;
    snprintf(chat.name, sizeof(chat.name), "%.*s", MAX_NAME - 1, target_name);
    snprintf(chat.sender_name, sizeof(chat.sender_name), "%.*s", MAX_NAME - 1, cur_name);

    if (cli_prepare_dm_wire(self, cur_id, cur_tok, cur_name, is_dbg,
                            target_name, text, 0, NULL, chat.text, sizeof(chat.text)) != 0) {
        return 0;
    }

    struct qmsg rep;
    int wrc = cli_send_and_wait(self, &chat, &rep);
    if (wrc < 0) return -1;
    if (wrc > 0) return 0;

    long eff_id = (rep.msg_id > 0) ? rep.msg_id : msg_id;
    if (rep.target_id >= 0) {
        cli_track_msg(self, eff_id, 0, 1, target_name, cur_name, text);
    }

    pthread_mutex_lock(&self->io_mtx);
    if (rep.target_id < 0) {
        ds_printf(CLR_RED "! Send failed: %s\n" CLR_RESET, rep.text);
    } else {
        if (self->interactive) {
            ds_printf("\033[1A\r\033[K");
        }
        if (rep.target_id > 0) {
            ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_GREEN "you -> %s (#%ld)" CLR_RESET ": %s\n",
                      ts, target_name, eff_id, text);
        } else {
            ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_YELLOW "you -> %s (#%ld, offline, saved)" CLR_RESET ": %s\n",
                      ts, target_name, eff_id, text);
        }
    }
    pthread_mutex_unlock(&self->io_mtx);
    return 0;
}

static const char *match_cmd_args(const char *line, const char *cmd, int takes_args) {
    size_t len = strlen(cmd);
    if (strncasecmp(line, cmd, len) != 0) {
        return NULL;
    }
    if (line[len] == '\0') {
        return line + len;
    }
    if (takes_args && (line[len] == ' ' || line[len] == '\t')) {
        return skip_ws(line + len);
    }
    return NULL;
}

DsCliClient *ds_cli_client_create(DsClientConn *conn, const struct server_config *cfg,
                                  volatile sig_atomic_t *running_flag) {
    if (conn == NULL || cfg == NULL || running_flag == NULL) {
        return NULL;
    }
    DsCliClient *self = calloc(1, sizeof(*self));
    if (self == NULL) {
        return NULL;
    }
    self->conn = conn;
    self->cfg = cfg;
    self->running = running_flag;
    self->next_msg_id = 1;
    self->interactive = isatty(STDIN_FILENO);
    pthread_mutex_init(&self->mtx, NULL);
    pthread_mutex_init(&self->io_mtx, NULL);
    return self;
}

static int cli_read_line_poll(DsCliClient *self, char *inbuf, size_t inbuf_sz,
                              size_t *inlen, int *stdin_eof,
                              char *out, size_t out_sz, int *oversized_out) {
    int skipping_long = 0;
    *oversized_out = 0;

    while (*self->running &&
           !ds_conn_is_closed(self->conn) &&
           !__atomic_load_n(&self->conn_lost, __ATOMIC_ACQUIRE)) {
        char *nl = (*inlen > 0) ? memchr(inbuf, '\n', *inlen) : NULL;
        if (nl != NULL) {
            size_t linelen = (size_t)(nl - inbuf);
            size_t consume = linelen + 1;
            int was_oversized = skipping_long || (linelen >= out_sz);
            if (!was_oversized) {
                for (size_t k = 0; k < linelen; k++) {
                    out[k] = (inbuf[k] == '\0') ? ' ' : inbuf[k];
                }
                out[linelen] = '\0';
            }
            size_t rem = *inlen - consume;
            if (rem > 0) {
                memmove(inbuf, nl + 1, rem);
            }
            e2e_zero(inbuf + rem, inbuf_sz - rem);
            *inlen = rem;
            if (was_oversized) {
                *oversized_out = 1;
            }
            return 1;
        }

        if (*inlen >= inbuf_sz) {
            skipping_long = 1;
            e2e_zero(inbuf, inbuf_sz);
            *inlen = 0;
        }

        if (*stdin_eof) {
            if (skipping_long || *inlen >= out_sz) {
                e2e_zero(inbuf, inbuf_sz);
                *inlen = 0;
                *oversized_out = 1;
                return 1;
            }
            if (*inlen > 0) {
                for (size_t k = 0; k < *inlen; k++) {
                    out[k] = (inbuf[k] == '\0') ? ' ' : inbuf[k];
                }
                out[*inlen] = '\0';
                e2e_zero(inbuf, inbuf_sz);
                *inlen = 0;
                return 1;
            }
            return 0;
        }

        struct pollfd pfd;
        pfd.fd = STDIN_FILENO;
        pfd.events = POLLIN;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, 100);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return 0;
        }
        if (prc == 0) {
            continue;
        }
        if ((pfd.revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) == 0) {
            continue;
        }
        ssize_t n = read(STDIN_FILENO, inbuf + *inlen, inbuf_sz - *inlen);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
                continue;
            }
            return 0;
        }
        if (n == 0) {
            *stdin_eof = 1;
            continue;
        }
        *inlen += (size_t)n;
    }
    return 0;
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

    char inbuf[8192];
    memset(inbuf, 0, sizeof(inbuf));
    size_t inlen = 0;
    int stdin_eof = 0;
    char line[MAX_NAME + MAX_TEXT + 4];
    int oversized = 0;
    while (cli_read_line_poll(self, inbuf, sizeof(inbuf), &inlen, &stdin_eof,
                              line, sizeof(line), &oversized)) {
        if (oversized) {
            e2e_zero(line, sizeof(line));
            pthread_mutex_lock(&self->io_mtx);
            ds_printf(CLR_RED "! Input line too long (max %zu bytes)\n" CLR_RESET,
                      sizeof(line) - 2);
            pthread_mutex_unlock(&self->io_mtx);
            print_prompt(self);
            continue;
        }
        if (line[0] == '\0') {
            print_prompt(self);
            continue;
        }

        int rc = 0;
        const char *args = NULL;
        if (strcmp(line, "?") == 0 || strcasecmp(line, "/who") == 0) {
            rc = cli_handle_who(self);
        } else if (strcasecmp(line, "/help") == 0 || strcasecmp(line, "help") == 0) {
            cli_handle_help(self);
        } else if ((args = match_cmd_args(line, "/history", 1)) != NULL) {
            rc = cli_handle_history(self, args);
        } else if ((args = match_cmd_args(line, "/read", 1)) != NULL) {
            rc = cli_handle_read(self, args);
        } else if ((args = match_cmd_args(line, "/delchat", 1)) != NULL) {
            rc = cli_handle_delchat(self, args);
        } else if ((args = match_cmd_args(line, "/edit", 1)) != NULL) {
            rc = cli_handle_edit(self, args);
        } else if ((args = match_cmd_args(line, "/delmsg", 1)) != NULL ||
                   (args = match_cmd_args(line, "/del", 1)) != NULL) {
            rc = cli_handle_del_msg(self, args);
        } else if ((args = match_cmd_args(line, "/reply", 1)) != NULL) {
            rc = cli_handle_reply(self, args);
        } else if ((args = match_cmd_args(line, "/sendfile", 1)) != NULL) {
            rc = cli_handle_sendfile(self, args);
        } else if ((args = match_cmd_args(line, "/getfile", 1)) != NULL) {
            rc = cli_handle_getfile(self, args);
        } else if (strcasecmp(line, "/rooms") == 0) {
            rc = cli_handle_rooms(self);
        } else if ((args = match_cmd_args(line, "/join", 1)) != NULL) {
            rc = cli_handle_room_join_leave(self, args, 1);
        } else if ((args = match_cmd_args(line, "/leave", 1)) != NULL) {
            rc = cli_handle_room_join_leave(self, args, 0);
        } else if ((args = match_cmd_args(line, "/r", 1)) != NULL) {
            rc = cli_handle_room_msg(self, args);
        } else if ((args = match_cmd_args(line, "/roominfo", 1)) != NULL) {
            rc = cli_handle_roominfo(self, args);
        } else if ((args = match_cmd_args(line, "/topic", 1)) != NULL) {
            rc = cli_handle_topic(self, args);
        } else if ((args = match_cmd_args(line, "/pin", 1)) != NULL) {
            rc = cli_handle_pin(self, args);
        } else if ((args = match_cmd_args(line, "/unpin", 1)) != NULL) {
            rc = cli_handle_unpin(self, args);
        } else if ((args = match_cmd_args(line, "/kick", 1)) != NULL) {
            rc = cli_handle_kick(self, args);
        } else if ((args = match_cmd_args(line, "/trust", 1)) != NULL) {
            cli_handle_trust(self, args);
        } else if ((args = match_cmd_args(line, "/enc", 1)) != NULL) {
            cli_handle_enc(self, args);
        } else if ((args = match_cmd_args(line, "/theme", 1)) != NULL) {
            rc = cli_handle_theme(self, args);
        } else if ((args = match_cmd_args(line, "/settings", 1)) != NULL) {
            rc = cli_handle_settings(self, args);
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
            e2e_zero(line, sizeof(line));
        } else {
            char *sep = strchr(line, '#');
            if (sep != NULL && sep != line) {
                rc = cli_handle_dm(self, line, sep);
            } else {
                pthread_mutex_lock(&self->io_mtx);
                ds_printf(CLR_YELLOW "! Unknown syntax. Type /help for all commands.\n" CLR_RESET);
                pthread_mutex_unlock(&self->io_mtx);
            }
        }

        if (rc < 0) {
            e2e_zero(line, sizeof(line));
            break;
        }
        e2e_zero(line, sizeof(line));
        print_prompt(self);
    }

    e2e_zero(line, sizeof(line));
    e2e_zero(inbuf, sizeof(inbuf));
    send_logout(self);
    *self->running = 0;
    ds_conn_close(self->conn);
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
    if (self->msgs != NULL && self->msg_count > 0) {
        for (int i = 0; i < self->msg_count; i++) {
            e2e_zero(self->msgs[i].raw_text, sizeof(self->msgs[i].raw_text));
        }
    }
    free(self->files);
    free(self->msgs);
    free(self->rooms);
    pthread_mutex_destroy(&self->mtx);
    pthread_mutex_destroy(&self->io_mtx);
    free(self);
}
