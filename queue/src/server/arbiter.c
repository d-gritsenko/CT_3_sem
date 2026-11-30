#define _DEFAULT_SOURCE

#include "server/arbiter.h"
#include "server/db.h"
#include "common/client_ipc.h"
#include "common/crypto.h"
#include "common/log_util.h"
#include "common/protocol.h"

#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/shm.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define BACKLOG_MAGIC 0x51424B4CU
#define BACKLOG_VERSION 1U

#define MAX_HISTORY_LOAD 64
#define MAX_ROOM_HISTORY_LOAD 32
#define MAX_AUTH_TRACK 64

struct client_entry {
    int used;
    int active;
    int is_debug;
    long id;
    uint64_t session_token;
    long reply_type;
    char name[MAX_NAME];
    time_t last_seen;
    time_t flood_win_start;
    int flood_count;
    time_t mute_until;
};

struct pending_msg {
    int used;
    long msg_id;
    char from[MAX_NAME];
    char to[MAX_NAME];
    char text[MAX_TEXT];
    time_t created_at;
};

struct room_info {
    int used;
    char name[MAX_NAME];
    char owner[MAX_NAME];
    char topic[MAX_TEXT];
    char pinned[MAX_TEXT];
    long members[MAX_CLIENTS];
    int member_count;
};

struct backlog_header {
    uint32_t magic;
    uint32_t version;
    uint32_t count;
};

struct auth_limit_entry {
    int used;
    char name[MAX_NAME];
    int fails;
    time_t locked_until;
    time_t last_try;
};

struct DsArbiter {
    int msqid;
    const struct server_config *cfg;
    volatile sig_atomic_t *running;
    DsDatabase *db;
    struct client_entry clients[MAX_CLIENTS];
    struct pending_msg pending[MAX_PENDING];
    struct room_info rooms[MAX_ROOMS];
    struct auth_limit_entry auth_limits[MAX_AUTH_TRACK];
    long next_id;
    unsigned long file_seq;
};

static uint64_t gen_session_token(void) {
    uint64_t tok = 0;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        size_t got = 0;
        while (got < sizeof(tok)) {
            ssize_t r = read(fd, ((unsigned char *)&tok) + got, sizeof(tok) - got);
            if (r <= 0) {
                break;
            }
            got += (size_t)r;
        }
        close(fd);
    }
    if (tok == 0) {
        static uint64_t seq = 0;
        uint64_t z = ((uint64_t)time(NULL) << 32) ^ (uint64_t)getpid() ^ (++seq * 0x9e3779b97f4a7c15ULL);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        tok = z ^ (z >> 31);
        if (tok == 0) {
            tok = 1;
        }
    }
    return tok;
}

static int check_flood_limit(DsArbiter *self, struct client_entry *c, char *err, size_t err_sz) {
    time_t now = time(NULL);
    if (c->mute_until > now) {
        long left = (long)(c->mute_until - now);
        snprintf(err, err_sz, "rate limited, wait %lds", left);
        return 1;
    }

    if (c->flood_win_start == 0 || (now - c->flood_win_start) >= self->cfg->flood_window_sec) {
        c->flood_win_start = now;
        c->flood_count = 1;
        return 0;
    }
    c->flood_count++;

    if (c->flood_count > self->cfg->flood_max_msgs) {
        c->mute_until = now + self->cfg->flood_mute_sec;
        c->flood_count = 0;
        c->flood_win_start = 0;
        char ts[16];
        get_timestamp(ts, sizeof(ts));
        ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_RED "! flood mute: %s (id=%ld) for %ds\n" CLR_RESET,
                  ts, c->name, c->id, self->cfg->flood_mute_sec);
        fflush(stdout);
        snprintf(err, err_sz, "flood detected, muted for %ds", self->cfg->flood_mute_sec);
        return 1;
    }
    return 0;
}

static int auth_is_locked(DsArbiter *self, const char *name, char *err, size_t err_sz) {
    time_t now = time(NULL);
    for (int i = 0; i < MAX_AUTH_TRACK; i++) {
        struct auth_limit_entry *e = &self->auth_limits[i];
        if (e->used && strcmp(e->name, name) == 0) {
            if (e->locked_until > now) {
                long left = (long)(e->locked_until - now);
                snprintf(err, err_sz, "too many attempts, wait %lds", left);
                return 1;
            }
            if (e->locked_until > 0 && e->locked_until <= now) {
                e->fails = 0;
                e->locked_until = 0;
            }
            break;
        }
    }
    return 0;
}

static void auth_record_fail(DsArbiter *self, const char *name) {
    time_t now = time(NULL);
    int slot = -1;
    int oldest = 0;
    for (int i = 0; i < MAX_AUTH_TRACK; i++) {
        if (self->auth_limits[i].used && strcmp(self->auth_limits[i].name, name) == 0) {
            slot = i;
            break;
        }
        if (!self->auth_limits[i].used && slot < 0) {
            slot = i;
        }
        if (self->auth_limits[i].last_try < self->auth_limits[oldest].last_try) {
            oldest = i;
        }
    }
    if (slot < 0) {
        slot = oldest;
        self->auth_limits[slot].fails = 0;
        self->auth_limits[slot].locked_until = 0;
    }
    if (!self->auth_limits[slot].used || strcmp(self->auth_limits[slot].name, name) != 0) {
        self->auth_limits[slot].used = 1;
        snprintf(self->auth_limits[slot].name, sizeof(self->auth_limits[slot].name), "%.*s", MAX_NAME - 1, name);
        self->auth_limits[slot].fails = 0;
        self->auth_limits[slot].locked_until = 0;
    }
    self->auth_limits[slot].last_try = now;
    self->auth_limits[slot].fails++;

    if (self->auth_limits[slot].fails >= self->cfg->auth_max_fails) {
        self->auth_limits[slot].locked_until = now + self->cfg->auth_lock_sec;
        char ts[16];
        get_timestamp(ts, sizeof(ts));
        ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_RED "! auth lock: %s (%d fails, %ds)\n" CLR_RESET,
                  ts, name, self->auth_limits[slot].fails, self->cfg->auth_lock_sec);
        fflush(stdout);
    }
}

static void auth_clear_fail(DsArbiter *self, const char *name) {
    for (int i = 0; i < MAX_AUTH_TRACK; i++) {
        if (self->auth_limits[i].used && strcmp(self->auth_limits[i].name, name) == 0) {
            self->auth_limits[i].used = 0;
            self->auth_limits[i].fails = 0;
            self->auth_limits[i].locked_until = 0;
            return;
        }
    }
}

static int find_client_by_id(const DsArbiter *self, long id) {
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (self->clients[i].used && self->clients[i].id == id) {
            return i;
        }
    }
    return -1;
}

static int find_authed_client(const DsArbiter *self, long id, uint64_t token, int cmd) {
    if (id <= 0 || token == 0) {
        return -1;
    }
    int idx = find_client_by_id(self, id);
    if (idx < 0 || !self->clients[idx].active) {
        return -1;
    }
    if (self->clients[idx].session_token == 0 || self->clients[idx].session_token != token) {
        char ts[16];
        get_timestamp(ts, sizeof(ts));
        ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_RED "! invalid session token for %s (id=%ld, cmd=%d)\n" CLR_RESET,
                  ts, self->clients[idx].name, id, cmd);
        fflush(stdout);
        return -1;
    }
    return idx;
}

static int find_client_by_name(const DsArbiter *self, const char *name) {
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (self->clients[i].used && strcmp(self->clients[i].name, name) == 0) {
            return i;
        }
    }
    return -1;
}

static int find_room_by_name(const DsArbiter *self, const char *name) {
    for (int i = 0; i < MAX_ROOMS; i++) {
        if (self->rooms[i].used && strcmp(self->rooms[i].name, name) == 0) {
            return i;
        }
    }
    return -1;
}

static int find_room_member_pos(const struct room_info *r, long client_id) {
    for (int i = 0; i < r->member_count; i++) {
        if (r->members[i] == client_id) {
            return i;
        }
    }
    return -1;
}

static void remove_room_member_at(struct room_info *r, int pos) {
    if (pos < 0 || pos >= r->member_count) {
        return;
    }
    for (int i = pos; i < r->member_count - 1; i++) {
        r->members[i] = r->members[i + 1];
    }
    r->member_count--;
}

static void remove_client_from_all_rooms(DsArbiter *self, long client_id) {
    if (client_id <= 0) {
        return;
    }
    for (int i = 0; i < MAX_ROOMS; i++) {
        if (!self->rooms[i].used) {
            continue;
        }
        int pos = find_room_member_pos(&self->rooms[i], client_id);
        if (pos >= 0) {
            remove_room_member_at(&self->rooms[i], pos);
            if (self->rooms[i].member_count == 0) {
                self->rooms[i].used = 0;
            }
        }
    }
}

static int alloc_client_slot(const DsArbiter *self) {
    int free_idx = -1;
    int oldest_offline = -1;
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (!self->clients[i].used && free_idx < 0) {
            free_idx = i;
        } else if (self->clients[i].used && !self->clients[i].active) {
            if (oldest_offline < 0 || self->clients[i].last_seen < self->clients[oldest_offline].last_seen) {
                oldest_offline = i;
            }
        }
    }
    return (free_idx >= 0) ? free_idx : oldest_offline;
}

static int activate_client_slot(DsArbiter *self, int match_idx, int is_debug,
                                long reply_type, const char *name) {
    int idx = (match_idx >= 0) ? match_idx : alloc_client_slot(self);
    if (idx < 0) {
        return -1;
    }
    if (match_idx < 0) {
        self->clients[idx].id = self->next_id++;
    }
    self->clients[idx].used = 1;
    self->clients[idx].active = 1;
    self->clients[idx].session_token = gen_session_token();
    self->clients[idx].is_debug = is_debug;
    self->clients[idx].reply_type = reply_type;
    snprintf(self->clients[idx].name, sizeof(self->clients[idx].name), "%.*s", MAX_NAME - 1, name);
    self->clients[idx].last_seen = time(NULL);
    self->clients[idx].flood_win_start = 0;
    self->clients[idx].flood_count = 0;
    self->clients[idx].mute_until = 0;
    return idx;
}

static void load_room_meta_into_memory(DsArbiter *self, struct room_info *r, const char *fallback_owner) {
    if (r == NULL || r->name[0] == '\0') {
        return;
    }
    struct db_room_meta meta;
    if (ds_db_room_get_meta(self->db, r->name, &meta) == 0) {
        if (meta.owner[0] != '\0') {
            snprintf(r->owner, sizeof(r->owner), "%.*s", MAX_NAME - 1, meta.owner);
        }
        copy_utf8_safe(r->topic, sizeof(r->topic), meta.topic);
        copy_utf8_safe(r->pinned, sizeof(r->pinned), meta.pinned_text);
    }
    if (r->owner[0] == '\0' && fallback_owner != NULL && fallback_owner[0] != '\0') {
        snprintf(r->owner, sizeof(r->owner), "%.*s", MAX_NAME - 1, fallback_owner);
        ds_db_room_ensure_meta(self->db, r->name, r->owner);
    }
}

static void send_room_meta_to_client(const DsArbiter *self, long client_id, const struct room_info *r) {
    if (r == NULL || client_id <= 0) {
        return;
    }
    struct qmsg info;
    memset(&info, 0, sizeof(info));
    info.mtype = client_id;
    info.cmd = CMD_ROOM_INFO;
    info.msg_id = 0;
    snprintf(info.name, sizeof(info.name), "%.*s", MAX_NAME - 1, r->name);
    snprintf(info.sender_name, sizeof(info.sender_name), "%.*s", MAX_NAME - 1, r->owner);
    copy_utf8_safe(info.text, sizeof(info.text), r->topic);
    ipc_send_retry(self->msqid, &info);

    memset(&info, 0, sizeof(info));
    info.mtype = client_id;
    info.cmd = CMD_ROOM_INFO;
    info.msg_id = 1;
    snprintf(info.name, sizeof(info.name), "%.*s", MAX_NAME - 1, r->name);
    snprintf(info.sender_name, sizeof(info.sender_name), "%.*s", MAX_NAME - 1, r->owner);
    copy_utf8_safe(info.text, sizeof(info.text), r->pinned);
    ipc_send_retry(self->msqid, &info);
}

static void broadcast_room_meta(const DsArbiter *self, const struct room_info *r, long field_type) {
    if (r == NULL) {
        return;
    }
    for (int i = 0; i < r->member_count; i++) {
        long mid = r->members[i];
        int midx = find_client_by_id(self, mid);
        if (midx >= 0 && self->clients[midx].active) {
            struct qmsg info;
            memset(&info, 0, sizeof(info));
            info.mtype = mid;
            info.cmd = CMD_ROOM_INFO;
            info.msg_id = field_type;
            snprintf(info.name, sizeof(info.name), "%.*s", MAX_NAME - 1, r->name);
            snprintf(info.sender_name, sizeof(info.sender_name), "%.*s", MAX_NAME - 1, r->owner);
            copy_utf8_safe(info.text, sizeof(info.text), field_type == 0 ? r->topic : r->pinned);
            msgsnd(self->msqid, &info, MSG_SIZE, IPC_NOWAIT);
        }
    }
}

static int build_room_members_list(const DsArbiter *self, const struct room_info *r,
                                   char *out, size_t out_sz) {
    out[0] = '\0';
    if (r == NULL) {
        return 0;
    }
    char names[MAX_CLIENTS][MAX_NAME];
    int ncount = ds_db_room_load_members(self->db, r->name, names, MAX_CLIENTS);

    for (int i = 0; i < r->member_count && ncount < MAX_CLIENTS; i++) {
        int cidx = find_client_by_id(self, r->members[i]);
        if (cidx < 0) {
            continue;
        }
        int dup = 0;
        for (int j = 0; j < ncount; j++) {
            if (strcmp(names[j], self->clients[cidx].name) == 0) {
                dup = 1;
                break;
            }
        }
        if (!dup) {
            snprintf(names[ncount], MAX_NAME, "%.*s", MAX_NAME - 1, self->clients[cidx].name);
            ncount++;
        }
    }

    size_t pos = 0;
    for (int i = 0; i < ncount; i++) {
        int tidx = find_client_by_name(self, names[i]);
        int is_on = (tidx >= 0 && self->clients[tidx].active) ? 1 : 0;
        int w = snprintf(out + pos, out_sz - pos, "%s%d %s", i > 0 ? "," : "", is_on, names[i]);
        if (w > 0 && pos + (size_t)w < out_sz) {
            pos += (size_t)w;
        }
    }
    return ncount;
}

static void restore_user_rooms_in_memory(DsArbiter *self, const char *username, long client_id) {
    char saved_rooms[MAX_ROOMS][MAX_NAME];
    int nrooms = ds_db_load_user_rooms(self->db, username, saved_rooms, MAX_ROOMS);
    for (int r = 0; r < nrooms; r++) {
        int ridx = -1;
        int free_idx = -1;
        for (int i = 0; i < MAX_ROOMS; i++) {
            if (self->rooms[i].used && strcmp(self->rooms[i].name, saved_rooms[r]) == 0) {
                ridx = i;
                break;
            }
            if (!self->rooms[i].used && free_idx < 0) {
                free_idx = i;
            }
        }
        if (ridx < 0) {
            if (free_idx < 0) {
                continue;
            }
            ridx = free_idx;
            memset(&self->rooms[ridx], 0, sizeof(self->rooms[ridx]));
            self->rooms[ridx].used = 1;
            self->rooms[ridx].member_count = 0;
            snprintf(self->rooms[ridx].name, sizeof(self->rooms[ridx].name), "%.*s", MAX_NAME - 2, saved_rooms[r]);
            load_room_meta_into_memory(self, &self->rooms[ridx], username);
        }
        int already = 0;
        for (int j = 0; j < self->rooms[ridx].member_count; j++) {
            if (self->rooms[ridx].members[j] == client_id) {
                already = 1;
                break;
            }
        }
        if (!already && self->rooms[ridx].member_count < MAX_CLIENTS) {
            self->rooms[ridx].members[self->rooms[ridx].member_count++] = client_id;
        }
    }
}

static void send_history_records(const DsArbiter *self, long target_id, const char *viewer_name,
                                 const struct db_msg_record *recs, int count) {
    for (int i = 0; i < count; i++) {
        struct qmsg item;
        memset(&item, 0, sizeof(item));
        item.mtype = target_id;
        item.cmd = CMD_HISTORY_ITEM;
        item.target_id = recs[i].is_room ? 1 : 0;
        long hflags = 0;
        if (strcmp(recs[i].sender, viewer_name) == 0) {
            hflags |= 1;
        }
        if (recs[i].is_unread) {
            hflags |= 2;
        }
        if (recs[i].is_edited) {
            hflags |= 4;
        }
        item.sender_id = hflags;
        item.msg_id = recs[i].id;
        item.timestamp = recs[i].timestamp;
        snprintf(item.name, sizeof(item.name), "%.*s", MAX_NAME - 1, recs[i].peer);
        snprintf(item.sender_name, sizeof(item.sender_name), "%.*s", MAX_NAME - 1, recs[i].sender);
        copy_utf8_safe(item.text, sizeof(item.text), recs[i].text);
        ipc_send_retry(self->msqid, &item);
    }
}

static int broadcast_to_room(const DsArbiter *self, struct room_info *room,
                             long exclude_id, const char *sender_name,
                             long msg_id, time_t ts, const char *text) {
    int delivered = 0;
    for (int i = 0; i < room->member_count; i++) {
        long mid = room->members[i];
        if (mid == exclude_id) {
            continue;
        }
        int cidx = find_client_by_id(self, mid);
        if (cidx >= 0 && self->clients[cidx].active) {
            struct qmsg out;
            memset(&out, 0, sizeof(out));
            out.mtype = mid;
            out.cmd = CMD_ROOM_MSG;
            out.sender_id = exclude_id;
            out.msg_id = msg_id;
            out.timestamp = (long)ts;
            snprintf(out.name, sizeof(out.name), "%.*s", MAX_NAME - 1, room->name);
            snprintf(out.sender_name, sizeof(out.sender_name), "%.*s", MAX_NAME - 1, sender_name);
            copy_utf8_safe(out.text, sizeof(out.text), text);
            if (msgsnd(self->msqid, &out, MSG_SIZE, IPC_NOWAIT) == 0) {
                delivered++;
            }
        }
    }
    return delivered;
}

static void save_backlog(const DsArbiter *self) {
    uint32_t count = 0;
    for (int i = 0; i < MAX_PENDING; i++) {
        if (self->pending[i].used) {
            count++;
        }
    }
    if (count == 0) {
        unlink(self->cfg->backlog_file);
        return;
    }

    char tmp_path[CFG_PATH_MAX + 8];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", self->cfg->backlog_file);

    FILE *fp = fopen(tmp_path, "wb");
    if (fp == NULL) {
        return;
    }
    chmod(tmp_path, 0600);

    struct backlog_header hdr;
    hdr.magic = BACKLOG_MAGIC;
    hdr.version = BACKLOG_VERSION;
    hdr.count = count;

    int ok = (fwrite(&hdr, sizeof(hdr), 1, fp) == 1);
    for (int i = 0; ok && i < MAX_PENDING; i++) {
        if (self->pending[i].used) {
            if (fwrite(&self->pending[i], sizeof(struct pending_msg), 1, fp) != 1) {
                ok = 0;
            }
        }
    }

    if (fclose(fp) != 0) {
        ok = 0;
    }
    if (!ok || rename(tmp_path, self->cfg->backlog_file) != 0) {
        unlink(tmp_path);
    }
}

static int load_backlog(DsArbiter *self) {
    FILE *fp = fopen(self->cfg->backlog_file, "rb");
    if (fp == NULL) {
        return 0;
    }

    struct backlog_header hdr;
    if (fread(&hdr, sizeof(hdr), 1, fp) != 1 ||
        hdr.magic != BACKLOG_MAGIC ||
        hdr.version != BACKLOG_VERSION ||
        hdr.count > MAX_PENDING) {
        fclose(fp);
        return 0;
    }

    int loaded = 0;
    for (uint32_t i = 0; i < hdr.count; i++) {
        struct pending_msg item;
        if (fread(&item, sizeof(item), 1, fp) != 1) {
            break;
        }
        item.used = 1;
        item.from[MAX_NAME - 1] = '\0';
        item.to[MAX_NAME - 1] = '\0';
        item.text[MAX_TEXT - 1] = '\0';
        self->pending[loaded++] = item;
    }

    fclose(fp);
    return loaded;
}

static void store_pending(DsArbiter *self, long msg_id, const char *from, const char *to, const char *text) {
    int slot = -1;
    int oldest = 0;
    for (int i = 0; i < MAX_PENDING; i++) {
        if (!self->pending[i].used) {
            slot = i;
            break;
        }
        if (self->pending[i].created_at < self->pending[oldest].created_at) {
            oldest = i;
        }
    }
    if (slot < 0) {
        slot = oldest;
    }

    self->pending[slot].used = 1;
    self->pending[slot].msg_id = msg_id;
    snprintf(self->pending[slot].from, sizeof(self->pending[slot].from), "%.*s", MAX_NAME - 1, from);
    snprintf(self->pending[slot].to, sizeof(self->pending[slot].to), "%.*s", MAX_NAME - 1, to);
    snprintf(self->pending[slot].text, sizeof(self->pending[slot].text), "%.*s", MAX_TEXT - 1, text);
    self->pending[slot].created_at = time(NULL);
}

static int salvage_messages(DsArbiter *self, long mtype, const char *target_name) {
    struct qmsg tmp;
    int salvaged = 0;
    while (msgrcv(self->msqid, &tmp, MSG_SIZE, mtype, IPC_NOWAIT) >= 0) {
        if (tmp.cmd == CMD_CHAT) {
            tmp.sender_name[MAX_NAME - 1] = '\0';
            tmp.text[MAX_TEXT - 1] = '\0';
            if (is_debug_username(tmp.sender_name) || is_debug_username(target_name)) {
                store_pending(self, tmp.msg_id, tmp.sender_name, target_name, tmp.text);
                salvaged++;
            }
        }
    }
    return salvaged;
}

static int expire_pending(DsArbiter *self, time_t now) {
    int expired = 0;
    for (int i = 0; i < MAX_PENDING; i++) {
        if (self->pending[i].used && (now - self->pending[i].created_at) > self->cfg->offline_ttl) {
            self->pending[i].used = 0;
            expired++;
        }
    }
    return expired;
}

static int deliver_pending(DsArbiter *self, const char *name, long target_id) {
    int delivered = 0;
    for (int i = 0; i < MAX_PENDING; i++) {
        if (self->pending[i].used && strcmp(self->pending[i].to, name) == 0) {
            struct qmsg chat;
            memset(&chat, 0, sizeof(chat));
            chat.mtype = target_id;
            chat.cmd = CMD_CHAT;
            chat.msg_id = self->pending[i].msg_id;
            chat.timestamp = (long)self->pending[i].created_at;
            snprintf(chat.sender_name, sizeof(chat.sender_name), "%.*s", MAX_NAME - 1, self->pending[i].from);
            snprintf(chat.text, sizeof(chat.text), "%.*s", MAX_TEXT - 1, self->pending[i].text);

            if (ipc_send_retry(self->msqid, &chat) == 0) {
                self->pending[i].used = 0;
                delivered++;
            }
        }
    }
    if (delivered > 0) {
        char ts[16];
        get_timestamp(ts, sizeof(ts));
        ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_CYAN "-> delivered %d stored msg(s) to %s\n" CLR_RESET,
                  ts, delivered, name);
        fflush(stdout);
    }
    return delivered;
}

static int send_reply(const DsArbiter *self, long reply_type, long target_id, const char *text) {
    struct qmsg rep;
    memset(&rep, 0, sizeof(rep));
    rep.mtype = reply_type;
    rep.cmd = CMD_REPLY;
    rep.target_id = target_id;
    if (text != NULL) {
        snprintf(rep.text, sizeof(rep.text), "%.*s", MAX_TEXT - 1, text);
    }
    return ipc_send_retry(self->msqid, &rep);
}

static int send_reply_id(const DsArbiter *self, long reply_type, long target_id, long msg_id, const char *text) {
    struct qmsg rep;
    memset(&rep, 0, sizeof(rep));
    rep.mtype = reply_type;
    rep.cmd = CMD_REPLY;
    rep.target_id = target_id;
    rep.msg_id = msg_id;
    if (text != NULL) {
        snprintf(rep.text, sizeof(rep.text), "%.*s", MAX_TEXT - 1, text);
    }
    return ipc_send_retry(self->msqid, &rep);
}

static int send_auth_reply(const DsArbiter *self, long reply_type, long target_id,
                           long is_debug, long theme_id, uint64_t token, const char *text) {
    struct qmsg rep;
    memset(&rep, 0, sizeof(rep));
    rep.mtype = reply_type;
    rep.cmd = CMD_REPLY;
    rep.target_id = target_id;
    rep.sender_id = is_debug;
    rep.msg_id = theme_id;
    rep.session_token = token;
    if (text != NULL) {
        snprintf(rep.text, sizeof(rep.text), "%.*s", MAX_TEXT - 1, text);
    }
    return ipc_send_retry(self->msqid, &rep);
}

static void transfer_room_owner_if_needed(DsArbiter *self, struct room_info *r,
                                          const char *departing_name, int is_debug_caller) {
    if (r == NULL || !r->used || departing_name == NULL || departing_name[0] == '\0') {
        return;
    }
    if (r->owner[0] == '\0' || strcmp(r->owner, departing_name) != 0) {
        return;
    }
    char new_owner[MAX_NAME] = "";
    for (int i = 0; i < r->member_count; i++) {
        int midx = find_client_by_id(self, r->members[i]);
        if (midx >= 0 && self->clients[midx].active &&
            strcmp(self->clients[midx].name, departing_name) != 0) {
            snprintf(new_owner, sizeof(new_owner), "%.*s", MAX_NAME - 1, self->clients[midx].name);
            break;
        }
    }
    if (new_owner[0] == '\0' && !is_debug_caller) {
        char members[MAX_CLIENTS][MAX_NAME];
        int n = ds_db_room_load_members(self->db, r->name, members, MAX_CLIENTS);
        for (int i = 0; i < n; i++) {
            if (strcmp(members[i], departing_name) != 0) {
                snprintf(new_owner, sizeof(new_owner), "%.*s", MAX_NAME - 1, members[i]);
                break;
            }
        }
    }
    if (new_owner[0] != '\0') {
        snprintf(r->owner, sizeof(r->owner), "%.*s", MAX_NAME - 1, new_owner);
        if (!is_debug_caller) {
            ds_db_room_set_owner(self->db, r->name, r->owner);
        }
        broadcast_room_meta(self, r, 0);
    }
}

static void handle_register(DsArbiter *self, struct qmsg *msg) {
    msg->name[MAX_NAME - 1] = '\0';
    msg->text[MAX_TEXT - 1] = '\0';

    char err[128] = "";
    int match_idx = find_client_by_name(self, msg->name);

    if (!is_valid_ident(msg->name, MAX_NAME)) {
        send_auth_reply(self, msg->reply_type, -1, 0, 0, 0, "invalid username");
    } else if (match_idx >= 0 && self->clients[match_idx].active) {
        send_auth_reply(self, msg->reply_type, -1, 0, 0, 0, "already online");
    } else if (ds_db_register_user(self->db, msg->name, msg->text, err, sizeof(err)) != 0) {
        send_auth_reply(self, msg->reply_type, -1, 0, 0, 0, err);
    } else {
        int idx = activate_client_slot(self, match_idx, 0, msg->reply_type, msg->name);
        if (idx < 0) {
            send_auth_reply(self, msg->reply_type, -1, 0, 0, 0, "server full");
        } else {
            send_auth_reply(self, msg->reply_type, self->clients[idx].id, 0, 0,
                            self->clients[idx].session_token, "ok");

            char ts[16];
            get_timestamp(ts, sizeof(ts));
            ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_GREEN "+ registered: %s (id=%ld)\n" CLR_RESET,
                      ts, self->clients[idx].name, self->clients[idx].id);
            fflush(stdout);

            if (deliver_pending(self, self->clients[idx].name, self->clients[idx].id) > 0) {
                save_backlog(self);
            }
        }
    }
    e2e_zero(msg->text, sizeof(msg->text));
}

static void handle_login(DsArbiter *self, struct qmsg *msg) {
    msg->name[MAX_NAME - 1] = '\0';
    msg->text[MAX_TEXT - 1] = '\0';

    int match_idx = find_client_by_name(self, msg->name);
    char lock_err[64] = "";

    if (!is_valid_ident(msg->name, MAX_NAME)) {
        send_auth_reply(self, msg->reply_type, -1, 0, 0, 0, "invalid username");
    } else if (strcasecmp(msg->name, "arbiter") == 0) {
        send_auth_reply(self, msg->reply_type, -1, 0, 0, 0, "reserved name");
    } else if (match_idx >= 0 && self->clients[match_idx].active) {
        send_auth_reply(self, msg->reply_type, -1, 0, 0, 0, "already online");
    } else if (auth_is_locked(self, msg->name, lock_err, sizeof(lock_err))) {
        send_auth_reply(self, msg->reply_type, -1, 0, 0, 0, lock_err);
    } else if (is_debug_username(msg->name)) {
        if (!self->cfg->allow_debug_users) {
            send_auth_reply(self, msg->reply_type, -1, 0, 0, 0, "debug accounts disabled");
        } else if (!ds_db_check_debug_pass(msg->text)) {
            auth_record_fail(self, msg->name);
            send_auth_reply(self, msg->reply_type, -1, 0, 0, 0, "wrong debug password");
        } else {
            int idx = activate_client_slot(self, match_idx, 1, msg->reply_type, msg->name);
            auth_clear_fail(self, msg->name);
            if (idx < 0) {
                send_auth_reply(self, msg->reply_type, -1, 0, 0, 0, "server full");
            } else {
                send_auth_reply(self, msg->reply_type, self->clients[idx].id, 1, 0,
                                self->clients[idx].session_token, "ok");

                char ts[16];
                get_timestamp(ts, sizeof(ts));
                ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_YELLOW "[DEBUG] + login: %s (id=%ld)\n" CLR_RESET,
                          ts, self->clients[idx].name, self->clients[idx].id);
                fflush(stdout);

                if (deliver_pending(self, self->clients[idx].name, self->clients[idx].id) > 0) {
                    save_backlog(self);
                }
            }
        }
    } else {
        int theme_id = 0;
        char err[128] = "";
        if (ds_db_verify_user(self->db, msg->name, msg->text, &theme_id, err, sizeof(err)) != 0) {
            auth_record_fail(self, msg->name);
            send_auth_reply(self, msg->reply_type, -1, 0, 0, 0, err);
        } else {
            int idx = activate_client_slot(self, match_idx, 0, msg->reply_type, msg->name);
            auth_clear_fail(self, msg->name);
            if (idx < 0) {
                send_auth_reply(self, msg->reply_type, -1, 0, 0, 0, "server full");
            } else {
                restore_user_rooms_in_memory(self, self->clients[idx].name, self->clients[idx].id);
                send_auth_reply(self, msg->reply_type, self->clients[idx].id, 0, theme_id,
                                self->clients[idx].session_token, "ok");

                char ts[16];
                get_timestamp(ts, sizeof(ts));
                ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_GREEN "+ login: %s (id=%ld, theme=%d)\n" CLR_RESET,
                          ts, self->clients[idx].name, self->clients[idx].id, theme_id);
                fflush(stdout);

                if (deliver_pending(self, self->clients[idx].name, self->clients[idx].id) > 0) {
                    save_backlog(self);
                }
            }
        }
    }
    e2e_zero(msg->text, sizeof(msg->text));
}

static void handle_chat(DsArbiter *self, struct qmsg *msg) {
    msg->name[MAX_NAME - 1] = '\0';
    msg->text[MAX_TEXT - 1] = '\0';

    int cidx = find_authed_client(self, msg->sender_id, msg->session_token, msg->cmd);
    if (cidx < 0 || !self->clients[cidx].active) {
        if (msg->reply_type > 0) {
            send_reply(self, msg->reply_type, -1, "not logged in");
        }
        return;
    }
    if (msg->name[0] == '\0' || strcmp(msg->name, self->clients[cidx].name) == 0 ||
        strcasecmp(msg->name, "arbiter") == 0) {
        if (msg->reply_type > 0) {
            send_reply(self, msg->reply_type, -1, "invalid recipient");
        }
        return;
    }
    if (is_debug_username(msg->name) ? !self->cfg->allow_debug_users : !ds_db_user_exists(self->db, msg->name)) {
        if (msg->reply_type > 0) {
            send_reply(self, msg->reply_type, -1, "user not found");
        }
        return;
    }

    self->clients[cidx].last_seen = time(NULL);
    time_t msg_ts = time(NULL);
    char ferr[64];
    if (check_flood_limit(self, &self->clients[cidx], ferr, sizeof(ferr))) {
        if (msg->reply_type > 0) {
            send_reply(self, msg->reply_type, -1, ferr);
        }
        return;
    }

    long db_id = ds_db_save_dm(self->db, self->clients[cidx].name, msg->name, msg->text, msg_ts);
    if (db_id < 0) {
        if (msg->reply_type > 0) {
            send_reply(self, msg->reply_type, -1, "db write failed");
        }
        return;
    }
    long eff_id = (db_id > 0) ? db_id : msg->msg_id;

    int tidx = find_client_by_name(self, msg->name);
    if (tidx >= 0 && self->clients[tidx].active) {
        struct qmsg out;
        memset(&out, 0, sizeof(out));
        out.mtype = self->clients[tidx].id;
        out.cmd = CMD_CHAT;
        out.sender_id = self->clients[cidx].id;
        out.msg_id = eff_id;
        out.timestamp = (long)msg_ts;
        snprintf(out.sender_name, sizeof(out.sender_name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
        copy_utf8_safe(out.text, sizeof(out.text), msg->text);
        if (ipc_send_retry(self->msqid, &out) == 0) {
            if (msg->reply_type > 0) {
                send_reply_id(self, msg->reply_type, self->clients[tidx].id, eff_id, "ok");
            }
        } else {
            if (self->clients[cidx].is_debug || is_debug_username(msg->name)) {
                store_pending(self, eff_id, self->clients[cidx].name, msg->name, msg->text);
                save_backlog(self);
            }
            if (msg->reply_type > 0) {
                send_reply_id(self, msg->reply_type, 0, eff_id, "saved");
            }
        }
    } else {
        if (self->clients[cidx].is_debug || is_debug_username(msg->name)) {
            store_pending(self, msg->msg_id, self->clients[cidx].name, msg->name, msg->text);
            save_backlog(self);
        }
        if (msg->reply_type > 0) {
            send_reply_id(self, msg->reply_type, 0, eff_id, "offline");
        }
        char ts[16];
        get_timestamp(ts, sizeof(ts));
        ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_YELLOW "~ offline msg: %s -> %s (#%ld)\n" CLR_RESET,
                  ts, self->clients[cidx].name, msg->name, eff_id);
        fflush(stdout);
    }
}

static void handle_history(DsArbiter *self, struct qmsg *msg) {
    msg->name[MAX_NAME - 1] = '\0';
    int cidx = find_authed_client(self, msg->sender_id, msg->session_token, msg->cmd);
    if (cidx < 0 || !self->clients[cidx].active || self->clients[cidx].is_debug) {
        return;
    }

    self->clients[cidx].last_seen = time(NULL);
    struct db_msg_record recs[MAX_HISTORY_LOAD];

    if (msg->name[0] == '#') {
        const char *rname = msg->name + 1;
        int ridx = find_room_by_name(self, rname);
        if (ridx >= 0 && find_room_member_pos(&self->rooms[ridx], msg->sender_id) >= 0) {
            int cnt = ds_db_load_room_history(self->db, rname, self->clients[cidx].name,
                                              recs, MAX_ROOM_HISTORY_LOAD);
            send_history_records(self, self->clients[cidx].id, self->clients[cidx].name, recs, cnt);
        }
    } else if (msg->name[0] != '\0') {
        int cnt = ds_db_load_dm_history(self->db, self->clients[cidx].name, msg->name,
                                        recs, MAX_HISTORY_LOAD);
        send_history_records(self, self->clients[cidx].id, self->clients[cidx].name, recs, cnt);
    } else {
        int cnt = ds_db_load_dm_history(self->db, self->clients[cidx].name, NULL,
                                        recs, MAX_HISTORY_LOAD);
        send_history_records(self, self->clients[cidx].id, self->clients[cidx].name, recs, cnt);

        char saved_rooms[MAX_ROOMS][MAX_NAME];
        int nrooms = ds_db_load_user_rooms(self->db, self->clients[cidx].name, saved_rooms, MAX_ROOMS);
        for (int r = 0; r < nrooms; r++) {
            int rcnt = ds_db_load_room_history(self->db, saved_rooms[r], self->clients[cidx].name,
                                               recs, MAX_ROOM_HISTORY_LOAD);
            send_history_records(self, self->clients[cidx].id, self->clients[cidx].name, recs, rcnt);

            int ri = find_room_by_name(self, saved_rooms[r]);
            if (ri >= 0) {
                send_room_meta_to_client(self, self->clients[cidx].id, &self->rooms[ri]);
            }
        }
    }
}

static void handle_delete_chat(DsArbiter *self, struct qmsg *msg) {
    msg->name[MAX_NAME - 1] = '\0';
    int cidx = find_authed_client(self, msg->sender_id, msg->session_token, msg->cmd);
    if (cidx < 0 || !self->clients[cidx].active) {
        send_reply(self, msg->reply_type, -1, "not logged in");
        return;
    }
    if (msg->name[0] == '\0') {
        send_reply(self, msg->reply_type, -1, "invalid peer");
        return;
    }
    self->clients[cidx].last_seen = time(NULL);
    if (ds_db_delete_dm_for_user(self->db, self->clients[cidx].name, msg->name) != 0) {
        send_reply(self, msg->reply_type, -1, "db delete failed");
        return;
    }
    send_reply(self, msg->reply_type, 1, "deleted");
    char ts[16];
    get_timestamp(ts, sizeof(ts));
    ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_YELLOW "x chat deleted: %s <-> %s\n" CLR_RESET,
              ts, self->clients[cidx].name, msg->name);
    fflush(stdout);
}

static void handle_delete_room(DsArbiter *self, struct qmsg *msg) {
    msg->name[MAX_NAME - 1] = '\0';
    int cidx = find_authed_client(self, msg->sender_id, msg->session_token, msg->cmd);
    if (cidx < 0 || !self->clients[cidx].active) {
        send_reply(self, msg->reply_type, -1, "not logged in");
        return;
    }
    if (msg->name[0] == '\0') {
        send_reply(self, msg->reply_type, -1, "invalid room");
        return;
    }

    self->clients[cidx].last_seen = time(NULL);
    int remaining = 0;
    int ridx = find_room_by_name(self, msg->name);
    if (ridx >= 0) {
        int mpos = find_room_member_pos(&self->rooms[ridx], msg->sender_id);
        if (mpos >= 0) {
            remove_room_member_at(&self->rooms[ridx], mpos);
            if (self->rooms[ridx].member_count > 0) {
                char note[MAX_TEXT];
                snprintf(note, sizeof(note), "%s left #%s",
                         self->clients[cidx].name, self->rooms[ridx].name);
                broadcast_to_room(self, &self->rooms[ridx], msg->sender_id,
                                  "arbiter", 0, time(NULL), note);
            } else {
                self->rooms[ridx].used = 0;
            }
        }
        remaining = self->rooms[ridx].used ? self->rooms[ridx].member_count : 0;
    }

    if (ds_db_delete_room_for_user(self->db, self->clients[cidx].name, msg->name, remaining) != 0) {
        send_reply(self, msg->reply_type, -1, "db delete failed");
        return;
    }
    if (ridx >= 0 && self->rooms[ridx].used) {
        transfer_room_owner_if_needed(self, &self->rooms[ridx],
                                      self->clients[cidx].name, self->clients[cidx].is_debug);
    }
    send_reply(self, msg->reply_type, 1, "deleted");
    char ts[16];
    get_timestamp(ts, sizeof(ts));
    ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_YELLOW "x room deleted for %s: #%s\n" CLR_RESET,
              ts, self->clients[cidx].name, msg->name);
    fflush(stdout);
}

static void handle_pubkey(DsArbiter *self, struct qmsg *msg) {
    if (msg->cmd == CMD_PUBKEY_SET) {
        msg->text[MAX_TEXT - 1] = '\0';
        int cidx = find_authed_client(self, msg->sender_id, msg->session_token, msg->cmd);
        if (cidx < 0 || !self->clients[cidx].active) {
            if (msg->reply_type > 0) {
                send_reply(self, msg->reply_type, -1, "not logged in");
            }
        } else if (self->clients[cidx].is_debug) {
            if (msg->reply_type > 0) {
                send_reply(self, msg->reply_type, -1, "debug account");
            }
        } else {
            unsigned char tmp_pk[E2E_PK_BYTES];
            if (e2e_hex_to_pk(msg->text, tmp_pk) != 0) {
                if (msg->reply_type > 0) {
                    send_reply(self, msg->reply_type, -1, "invalid pubkey");
                }
            } else {
                self->clients[cidx].last_seen = time(NULL);
                ds_db_set_pubkey(self->db, self->clients[cidx].name, msg->text);
                if (msg->reply_type > 0) {
                    send_reply(self, msg->reply_type, 1, "ok");
                }
            }
        }
        return;
    }

    msg->name[MAX_NAME - 1] = '\0';
    int cidx = find_authed_client(self, msg->sender_id, msg->session_token, msg->cmd);
    if (cidx < 0 || !self->clients[cidx].active) {
        if (msg->reply_type > 0) {
            send_reply(self, msg->reply_type, -1, "not logged in");
        }
        return;
    }
    self->clients[cidx].last_seen = time(NULL);
    if (msg->name[0] == '\0' ||
        (is_debug_username(msg->name) ? !self->cfg->allow_debug_users : !ds_db_user_exists(self->db, msg->name))) {
        if (msg->reply_type > 0) {
            send_reply(self, msg->reply_type, -2, "user not found");
        }
        return;
    }
    char pk_hex[E2E_PK_HEX_SIZE];
    if (ds_db_get_pubkey(self->db, msg->name, pk_hex, sizeof(pk_hex)) == 0) {
        if (msg->reply_type > 0) {
            send_reply(self, msg->reply_type, 1, pk_hex);
        }
    } else {
        if (msg->reply_type > 0) {
            send_reply(self, msg->reply_type, 0, "");
        }
    }
}

static void handle_msg_edit(DsArbiter *self, struct qmsg *msg) {
    msg->name[MAX_NAME - 1] = '\0';
    msg->text[MAX_TEXT - 1] = '\0';
    int is_room = (msg->target_id != 0);

    int cidx = find_authed_client(self, msg->sender_id, msg->session_token, msg->cmd);
    if (cidx < 0 || !self->clients[cidx].active) {
        if (msg->reply_type > 0) {
            send_reply(self, msg->reply_type, -1, "not logged in");
        }
        return;
    }
    if (self->clients[cidx].is_debug || msg->msg_id <= 0 || msg->text[0] == '\0') {
        if (msg->reply_type > 0) {
            send_reply(self, msg->reply_type, -1, "cannot edit message");
        }
        return;
    }

    self->clients[cidx].last_seen = time(NULL);
    int changed = ds_db_edit_message(self->db, is_room, msg->msg_id, self->clients[cidx].name, msg->text);
    if (changed <= 0) {
        if (msg->reply_type > 0) {
            send_reply(self, msg->reply_type, -1, "edit forbidden or not found");
        }
        return;
    }
    if (msg->reply_type > 0) {
        send_reply(self, msg->reply_type, 1, "ok");
    }

    if (is_room) {
        int ridx = find_room_by_name(self, msg->name);
        if (ridx >= 0) {
            for (int j = 0; j < self->rooms[ridx].member_count; j++) {
                long mid = self->rooms[ridx].members[j];
                if (mid == msg->sender_id) {
                    continue;
                }
                int midx = find_client_by_id(self, mid);
                if (midx >= 0 && self->clients[midx].active) {
                    struct qmsg out;
                    memset(&out, 0, sizeof(out));
                    out.mtype = mid;
                    out.cmd = CMD_MSG_EDIT;
                    out.target_id = 1;
                    out.msg_id = msg->msg_id;
                    snprintf(out.name, sizeof(out.name), "%.*s", MAX_NAME - 1, self->rooms[ridx].name);
                    snprintf(out.sender_name, sizeof(out.sender_name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
                    copy_utf8_safe(out.text, sizeof(out.text), msg->text);
                    msgsnd(self->msqid, &out, MSG_SIZE, IPC_NOWAIT);
                }
            }
        }
    } else {
        int tidx = find_client_by_name(self, msg->name);
        if (tidx >= 0 && self->clients[tidx].active && tidx != cidx) {
            struct qmsg out;
            memset(&out, 0, sizeof(out));
            out.mtype = self->clients[tidx].id;
            out.cmd = CMD_MSG_EDIT;
            out.target_id = 0;
            out.msg_id = msg->msg_id;
            snprintf(out.name, sizeof(out.name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
            snprintf(out.sender_name, sizeof(out.sender_name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
            copy_utf8_safe(out.text, sizeof(out.text), msg->text);
            msgsnd(self->msqid, &out, MSG_SIZE, IPC_NOWAIT);
        }
    }
}

static void handle_msg_delete(DsArbiter *self, struct qmsg *msg) {
    msg->name[MAX_NAME - 1] = '\0';
    int is_room = (msg->target_id != 0);

    int cidx = find_authed_client(self, msg->sender_id, msg->session_token, msg->cmd);
    if (cidx < 0 || !self->clients[cidx].active) {
        if (msg->reply_type > 0) {
            send_reply(self, msg->reply_type, -1, "not logged in");
        }
        return;
    }
    if (self->clients[cidx].is_debug || msg->msg_id <= 0) {
        if (msg->reply_type > 0) {
            send_reply(self, msg->reply_type, -1, "cannot delete message");
        }
        return;
    }

    self->clients[cidx].last_seen = time(NULL);
    char del_text[MAX_TEXT] = "";
    int has_del_text = (ds_db_get_message_text(self->db, is_room, msg->msg_id,
                                               self->clients[cidx].name, del_text, sizeof(del_text)) == 0);
    int changed = ds_db_delete_message(self->db, is_room, msg->msg_id, self->clients[cidx].name);
    if (changed <= 0) {
        if (msg->reply_type > 0) {
            send_reply(self, msg->reply_type, -1, "delete forbidden or not found");
        }
        return;
    }

    if (has_del_text) {
        char stored[96];
        char orig[96];
        if (parse_file_marker(del_text, stored, sizeof(stored), NULL, orig, sizeof(orig)) &&
            is_safe_stored_name(stored)) {
            char disk_path[CFG_PATH_MAX + 128];
            snprintf(disk_path, sizeof(disk_path), "%s/%.95s", self->cfg->uploads_dir, stored);
            unlink(disk_path);
            ds_db_delete_file_acl(self->db, stored);
        }
    }
    if (msg->reply_type > 0) {
        send_reply(self, msg->reply_type, 1, "ok");
    }

    if (is_room) {
        int ridx = find_room_by_name(self, msg->name);
        if (ridx >= 0) {
            for (int j = 0; j < self->rooms[ridx].member_count; j++) {
                long mid = self->rooms[ridx].members[j];
                if (mid == msg->sender_id) {
                    continue;
                }
                int midx = find_client_by_id(self, mid);
                if (midx >= 0 && self->clients[midx].active) {
                    struct qmsg out;
                    memset(&out, 0, sizeof(out));
                    out.mtype = mid;
                    out.cmd = CMD_MSG_DELETE;
                    out.target_id = 1;
                    out.msg_id = msg->msg_id;
                    snprintf(out.name, sizeof(out.name), "%.*s", MAX_NAME - 1, self->rooms[ridx].name);
                    snprintf(out.sender_name, sizeof(out.sender_name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
                    msgsnd(self->msqid, &out, MSG_SIZE, IPC_NOWAIT);
                }
            }
        }
    } else {
        int tidx = find_client_by_name(self, msg->name);
        if (tidx >= 0 && self->clients[tidx].active && tidx != cidx) {
            struct qmsg out;
            memset(&out, 0, sizeof(out));
            out.mtype = self->clients[tidx].id;
            out.cmd = CMD_MSG_DELETE;
            out.target_id = 0;
            out.msg_id = msg->msg_id;
            snprintf(out.name, sizeof(out.name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
            snprintf(out.sender_name, sizeof(out.sender_name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
            msgsnd(self->msqid, &out, MSG_SIZE, IPC_NOWAIT);
        }
    }
}

static void handle_file_send(DsArbiter *self, struct qmsg *msg) {
    msg->name[MAX_NAME - 1] = '\0';
    msg->text[MAX_TEXT - 1] = '\0';
    int shmid = (int)msg->target_id;
    long fsize = msg->timestamp;

    int cidx = find_authed_client(self, msg->sender_id, msg->session_token, msg->cmd);
    if (cidx < 0 || !self->clients[cidx].active) {
        if (shmid >= 0) shmctl(shmid, IPC_RMID, NULL);
        if (msg->reply_type > 0) send_reply(self, msg->reply_type, -1, "not logged in");
        return;
    }
    if (shmid < 0 || fsize <= 0 || fsize > MAX_FILE_SIZE) {
        if (shmid >= 0) shmctl(shmid, IPC_RMID, NULL);
        if (msg->reply_type > 0) send_reply(self, msg->reply_type, -1, "invalid file size or shm");
        return;
    }

    self->clients[cidx].last_seen = time(NULL);
    int is_room = (msg->name[0] == '#');
    const char *target = is_room ? (msg->name + 1) : msg->name;

    int ridx = -1;
    if (is_room) {
        int ri = find_room_by_name(self, target);
        if (ri >= 0 && find_room_member_pos(&self->rooms[ri], msg->sender_id) >= 0) {
            ridx = ri;
        }
        if (ridx < 0) {
            shmctl(shmid, IPC_RMID, NULL);
            if (msg->reply_type > 0) send_reply(self, msg->reply_type, -1, "not in room");
            return;
        }
    } else if (target[0] == '\0' || strcmp(target, self->clients[cidx].name) == 0 ||
               strcasecmp(target, "arbiter") == 0) {
        shmctl(shmid, IPC_RMID, NULL);
        if (msg->reply_type > 0) send_reply(self, msg->reply_type, -1, "invalid recipient");
        return;
    } else if (is_debug_username(target) ? !self->cfg->allow_debug_users : !ds_db_user_exists(self->db, target)) {
        shmctl(shmid, IPC_RMID, NULL);
        if (msg->reply_type > 0) send_reply(self, msg->reply_type, -1, "user not found");
        return;
    }

    char ferr[64];
    if (check_flood_limit(self, &self->clients[cidx], ferr, sizeof(ferr))) {
        shmctl(shmid, IPC_RMID, NULL);
        if (msg->reply_type > 0) send_reply(self, msg->reply_type, -1, ferr);
        return;
    }

    mkdir(self->cfg->uploads_dir, 0700);
    chmod(self->cfg->uploads_dir, 0700);
    char orig_clean[64];
    char safe_suf[32];
    sanitize_filename(msg->text, orig_clean, sizeof(orig_clean));
    make_safe_storage_suffix(orig_clean, safe_suf, sizeof(safe_suf));

    time_t msg_ts = time(NULL);
    uint32_t rnd = (uint32_t)(gen_session_token() & 0xFFFFFFFFU);
    char stored_name[96];
    snprintf(stored_name, sizeof(stored_name), "%ld_%08x_%lu_%s",
             (long)msg_ts, rnd, ++self->file_seq, safe_suf);

    char disk_path[CFG_PATH_MAX + 128];
    snprintf(disk_path, sizeof(disk_path), "%s/%s", self->cfg->uploads_dir, stored_name);

    if (shm_save_to_file(shmid, fsize, disk_path) != 0) {
        if (msg->reply_type > 0) send_reply(self, msg->reply_type, -1, "failed to store file");
        return;
    }

    if (ds_db_register_file(self->db, stored_name, is_room, self->clients[cidx].name,
                            is_room ? self->rooms[ridx].name : target, msg_ts) != 0) {
        unlink(disk_path);
        if (msg->reply_type > 0) send_reply(self, msg->reply_type, -1, "db write failed");
        return;
    }

    char marker[MAX_TEXT];
    snprintf(marker, sizeof(marker), "[[FILE:%s|%ld|%s]]", stored_name, fsize, orig_clean);

    char ts[16];
    get_timestamp(ts, sizeof(ts));
    ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_CYAN "@ file: %s -> %s (%s, %ld B)\n" CLR_RESET,
              ts, self->clients[cidx].name, msg->name, orig_clean, fsize);
    fflush(stdout);

    if (is_room) {
        long db_id = ds_db_save_room_msg(self->db, self->rooms[ridx].name,
                                         self->clients[cidx].name, marker, msg_ts);
        if (db_id < 0) {
            unlink(disk_path);
            ds_db_delete_file_acl(self->db, stored_name);
            if (msg->reply_type > 0) send_reply(self, msg->reply_type, -1, "db write failed");
            return;
        }
        long eff_id = (db_id > 0) ? db_id : msg->msg_id;
        int cnt = broadcast_to_room(self, &self->rooms[ridx], msg->sender_id,
                                    self->clients[cidx].name, eff_id, msg_ts, marker);
        if (msg->reply_type > 0) {
            send_reply_id(self, msg->reply_type, cnt, eff_id, marker);
        }
    } else {
        long db_id = ds_db_save_dm(self->db, self->clients[cidx].name, target, marker, msg_ts);
        if (db_id < 0) {
            unlink(disk_path);
            ds_db_delete_file_acl(self->db, stored_name);
            if (msg->reply_type > 0) send_reply(self, msg->reply_type, -1, "db write failed");
            return;
        }
        long eff_id = (db_id > 0) ? db_id : msg->msg_id;
        int tidx = find_client_by_name(self, target);
        if (tidx >= 0 && self->clients[tidx].active) {
            struct qmsg out;
            memset(&out, 0, sizeof(out));
            out.mtype = self->clients[tidx].id;
            out.cmd = CMD_CHAT;
            out.sender_id = self->clients[cidx].id;
            out.msg_id = eff_id;
            out.timestamp = (long)msg_ts;
            snprintf(out.sender_name, sizeof(out.sender_name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
            copy_utf8_safe(out.text, sizeof(out.text), marker);
            msgsnd(self->msqid, &out, MSG_SIZE, IPC_NOWAIT);
            if (msg->reply_type > 0) {
                send_reply_id(self, msg->reply_type, self->clients[tidx].id, eff_id, marker);
            }
        } else {
            if (self->clients[cidx].is_debug || is_debug_username(target)) {
                store_pending(self, msg->msg_id, self->clients[cidx].name, target, marker);
                save_backlog(self);
            }
            if (msg->reply_type > 0) {
                send_reply_id(self, msg->reply_type, 0, eff_id, marker);
            }
        }
    }
}

static void handle_file_get(DsArbiter *self, struct qmsg *msg) {
    msg->text[MAX_TEXT - 1] = '\0';
    int cidx = find_authed_client(self, msg->sender_id, msg->session_token, msg->cmd);
    if (cidx < 0 || !self->clients[cidx].active) {
        send_reply(self, msg->reply_type, -1, "not logged in");
        return;
    }
    if (!is_safe_stored_name(msg->text)) {
        send_reply(self, msg->reply_type, -1, "invalid file id");
        return;
    }

    self->clients[cidx].last_seen = time(NULL);
    int f_is_room = 0;
    char f_owner[MAX_NAME];
    char f_target[MAX_NAME];
    if (ds_db_get_file_acl(self->db, msg->text, &f_is_room,
                           f_owner, sizeof(f_owner), f_target, sizeof(f_target)) != 0) {
        send_reply(self, msg->reply_type, -1, "access denied");
        return;
    }
    int allowed = 0;
    if (f_is_room) {
        if (strcmp(self->clients[cidx].name, f_owner) == 0) {
            allowed = 1;
        } else {
            int ridx = find_room_by_name(self, f_target);
            if (ridx >= 0 && find_room_member_pos(&self->rooms[ridx], msg->sender_id) >= 0) {
                allowed = 1;
            }
        }
    } else if (strcmp(self->clients[cidx].name, f_owner) == 0 ||
               strcmp(self->clients[cidx].name, f_target) == 0) {
        allowed = 1;
    }
    if (!allowed) {
        send_reply(self, msg->reply_type, -1, "access denied");
        return;
    }

    char disk_path[CFG_PATH_MAX + 128];
    snprintf(disk_path, sizeof(disk_path), "%s/%.95s", self->cfg->uploads_dir, msg->text);

    long fsize = 0;
    char err[64] = "";
    int shmid = shm_alloc_from_file(disk_path, self->cfg->ipc_mode, &fsize, err, sizeof(err));
    if (shmid < 0) {
        send_reply(self, msg->reply_type, -1, err);
    } else {
        struct qmsg rep;
        memset(&rep, 0, sizeof(rep));
        rep.mtype = msg->reply_type;
        rep.cmd = CMD_REPLY;
        rep.target_id = shmid;
        rep.timestamp = fsize;
        snprintf(rep.text, sizeof(rep.text), "ok");
        if (ipc_send_retry(self->msqid, &rep) < 0) {
            shmctl(shmid, IPC_RMID, NULL);
        }
    }
}

static void handle_room_cmd(DsArbiter *self, struct qmsg *msg) {
    if (msg->cmd == CMD_ROOM_JOIN) {
        int cidx = find_authed_client(self, msg->sender_id, msg->session_token, msg->cmd);
        if (cidx < 0 || !self->clients[cidx].active) {
            send_reply(self, msg->reply_type, -1, "not logged in");
        } else if (msg->name[0] == '\0' || strchr(msg->name, '#') != NULL ||
                   strchr(msg->name, ',') != NULL || strchr(msg->name, ' ') != NULL ||
                   strlen(msg->name) >= MAX_NAME - 1) {
            send_reply(self, msg->reply_type, -1, "invalid room name");
        } else {
            self->clients[cidx].last_seen = time(NULL);
            int ridx = -1;
            int free_idx = -1;
            for (int i = 0; i < MAX_ROOMS; i++) {
                if (self->rooms[i].used && strcmp(self->rooms[i].name, msg->name) == 0) {
                    ridx = i;
                    break;
                }
                if (!self->rooms[i].used && free_idx < 0) {
                    free_idx = i;
                }
            }
            if (ridx < 0) {
                if (free_idx < 0) {
                    send_reply(self, msg->reply_type, -1, "too many rooms");
                } else {
                    ridx = free_idx;
                    memset(&self->rooms[ridx], 0, sizeof(self->rooms[ridx]));
                    self->rooms[ridx].used = 1;
                    snprintf(self->rooms[ridx].name, sizeof(self->rooms[ridx].name), "%.*s", MAX_NAME - 2, msg->name);
                    self->rooms[ridx].members[self->rooms[ridx].member_count++] = msg->sender_id;
                    if (!self->clients[cidx].is_debug) {
                        ds_db_room_add_member(self->db, self->rooms[ridx].name, self->clients[cidx].name);
                        ds_db_room_ensure_meta(self->db, self->rooms[ridx].name, self->clients[cidx].name);
                        load_room_meta_into_memory(self, &self->rooms[ridx], self->clients[cidx].name);
                    } else {
                        snprintf(self->rooms[ridx].owner, sizeof(self->rooms[ridx].owner), "%.*s", MAX_NAME - 1,
                                 self->clients[cidx].name);
                    }
                    send_reply(self, msg->reply_type, self->rooms[ridx].member_count, "created");
                    send_room_meta_to_client(self, self->clients[cidx].id, &self->rooms[ridx]);
                    if (!self->clients[cidx].is_debug) {
                        struct db_msg_record recs[MAX_ROOM_HISTORY_LOAD];
                        int rcnt = ds_db_load_room_history(self->db, self->rooms[ridx].name,
                                                           self->clients[cidx].name, recs, MAX_ROOM_HISTORY_LOAD);
                        send_history_records(self, self->clients[cidx].id, self->clients[cidx].name, recs, rcnt);
                    }
                    char ts[16];
                    get_timestamp(ts, sizeof(ts));
                    ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_CYAN "# room created: #%s by %s\n" CLR_RESET,
                              ts, self->rooms[ridx].name, self->clients[cidx].name);
                    fflush(stdout);
                }
            } else {
                int already = (find_room_member_pos(&self->rooms[ridx], msg->sender_id) >= 0);
                if (!already && self->rooms[ridx].member_count >= MAX_CLIENTS) {
                    send_reply(self, msg->reply_type, -1, "room is full");
                    return;
                }
                if (!already) {
                    self->rooms[ridx].members[self->rooms[ridx].member_count++] = msg->sender_id;
                    if (!self->clients[cidx].is_debug) {
                        ds_db_room_add_member(self->db, self->rooms[ridx].name, self->clients[cidx].name);
                    }
                    char note[MAX_TEXT];
                    snprintf(note, sizeof(note), "%s joined #%s", self->clients[cidx].name, self->rooms[ridx].name);
                    broadcast_to_room(self, &self->rooms[ridx], msg->sender_id, "arbiter", 0, time(NULL), note);
                }
                send_reply(self, msg->reply_type, self->rooms[ridx].member_count, "joined");
                send_room_meta_to_client(self, self->clients[cidx].id, &self->rooms[ridx]);
                if (!already && !self->clients[cidx].is_debug) {
                    struct db_msg_record recs[MAX_ROOM_HISTORY_LOAD];
                    int rcnt = ds_db_load_room_history(self->db, self->rooms[ridx].name,
                                                       self->clients[cidx].name, recs, MAX_ROOM_HISTORY_LOAD);
                    send_history_records(self, self->clients[cidx].id, self->clients[cidx].name, recs, rcnt);
                }
            }
        }
    } else if (msg->cmd == CMD_ROOM_LEAVE) {
        int cidx = find_authed_client(self, msg->sender_id, msg->session_token, msg->cmd);
        int ridx = find_room_by_name(self, msg->name);
        if (cidx < 0) {
            send_reply(self, msg->reply_type, -1, "not logged in");
        } else if (ridx < 0) {
            send_reply(self, msg->reply_type, -1, "room not found");
        } else {
            int mpos = find_room_member_pos(&self->rooms[ridx], msg->sender_id);
            if (mpos < 0) {
                send_reply(self, msg->reply_type, -1, "not in room");
            } else {
                remove_room_member_at(&self->rooms[ridx], mpos);
                if (!self->clients[cidx].is_debug) {
                    ds_db_room_remove_member(self->db, self->rooms[ridx].name, self->clients[cidx].name);
                }
                self->clients[cidx].last_seen = time(NULL);
                if (self->rooms[ridx].member_count > 0) {
                    char note[MAX_TEXT];
                    snprintf(note, sizeof(note), "%s left #%s", self->clients[cidx].name, self->rooms[ridx].name);
                    broadcast_to_room(self, &self->rooms[ridx], msg->sender_id, "arbiter", 0, time(NULL), note);
                    transfer_room_owner_if_needed(self, &self->rooms[ridx],
                                                  self->clients[cidx].name, self->clients[cidx].is_debug);
                }
                if (self->rooms[ridx].member_count == 0) {
                    self->rooms[ridx].used = 0;
                }
                send_reply(self, msg->reply_type, 1, "left");
            }
        }
    } else if (msg->cmd == CMD_ROOM_MSG) {
        int cidx = find_authed_client(self, msg->sender_id, msg->session_token, msg->cmd);
        int ridx = find_room_by_name(self, msg->name);
        if (cidx < 0 || !self->clients[cidx].active) {
            send_reply(self, msg->reply_type, -1, "not logged in");
        } else if (ridx < 0) {
            send_reply(self, msg->reply_type, -1, "room not found");
        } else {
            self->clients[cidx].last_seen = time(NULL);
            if (find_room_member_pos(&self->rooms[ridx], msg->sender_id) < 0) {
                send_reply(self, msg->reply_type, -1, "not in room");
            } else {
                char ferr[64];
                if (check_flood_limit(self, &self->clients[cidx], ferr, sizeof(ferr))) {
                    send_reply(self, msg->reply_type, -1, ferr);
                } else {
                    time_t msg_ts = time(NULL);
                    long db_id = ds_db_save_room_msg(self->db, self->rooms[ridx].name,
                                                     self->clients[cidx].name, msg->text, msg_ts);
                    if (db_id < 0) {
                        send_reply(self, msg->reply_type, -1, "db write failed");
                        return;
                    }
                    long eff_id = (db_id > 0) ? db_id : msg->msg_id;
                    int cnt = broadcast_to_room(self, &self->rooms[ridx], msg->sender_id,
                                                self->clients[cidx].name, eff_id, msg_ts, msg->text);
                    send_reply_id(self, msg->reply_type, cnt, eff_id, "ok");
                }
            }
        }
    } else if (msg->cmd == CMD_ROOM_LIST) {
        int cidx = find_authed_client(self, msg->sender_id, msg->session_token, msg->cmd);
        if (cidx < 0) {
            send_reply(self, msg->reply_type, -1, "not logged in");
        } else {
            self->clients[cidx].last_seen = time(NULL);
            char list[MAX_TEXT];
            list[0] = '\0';
            size_t pos = 0;
            long count = 0;
            for (int i = 0; i < MAX_ROOMS; i++) {
                if (!self->rooms[i].used) continue;
                int is_member = (find_room_member_pos(&self->rooms[i], msg->sender_id) >= 0);
                int written = snprintf(list + pos, sizeof(list) - pos, "%s%s%s(%d)",
                                       count > 0 ? ", " : "",
                                       is_member ? "*" : "",
                                       self->rooms[i].name,
                                       self->rooms[i].member_count);
                if (written > 0 && pos + (size_t)written < sizeof(list)) {
                    pos += (size_t)written;
                }
                count++;
            }
            send_reply(self, msg->reply_type, count, list);
        }
    } else if (msg->cmd == CMD_ROOM_INFO) {
        msg->name[MAX_NAME - 1] = '\0';
        int cidx = find_authed_client(self, msg->sender_id, msg->session_token, msg->cmd);
        int ridx = find_room_by_name(self, msg->name);
        if (cidx < 0 || !self->clients[cidx].active) {
            if (msg->reply_type > 0) send_reply(self, msg->reply_type, -1, "not logged in");
        } else if (ridx < 0) {
            if (msg->reply_type > 0) send_reply(self, msg->reply_type, -1, "room not found");
        } else {
            self->clients[cidx].last_seen = time(NULL);
            send_room_meta_to_client(self, self->clients[cidx].id, &self->rooms[ridx]);
            if (msg->reply_type > 0) {
                char mlist[MAX_TEXT];
                int mcnt = build_room_members_list(self, &self->rooms[ridx], mlist, sizeof(mlist));
                struct qmsg rep;
                memset(&rep, 0, sizeof(rep));
                rep.mtype = msg->reply_type;
                rep.cmd = CMD_REPLY;
                rep.target_id = mcnt;
                snprintf(rep.sender_name, sizeof(rep.sender_name), "%.*s", MAX_NAME - 1, self->rooms[ridx].owner);
                copy_utf8_safe(rep.text, sizeof(rep.text), mlist);
                ipc_send_retry(self->msqid, &rep);
            }
        }
    } else if (msg->cmd == CMD_ROOM_KICK) {
        msg->name[MAX_NAME - 1] = '\0';
        msg->text[MAX_TEXT - 1] = '\0';
        int cidx = find_authed_client(self, msg->sender_id, msg->session_token, msg->cmd);
        int ridx = find_room_by_name(self, msg->name);
        if (cidx < 0 || !self->clients[cidx].active) {
            if (msg->reply_type > 0) send_reply(self, msg->reply_type, -1, "not logged in");
        } else if (ridx < 0) {
            if (msg->reply_type > 0) send_reply(self, msg->reply_type, -1, "room not found");
        } else if (self->rooms[ridx].owner[0] == '\0' ||
                   strcmp(self->rooms[ridx].owner, self->clients[cidx].name) != 0) {
            if (msg->reply_type > 0) send_reply(self, msg->reply_type, -1, "only room owner can kick");
        } else if (msg->text[0] == '\0' || strcmp(msg->text, self->clients[cidx].name) == 0) {
            if (msg->reply_type > 0) send_reply(self, msg->reply_type, -1, "invalid target");
        } else {
            self->clients[cidx].last_seen = time(NULL);
            int tidx = find_client_by_name(self, msg->text);
            long target_id = (tidx >= 0) ? self->clients[tidx].id : -1;
            if (target_id > 0) {
                remove_room_member_at(&self->rooms[ridx], find_room_member_pos(&self->rooms[ridx], target_id));
            }
            ds_db_room_remove_member(self->db, self->rooms[ridx].name, msg->text);

            if (tidx >= 0 && self->clients[tidx].active) {
                struct qmsg kmsg;
                memset(&kmsg, 0, sizeof(kmsg));
                kmsg.mtype = self->clients[tidx].id;
                kmsg.cmd = CMD_ROOM_KICK;
                snprintf(kmsg.name, sizeof(kmsg.name), "%.*s", MAX_NAME - 1, self->rooms[ridx].name);
                snprintf(kmsg.sender_name, sizeof(kmsg.sender_name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
                msgsnd(self->msqid, &kmsg, MSG_SIZE, IPC_NOWAIT);
            }

            char note[MAX_TEXT];
            snprintf(note, sizeof(note), "%.*s was kicked by %.*s",
                     MAX_NAME - 1, msg->text, MAX_NAME - 1, self->clients[cidx].name);
            broadcast_to_room(self, &self->rooms[ridx], -1, "arbiter", 0, time(NULL), note);

            if (msg->reply_type > 0) send_reply(self, msg->reply_type, 1, "kicked");
            char ts[16];
            get_timestamp(ts, sizeof(ts));
            ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_YELLOW "! kick: %s removed %s from #%s\n" CLR_RESET,
                      ts, self->clients[cidx].name, msg->text, self->rooms[ridx].name);
            fflush(stdout);
        }
    } else if (msg->cmd == CMD_ROOM_PIN || msg->cmd == CMD_ROOM_TOPIC) {
        int is_pin = (msg->cmd == CMD_ROOM_PIN);
        msg->name[MAX_NAME - 1] = '\0';
        msg->text[MAX_TEXT - 1] = '\0';
        int cidx = find_authed_client(self, msg->sender_id, msg->session_token, msg->cmd);
        int ridx = find_room_by_name(self, msg->name);
        if (cidx < 0 || !self->clients[cidx].active) {
            if (msg->reply_type > 0) send_reply(self, msg->reply_type, -1, "not logged in");
        } else if (ridx < 0) {
            if (msg->reply_type > 0) send_reply(self, msg->reply_type, -1, "room not found");
        } else if (self->rooms[ridx].owner[0] == '\0' ||
                   strcmp(self->rooms[ridx].owner, self->clients[cidx].name) != 0) {
            if (msg->reply_type > 0) {
                send_reply(self, msg->reply_type, -1,
                           is_pin ? "only room owner can pin" : "only room owner can change topic");
            }
        } else {
            self->clients[cidx].last_seen = time(NULL);
            if (is_pin) {
                copy_utf8_safe(self->rooms[ridx].pinned, sizeof(self->rooms[ridx].pinned), msg->text);
                if (!self->clients[cidx].is_debug) {
                    ds_db_room_set_pin(self->db, self->rooms[ridx].name, self->rooms[ridx].pinned);
                }
            } else {
                copy_utf8_safe(self->rooms[ridx].topic, sizeof(self->rooms[ridx].topic), msg->text);
                if (!self->clients[cidx].is_debug) {
                    ds_db_room_set_topic(self->db, self->rooms[ridx].name, self->rooms[ridx].topic);
                }
            }
            if (msg->reply_type > 0) send_reply(self, msg->reply_type, 1, "ok");
            broadcast_room_meta(self, &self->rooms[ridx], is_pin ? 1 : 0);
            char note[MAX_TEXT];
            if (is_pin) {
                snprintf(note, sizeof(note), "%s %s", self->clients[cidx].name,
                         self->rooms[ridx].pinned[0] != '\0' ? "pinned a message" : "unpinned the message");
            } else {
                snprintf(note, sizeof(note), "%s updated room topic", self->clients[cidx].name);
            }
            broadcast_to_room(self, &self->rooms[ridx], -1, "arbiter", 0, time(NULL), note);
        }
    }
}

static void handle_misc_cmd(DsArbiter *self, struct qmsg *msg) {
    if (msg->cmd == CMD_HEARTBEAT) {
        int cidx = find_authed_client(self, msg->sender_id, msg->session_token, msg->cmd);
        if (cidx >= 0) {
            self->clients[cidx].last_seen = time(NULL);
        }
    } else if (msg->cmd == CMD_SET_THEME) {
        int cidx = find_authed_client(self, msg->sender_id, msg->session_token, msg->cmd);
        if (cidx >= 0 && self->clients[cidx].active) {
            self->clients[cidx].last_seen = time(NULL);
            if (!self->clients[cidx].is_debug) {
                ds_db_set_theme(self->db, self->clients[cidx].name, (int)msg->msg_id);
            }
        }
    } else if (msg->cmd == CMD_MARK_READ) {
        msg->name[MAX_NAME - 1] = '\0';
        int cidx = find_authed_client(self, msg->sender_id, msg->session_token, msg->cmd);
        if (cidx >= 0 && self->clients[cidx].active && !self->clients[cidx].is_debug && msg->name[0] != '\0') {
            self->clients[cidx].last_seen = time(NULL);
            if (msg->target_id != 0) {
                ds_db_mark_room_read(self->db, self->clients[cidx].name, msg->name);
            } else if (ds_db_mark_dm_read(self->db, self->clients[cidx].name, msg->name) > 0) {
                int tidx = find_client_by_name(self, msg->name);
                if (tidx >= 0 && self->clients[tidx].active) {
                    struct qmsg ack;
                    memset(&ack, 0, sizeof(ack));
                    ack.mtype = self->clients[tidx].id;
                    ack.cmd = CMD_ACK;
                    ack.msg_id = 0;
                    snprintf(ack.sender_name, sizeof(ack.sender_name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
                    msgsnd(self->msqid, &ack, MSG_SIZE, IPC_NOWAIT);
                }
            }
        }
    } else if (msg->cmd == CMD_TYPING) {
        msg->name[MAX_NAME - 1] = '\0';
        int cidx = find_authed_client(self, msg->sender_id, msg->session_token, msg->cmd);
        if (cidx >= 0 && self->clients[cidx].active && msg->name[0] != '\0') {
            self->clients[cidx].last_seen = time(NULL);
            if (msg->target_id != 0) {
                int ridx = find_room_by_name(self, msg->name);
                if (ridx >= 0 && find_room_member_pos(&self->rooms[ridx], msg->sender_id) >= 0) {
                    for (int j = 0; j < self->rooms[ridx].member_count; j++) {
                        long mid = self->rooms[ridx].members[j];
                        if (mid == msg->sender_id) continue;
                        int midx = find_client_by_id(self, mid);
                        if (midx >= 0 && self->clients[midx].active) {
                            struct qmsg out;
                            memset(&out, 0, sizeof(out));
                            out.mtype = mid;
                            out.cmd = CMD_TYPING;
                            out.target_id = 1;
                            snprintf(out.name, sizeof(out.name), "%.*s", MAX_NAME - 1, self->rooms[ridx].name);
                            snprintf(out.sender_name, sizeof(out.sender_name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
                            msgsnd(self->msqid, &out, MSG_SIZE, IPC_NOWAIT);
                        }
                    }
                }
            } else {
                int tidx = find_client_by_name(self, msg->name);
                if (tidx >= 0 && self->clients[tidx].active && tidx != cidx) {
                    struct qmsg out;
                    memset(&out, 0, sizeof(out));
                    out.mtype = self->clients[tidx].id;
                    out.cmd = CMD_TYPING;
                    out.target_id = 0;
                    snprintf(out.name, sizeof(out.name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
                    snprintf(out.sender_name, sizeof(out.sender_name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
                    msgsnd(self->msqid, &out, MSG_SIZE, IPC_NOWAIT);
                }
            }
        }
    } else if (msg->cmd == CMD_LOOKUP) {
        int cidx = find_authed_client(self, msg->sender_id, msg->session_token, msg->cmd);
        if (cidx < 0) {
            send_reply(self, msg->reply_type, -1, "not logged in");
        } else {
            self->clients[cidx].last_seen = time(NULL);
            long found_id = -1;
            for (int i = 0; i < MAX_CLIENTS; i++) {
                if (self->clients[i].active && strcmp(self->clients[i].name, msg->name) == 0) {
                    found_id = self->clients[i].id;
                }
            }
            send_reply(self, msg->reply_type, found_id, found_id > 0 ? "ok" : "offline");
        }
    } else if (msg->cmd == CMD_WHO) {
        int cidx = find_authed_client(self, msg->sender_id, msg->session_token, msg->cmd);
        if (cidx < 0) {
            send_reply(self, msg->reply_type, -1, "not logged in");
            return;
        }
        self->clients[cidx].last_seen = time(NULL);
        char list[MAX_TEXT];
        size_t pos = 0;
        long count = 0;
        list[0] = '\0';
        for (int i = 0; i < MAX_CLIENTS; i++) {
            if (self->clients[i].active) {
                int written = snprintf(list + pos, sizeof(list) - pos, "%s%s",
                                       count > 0 ? ", " : "", self->clients[i].name);
                if (written > 0 && pos + (size_t)written < sizeof(list)) {
                    pos += (size_t)written;
                }
                count++;
            }
        }
        send_reply(self, msg->reply_type, count, list);
    } else if (msg->cmd == CMD_STORE) {
        int cidx = find_authed_client(self, msg->sender_id, msg->session_token, msg->cmd);
        if (cidx >= 0) {
            self->clients[cidx].last_seen = time(NULL);
            msg->sender_name[MAX_NAME - 1] = '\0';
            msg->name[MAX_NAME - 1] = '\0';
            msg->text[MAX_TEXT - 1] = '\0';
            store_pending(self, msg->msg_id, self->clients[cidx].name, msg->name, msg->text);
            save_backlog(self);
            char ts[16];
            get_timestamp(ts, sizeof(ts));
            ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_YELLOW "~ stored offline: %s -> %s (#%ld)\n" CLR_RESET,
                      ts, self->clients[cidx].name, msg->name, msg->msg_id);
            fflush(stdout);
        }
    } else if (msg->cmd == CMD_ACK) {
        int cidx = find_authed_client(self, msg->sender_id, msg->session_token, msg->cmd);
        if (cidx >= 0) {
            self->clients[cidx].last_seen = time(NULL);
            msg->name[MAX_NAME - 1] = '\0';
            msg->sender_name[MAX_NAME - 1] = '\0';
            long sender_target = -1;
            for (int i = 0; i < MAX_CLIENTS; i++) {
                if (self->clients[i].active && strcmp(self->clients[i].name, msg->name) == 0) {
                    sender_target = self->clients[i].id;
                }
            }
            if (sender_target > 0) {
                struct qmsg ack;
                memset(&ack, 0, sizeof(ack));
                ack.mtype = sender_target;
                ack.cmd = CMD_ACK;
                ack.msg_id = msg->msg_id;
                snprintf(ack.sender_name, sizeof(ack.sender_name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
                msgsnd(self->msqid, &ack, MSG_SIZE, IPC_NOWAIT);
            }
            char ts[16];
            get_timestamp(ts, sizeof(ts));
            ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_BLUE "✓ ack: %s -> %s (#%ld)\n" CLR_RESET,
                      ts, self->clients[cidx].name, msg->name, msg->msg_id);
            fflush(stdout);
        }
    } else if (msg->cmd == CMD_LOGOUT) {
        int cidx = find_authed_client(self, msg->sender_id, msg->session_token, msg->cmd);
        if (cidx >= 0) {
            char ts[16];
            get_timestamp(ts, sizeof(ts));
            ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_YELLOW "- logout: %s (id=%ld)\n" CLR_RESET,
                      ts, self->clients[cidx].name, self->clients[cidx].id);
            fflush(stdout);
            if (salvage_messages(self, self->clients[cidx].id, self->clients[cidx].name) > 0) {
                save_backlog(self);
            }
            drain_type(self->msqid, self->clients[cidx].reply_type);
            remove_client_from_all_rooms(self, self->clients[cidx].id);
            self->clients[cidx].session_token = 0;
            self->clients[cidx].active = 0;
        }
    }
}

static void arbiter_dispatch(DsArbiter *self, struct qmsg *msg) {
    switch (msg->cmd) {
        case CMD_REGISTER:     handle_register(self, msg); break;
        case CMD_LOGIN:
        case CMD_RECONNECT:    handle_login(self, msg); break;
        case CMD_CHAT:         handle_chat(self, msg); break;
        case CMD_HISTORY:      handle_history(self, msg); break;
        case CMD_DELETE_CHAT:  handle_delete_chat(self, msg); break;
        case CMD_DELETE_ROOM:  handle_delete_room(self, msg); break;
        case CMD_PUBKEY_SET:
        case CMD_PUBKEY_GET:   handle_pubkey(self, msg); break;
        case CMD_MSG_EDIT:     handle_msg_edit(self, msg); break;
        case CMD_MSG_DELETE:   handle_msg_delete(self, msg); break;
        case CMD_FILE_SEND:    handle_file_send(self, msg); break;
        case CMD_FILE_GET:     handle_file_get(self, msg); break;
        case CMD_ROOM_JOIN:
        case CMD_ROOM_LEAVE:
        case CMD_ROOM_MSG:
        case CMD_ROOM_LIST:
        case CMD_ROOM_INFO:
        case CMD_ROOM_KICK:
        case CMD_ROOM_PIN:
        case CMD_ROOM_TOPIC:   handle_room_cmd(self, msg); break;
        default:               handle_misc_cmd(self, msg); break;
    }
}

static void arbiter_tick_maintenance(DsArbiter *self) {
    time_t now = time(NULL);
    if (expire_pending(self, now) > 0) {
        save_backlog(self);
    }
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (self->clients[i].active && (now - self->clients[i].last_seen) > self->cfg->heartbeat_timeout) {
            char ts[16];
            get_timestamp(ts, sizeof(ts));
            ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_RED "- timeout: %s (id=%ld)\n" CLR_RESET,
                      ts, self->clients[i].name, self->clients[i].id);
            fflush(stdout);
            if (salvage_messages(self, self->clients[i].id, self->clients[i].name) > 0) {
                save_backlog(self);
            }
            drain_type(self->msqid, self->clients[i].reply_type);
            remove_client_from_all_rooms(self, self->clients[i].id);
            self->clients[i].session_token = 0;
            self->clients[i].active = 0;
        }
    }
}

static void print_arbiter_banner(const struct server_config *cfg, int msqid, int restored) {
    ds_printf(CLR_MAGENTA "╔══════════════════════════════════════════════════╗\n");
    ds_printf("║" CLR_BOLD "                DeepSpeak Arbiter                 " CLR_RESET CLR_MAGENTA "║\n");
    ds_printf("╚══════════════════════════════════════════════════╝\n" CLR_RESET);
    char ts[16];
    get_timestamp(ts, sizeof(ts));
    ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_GREEN "started" CLR_RESET
              " (msqid=%d, db=%s, heartbeat=%ds, offline_ttl=%ds, restored=%d)\n",
              ts, msqid, cfg->db_path, cfg->heartbeat_timeout, cfg->offline_ttl, restored);
    fflush(stdout);
}

DsArbiter *ds_arbiter_create(int msqid, const struct server_config *cfg,
                             volatile sig_atomic_t *running_flag) {
    if (msqid < 0 || cfg == NULL || running_flag == NULL) {
        return NULL;
    }
    DsArbiter *self = calloc(1, sizeof(*self));
    if (self == NULL) {
        return NULL;
    }
    self->msqid = msqid;
    self->cfg = cfg;
    self->running = running_flag;
    self->next_id = 2;
    self->db = ds_db_open(cfg->db_path, cfg->seed_demo_users);
    if (self->db == NULL) {
        free(self);
        return NULL;
    }
    return self;
}

int ds_arbiter_run(DsArbiter *self, int ready_fd) {
    if (self == NULL) {
        if (ready_fd >= 0) {
            long fail = -1;
            ssize_t w = write(ready_fd, &fail, sizeof(fail));
            (void)w;
            close(ready_fd);
        }
        return 1;
    }

    int restored = load_backlog(self);
    int dropped = expire_pending(self, time(NULL));
    if (dropped > 0) {
        restored -= dropped;
        save_backlog(self);
    }

    if (ready_fd >= 0) {
        long dpid = (long)getpid();
        ssize_t w = write(ready_fd, &dpid, sizeof(dpid));
        (void)w;
        close(ready_fd);
    }
    print_arbiter_banner(self->cfg, self->msqid, restored);

    while (*self->running) {
        arbiter_tick_maintenance(self);

        struct qmsg msg;
        ssize_t n = msgrcv(self->msqid, &msg, MSG_SIZE, ARBITER_TYPE, IPC_NOWAIT);
        if (n < 0) {
            if (errno == ENOMSG) {
                usleep(50000);
                continue;
            }
            if (errno == EINTR) {
                continue;
            }
            break;
        }
        arbiter_dispatch(self, &msg);
    }

    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (self->clients[i].active) {
            salvage_messages(self, self->clients[i].id, self->clients[i].name);
        }
    }
    save_backlog(self);
    return 0;
}

void ds_arbiter_destroy(DsArbiter *self) {
    if (self == NULL) {
        return;
    }
    if (self->db != NULL) {
        ds_db_close(self->db);
        self->db = NULL;
    }
    if (self->msqid >= 0) {
        msgctl(self->msqid, IPC_RMID, NULL);
        self->msqid = -1;
    }
    char ts[16];
    get_timestamp(ts, sizeof(ts));
    ds_printf("\n" CLR_DIM "[%s] " CLR_RESET CLR_RED "stopped, backlog saved, db closed, queue removed\n" CLR_RESET, ts);
    free(self);
}
