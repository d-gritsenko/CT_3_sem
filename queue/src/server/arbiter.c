#define _GNU_SOURCE

#include "server/arbiter.h"
#include "server/db.h"
#include "common/config.h"
#include "common/crypto.h"
#include "common/log_util.h"
#include "common/protocol.h"
#include "common/tls_util.h"
#include "common/wire.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <pthread.h>
#include <sodium.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/epoll.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define BACKLOG_MAGIC 0x51424B4CU
#define BACKLOG_VERSION 2U

#define MAX_EPOLL_EVENTS 64
#define MAX_TX_QUEUE_BYTES (32 * 1024 * 1024)
#define MAX_PENDING_BACKLOG 10000
#define MAX_BACKLOG_SANITY MAX_PENDING_BACKLOG
#define MAX_DAEMON_LOG_BYTES (10LL * 1024LL * 1024LL)
#define MAX_AUTH_JOBS 64
#define AUTH_WORKER_COUNT 2
#define MAX_AUTH_LIMIT_ENTRIES 2048
#define MAX_IP_LIMIT_ENTRIES 1024
#define DS_PREAUTH_MAX_BODY 8192U
#define MAX_FRAMES_PER_POLL 16
#define MAX_HISTORY_LIMIT 1000
#define MAX_USER_UPLOAD_BYTES (64ULL * 1024ULL * 1024ULL)
#define MAX_TOTAL_UPLOAD_BYTES (512ULL * 1024ULL * 1024ULL)

struct ds_strbuf {
    char *data;
    size_t len;
    size_t cap;
};

static int strbuf_appendf(struct ds_strbuf *sb, const char *fmt, ...) {
    if (sb == NULL) {
        return -1;
    }
    va_list ap;
    va_start(ap, fmt);
    va_list ap2;
    va_copy(ap2, ap);
    int need = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (need < 0) {
        va_end(ap2);
        return -1;
    }
    size_t total = sb->len + (size_t)need + 1;
    if (total > sb->cap) {
        size_t ncap = sb->cap > 0 ? sb->cap : 256;
        while (ncap < total) {
            if (ncap > SIZE_MAX / 2) {
                va_end(ap2);
                return -1;
            }
            ncap *= 2;
        }
        char *nb = realloc(sb->data, ncap);
        if (nb == NULL) {
            va_end(ap2);
            return -1;
        }
        sb->data = nb;
        sb->cap = ncap;
    }
    vsnprintf(sb->data + sb->len, sb->cap - sb->len, fmt, ap2);
    va_end(ap2);
    sb->len += (size_t)need;
    return 0;
}

static void strbuf_free(struct ds_strbuf *sb) {
    if (sb != NULL) {
        free(sb->data);
        sb->data = NULL;
        sb->len = 0;
        sb->cap = 0;
    }
}

struct tx_chunk {
    size_t len;
    size_t sent;
    struct tx_chunk *next;
    uint8_t data[];
};

struct peer_conn {
    int used;
    int fd;
    int is_tcp;
    uint64_t gen;
    int auth_in_flight;
    uid_t peer_uid;
    pid_t peer_pid;
    char peer_ip[48];
    char peer_addr[64];
    time_t accepted_at;
    time_t last_io;
    time_t frame_start_ts;
    long client_id;
    uint8_t prefix_buf[DS_WIRE_PREFIX_SIZE];
    size_t prefix_have;
    uint8_t *rx_body;
    uint32_t rx_body_len;
    size_t rx_body_have;
    struct tx_chunk *tx_head;
    struct tx_chunk *tx_tail;
    size_t tx_queued_bytes;
    uint32_t epoll_events;
    int tls_enabled;
    int tls_established;
    int tls_hs_want_write;
    int tls_read_want_write;
    int tls_tx_want_read;
    int closing;
    char close_reason[32];
    SSL *ssl;
};

struct client_entry {
    int active;
    int is_debug;
    long id;
    uint64_t session_token;
    struct peer_conn *conn;
    char name[MAX_NAME];
    time_t last_seen;
    time_t flood_win_start;
    int flood_count;
    time_t mute_until;
    time_t ctrl_win_start;
    int ctrl_count;
};

struct pending_msg {
    long msg_id;
    char from[MAX_NAME];
    char to[MAX_NAME];
    char text[MAX_TEXT];
    time_t created_at;
};

struct room_info {
    char name[MAX_NAME];
    char owner[MAX_NAME];
    char topic[MAX_TEXT];
    char pinned[MAX_TEXT];
    long *members;
    int member_count;
    int member_cap;
};

struct backlog_header {
    uint32_t magic;
    uint32_t version;
    uint32_t count;
};

struct auth_limit_entry {
    char ip[48];
    char name[MAX_NAME];
    int fails;
    time_t locked_until;
    time_t last_try;
};

struct ip_rate_entry {
    char ip[48];
    time_t reg_win_start;
    int reg_count;
    int auth_fails;
    time_t auth_locked_until;
    time_t last_seen;
};

enum auth_job_type {
    AUTH_JOB_REGISTER = 1,
    AUTH_JOB_LOGIN = 2
};

struct auth_job {
    enum auth_job_type type;
    uint64_t conn_gen;
    uint64_t req_id;
    char name[MAX_NAME];
    char password[MAX_PASS];
    char peer_ip[48];
    char peer_addr[64];
    struct db_auth_lookup lookup;
    struct auth_job *next;
};

struct auth_result {
    enum auth_job_type type;
    uint64_t conn_gen;
    uint64_t req_id;
    int ok;
    int theme_id;
    int need_upgrade;
    char name[MAX_NAME];
    char peer_ip[48];
    char peer_addr[64];
    char hash_buf[DB_AUTH_HASH_MAX];
    char err[128];
    struct auth_result *next;
};

struct DsArbiter {
    int unix_listen_fd;
    int tcp_listen_fd;
    uint8_t unix_listen_tag;
    uint8_t tcp_listen_tag;
    uint8_t auth_pipe_tag;
    int auth_pipe[2];
    int epfd;
    const struct server_config *cfg;
    volatile sig_atomic_t *running;
    DsDatabase *db;
    struct peer_conn **conns;
    int conn_count;
    int conn_cap;
    struct client_entry *clients;
    int client_count;
    int client_cap;
    struct pending_msg *pending;
    int pending_count;
    int pending_cap;
    struct room_info *rooms;
    int room_count;
    int room_cap;
    struct auth_limit_entry *auth_limits;
    int auth_limit_count;
    int auth_limit_cap;
    struct ip_rate_entry *ip_limits;
    int ip_limit_count;
    int ip_limit_cap;
    long next_id;
    uint64_t next_conn_gen;
    unsigned long file_seq;
    int effective_max_conns;
    SSL_CTX *ssl_ctx;
    char tls_fp[DS_TLS_FP_HEX_SIZE];
    pthread_t auth_threads[AUTH_WORKER_COUNT];
    int auth_threads_started;
    int auth_sync_init;
    int auth_stop;
    pthread_mutex_t auth_mtx;
    pthread_cond_t auth_cond;
    struct auth_job *auth_job_head;
    struct auth_job *auth_job_tail;
    int auth_q_len;
    struct auth_result *auth_done_head;
    struct auth_result *auth_done_tail;
};

static int set_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static void log_safe_str(const char *src, char *dst, size_t dst_sz) {
    if (dst == NULL || dst_sz == 0) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0;
    for (; src[i] != '\0' && i + 1 < dst_sz; i++) {
        unsigned char c = (unsigned char)src[i];
        dst[i] = (c < 0x20 || c == 0x7f) ? '?' : (char)c;
    }
    dst[i] = '\0';
}

static uint64_t gen_session_token(void) {
    uint64_t tok = 0;
    do {
        randombytes_buf(&tok, sizeof(tok));
    } while (tok == 0);
    return tok;
}

static void store_pending(DsArbiter *self, long msg_id, const char *from, const char *to, const char *text) {
    if (self->pending_count >= MAX_PENDING_BACKLOG) {
        return;
    }
    if (self->pending_count >= self->pending_cap) {
        struct pending_msg *nb = ds_grow_array(self->pending, &self->pending_cap,
                                               self->pending_count + 1, 32, sizeof(*self->pending));
        if (nb == NULL) {
            return;
        }
        self->pending = nb;
    }
    struct pending_msg *p = &self->pending[self->pending_count++];
    memset(p, 0, sizeof(*p));
    p->msg_id = msg_id;
    snprintf(p->from, sizeof(p->from), "%.*s", MAX_NAME - 1, from);
    snprintf(p->to, sizeof(p->to), "%.*s", MAX_NAME - 1, to);
    snprintf(p->text, sizeof(p->text), "%.*s", MAX_TEXT - 1, text);
    p->created_at = time(NULL);
}

static void save_backlog(const DsArbiter *self) {
    if (self->pending_count == 0) {
        unlink(self->cfg->backlog_file);
        return;
    }

    char tmp_path[CFG_PATH_MAX + 16];
    snprintf(tmp_path, sizeof(tmp_path), "%.*s.tmp.XXXXXX",
             CFG_PATH_MAX - 1, self->cfg->backlog_file);

    int fd = mkstemp(tmp_path);
    if (fd < 0) {
        return;
    }
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    fchmod(fd, 0600);

    struct backlog_header hdr;
    hdr.magic = BACKLOG_MAGIC;
    hdr.version = BACKLOG_VERSION;
    hdr.count = (uint32_t)self->pending_count;

    int ok = (write(fd, &hdr, sizeof(hdr)) == (ssize_t)sizeof(hdr));
    for (int i = 0; ok && i < self->pending_count; i++) {
        if (write(fd, &self->pending[i], sizeof(self->pending[i])) != (ssize_t)sizeof(self->pending[i])) {
            ok = 0;
        }
    }
    if (ok && fsync(fd) != 0) {
        ok = 0;
    }
    if (close(fd) != 0) {
        ok = 0;
    }
    if (ok && rename(tmp_path, self->cfg->backlog_file) != 0) {
        ok = 0;
    }
    if (!ok) {
        unlink(tmp_path);
    }
}

static int load_backlog(DsArbiter *self) {
    int fd = open(self->cfg->backlog_file, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        return 0;
    }

    struct stat st;
    struct backlog_header hdr;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        read(fd, &hdr, sizeof(hdr)) != (ssize_t)sizeof(hdr) ||
        hdr.magic != BACKLOG_MAGIC ||
        hdr.version != BACKLOG_VERSION ||
        hdr.count > MAX_BACKLOG_SANITY ||
        (uint64_t)st.st_size < (uint64_t)sizeof(hdr) + (uint64_t)hdr.count * (uint64_t)sizeof(struct pending_msg)) {
        close(fd);
        return 0;
    }
    if (hdr.count == 0) {
        close(fd);
        return 0;
    }

    struct pending_msg *nb = ds_grow_array(self->pending, &self->pending_cap,
                                           (int)hdr.count, 32, sizeof(*self->pending));
    if (nb == NULL) {
        close(fd);
        return 0;
    }
    self->pending = nb;

    int loaded = 0;
    for (uint32_t i = 0; i < hdr.count; i++) {
        struct pending_msg tmp;
        if (read(fd, &tmp, sizeof(tmp)) != (ssize_t)sizeof(tmp)) {
            break;
        }
        tmp.from[MAX_NAME - 1] = '\0';
        tmp.to[MAX_NAME - 1] = '\0';
        tmp.text[MAX_TEXT - 1] = '\0';
        if (!is_valid_ident(tmp.from, MAX_NAME) || !is_valid_ident(tmp.to, MAX_NAME)) {
            continue;
        }
        self->pending[loaded++] = tmp;
    }
    self->pending_count = loaded;
    close(fd);
    return loaded;
}

static int expire_pending(DsArbiter *self, time_t now) {
    int expired = 0;
    int w = 0;
    for (int i = 0; i < self->pending_count; i++) {
        if ((now - self->pending[i].created_at) > self->cfg->offline_ttl) {
            expired++;
        } else {
            if (w != i) {
                self->pending[w] = self->pending[i];
            }
            w++;
        }
    }
    self->pending_count = w;
    return expired;
}

static int salvage_conn_tx(DsArbiter *self, struct peer_conn *conn, const char *target_name) {
    if (conn == NULL || target_name == NULL || target_name[0] == '\0') {
        return 0;
    }
    int salvaged = 0;
    for (struct tx_chunk *ch = conn->tx_head; ch != NULL; ch = ch->next) {
        if (ch->sent == 0 && ch->len > DS_WIRE_PREFIX_SIZE) {
            struct qmsg tmp;
            if (ds_wire_decode_body(ch->data + DS_WIRE_PREFIX_SIZE,
                                    ch->len - DS_WIRE_PREFIX_SIZE, &tmp, NULL) == 0 &&
                tmp.cmd == CMD_CHAT) {
                tmp.sender_name[MAX_NAME - 1] = '\0';
                tmp.text[MAX_TEXT - 1] = '\0';
                if (is_debug_username(tmp.sender_name) || is_debug_username(target_name)) {
                    store_pending(self, tmp.msg_id, tmp.sender_name, target_name, tmp.text);
                    salvaged++;
                }
            }
        }
    }
    return salvaged;
}

static void conn_update_epoll(DsArbiter *self, struct peer_conn *conn) {
    if (self->epfd < 0 || conn == NULL || !conn->used || conn->closing || conn->fd < 0) {
        return;
    }
    uint32_t want = EPOLLIN;
    if (conn->tls_enabled && !conn->tls_established) {
        if (conn->tls_hs_want_write) {
            want |= EPOLLOUT;
        }
    } else {
        if (conn->tx_head != NULL && !conn->tls_tx_want_read) {
            want |= EPOLLOUT;
        }
        if (conn->tls_read_want_write) {
            want |= EPOLLOUT;
        }
    }
    if (want == conn->epoll_events) {
        return;
    }
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = want;
    ev.data.ptr = conn;
    if (epoll_ctl(self->epfd, EPOLL_CTL_MOD, conn->fd, &ev) == 0) {
        conn->epoll_events = want;
    }
}

static int find_client_by_id(const DsArbiter *self, long id) {
    for (int i = 0; i < self->client_count; i++) {
        if (self->clients[i].active && self->clients[i].id == id) {
            return i;
        }
    }
    return -1;
}

static int find_client_by_name(const DsArbiter *self, const char *name) {
    for (int i = 0; i < self->client_count; i++) {
        if (self->clients[i].active && strcmp(self->clients[i].name, name) == 0) {
            return i;
        }
    }
    return -1;
}

static void remove_client_at(DsArbiter *self, int cidx) {
    if (cidx < 0 || cidx >= self->client_count) {
        return;
    }
    self->clients[cidx] = self->clients[--self->client_count];
}

static int find_room_by_name(const DsArbiter *self, const char *name) {
    for (int i = 0; i < self->room_count; i++) {
        if (strcmp(self->rooms[i].name, name) == 0) {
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

static int add_room_member(struct room_info *r, long client_id) {
    if (r->member_count >= r->member_cap) {
        long *nb = ds_grow_array(r->members, &r->member_cap, r->member_count + 1, 16, sizeof(*r->members));
        if (nb == NULL) {
            return -1;
        }
        r->members = nb;
    }
    r->members[r->member_count++] = client_id;
    return 0;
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

static void remove_room_at(DsArbiter *self, int ridx) {
    if (ridx < 0 || ridx >= self->room_count) {
        return;
    }
    free(self->rooms[ridx].members);
    self->rooms[ridx].members = NULL;
    self->rooms[ridx].member_count = 0;
    self->rooms[ridx].member_cap = 0;
    if (ridx < self->room_count - 1) {
        self->rooms[ridx] = self->rooms[self->room_count - 1];
    }
    self->room_count--;
}

static int create_room_slot(DsArbiter *self, const char *name) {
    if (self->room_count >= self->room_cap) {
        struct room_info *nb = ds_grow_array(self->rooms, &self->room_cap,
                                             self->room_count + 1, 16, sizeof(*self->rooms));
        if (nb == NULL) {
            return -1;
        }
        self->rooms = nb;
    }
    int ridx = self->room_count++;
    memset(&self->rooms[ridx], 0, sizeof(self->rooms[ridx]));
    snprintf(self->rooms[ridx].name, sizeof(self->rooms[ridx].name), "%.*s", MAX_NAME - 2, name);
    return ridx;
}

static void transfer_room_owner_if_needed(DsArbiter *self, struct room_info *r,
                                          const char *departing_name, int is_debug_caller);

static void remove_client_from_all_rooms(DsArbiter *self, long client_id,
                                         const char *departing_name, int is_debug) {
    if (client_id <= 0) {
        return;
    }
    for (int i = self->room_count - 1; i >= 0; i--) {
        int pos = find_room_member_pos(&self->rooms[i], client_id);
        if (pos >= 0) {
            remove_room_member_at(&self->rooms[i], pos);
            if (self->rooms[i].member_count > 0) {
                transfer_room_owner_if_needed(self, &self->rooms[i], departing_name, is_debug);
            } else {
                remove_room_at(self, i);
            }
        }
    }
}

static void conn_free_tx_queue(struct peer_conn *conn) {
    struct tx_chunk *ch = conn->tx_head;
    while (ch != NULL) {
        struct tx_chunk *next = ch->next;
        free(ch);
        ch = next;
    }
    conn->tx_head = NULL;
    conn->tx_tail = NULL;
    conn->tx_queued_bytes = 0;
}

static void arbiter_drop_conn(DsArbiter *self, struct peer_conn *conn, const char *reason) {
    if (conn == NULL || !conn->used) {
        return;
    }
    if (conn->client_id > 0) {
        int cidx = find_client_by_id(self, conn->client_id);
        if (cidx >= 0 && self->clients[cidx].active && self->clients[cidx].conn == conn) {
            char ts[16];
            get_timestamp(ts, sizeof(ts));
            ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_YELLOW "- %s: %s (id=%ld)\n" CLR_RESET,
                      ts, reason ? reason : "disconnect",
                      self->clients[cidx].name, self->clients[cidx].id);
            fflush(stdout);

            if (salvage_conn_tx(self, conn, self->clients[cidx].name) > 0) {
                save_backlog(self);
            }
            remove_client_from_all_rooms(self, self->clients[cidx].id,
                                         self->clients[cidx].name, self->clients[cidx].is_debug);
            remove_client_at(self, cidx);
        }
    }

    if (self->epfd >= 0 && conn->fd >= 0) {
        epoll_ctl(self->epfd, EPOLL_CTL_DEL, conn->fd, NULL);
    }
    if (conn->ssl != NULL) {
        SSL_shutdown(conn->ssl);
        SSL_free(conn->ssl);
        conn->ssl = NULL;
    }
    if (conn->fd >= 0) {
        close(conn->fd);
    }
    if (conn->rx_body != NULL) {
        sodium_memzero(conn->rx_body, conn->rx_body_len);
        free(conn->rx_body);
        conn->rx_body = NULL;
    }
    conn->rx_body_len = 0;
    conn->rx_body_have = 0;
    conn->prefix_have = 0;
    conn->frame_start_ts = 0;
    conn->auth_in_flight = 0;
    conn_free_tx_queue(conn);
    conn->tls_enabled = 0;
    conn->tls_established = 0;
    conn->tls_hs_want_write = 0;
    conn->tls_read_want_write = 0;
    conn->tls_tx_want_read = 0;
    conn->closing = 0;
    conn->close_reason[0] = '\0';
    conn->used = 0;
    conn->gen = 0;
    conn->fd = -1;
    conn->client_id = 0;
}

static void conn_mark_closing(struct peer_conn *conn, const char *reason) {
    if (conn == NULL || !conn->used || conn->closing) {
        return;
    }
    conn->closing = 1;
    snprintf(conn->close_reason, sizeof(conn->close_reason), "%.*s",
             (int)sizeof(conn->close_reason) - 1,
             (reason != NULL && reason[0] != '\0') ? reason : "write error");
}

static void sweep_closed_conns(DsArbiter *self) {
    for (int i = self->conn_count - 1; i >= 0; i--) {
        if (!self->conns[i]->used) {
            free(self->conns[i]);
            self->conns[i] = self->conns[--self->conn_count];
        }
    }
}

static void flush_closing_conns(DsArbiter *self) {
    for (int i = 0; i < self->conn_count; i++) {
        struct peer_conn *c = self->conns[i];
        if (c->used && c->closing) {
            arbiter_drop_conn(self, c, c->close_reason);
        }
    }
    sweep_closed_conns(self);
}

static ssize_t conn_raw_recv(struct peer_conn *conn, void *buf, size_t len) {
    conn->tls_read_want_write = 0;
    if (conn->ssl != NULL) {
        int chunk = (len > (size_t)INT_MAX) ? INT_MAX : (int)len;
        ERR_clear_error();
        int n = SSL_read(conn->ssl, buf, chunk);
        if (n > 0) {
            return (ssize_t)n;
        }
        int se = SSL_get_error(conn->ssl, n);
        if (se == SSL_ERROR_WANT_READ) {
            return -1;
        }
        if (se == SSL_ERROR_WANT_WRITE) {
            conn->tls_read_want_write = 1;
            return -1;
        }
        if (se == SSL_ERROR_ZERO_RETURN) {
            return 0;
        }
        return -2;
    }
    for (;;) {
        ssize_t n = recv(conn->fd, buf, len, MSG_DONTWAIT);
        if (n > 0) {
            return n;
        }
        if (n == 0) {
            return 0;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return -1;
        }
        return -2;
    }
}

static ssize_t conn_raw_send(struct peer_conn *conn, const void *buf, size_t len) {
    conn->tls_tx_want_read = 0;
    if (conn->ssl != NULL) {
        int chunk = (len > (size_t)INT_MAX) ? INT_MAX : (int)len;
        ERR_clear_error();
        int n = SSL_write(conn->ssl, buf, chunk);
        if (n > 0) {
            return (ssize_t)n;
        }
        int se = SSL_get_error(conn->ssl, n);
        if (se == SSL_ERROR_WANT_WRITE) {
            return -1;
        }
        if (se == SSL_ERROR_WANT_READ) {
            conn->tls_tx_want_read = 1;
            return -1;
        }
        return -2;
    }
    for (;;) {
        ssize_t n = send(conn->fd, buf, len, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n > 0) {
            return n;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return -1;
        }
        return -2;
    }
}

static int conn_flush_tx(DsArbiter *self, struct peer_conn *conn) {
    if (conn == NULL || !conn->used || conn->fd < 0) {
        return -1;
    }
    if (conn->tls_enabled && !conn->tls_established) {
        conn_update_epoll(self, conn);
        return 0;
    }
    while (conn->tx_head != NULL) {
        struct tx_chunk *ch = conn->tx_head;
        ssize_t n = conn_raw_send(conn, ch->data + ch->sent, ch->len - ch->sent);
        if (n > 0) {
            ch->sent += (size_t)n;
            conn->tx_queued_bytes -= (size_t)n;
            conn->last_io = time(NULL);
            if (ch->sent >= ch->len) {
                conn->tx_head = ch->next;
                if (conn->tx_head == NULL) {
                    conn->tx_tail = NULL;
                }
                free(ch);
            }
        } else if (n == -1) {
            conn_update_epoll(self, conn);
            return 0;
        } else {
            return -1;
        }
    }
    conn_update_epoll(self, conn);
    return 0;
}

static int conn_send(DsArbiter *self, struct peer_conn *conn,
                     const struct qmsg *msg, const void *payload) {
    if (conn == NULL || !conn->used || conn->closing || conn->fd < 0 || msg == NULL) {
        return -1;
    }
    if (msg->payload_len > MAX_WIRE_PAYLOAD || (msg->payload_len > 0 && payload == NULL)) {
        return -1;
    }
    size_t total = ds_wire_encoded_size(msg);
    if (total == 0 || conn->tx_queued_bytes + total > MAX_TX_QUEUE_BYTES) {
        return -1;
    }

    struct tx_chunk *ch = malloc(sizeof(*ch) + total);
    if (ch == NULL) {
        return -1;
    }
    size_t enc_len = 0;
    if (ds_wire_encode_into(msg, payload, ch->data, total, &enc_len) != 0) {
        free(ch);
        return -1;
    }
    ch->len = enc_len;
    ch->sent = 0;
    ch->next = NULL;

    if (conn->tx_tail != NULL) {
        conn->tx_tail->next = ch;
    } else {
        conn->tx_head = ch;
    }
    conn->tx_tail = ch;
    conn->tx_queued_bytes += enc_len;

    if (conn_flush_tx(self, conn) < 0) {
        conn_mark_closing(conn, "write error");
        return -1;
    }
    return 0;
}

static int send_to_client(DsArbiter *self, long client_id,
                          const struct qmsg *msg, const void *payload) {
    int cidx = find_client_by_id(self, client_id);
    if (cidx < 0 || !self->clients[cidx].active || self->clients[cidx].conn == NULL) {
        return -1;
    }
    return conn_send(self, self->clients[cidx].conn, msg, payload);
}

static int send_reply(DsArbiter *self, struct peer_conn *conn, uint64_t req_id,
                      long target_id, const char *text) {
    if (req_id == 0) {
        return 0;
    }
    struct qmsg rep;
    memset(&rep, 0, sizeof(rep));
    rep.cmd = CMD_REPLY;
    rep.req_id = req_id;
    rep.target_id = target_id;
    if (text != NULL) {
        snprintf(rep.text, sizeof(rep.text), "%.*s", MAX_TEXT - 1, text);
    }
    return conn_send(self, conn, &rep, NULL);
}

static int send_reply_id(DsArbiter *self, struct peer_conn *conn, uint64_t req_id,
                         long target_id, long msg_id, const char *text) {
    if (req_id == 0) {
        return 0;
    }
    struct qmsg rep;
    memset(&rep, 0, sizeof(rep));
    rep.cmd = CMD_REPLY;
    rep.req_id = req_id;
    rep.target_id = target_id;
    rep.msg_id = msg_id;
    if (text != NULL) {
        snprintf(rep.text, sizeof(rep.text), "%.*s", MAX_TEXT - 1, text);
    }
    return conn_send(self, conn, &rep, NULL);
}

static int send_auth_reply(DsArbiter *self, struct peer_conn *conn, uint64_t req_id,
                           long target_id, long is_debug, long theme_id,
                           uint64_t token, const char *text) {
    if (req_id == 0) {
        return 0;
    }
    struct qmsg rep;
    memset(&rep, 0, sizeof(rep));
    rep.cmd = CMD_REPLY;
    rep.req_id = req_id;
    rep.target_id = target_id;
    rep.sender_id = is_debug;
    rep.msg_id = theme_id;
    rep.session_token = token;
    if (text != NULL) {
        snprintf(rep.text, sizeof(rep.text), "%.*s", MAX_TEXT - 1, text);
    }
    return conn_send(self, conn, &rep, NULL);
}

static int send_reply_strbuf(DsArbiter *self, struct peer_conn *conn, uint64_t req_id,
                             long target_id, const char *sender_name,
                             const struct ds_strbuf *sb) {
    if (req_id == 0) {
        return 0;
    }
    struct qmsg rep;
    memset(&rep, 0, sizeof(rep));
    rep.cmd = CMD_REPLY;
    rep.req_id = req_id;
    rep.target_id = target_id;
    if (sender_name != NULL && sender_name[0] != '\0') {
        snprintf(rep.sender_name, sizeof(rep.sender_name), "%.*s", MAX_NAME - 1, sender_name);
    }
    if (sb != NULL && sb->data != NULL && sb->len > 0) {
        copy_utf8_safe(rep.text, sizeof(rep.text), sb->data);
        if (sb->len >= MAX_TEXT) {
            size_t send_len = sb->len + 1;
            if (send_len <= MAX_WIRE_PAYLOAD) {
                rep.payload_len = (uint32_t)send_len;
                return conn_send(self, conn, &rep, sb->data);
            }
        }
    }
    return conn_send(self, conn, &rep, NULL);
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

static int check_ctrl_rate_limit(struct client_entry *c, int max_per_5s) {
    if (c == NULL || max_per_5s <= 0) {
        return 0;
    }
    time_t now = time(NULL);
    if (c->ctrl_win_start == 0 || (now - c->ctrl_win_start) >= 5) {
        c->ctrl_win_start = now;
        c->ctrl_count = 1;
        return 0;
    }
    c->ctrl_count++;
    return (c->ctrl_count > max_per_5s) ? 1 : 0;
}

static const char *rate_key_from_ip(const char *ip) {
    return (ip != NULL && ip[0] != '\0') ? ip : "unix";
}

static int find_auth_limit_idx(const DsArbiter *self, const char *ip, const char *name) {
    const char *key = rate_key_from_ip(ip);
    for (int i = 0; i < self->auth_limit_count; i++) {
        if (strcmp(self->auth_limits[i].ip, key) == 0 &&
            strcmp(self->auth_limits[i].name, name) == 0) {
            return i;
        }
    }
    return -1;
}

static void sweep_expired_auth_limits(DsArbiter *self, time_t now) {
    time_t ttl = (time_t)((self->cfg->auth_lock_sec > 0) ? self->cfg->auth_lock_sec : 30) * 4;
    for (int i = self->auth_limit_count - 1; i >= 0; i--) {
        if (self->auth_limits[i].locked_until <= now &&
            (now - self->auth_limits[i].last_try) > ttl) {
            self->auth_limits[i] = self->auth_limits[--self->auth_limit_count];
        }
    }
}

static int auth_is_locked(DsArbiter *self, const char *ip, const char *name, char *err, size_t err_sz) {
    time_t now = time(NULL);
    int idx = find_auth_limit_idx(self, ip, name);
    if (idx >= 0) {
        struct auth_limit_entry *e = &self->auth_limits[idx];
        if (e->locked_until > now) {
            long left = (long)(e->locked_until - now);
            snprintf(err, err_sz, "too many attempts, wait %lds", left);
            return 1;
        }
        if (e->locked_until > 0 && e->locked_until <= now) {
            e->fails = 0;
            e->locked_until = 0;
        }
    }
    return 0;
}

static void auth_record_fail(DsArbiter *self, const char *ip, const char *name) {
    time_t now = time(NULL);
    const char *key = rate_key_from_ip(ip);
    sweep_expired_auth_limits(self, now);
    int slot = find_auth_limit_idx(self, key, name);
    if (slot < 0) {
        if (self->auth_limit_count >= MAX_AUTH_LIMIT_ENTRIES) {
            int oldest = 0;
            for (int i = 1; i < self->auth_limit_count; i++) {
                if (self->auth_limits[i].last_try < self->auth_limits[oldest].last_try) {
                    oldest = i;
                }
            }
            slot = oldest;
        } else {
            if (self->auth_limit_count >= self->auth_limit_cap) {
                struct auth_limit_entry *nb = ds_grow_array(self->auth_limits, &self->auth_limit_cap,
                                                            self->auth_limit_count + 1, 16,
                                                            sizeof(*self->auth_limits));
                if (nb == NULL) {
                    return;
                }
                self->auth_limits = nb;
            }
            slot = self->auth_limit_count++;
        }
        memset(&self->auth_limits[slot], 0, sizeof(self->auth_limits[slot]));
        snprintf(self->auth_limits[slot].ip, sizeof(self->auth_limits[slot].ip), "%.*s",
                 (int)sizeof(self->auth_limits[slot].ip) - 1, key);
        snprintf(self->auth_limits[slot].name, sizeof(self->auth_limits[slot].name), "%.*s", MAX_NAME - 1, name);
    }
    self->auth_limits[slot].last_try = now;
    self->auth_limits[slot].fails++;

    if (self->auth_limits[slot].fails >= self->cfg->auth_max_fails) {
        self->auth_limits[slot].locked_until = now + self->cfg->auth_lock_sec;
        char safe_name[MAX_NAME];
        log_safe_str(name, safe_name, sizeof(safe_name));
        char ts[16];
        get_timestamp(ts, sizeof(ts));
        ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_RED "! auth lock: %s @ %s (%d fails, %ds)\n" CLR_RESET,
                  ts, safe_name, key, self->auth_limits[slot].fails, self->cfg->auth_lock_sec);
        fflush(stdout);
    }
}

static void auth_clear_fail(DsArbiter *self, const char *ip, const char *name) {
    int idx = find_auth_limit_idx(self, ip, name);
    if (idx >= 0) {
        self->auth_limits[idx] = self->auth_limits[--self->auth_limit_count];
    }
}

static struct ip_rate_entry *get_or_create_ip_rate(DsArbiter *self, const char *ip, int create) {
    const char *key = rate_key_from_ip(ip);
    for (int i = 0; i < self->ip_limit_count; i++) {
        if (strcmp(self->ip_limits[i].ip, key) == 0) {
            return &self->ip_limits[i];
        }
    }
    if (!create) {
        return NULL;
    }
    int slot = -1;
    if (self->ip_limit_count >= MAX_IP_LIMIT_ENTRIES) {
        int oldest = 0;
        for (int i = 1; i < self->ip_limit_count; i++) {
            if (self->ip_limits[i].last_seen < self->ip_limits[oldest].last_seen) {
                oldest = i;
            }
        }
        slot = oldest;
    } else {
        if (self->ip_limit_count >= self->ip_limit_cap) {
            struct ip_rate_entry *nb = ds_grow_array(self->ip_limits, &self->ip_limit_cap,
                                                     self->ip_limit_count + 1, 16,
                                                     sizeof(*self->ip_limits));
            if (nb == NULL) {
                return NULL;
            }
            self->ip_limits = nb;
        }
        slot = self->ip_limit_count++;
    }
    struct ip_rate_entry *e = &self->ip_limits[slot];
    memset(e, 0, sizeof(*e));
    snprintf(e->ip, sizeof(e->ip), "%.*s", (int)sizeof(e->ip) - 1, key);
    return e;
}

static void sweep_expired_ip_limits(DsArbiter *self, time_t now) {
    int reg_win = (self->cfg->reg_window_sec > 0) ? self->cfg->reg_window_sec : 60;
    time_t lock_ttl = (time_t)((self->cfg->auth_lock_sec > 0) ? self->cfg->auth_lock_sec : 30) * 4;
    time_t idle_ttl = ((time_t)reg_win * 2 > lock_ttl) ? (time_t)reg_win * 2 : lock_ttl;

    for (int i = self->ip_limit_count - 1; i >= 0; i--) {
        struct ip_rate_entry *e = &self->ip_limits[i];
        if (e->auth_locked_until <= now && (now - e->last_seen) > idle_ttl) {
            self->ip_limits[i] = self->ip_limits[--self->ip_limit_count];
        }
    }
}

static int ip_reg_allowed(DsArbiter *self, const char *ip, char *err, size_t err_sz) {
    time_t now = time(NULL);
    sweep_expired_ip_limits(self, now);
    struct ip_rate_entry *e = get_or_create_ip_rate(self, ip, 1);
    if (e == NULL) {
        return 1;
    }
    int win = (self->cfg->reg_window_sec > 0) ? self->cfg->reg_window_sec : 60;
    int max_reg = (self->cfg->reg_max_attempts > 0) ? self->cfg->reg_max_attempts : 12;
    if (e->reg_win_start == 0 || (now - e->reg_win_start) >= win) {
        e->reg_win_start = now;
        e->reg_count = 0;
    }
    e->last_seen = now;
    if (e->reg_count >= max_reg) {
        long left = (long)(win - (now - e->reg_win_start));
        if (left < 1) left = 1;
        snprintf(err, err_sz, "too many registrations, wait %lds", left);
        return 0;
    }
    e->reg_count++;
    return 1;
}

static int ip_auth_is_locked(DsArbiter *self, const char *ip, char *err, size_t err_sz) {
    time_t now = time(NULL);
    struct ip_rate_entry *e = get_or_create_ip_rate(self, ip, 0);
    if (e == NULL) {
        return 0;
    }
    if (e->auth_locked_until > now) {
        long left = (long)(e->auth_locked_until - now);
        snprintf(err, err_sz, "too many attempts from address, wait %lds", left);
        return 1;
    }
    if (e->auth_locked_until > 0 && e->auth_locked_until <= now) {
        e->auth_fails = 0;
        e->auth_locked_until = 0;
    }
    return 0;
}

static void ip_auth_record_fail(DsArbiter *self, const char *ip) {
    time_t now = time(NULL);
    struct ip_rate_entry *e = get_or_create_ip_rate(self, ip, 1);
    if (e == NULL) {
        return;
    }
    e->last_seen = now;
    e->auth_fails++;
    int ip_limit = ((self->cfg->auth_max_fails > 0) ? self->cfg->auth_max_fails : 5) * 2;
    if (e->auth_fails >= ip_limit) {
        int lock_sec = (self->cfg->auth_lock_sec > 0) ? self->cfg->auth_lock_sec : 30;
        e->auth_locked_until = now + lock_sec;
    }
}

static void ip_auth_clear_fail(DsArbiter *self, const char *ip) {
    struct ip_rate_entry *e = get_or_create_ip_rate(self, ip, 0);
    if (e != NULL && e->auth_locked_until == 0) {
        e->auth_fails = 0;
    }
}

static int find_authed_client(const DsArbiter *self, const struct peer_conn *conn,
                              long id, uint64_t token, int cmd) {
    if (conn == NULL || conn->closing || id <= 0 || token == 0 || conn->client_id != id) {
        return -1;
    }
    int idx = find_client_by_id(self, id);
    if (idx < 0 || !self->clients[idx].active || self->clients[idx].conn != conn) {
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

static int activate_client_slot(DsArbiter *self, int match_idx, int is_debug,
                                struct peer_conn *conn, const char *name) {
    int idx = match_idx;
    if (idx < 0) {
        if (self->client_count >= self->client_cap) {
            struct client_entry *nb = ds_grow_array(self->clients, &self->client_cap,
                                                    self->client_count + 1, 16,
                                                    sizeof(*self->clients));
            if (nb == NULL) {
                return -1;
            }
            self->clients = nb;
        }
        idx = self->client_count++;
        memset(&self->clients[idx], 0, sizeof(self->clients[idx]));
        self->clients[idx].id = self->next_id++;
    }
    self->clients[idx].active = 1;
    self->clients[idx].session_token = gen_session_token();
    self->clients[idx].is_debug = is_debug;
    self->clients[idx].conn = conn;
    snprintf(self->clients[idx].name, sizeof(self->clients[idx].name), "%.*s", MAX_NAME - 1, name);
    self->clients[idx].last_seen = time(NULL);
    self->clients[idx].flood_win_start = 0;
    self->clients[idx].flood_count = 0;
    self->clients[idx].mute_until = 0;
    conn->client_id = self->clients[idx].id;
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

static void send_room_meta_to_client(DsArbiter *self, long client_id, const struct room_info *r) {
    if (r == NULL || client_id <= 0) {
        return;
    }
    struct qmsg info;
    memset(&info, 0, sizeof(info));
    info.cmd = CMD_ROOM_INFO;
    info.msg_id = 0;
    snprintf(info.name, sizeof(info.name), "%.*s", MAX_NAME - 1, r->name);
    snprintf(info.sender_name, sizeof(info.sender_name), "%.*s", MAX_NAME - 1, r->owner);
    copy_utf8_safe(info.text, sizeof(info.text), r->topic);
    send_to_client(self, client_id, &info, NULL);

    memset(&info, 0, sizeof(info));
    info.cmd = CMD_ROOM_INFO;
    info.msg_id = 1;
    snprintf(info.name, sizeof(info.name), "%.*s", MAX_NAME - 1, r->name);
    snprintf(info.sender_name, sizeof(info.sender_name), "%.*s", MAX_NAME - 1, r->owner);
    copy_utf8_safe(info.text, sizeof(info.text), r->pinned);
    send_to_client(self, client_id, &info, NULL);
}

static void broadcast_room_meta(DsArbiter *self, const struct room_info *r, long field_type) {
    if (r == NULL) {
        return;
    }
    for (int i = 0; i < r->member_count; i++) {
        long mid = r->members[i];
        int midx = find_client_by_id(self, mid);
        if (midx >= 0 && self->clients[midx].active) {
            struct qmsg info;
            memset(&info, 0, sizeof(info));
            info.cmd = CMD_ROOM_INFO;
            info.msg_id = field_type;
            snprintf(info.name, sizeof(info.name), "%.*s", MAX_NAME - 1, r->name);
            snprintf(info.sender_name, sizeof(info.sender_name), "%.*s", MAX_NAME - 1, r->owner);
            copy_utf8_safe(info.text, sizeof(info.text), field_type == 0 ? r->topic : r->pinned);
            send_to_client(self, mid, &info, NULL);
        }
    }
}

static int build_room_members_list(const DsArbiter *self, const struct room_info *r,
                                   struct ds_strbuf *sb) {
    if (sb == NULL) {
        return 0;
    }
    memset(sb, 0, sizeof(*sb));
    if (r == NULL) {
        return 0;
    }
    char (*names)[MAX_NAME] = NULL;
    int ncount = 0;
    int ncap = 0;
    if (ds_db_room_load_members_dyn(self->db, r->name, &names, &ncount) == 0) {
        ncap = ncount;
    }

    for (int i = 0; i < r->member_count; i++) {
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
            if (ncount >= ncap) {
                char (*nb)[MAX_NAME] = ds_grow_array(names, &ncap, ncount + 1, 16, sizeof(*names));
                if (nb == NULL) {
                    break;
                }
                names = nb;
            }
            snprintf(names[ncount], MAX_NAME, "%.*s", MAX_NAME - 1, self->clients[cidx].name);
            ncount++;
        }
    }

    for (int i = 0; i < ncount; i++) {
        int tidx = find_client_by_name(self, names[i]);
        int is_on = (tidx >= 0 && self->clients[tidx].active) ? 1 : 0;
        strbuf_appendf(sb, "%s%d %s", i > 0 ? "," : "", is_on, names[i]);
    }
    free(names);
    return ncount;
}

static void restore_user_rooms_in_memory(DsArbiter *self, const char *username, long client_id) {
    char (*saved_rooms)[MAX_NAME] = NULL;
    int nrooms = 0;
    if (ds_db_load_user_rooms_dyn(self->db, username, &saved_rooms, &nrooms) != 0) {
        free(saved_rooms);
        return;
    }
    for (int r = 0; r < nrooms; r++) {
        int ridx = find_room_by_name(self, saved_rooms[r]);
        if (ridx < 0) {
            ridx = create_room_slot(self, saved_rooms[r]);
            if (ridx < 0) {
                continue;
            }
            load_room_meta_into_memory(self, &self->rooms[ridx], username);
        }
        if (find_room_member_pos(&self->rooms[ridx], client_id) < 0) {
            add_room_member(&self->rooms[ridx], client_id);
        }
    }
    free(saved_rooms);
}

static void send_history_records(DsArbiter *self, long target_id, const char *viewer_name,
                                 const struct db_msg_record *recs, int count) {
    for (int i = 0; i < count; i++) {
        struct qmsg item;
        memset(&item, 0, sizeof(item));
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
        if (send_to_client(self, target_id, &item, NULL) < 0) {
            break;
        }
    }
}

static int broadcast_to_room(DsArbiter *self, struct room_info *room,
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
            out.cmd = CMD_ROOM_MSG;
            out.sender_id = exclude_id;
            out.msg_id = msg_id;
            out.timestamp = (long)ts;
            snprintf(out.name, sizeof(out.name), "%.*s", MAX_NAME - 1, room->name);
            snprintf(out.sender_name, sizeof(out.sender_name), "%.*s", MAX_NAME - 1, sender_name);
            copy_utf8_safe(out.text, sizeof(out.text), text);
            if (send_to_client(self, mid, &out, NULL) == 0) {
                delivered++;
            }
        }
    }
    return delivered;
}

static int deliver_pending(DsArbiter *self, const char *name, long target_id) {
    int delivered = 0;
    int w = 0;
    for (int i = 0; i < self->pending_count; i++) {
        if (strcmp(self->pending[i].to, name) == 0) {
            struct qmsg chat;
            memset(&chat, 0, sizeof(chat));
            chat.cmd = CMD_CHAT;
            chat.msg_id = self->pending[i].msg_id;
            chat.timestamp = (long)self->pending[i].created_at;
            snprintf(chat.sender_name, sizeof(chat.sender_name), "%.*s", MAX_NAME - 1, self->pending[i].from);
            snprintf(chat.text, sizeof(chat.text), "%.*s", MAX_TEXT - 1, self->pending[i].text);

            if (send_to_client(self, target_id, &chat, NULL) == 0) {
                delivered++;
                continue;
            }
        }
        if (w != i) {
            self->pending[w] = self->pending[i];
        }
        w++;
    }
    self->pending_count = w;
    if (delivered > 0) {
        char ts[16];
        get_timestamp(ts, sizeof(ts));
        ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_CYAN "-> delivered %d stored msg(s) to %s\n" CLR_RESET,
                  ts, delivered, name);
        fflush(stdout);
    }
    return delivered;
}

static void transfer_room_owner_if_needed(DsArbiter *self, struct room_info *r,
                                          const char *departing_name, int is_debug_caller) {
    if (r == NULL || departing_name == NULL || departing_name[0] == '\0') {
        return;
    }
    if (r->owner[0] == '\0' || strcmp(r->owner, departing_name) != 0) {
        return;
    }
    char new_owner[MAX_NAME] = "";
    for (int i = 0; i < r->member_count; i++) {
        int midx = find_client_by_id(self, r->members[i]);
        if (midx >= 0 && self->clients[midx].active && !self->clients[midx].is_debug &&
            strcmp(self->clients[midx].name, departing_name) != 0) {
            snprintf(new_owner, sizeof(new_owner), "%.*s", MAX_NAME - 1, self->clients[midx].name);
            break;
        }
    }
    if (new_owner[0] == '\0' && !is_debug_caller) {
        char (*members)[MAX_NAME] = NULL;
        int n = 0;
        if (ds_db_room_load_members_dyn(self->db, r->name, &members, &n) == 0) {
            for (int i = 0; i < n; i++) {
                if (strcmp(members[i], departing_name) != 0) {
                    snprintf(new_owner, sizeof(new_owner), "%.*s", MAX_NAME - 1, members[i]);
                    break;
                }
            }
        }
        free(members);
    }
    struct db_room_meta meta_chk;
    int has_db_meta = (ds_db_room_get_meta(self->db, r->name, &meta_chk) == 0 &&
                       meta_chk.owner[0] != '\0');
    if (new_owner[0] == '\0' && !has_db_meta) {
        for (int i = 0; i < r->member_count; i++) {
            int midx = find_client_by_id(self, r->members[i]);
            if (midx >= 0 && self->clients[midx].active &&
                strcmp(self->clients[midx].name, departing_name) != 0) {
                snprintf(new_owner, sizeof(new_owner), "%.*s", MAX_NAME - 1, self->clients[midx].name);
                break;
            }
        }
    }
    if (new_owner[0] != '\0') {
        snprintf(r->owner, sizeof(r->owner), "%.*s", MAX_NAME - 1, new_owner);
        if (!is_debug_caller && !is_debug_username(new_owner)) {
            ds_db_room_set_owner(self->db, r->name, r->owner);
        }
        broadcast_room_meta(self, r, 0);
    }
}

static struct peer_conn *find_conn_by_gen(const DsArbiter *self, uint64_t gen) {
    if (gen == 0) {
        return NULL;
    }
    for (int i = 0; i < self->conn_count; i++) {
        struct peer_conn *c = self->conns[i];
        if (c->used && !c->closing && c->gen == gen) {
            return c;
        }
    }
    return NULL;
}

static void *auth_worker_main(void *arg) {
    DsArbiter *self = (DsArbiter *)arg;
    for (;;) {
        pthread_mutex_lock(&self->auth_mtx);
        while (!self->auth_stop && self->auth_job_head == NULL) {
            pthread_cond_wait(&self->auth_cond, &self->auth_mtx);
        }
        if (self->auth_stop) {
            pthread_mutex_unlock(&self->auth_mtx);
            break;
        }
        struct auth_job *job = self->auth_job_head;
        self->auth_job_head = job->next;
        if (self->auth_job_head == NULL) {
            self->auth_job_tail = NULL;
        }
        self->auth_q_len--;
        pthread_mutex_unlock(&self->auth_mtx);

        struct auth_result *res = calloc(1, sizeof(*res));
        if (res != NULL) {
            res->type = job->type;
            res->conn_gen = job->conn_gen;
            res->req_id = job->req_id;
            snprintf(res->name, sizeof(res->name), "%.*s", MAX_NAME - 1, job->name);
            snprintf(res->peer_ip, sizeof(res->peer_ip), "%.*s", (int)sizeof(res->peer_ip) - 1, job->peer_ip);
            snprintf(res->peer_addr, sizeof(res->peer_addr), "%.*s", (int)sizeof(res->peer_addr) - 1, job->peer_addr);

            if (job->type == AUTH_JOB_REGISTER) {
                if (crypto_pwhash_str(res->hash_buf, job->password, strlen(job->password),
                                      crypto_pwhash_OPSLIMIT_INTERACTIVE,
                                      crypto_pwhash_MEMLIMIT_INTERACTIVE) == 0) {
                    res->ok = 1;
                } else {
                    res->ok = 0;
                    snprintf(res->err, sizeof(res->err), "hashing failed");
                }
            } else {
                res->theme_id = job->lookup.theme_id;
                if (ds_db_verify_password_work(&job->lookup, job->password,
                                               res->hash_buf, sizeof(res->hash_buf),
                                               &res->need_upgrade) == 0) {
                    res->ok = 1;
                } else {
                    res->ok = 0;
                    snprintf(res->err, sizeof(res->err), "invalid username or password");
                }
            }
        }

        sodium_memzero(job, sizeof(*job));
        free(job);

        if (res != NULL) {
            pthread_mutex_lock(&self->auth_mtx);
            if (self->auth_done_tail != NULL) {
                self->auth_done_tail->next = res;
            } else {
                self->auth_done_head = res;
            }
            self->auth_done_tail = res;
            int wake_fd = self->auth_pipe[1];
            pthread_mutex_unlock(&self->auth_mtx);

            if (wake_fd >= 0) {
                uint8_t sig = 1;
                ssize_t w = write(wake_fd, &sig, 1);
                (void)w;
            }
        }
    }
    return NULL;
}

static void arbiter_finish_auth_result(DsArbiter *self, struct auth_result *res) {
    struct peer_conn *conn = find_conn_by_gen(self, res->conn_gen);
    if (conn == NULL) {
        return;
    }
    conn->auth_in_flight = 0;
    if (conn->client_id > 0) {
        return;
    }

    int match_idx = find_client_by_name(self, res->name);
    if (match_idx >= 0 && self->clients[match_idx].active) {
        send_auth_reply(self, conn, res->req_id, -1, 0, 0, 0, "already online");
        return;
    }

    if (res->type == AUTH_JOB_REGISTER) {
        if (!res->ok) {
            send_auth_reply(self, conn, res->req_id, -1, 0, 0, 0, res->err);
            return;
        }
        char err[128] = "";
        if (ds_db_insert_user_with_hash(self->db, res->name, res->hash_buf, err, sizeof(err)) != 0) {
            send_auth_reply(self, conn, res->req_id, -1, 0, 0, 0, err);
            return;
        }
        int idx = activate_client_slot(self, match_idx, 0, conn, res->name);
        if (idx < 0) {
            send_auth_reply(self, conn, res->req_id, -1, 0, 0, 0, "server full");
            return;
        }
        send_auth_reply(self, conn, res->req_id, self->clients[idx].id, 0, 0,
                        self->clients[idx].session_token, "ok");

        char ts[16];
        get_timestamp(ts, sizeof(ts));
        ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_GREEN "+ registered: %s (id=%ld, %s)\n" CLR_RESET,
                  ts, self->clients[idx].name, self->clients[idx].id,
                  conn->peer_addr[0] != '\0' ? conn->peer_addr : "unix");
        fflush(stdout);

        if (deliver_pending(self, self->clients[idx].name, self->clients[idx].id) > 0) {
            save_backlog(self);
        }
        return;
    }

    if (!res->ok) {
        auth_record_fail(self, res->peer_ip, res->name);
        ip_auth_record_fail(self, res->peer_ip);
        send_auth_reply(self, conn, res->req_id, -1, 0, 0, 0,
                        res->err[0] != '\0' ? res->err : "invalid username or password");
        return;
    }

    if (res->need_upgrade && res->hash_buf[0] != '\0') {
        ds_db_finish_legacy_upgrade(self->db, res->name, res->hash_buf);
    }

    int idx = activate_client_slot(self, match_idx, 0, conn, res->name);
    auth_clear_fail(self, res->peer_ip, res->name);
    ip_auth_clear_fail(self, res->peer_ip);
    if (idx < 0) {
        send_auth_reply(self, conn, res->req_id, -1, 0, 0, 0, "server full");
        return;
    }

    restore_user_rooms_in_memory(self, self->clients[idx].name, self->clients[idx].id);
    send_auth_reply(self, conn, res->req_id, self->clients[idx].id, 0, res->theme_id,
                    self->clients[idx].session_token, "ok");

    char ts[16];
    get_timestamp(ts, sizeof(ts));
    ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_GREEN "+ login: %s (id=%ld, theme=%d, %s)\n" CLR_RESET,
              ts, self->clients[idx].name, self->clients[idx].id, res->theme_id,
              conn->peer_addr[0] != '\0' ? conn->peer_addr : "unix");
    fflush(stdout);

    if (deliver_pending(self, self->clients[idx].name, self->clients[idx].id) > 0) {
        save_backlog(self);
    }
}

static void arbiter_drain_auth_results(DsArbiter *self) {
    if (self->auth_pipe[0] >= 0) {
        char drain[64];
        while (read(self->auth_pipe[0], drain, sizeof(drain)) > 0) {
        }
    }
    pthread_mutex_lock(&self->auth_mtx);
    struct auth_result *list = self->auth_done_head;
    self->auth_done_head = NULL;
    self->auth_done_tail = NULL;
    pthread_mutex_unlock(&self->auth_mtx);

    while (list != NULL) {
        struct auth_result *next = list->next;
        arbiter_finish_auth_result(self, list);
        sodium_memzero(list, sizeof(*list));
        free(list);
        list = next;
    }
}

static int arbiter_enqueue_auth_job(DsArbiter *self, struct peer_conn *conn, struct auth_job *job) {
    pthread_mutex_lock(&self->auth_mtx);
    if (self->auth_stop || self->auth_q_len >= MAX_AUTH_JOBS) {
        pthread_mutex_unlock(&self->auth_mtx);
        return -1;
    }
    job->next = NULL;
    if (self->auth_job_tail != NULL) {
        self->auth_job_tail->next = job;
    } else {
        self->auth_job_head = job;
    }
    self->auth_job_tail = job;
    self->auth_q_len++;
    conn->auth_in_flight = 1;
    pthread_cond_signal(&self->auth_cond);
    pthread_mutex_unlock(&self->auth_mtx);
    return 0;
}

static void handle_register(DsArbiter *self, struct peer_conn *conn, struct qmsg *msg) {
    msg->name[MAX_NAME - 1] = '\0';
    msg->text[MAX_TEXT - 1] = '\0';

    char err[128] = "";
    int match_idx = find_client_by_name(self, msg->name);

    if (conn->client_id > 0) {
        send_auth_reply(self, conn, msg->req_id, -1, 0, 0, 0, "already logged in");
    } else if (conn->auth_in_flight) {
        send_auth_reply(self, conn, msg->req_id, -1, 0, 0, 0, "auth already in progress");
    } else if (!is_valid_ident(msg->name, MAX_NAME)) {
        send_auth_reply(self, conn, msg->req_id, -1, 0, 0, 0, "invalid username");
    } else if (match_idx >= 0 && self->clients[match_idx].active) {
        send_auth_reply(self, conn, msg->req_id, -1, 0, 0, 0, "already online");
    } else if (!ip_reg_allowed(self, conn->peer_ip, err, sizeof(err))) {
        send_auth_reply(self, conn, msg->req_id, -1, 0, 0, 0, err);
    } else if (ds_db_validate_register(self->db, msg->name, msg->text, err, sizeof(err)) != 0) {
        send_auth_reply(self, conn, msg->req_id, -1, 0, 0, 0, err);
    } else {
        struct auth_job *job = calloc(1, sizeof(*job));
        if (job == NULL) {
            send_auth_reply(self, conn, msg->req_id, -1, 0, 0, 0, "out of memory");
        } else {
            job->type = AUTH_JOB_REGISTER;
            job->conn_gen = conn->gen;
            job->req_id = msg->req_id;
            snprintf(job->name, sizeof(job->name), "%.*s", MAX_NAME - 1, msg->name);
            snprintf(job->password, sizeof(job->password), "%.*s", MAX_PASS - 1, msg->text);
            snprintf(job->peer_ip, sizeof(job->peer_ip), "%.*s", (int)sizeof(job->peer_ip) - 1, conn->peer_ip);
            snprintf(job->peer_addr, sizeof(job->peer_addr), "%.*s", (int)sizeof(job->peer_addr) - 1, conn->peer_addr);
            if (arbiter_enqueue_auth_job(self, conn, job) != 0) {
                sodium_memzero(job, sizeof(*job));
                free(job);
                send_auth_reply(self, conn, msg->req_id, -1, 0, 0, 0, "server busy, try again");
            }
        }
    }
    e2e_zero(msg->text, sizeof(msg->text));
}

static void handle_login(DsArbiter *self, struct peer_conn *conn, struct qmsg *msg) {
    msg->name[MAX_NAME - 1] = '\0';
    msg->text[MAX_TEXT - 1] = '\0';

    int match_idx = find_client_by_name(self, msg->name);
    char lock_err[64] = "";

    if (conn->client_id > 0) {
        send_auth_reply(self, conn, msg->req_id, -1, 0, 0, 0, "already logged in");
    } else if (conn->auth_in_flight) {
        send_auth_reply(self, conn, msg->req_id, -1, 0, 0, 0, "auth already in progress");
    } else if (!is_valid_ident(msg->name, MAX_NAME)) {
        send_auth_reply(self, conn, msg->req_id, -1, 0, 0, 0, "invalid username");
    } else if (strcasecmp(msg->name, "arbiter") == 0) {
        send_auth_reply(self, conn, msg->req_id, -1, 0, 0, 0, "reserved name");
    } else if (ip_auth_is_locked(self, conn->peer_ip, lock_err, sizeof(lock_err)) ||
               auth_is_locked(self, conn->peer_ip, msg->name, lock_err, sizeof(lock_err))) {
        send_auth_reply(self, conn, msg->req_id, -1, 0, 0, 0, lock_err);
    } else if (match_idx >= 0 && self->clients[match_idx].active) {
        send_auth_reply(self, conn, msg->req_id, -1, 0, 0, 0, "already online");
    } else if (is_debug_username(msg->name)) {
        if (!self->cfg->allow_debug_users) {
            send_auth_reply(self, conn, msg->req_id, -1, 0, 0, 0, "debug accounts disabled");
        } else if (!ds_db_check_debug_pass(msg->text)) {
            auth_record_fail(self, conn->peer_ip, msg->name);
            ip_auth_record_fail(self, conn->peer_ip);
            send_auth_reply(self, conn, msg->req_id, -1, 0, 0, 0, "wrong debug password");
        } else {
            int idx = activate_client_slot(self, match_idx, 1, conn, msg->name);
            auth_clear_fail(self, conn->peer_ip, msg->name);
            ip_auth_clear_fail(self, conn->peer_ip);
            if (idx < 0) {
                send_auth_reply(self, conn, msg->req_id, -1, 0, 0, 0, "server full");
            } else {
                send_auth_reply(self, conn, msg->req_id, self->clients[idx].id, 1, 0,
                                self->clients[idx].session_token, "ok");

                char ts[16];
                get_timestamp(ts, sizeof(ts));
                ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_YELLOW "[DEBUG] + login: %s (id=%ld, %s)\n" CLR_RESET,
                          ts, self->clients[idx].name, self->clients[idx].id,
                          conn->peer_addr[0] != '\0' ? conn->peer_addr : "unix");
                fflush(stdout);

                if (deliver_pending(self, self->clients[idx].name, self->clients[idx].id) > 0) {
                    save_backlog(self);
                }
            }
        }
    } else if (msg->text[0] == '\0') {
        send_auth_reply(self, conn, msg->req_id, -1, 0, 0, 0, "enter username and password");
    } else {
        struct auth_job *job = calloc(1, sizeof(*job));
        if (job == NULL) {
            send_auth_reply(self, conn, msg->req_id, -1, 0, 0, 0, "out of memory");
        } else {
            char err[128] = "";
            if (ds_db_prepare_verify_user(self->db, msg->name, &job->lookup, err, sizeof(err)) != 0) {
                sodium_memzero(job, sizeof(*job));
                free(job);
                send_auth_reply(self, conn, msg->req_id, -1, 0, 0, 0, err);
            } else {
                job->type = AUTH_JOB_LOGIN;
                job->conn_gen = conn->gen;
                job->req_id = msg->req_id;
                snprintf(job->name, sizeof(job->name), "%.*s", MAX_NAME - 1, msg->name);
                snprintf(job->password, sizeof(job->password), "%.*s", MAX_PASS - 1, msg->text);
                snprintf(job->peer_ip, sizeof(job->peer_ip), "%.*s", (int)sizeof(job->peer_ip) - 1, conn->peer_ip);
                snprintf(job->peer_addr, sizeof(job->peer_addr), "%.*s", (int)sizeof(job->peer_addr) - 1, conn->peer_addr);
                if (arbiter_enqueue_auth_job(self, conn, job) != 0) {
                    sodium_memzero(job, sizeof(*job));
                    free(job);
                    send_auth_reply(self, conn, msg->req_id, -1, 0, 0, 0, "server busy, try again");
                }
            }
        }
    }
    e2e_zero(msg->text, sizeof(msg->text));
}

static int has_forged_file_marker(const char *text) {
    if (text == NULL || text[0] == '\0') {
        return 0;
    }
    const char *body = text;
    char ra[MAX_NAME];
    char rs[64];
    if (parse_reply_prefix(body, ra, sizeof(ra), rs, sizeof(rs), &body)) {
        /* inspect inner body */
    }
    char stored[96];
    char orig[96];
    return parse_file_marker(body, stored, sizeof(stored), NULL, orig, sizeof(orig));
}

static void handle_chat(DsArbiter *self, struct peer_conn *conn, struct qmsg *msg) {
    msg->name[MAX_NAME - 1] = '\0';
    msg->text[MAX_TEXT - 1] = '\0';

    int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
    if (cidx < 0) {
        send_reply(self, conn, msg->req_id, -1, "not logged in");
        return;
    }
    if (has_forged_file_marker(msg->text)) {
        send_reply(self, conn, msg->req_id, -1, "forbidden attachment marker");
        return;
    }
    if (!is_valid_ident(msg->name, MAX_NAME) ||
        strcmp(msg->name, self->clients[cidx].name) == 0 ||
        strcasecmp(msg->name, "arbiter") == 0) {
        send_reply(self, conn, msg->req_id, -1, "invalid recipient");
        return;
    }
    if (is_debug_username(msg->name) ? !self->cfg->allow_debug_users : !ds_db_user_exists(self->db, msg->name)) {
        send_reply(self, conn, msg->req_id, -1, "user not found");
        return;
    }

    self->clients[cidx].last_seen = time(NULL);
    time_t msg_ts = time(NULL);
    char ferr[64];
    if (check_flood_limit(self, &self->clients[cidx], ferr, sizeof(ferr))) {
        send_reply(self, conn, msg->req_id, -1, ferr);
        return;
    }

    long db_id = ds_db_save_dm(self->db, self->clients[cidx].name, msg->name, msg->text, msg_ts);
    if (db_id < 0) {
        send_reply(self, conn, msg->req_id, -1, "db write failed");
        return;
    }
    long eff_id = (db_id > 0) ? db_id : msg->msg_id;

    int tidx = find_client_by_name(self, msg->name);
    if (tidx >= 0 && self->clients[tidx].active) {
        struct qmsg out;
        memset(&out, 0, sizeof(out));
        out.cmd = CMD_CHAT;
        out.sender_id = self->clients[cidx].id;
        out.msg_id = eff_id;
        out.timestamp = (long)msg_ts;
        snprintf(out.sender_name, sizeof(out.sender_name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
        copy_utf8_safe(out.text, sizeof(out.text), msg->text);
        if (send_to_client(self, self->clients[tidx].id, &out, NULL) == 0) {
            send_reply_id(self, conn, msg->req_id, self->clients[tidx].id, eff_id, "ok");
        } else {
            if (self->clients[cidx].is_debug || is_debug_username(msg->name)) {
                store_pending(self, eff_id, self->clients[cidx].name, msg->name, msg->text);
                save_backlog(self);
            }
            send_reply_id(self, conn, msg->req_id, 0, eff_id, "saved");
        }
    } else {
        if (self->clients[cidx].is_debug || is_debug_username(msg->name)) {
            store_pending(self, eff_id, self->clients[cidx].name, msg->name, msg->text);
            save_backlog(self);
        }
        send_reply_id(self, conn, msg->req_id, 0, eff_id, "offline");
        char ts[16];
        get_timestamp(ts, sizeof(ts));
        ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_YELLOW "~ offline msg: %s -> %s (#%ld)\n" CLR_RESET,
                  ts, self->clients[cidx].name, msg->name, eff_id);
        fflush(stdout);
    }
}

static void handle_history(DsArbiter *self, struct peer_conn *conn, struct qmsg *msg) {
    msg->name[MAX_NAME - 1] = '\0';
    int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
    if (cidx < 0 || self->clients[cidx].is_debug) {
        return;
    }

    self->clients[cidx].last_seen = time(NULL);
    if (check_ctrl_rate_limit(&self->clients[cidx], 20)) {
        return;
    }
    long client_id = self->clients[cidx].id;
    char viewer_name[MAX_NAME];
    snprintf(viewer_name, sizeof(viewer_name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);

    struct db_msg_record *recs = NULL;
    int cnt = 0;

    if (msg->name[0] == '#') {
        const char *rname = msg->name + 1;
        int ridx = find_room_by_name(self, rname);
        if (ridx >= 0 && find_room_member_pos(&self->rooms[ridx], msg->sender_id) >= 0) {
            if (ds_db_load_room_history_dyn(self->db, rname, viewer_name, MAX_HISTORY_LIMIT, &recs, &cnt) == 0 && cnt > 0) {
                send_history_records(self, client_id, viewer_name, recs, cnt);
            }
            free(recs);
        }
    } else if (msg->name[0] != '\0') {
        if (ds_db_load_dm_history_dyn(self->db, viewer_name, msg->name, MAX_HISTORY_LIMIT, &recs, &cnt) == 0 && cnt > 0) {
            send_history_records(self, client_id, viewer_name, recs, cnt);
        }
        free(recs);
    } else {
        if (ds_db_load_dm_history_dyn(self->db, viewer_name, NULL, MAX_HISTORY_LIMIT, &recs, &cnt) == 0 && cnt > 0) {
            send_history_records(self, client_id, viewer_name, recs, cnt);
        }
        free(recs);
        recs = NULL;

        char (*saved_rooms)[MAX_NAME] = NULL;
        int nrooms = 0;
        if (ds_db_load_user_rooms_dyn(self->db, viewer_name, &saved_rooms, &nrooms) == 0) {
            for (int r = 0; r < nrooms; r++) {
                struct db_msg_record *rrecs = NULL;
                int rcnt = 0;
                if (ds_db_load_room_history_dyn(self->db, saved_rooms[r], viewer_name, MAX_HISTORY_LIMIT, &rrecs, &rcnt) == 0 && rcnt > 0) {
                    send_history_records(self, client_id, viewer_name, rrecs, rcnt);
                }
                free(rrecs);

                int ri = find_room_by_name(self, saved_rooms[r]);
                if (ri >= 0) {
                    send_room_meta_to_client(self, client_id, &self->rooms[ri]);
                }
            }
        }
        free(saved_rooms);
    }
}

static void unlink_purged_uploads(const DsArbiter *self, char (*purged)[96], int count) {
    if (self == NULL || purged == NULL || count <= 0) {
        return;
    }
    for (int i = 0; i < count; i++) {
        if (is_safe_stored_name(purged[i])) {
            char disk_path[CFG_PATH_MAX + 128];
            snprintf(disk_path, sizeof(disk_path), "%s/%.95s",
                     self->cfg->uploads_dir, purged[i]);
            unlink(disk_path);
        }
    }
}

static void handle_delete_chat(DsArbiter *self, struct peer_conn *conn, struct qmsg *msg) {
    msg->name[MAX_NAME - 1] = '\0';
    int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
    if (cidx < 0) {
        send_reply(self, conn, msg->req_id, -1, "not logged in");
        return;
    }
    if (msg->name[0] == '\0') {
        send_reply(self, conn, msg->req_id, -1, "invalid peer");
        return;
    }
    self->clients[cidx].last_seen = time(NULL);
    char (*purged)[96] = NULL;
    int purged_cnt = 0;
    if (ds_db_delete_dm_for_user(self->db, self->clients[cidx].name, msg->name,
                                 &purged, &purged_cnt) != 0) {
        send_reply(self, conn, msg->req_id, -1, "db delete failed");
        return;
    }
    unlink_purged_uploads(self, purged, purged_cnt);
    free(purged);
    send_reply(self, conn, msg->req_id, 1, "deleted");
    char safe_peer[MAX_NAME];
    log_safe_str(msg->name, safe_peer, sizeof(safe_peer));
    char ts[16];
    get_timestamp(ts, sizeof(ts));
    ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_YELLOW "x chat deleted: %s <-> %s\n" CLR_RESET,
              ts, self->clients[cidx].name, safe_peer);
    fflush(stdout);
}

static void handle_delete_room(DsArbiter *self, struct peer_conn *conn, struct qmsg *msg) {
    msg->name[MAX_NAME - 1] = '\0';
    int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
    if (cidx < 0) {
        send_reply(self, conn, msg->req_id, -1, "not logged in");
        return;
    }
    if (msg->name[0] == '\0') {
        send_reply(self, conn, msg->req_id, -1, "invalid room");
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
            }
        }
        remaining = self->rooms[ridx].member_count;
    }

    char (*purged)[96] = NULL;
    int purged_cnt = 0;
    if (ds_db_delete_room_for_user(self->db, self->clients[cidx].name, msg->name,
                                   remaining, &purged, &purged_cnt) != 0) {
        if (ridx >= 0 && self->rooms[ridx].member_count == 0) {
            remove_room_at(self, ridx);
        }
        send_reply(self, conn, msg->req_id, -1, "db delete failed");
        return;
    }
    unlink_purged_uploads(self, purged, purged_cnt);
    free(purged);
    if (ridx >= 0) {
        transfer_room_owner_if_needed(self, &self->rooms[ridx],
                                      self->clients[cidx].name, self->clients[cidx].is_debug);
        if (self->rooms[ridx].member_count == 0) {
            remove_room_at(self, ridx);
        }
    }
    send_reply(self, conn, msg->req_id, 1, "deleted");
    char safe_room[MAX_NAME];
    log_safe_str(msg->name, safe_room, sizeof(safe_room));
    char ts[16];
    get_timestamp(ts, sizeof(ts));
    ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_YELLOW "x room deleted for %s: #%s\n" CLR_RESET,
              ts, self->clients[cidx].name, safe_room);
    fflush(stdout);
}

static void handle_pubkey(DsArbiter *self, struct peer_conn *conn, struct qmsg *msg) {
    if (msg->cmd == CMD_PUBKEY_SET) {
        msg->text[MAX_TEXT - 1] = '\0';
        int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
        if (cidx < 0) {
            send_reply(self, conn, msg->req_id, -1, "not logged in");
        } else if (self->clients[cidx].is_debug) {
            send_reply(self, conn, msg->req_id, -1, "debug account");
        } else {
            unsigned char tmp_pk[E2E_PK_BYTES];
            if (e2e_hex_to_pk(msg->text, tmp_pk) != 0) {
                send_reply(self, conn, msg->req_id, -1, "invalid pubkey");
            } else {
                self->clients[cidx].last_seen = time(NULL);
                ds_db_set_pubkey(self->db, self->clients[cidx].name, msg->text);
                send_reply(self, conn, msg->req_id, 1, "ok");
            }
        }
        return;
    }

    msg->name[MAX_NAME - 1] = '\0';
    int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
    if (cidx < 0) {
        send_reply(self, conn, msg->req_id, -1, "not logged in");
        return;
    }
    self->clients[cidx].last_seen = time(NULL);
    if (msg->name[0] == '\0' ||
        (is_debug_username(msg->name) ? !self->cfg->allow_debug_users : !ds_db_user_exists(self->db, msg->name))) {
        send_reply(self, conn, msg->req_id, -2, "user not found");
        return;
    }
    char pk_hex[E2E_PK_HEX_SIZE];
    if (ds_db_get_pubkey(self->db, msg->name, pk_hex, sizeof(pk_hex)) == 0) {
        send_reply(self, conn, msg->req_id, 1, pk_hex);
    } else {
        send_reply(self, conn, msg->req_id, 0, "");
    }
}

static void handle_msg_edit(DsArbiter *self, struct peer_conn *conn, struct qmsg *msg) {
    msg->name[MAX_NAME - 1] = '\0';
    msg->text[MAX_TEXT - 1] = '\0';
    int is_room = (msg->target_id != 0);

    int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
    if (cidx < 0) {
        send_reply(self, conn, msg->req_id, -1, "not logged in");
        return;
    }
    if (self->clients[cidx].is_debug || msg->msg_id <= 0 || msg->text[0] == '\0' ||
        !is_valid_ident(msg->name, MAX_NAME)) {
        send_reply(self, conn, msg->req_id, -1, "cannot edit message");
        return;
    }
    if (has_forged_file_marker(msg->text)) {
        send_reply(self, conn, msg->req_id, -1, "forbidden attachment marker");
        return;
    }

    self->clients[cidx].last_seen = time(NULL);
    char old_text[MAX_TEXT] = "";
    if (ds_db_get_message_text(self->db, is_room, msg->msg_id,
                               self->clients[cidx].name, msg->name,
                               old_text, sizeof(old_text)) == 0 &&
        has_forged_file_marker(old_text)) {
        send_reply(self, conn, msg->req_id, -1, "cannot edit file attachment");
        return;
    }
    int changed = ds_db_edit_message(self->db, is_room, msg->msg_id,
                                     self->clients[cidx].name, msg->name, msg->text);
    if (changed <= 0) {
        send_reply(self, conn, msg->req_id, -1, "edit forbidden or not found");
        return;
    }
    send_reply(self, conn, msg->req_id, 1, "ok");

    if (is_room) {
        int ridx = find_room_by_name(self, msg->name);
        if (ridx >= 0) {
            for (int j = 0; j < self->rooms[ridx].member_count; j++) {
                long mid = self->rooms[ridx].members[j];
                if (mid == msg->sender_id) {
                    continue;
                }
                struct qmsg out;
                memset(&out, 0, sizeof(out));
                out.cmd = CMD_MSG_EDIT;
                out.target_id = 1;
                out.msg_id = msg->msg_id;
                snprintf(out.name, sizeof(out.name), "%.*s", MAX_NAME - 1, self->rooms[ridx].name);
                snprintf(out.sender_name, sizeof(out.sender_name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
                copy_utf8_safe(out.text, sizeof(out.text), msg->text);
                send_to_client(self, mid, &out, NULL);
            }
        }
    } else {
        int tidx = find_client_by_name(self, msg->name);
        if (tidx >= 0 && self->clients[tidx].active && tidx != cidx) {
            struct qmsg out;
            memset(&out, 0, sizeof(out));
            out.cmd = CMD_MSG_EDIT;
            out.target_id = 0;
            out.msg_id = msg->msg_id;
            snprintf(out.name, sizeof(out.name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
            snprintf(out.sender_name, sizeof(out.sender_name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
            copy_utf8_safe(out.text, sizeof(out.text), msg->text);
            send_to_client(self, self->clients[tidx].id, &out, NULL);
        }
    }
}

static int arbiter_unlink_if_owned_file(DsArbiter *self, const char *caller, const char *target,
                                        int is_room, const char *stored_name) {
    if (caller == NULL || target == NULL || stored_name == NULL ||
        stored_name[0] == '\0' || !is_safe_stored_name(stored_name)) {
        return 0;
    }
    int f_is_room = 0;
    char f_owner[MAX_NAME];
    char f_target[MAX_NAME];
    if (ds_db_get_file_acl(self->db, stored_name, &f_is_room,
                           f_owner, sizeof(f_owner), f_target, sizeof(f_target)) != 0) {
        return 0;
    }
    if (f_is_room != is_room ||
        strcmp(f_owner, caller) != 0 ||
        strcmp(f_target, target) != 0) {
        return 0;
    }
    char disk_path[CFG_PATH_MAX + 128];
    snprintf(disk_path, sizeof(disk_path), "%s/%.95s", self->cfg->uploads_dir, stored_name);
    unlink(disk_path);
    ds_db_delete_file_acl(self->db, stored_name);
    return 1;
}

static void handle_msg_delete(DsArbiter *self, struct peer_conn *conn, struct qmsg *msg) {
    msg->name[MAX_NAME - 1] = '\0';
    msg->text[MAX_TEXT - 1] = '\0';
    int is_room = (msg->target_id != 0);

    int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
    if (cidx < 0) {
        send_reply(self, conn, msg->req_id, -1, "not logged in");
        return;
    }
    if (self->clients[cidx].is_debug || msg->msg_id <= 0 ||
        !is_valid_ident(msg->name, MAX_NAME)) {
        send_reply(self, conn, msg->req_id, -1, "cannot delete message");
        return;
    }

    self->clients[cidx].last_seen = time(NULL);
    char del_text[MAX_TEXT] = "";
    int has_del_text = (ds_db_get_message_text(self->db, is_room, msg->msg_id,
                                               self->clients[cidx].name, msg->name,
                                               del_text, sizeof(del_text)) == 0);
    int changed = ds_db_delete_message(self->db, is_room, msg->msg_id,
                                       self->clients[cidx].name, msg->name);
    if (changed <= 0) {
        send_reply(self, conn, msg->req_id, -1, "delete forbidden or not found");
        return;
    }

    int unlinked = 0;
    if (has_del_text) {
        const char *del_body = del_text;
        char ra[MAX_NAME];
        char rs[64];
        if (parse_reply_prefix(del_body, ra, sizeof(ra), rs, sizeof(rs), &del_body)) {
            /* check inner file marker if any */
        }
        char stored[96];
        char orig[96];
        if (parse_file_marker(del_body, stored, sizeof(stored), NULL, orig, sizeof(orig))) {
            unlinked = arbiter_unlink_if_owned_file(self, self->clients[cidx].name, msg->name, is_room, stored);
        }
    }
    if (!unlinked && msg->text[0] != '\0') {
        arbiter_unlink_if_owned_file(self, self->clients[cidx].name, msg->name, is_room, msg->text);
    }
    send_reply(self, conn, msg->req_id, 1, "ok");

    if (is_room) {
        int ridx = find_room_by_name(self, msg->name);
        if (ridx >= 0) {
            for (int j = 0; j < self->rooms[ridx].member_count; j++) {
                long mid = self->rooms[ridx].members[j];
                if (mid == msg->sender_id) {
                    continue;
                }
                struct qmsg out;
                memset(&out, 0, sizeof(out));
                out.cmd = CMD_MSG_DELETE;
                out.target_id = 1;
                out.msg_id = msg->msg_id;
                snprintf(out.name, sizeof(out.name), "%.*s", MAX_NAME - 1, self->rooms[ridx].name);
                snprintf(out.sender_name, sizeof(out.sender_name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
                send_to_client(self, mid, &out, NULL);
            }
        }
    } else {
        int tidx = find_client_by_name(self, msg->name);
        if (tidx >= 0 && self->clients[tidx].active && tidx != cidx) {
            struct qmsg out;
            memset(&out, 0, sizeof(out));
            out.cmd = CMD_MSG_DELETE;
            out.target_id = 0;
            out.msg_id = msg->msg_id;
            snprintf(out.name, sizeof(out.name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
            snprintf(out.sender_name, sizeof(out.sender_name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
            send_to_client(self, self->clients[tidx].id, &out, NULL);
        }
    }
}

static void handle_file_send(DsArbiter *self, struct peer_conn *conn,
                             struct qmsg *msg, const uint8_t *payload) {
    msg->name[MAX_NAME - 1] = '\0';
    msg->text[MAX_TEXT - 1] = '\0';
    long fsize = (long)msg->payload_len;

    int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
    if (cidx < 0) {
        send_reply(self, conn, msg->req_id, -1, "not logged in");
        return;
    }
    int blob_only = (msg->target_id == 1);
    long max_allowed = blob_only ? MAX_WIRE_PAYLOAD : MAX_FILE_SIZE;
    if (payload == NULL || fsize <= 0 || fsize > max_allowed) {
        send_reply(self, conn, msg->req_id, -1, "invalid file size or payload");
        return;
    }

    self->clients[cidx].last_seen = time(NULL);
    int is_room = (msg->name[0] == '#');
    const char *target = is_room ? (msg->name + 1) : msg->name;

    if (blob_only && (is_room || self->clients[cidx].is_debug || is_debug_username(target))) {
        send_reply(self, conn, msg->req_id, -1, "blob-only upload only allowed for E2EE DM");
        return;
    }

    int ridx = -1;
    if (is_room) {
        int ri = find_room_by_name(self, target);
        if (ri >= 0 && find_room_member_pos(&self->rooms[ri], msg->sender_id) >= 0) {
            ridx = ri;
        }
        if (ridx < 0) {
            send_reply(self, conn, msg->req_id, -1, "not in room");
            return;
        }
    } else if (!is_valid_ident(target, MAX_NAME) || strcmp(target, self->clients[cidx].name) == 0 ||
               strcasecmp(target, "arbiter") == 0) {
        send_reply(self, conn, msg->req_id, -1, "invalid recipient");
        return;
    } else if (is_debug_username(target) ? !self->cfg->allow_debug_users : !ds_db_user_exists(self->db, target)) {
        send_reply(self, conn, msg->req_id, -1, "user not found");
        return;
    }

    char ferr[64];
    if (check_flood_limit(self, &self->clients[cidx], ferr, sizeof(ferr))) {
        send_reply(self, conn, msg->req_id, -1, ferr);
        return;
    }

    uint64_t user_bytes = 0;
    uint64_t total_bytes = 0;
    if (ds_db_get_upload_usage(self->db, self->clients[cidx].name, &user_bytes, &total_bytes) != 0 ||
        user_bytes + (uint64_t)fsize > MAX_USER_UPLOAD_BYTES) {
        send_reply(self, conn, msg->req_id, -1, "user upload quota exceeded");
        return;
    }
    if (total_bytes + (uint64_t)fsize > MAX_TOTAL_UPLOAD_BYTES) {
        send_reply(self, conn, msg->req_id, -1, "server upload storage full");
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

    if (ds_write_file_bytes(disk_path, payload, fsize, 0600) != 0) {
        send_reply(self, conn, msg->req_id, -1, "failed to store file");
        return;
    }

    if (ds_db_register_file(self->db, stored_name, is_room, self->clients[cidx].name,
                            is_room ? self->rooms[ridx].name : target, (size_t)fsize, msg_ts) != 0) {
        unlink(disk_path);
        send_reply(self, conn, msg->req_id, -1, "db write failed");
        return;
    }

    char safe_target[MAX_NAME];
    log_safe_str(msg->name, safe_target, sizeof(safe_target));
    char safe_orig[64];
    log_safe_str(orig_clean, safe_orig, sizeof(safe_orig));

    if (blob_only) {
        char ts[16];
        get_timestamp(ts, sizeof(ts));
        ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_CYAN "@ e2e file: %s -> %s (%ld B)\n" CLR_RESET,
                  ts, self->clients[cidx].name, safe_target, fsize);
        fflush(stdout);
        send_reply_id(self, conn, msg->req_id, 1, (long)msg_ts, stored_name);
        return;
    }

    char marker[MAX_TEXT];
    format_file_marker(marker, sizeof(marker), 0, stored_name, fsize, orig_clean);

    char ts[16];
    get_timestamp(ts, sizeof(ts));
    ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_CYAN "@ file: %s -> %s (%s, %ld B)\n" CLR_RESET,
              ts, self->clients[cidx].name, safe_target, safe_orig, fsize);
    fflush(stdout);

    if (is_room) {
        long db_id = ds_db_save_room_msg(self->db, self->rooms[ridx].name,
                                         self->clients[cidx].name, marker, msg_ts);
        if (db_id < 0) {
            unlink(disk_path);
            ds_db_delete_file_acl(self->db, stored_name);
            send_reply(self, conn, msg->req_id, -1, "db write failed");
            return;
        }
        long eff_id = (db_id > 0) ? db_id : msg->msg_id;
        int cnt = broadcast_to_room(self, &self->rooms[ridx], msg->sender_id,
                                    self->clients[cidx].name, eff_id, msg_ts, marker);
        send_reply_id(self, conn, msg->req_id, cnt, eff_id, marker);
    } else {
        long db_id = ds_db_save_dm(self->db, self->clients[cidx].name, target, marker, msg_ts);
        if (db_id < 0) {
            unlink(disk_path);
            ds_db_delete_file_acl(self->db, stored_name);
            send_reply(self, conn, msg->req_id, -1, "db write failed");
            return;
        }
        long eff_id = (db_id > 0) ? db_id : msg->msg_id;
        int tidx = find_client_by_name(self, target);
        if (tidx >= 0 && self->clients[tidx].active) {
            struct qmsg out;
            memset(&out, 0, sizeof(out));
            out.cmd = CMD_CHAT;
            out.sender_id = self->clients[cidx].id;
            out.msg_id = eff_id;
            out.timestamp = (long)msg_ts;
            snprintf(out.sender_name, sizeof(out.sender_name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
            copy_utf8_safe(out.text, sizeof(out.text), marker);
            send_to_client(self, self->clients[tidx].id, &out, NULL);
            send_reply_id(self, conn, msg->req_id, self->clients[tidx].id, eff_id, marker);
        } else {
            if (self->clients[cidx].is_debug || is_debug_username(target)) {
                store_pending(self, eff_id, self->clients[cidx].name, target, marker);
                save_backlog(self);
            }
            send_reply_id(self, conn, msg->req_id, 0, eff_id, marker);
        }
    }
}

static void handle_file_get(DsArbiter *self, struct peer_conn *conn, struct qmsg *msg) {
    msg->text[MAX_TEXT - 1] = '\0';
    int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
    if (cidx < 0) {
        send_reply(self, conn, msg->req_id, -1, "not logged in");
        return;
    }
    if (!is_safe_stored_name(msg->text)) {
        send_reply(self, conn, msg->req_id, -1, "invalid file id");
        return;
    }

    self->clients[cidx].last_seen = time(NULL);
    char ferr[64];
    if (check_flood_limit(self, &self->clients[cidx], ferr, sizeof(ferr))) {
        send_reply(self, conn, msg->req_id, -1, ferr);
        return;
    }

    int f_is_room = 0;
    char f_owner[MAX_NAME];
    char f_target[MAX_NAME];
    if (ds_db_get_file_acl(self->db, msg->text, &f_is_room,
                           f_owner, sizeof(f_owner), f_target, sizeof(f_target)) != 0) {
        send_reply(self, conn, msg->req_id, -1, "access denied");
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
        send_reply(self, conn, msg->req_id, -1, "access denied");
        return;
    }

    char disk_path[CFG_PATH_MAX + 128];
    snprintf(disk_path, sizeof(disk_path), "%s/%.95s", self->cfg->uploads_dir, msg->text);

    uint8_t *file_buf = NULL;
    long fsize = 0;
    char err[64] = "";
    if (ds_read_file_bytes_limited(disk_path, MAX_WIRE_PAYLOAD, &file_buf, &fsize, err, sizeof(err)) != 0) {
        send_reply(self, conn, msg->req_id, -1, err);
        return;
    }

    struct qmsg rep;
    memset(&rep, 0, sizeof(rep));
    rep.cmd = CMD_REPLY;
    rep.req_id = msg->req_id;
    rep.target_id = fsize;
    rep.timestamp = fsize;
    rep.payload_len = (uint32_t)fsize;
    snprintf(rep.text, sizeof(rep.text), "ok");
    conn_send(self, conn, &rep, file_buf);
    free(file_buf);
}

static void handle_room_cmd(DsArbiter *self, struct peer_conn *conn, struct qmsg *msg) {
    if (msg->cmd == CMD_ROOM_JOIN) {
        int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
        if (cidx < 0) {
            send_reply(self, conn, msg->req_id, -1, "not logged in");
        } else if (!is_valid_ident(msg->name, MAX_NAME - 1)) {
            send_reply(self, conn, msg->req_id, -1, "invalid room name");
        } else {
            self->clients[cidx].last_seen = time(NULL);
            int ridx = find_room_by_name(self, msg->name);
            if (ridx < 0) {
                ridx = create_room_slot(self, msg->name);
                if (ridx < 0 || add_room_member(&self->rooms[ridx], msg->sender_id) < 0) {
                    if (ridx >= 0 && self->rooms[ridx].member_count == 0) {
                        remove_room_at(self, ridx);
                    }
                    send_reply(self, conn, msg->req_id, -1, "out of memory");
                } else {
                    load_room_meta_into_memory(self, &self->rooms[ridx],
                                               self->clients[cidx].is_debug ? NULL : self->clients[cidx].name);
                    if (!self->clients[cidx].is_debug) {
                        ds_db_room_add_member(self->db, self->rooms[ridx].name, self->clients[cidx].name);
                        if (self->rooms[ridx].owner[0] == '\0') {
                            ds_db_room_ensure_meta(self->db, self->rooms[ridx].name, self->clients[cidx].name);
                            load_room_meta_into_memory(self, &self->rooms[ridx], self->clients[cidx].name);
                        }
                    } else if (self->rooms[ridx].owner[0] == '\0') {
                        snprintf(self->rooms[ridx].owner, sizeof(self->rooms[ridx].owner), "%.*s", MAX_NAME - 1,
                                 self->clients[cidx].name);
                    }
                    send_reply(self, conn, msg->req_id, self->rooms[ridx].member_count, "created");
                    send_room_meta_to_client(self, self->clients[cidx].id, &self->rooms[ridx]);
                    if (!self->clients[cidx].is_debug) {
                        struct db_msg_record *recs = NULL;
                        int rcnt = 0;
                        if (ds_db_load_room_history_dyn(self->db, self->rooms[ridx].name,
                                                        self->clients[cidx].name, 0, &recs, &rcnt) == 0 && rcnt > 0) {
                            send_history_records(self, self->clients[cidx].id, self->clients[cidx].name, recs, rcnt);
                        }
                        free(recs);
                    }
                    char ts[16];
                    get_timestamp(ts, sizeof(ts));
                    ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_CYAN "# room created: #%s by %s\n" CLR_RESET,
                              ts, self->rooms[ridx].name, self->clients[cidx].name);
                    fflush(stdout);
                }
            } else {
                int already = (find_room_member_pos(&self->rooms[ridx], msg->sender_id) >= 0);
                if (!already && add_room_member(&self->rooms[ridx], msg->sender_id) < 0) {
                    send_reply(self, conn, msg->req_id, -1, "out of memory");
                    return;
                }
                if (!already) {
                    if (!self->clients[cidx].is_debug) {
                        ds_db_room_add_member(self->db, self->rooms[ridx].name, self->clients[cidx].name);
                    }
                    char note[MAX_TEXT];
                    snprintf(note, sizeof(note), "%s joined #%s", self->clients[cidx].name, self->rooms[ridx].name);
                    broadcast_to_room(self, &self->rooms[ridx], msg->sender_id, "arbiter", 0, time(NULL), note);
                }
                send_reply(self, conn, msg->req_id, self->rooms[ridx].member_count, "joined");
                send_room_meta_to_client(self, self->clients[cidx].id, &self->rooms[ridx]);
                if (!already && !self->clients[cidx].is_debug) {
                    struct db_msg_record *recs = NULL;
                    int rcnt = 0;
                    if (ds_db_load_room_history_dyn(self->db, self->rooms[ridx].name,
                                                    self->clients[cidx].name, 0, &recs, &rcnt) == 0 && rcnt > 0) {
                        send_history_records(self, self->clients[cidx].id, self->clients[cidx].name, recs, rcnt);
                    }
                    free(recs);
                }
            }
        }
    } else if (msg->cmd == CMD_ROOM_LEAVE) {
        int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
        int ridx = find_room_by_name(self, msg->name);
        if (cidx < 0) {
            send_reply(self, conn, msg->req_id, -1, "not logged in");
        } else if (ridx < 0) {
            send_reply(self, conn, msg->req_id, -1, "room not found");
        } else {
            int mpos = find_room_member_pos(&self->rooms[ridx], msg->sender_id);
            if (mpos < 0) {
                send_reply(self, conn, msg->req_id, -1, "not in room");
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
                }
                transfer_room_owner_if_needed(self, &self->rooms[ridx],
                                              self->clients[cidx].name, self->clients[cidx].is_debug);
                if (self->rooms[ridx].member_count == 0) {
                    remove_room_at(self, ridx);
                }
                send_reply(self, conn, msg->req_id, 1, "left");
            }
        }
    } else if (msg->cmd == CMD_ROOM_MSG) {
        int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
        int ridx = find_room_by_name(self, msg->name);
        if (cidx < 0) {
            send_reply(self, conn, msg->req_id, -1, "not logged in");
        } else if (ridx < 0) {
            send_reply(self, conn, msg->req_id, -1, "room not found");
        } else if (has_forged_file_marker(msg->text)) {
            send_reply(self, conn, msg->req_id, -1, "forbidden attachment marker");
        } else {
            self->clients[cidx].last_seen = time(NULL);
            if (find_room_member_pos(&self->rooms[ridx], msg->sender_id) < 0) {
                send_reply(self, conn, msg->req_id, -1, "not in room");
            } else {
                char ferr[64];
                if (check_flood_limit(self, &self->clients[cidx], ferr, sizeof(ferr))) {
                    send_reply(self, conn, msg->req_id, -1, ferr);
                } else {
                    time_t msg_ts = time(NULL);
                    long db_id = ds_db_save_room_msg(self->db, self->rooms[ridx].name,
                                                     self->clients[cidx].name, msg->text, msg_ts);
                    if (db_id < 0) {
                        send_reply(self, conn, msg->req_id, -1, "db write failed");
                        return;
                    }
                    long eff_id = (db_id > 0) ? db_id : msg->msg_id;
                    int cnt = broadcast_to_room(self, &self->rooms[ridx], msg->sender_id,
                                                self->clients[cidx].name, eff_id, msg_ts, msg->text);
                    send_reply_id(self, conn, msg->req_id, cnt, eff_id, "ok");
                }
            }
        }
    } else if (msg->cmd == CMD_ROOM_LIST) {
        int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
        if (cidx < 0) {
            send_reply(self, conn, msg->req_id, -1, "not logged in");
        } else if (check_ctrl_rate_limit(&self->clients[cidx], 60)) {
            send_reply(self, conn, msg->req_id, -1, "rate limited");
        } else {
            self->clients[cidx].last_seen = time(NULL);
            struct ds_strbuf list = {0};
            long count = 0;
            for (int i = 0; i < self->room_count; i++) {
                int is_member = (find_room_member_pos(&self->rooms[i], msg->sender_id) >= 0);
                strbuf_appendf(&list, "%s%s%s(%d)",
                               count > 0 ? ", " : "",
                               is_member ? "*" : "",
                               self->rooms[i].name,
                               self->rooms[i].member_count);
                count++;
            }
            send_reply_strbuf(self, conn, msg->req_id, count, NULL, &list);
            strbuf_free(&list);
        }
    } else if (msg->cmd == CMD_ROOM_INFO) {
        msg->name[MAX_NAME - 1] = '\0';
        int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
        int ridx = find_room_by_name(self, msg->name);
        if (cidx < 0) {
            send_reply(self, conn, msg->req_id, -1, "not logged in");
        } else if (check_ctrl_rate_limit(&self->clients[cidx], 60)) {
            send_reply(self, conn, msg->req_id, -1, "rate limited");
        } else if (ridx < 0) {
            send_reply(self, conn, msg->req_id, -1, "room not found");
        } else if (find_room_member_pos(&self->rooms[ridx], msg->sender_id) < 0) {
            send_reply(self, conn, msg->req_id, -1, "not in room");
        } else {
            self->clients[cidx].last_seen = time(NULL);
            send_room_meta_to_client(self, self->clients[cidx].id, &self->rooms[ridx]);
            if (msg->req_id != 0) {
                struct ds_strbuf mlist = {0};
                int mcnt = build_room_members_list(self, &self->rooms[ridx], &mlist);
                send_reply_strbuf(self, conn, msg->req_id, mcnt, self->rooms[ridx].owner, &mlist);
                strbuf_free(&mlist);
            }
        }
    } else if (msg->cmd == CMD_ROOM_KICK) {
        msg->name[MAX_NAME - 1] = '\0';
        msg->text[MAX_TEXT - 1] = '\0';
        int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
        int ridx = find_room_by_name(self, msg->name);
        if (cidx < 0) {
            send_reply(self, conn, msg->req_id, -1, "not logged in");
        } else if (ridx < 0) {
            send_reply(self, conn, msg->req_id, -1, "room not found");
        } else if (self->rooms[ridx].owner[0] == '\0' ||
                   strcmp(self->rooms[ridx].owner, self->clients[cidx].name) != 0) {
            send_reply(self, conn, msg->req_id, -1, "only room owner can kick");
        } else if (!is_valid_ident(msg->text, MAX_NAME) ||
                   strcmp(msg->text, self->clients[cidx].name) == 0) {
            send_reply(self, conn, msg->req_id, -1, "invalid target");
        } else {
            self->clients[cidx].last_seen = time(NULL);
            int tidx = find_client_by_name(self, msg->text);
            long target_id = (tidx >= 0) ? self->clients[tidx].id : -1;
            int in_mem = (target_id > 0 && find_room_member_pos(&self->rooms[ridx], target_id) >= 0);
            int in_db = 0;
            if (!in_mem) {
                char (*members)[MAX_NAME] = NULL;
                int mcnt = 0;
                if (ds_db_room_load_members_dyn(self->db, self->rooms[ridx].name, &members, &mcnt) == 0) {
                    for (int i = 0; i < mcnt; i++) {
                        if (strcmp(members[i], msg->text) == 0) {
                            in_db = 1;
                            break;
                        }
                    }
                }
                free(members);
            }
            if (!in_mem && !in_db) {
                send_reply(self, conn, msg->req_id, -1, "user not in room");
                return;
            }
            if (in_mem) {
                remove_room_member_at(&self->rooms[ridx], find_room_member_pos(&self->rooms[ridx], target_id));
            }
            if (in_db) {
                ds_db_room_remove_member(self->db, self->rooms[ridx].name, msg->text);
            }

            if (tidx >= 0 && self->clients[tidx].active) {
                struct qmsg kmsg;
                memset(&kmsg, 0, sizeof(kmsg));
                kmsg.cmd = CMD_ROOM_KICK;
                snprintf(kmsg.name, sizeof(kmsg.name), "%.*s", MAX_NAME - 1, self->rooms[ridx].name);
                snprintf(kmsg.sender_name, sizeof(kmsg.sender_name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
                send_to_client(self, self->clients[tidx].id, &kmsg, NULL);
            }

            char note[MAX_TEXT];
            snprintf(note, sizeof(note), "%.*s was kicked by %.*s",
                     MAX_NAME - 1, msg->text, MAX_NAME - 1, self->clients[cidx].name);
            broadcast_to_room(self, &self->rooms[ridx], -1, "arbiter", 0, time(NULL), note);

            send_reply(self, conn, msg->req_id, 1, "kicked");
            char safe_kicked[MAX_NAME];
            log_safe_str(msg->text, safe_kicked, sizeof(safe_kicked));
            char ts[16];
            get_timestamp(ts, sizeof(ts));
            ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_YELLOW "! kick: %s removed %s from #%s\n" CLR_RESET,
                      ts, self->clients[cidx].name, safe_kicked, self->rooms[ridx].name);
            fflush(stdout);
        }
    } else if (msg->cmd == CMD_ROOM_PIN || msg->cmd == CMD_ROOM_TOPIC) {
        int is_pin = (msg->cmd == CMD_ROOM_PIN);
        msg->name[MAX_NAME - 1] = '\0';
        msg->text[MAX_TEXT - 1] = '\0';
        int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
        int ridx = find_room_by_name(self, msg->name);
        if (cidx < 0) {
            send_reply(self, conn, msg->req_id, -1, "not logged in");
        } else if (ridx < 0) {
            send_reply(self, conn, msg->req_id, -1, "room not found");
        } else if (self->rooms[ridx].owner[0] == '\0' ||
                   strcmp(self->rooms[ridx].owner, self->clients[cidx].name) != 0) {
            send_reply(self, conn, msg->req_id, -1,
                       is_pin ? "only room owner can pin" : "only room owner can change topic");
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
            send_reply(self, conn, msg->req_id, 1, "ok");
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

static void handle_misc_cmd(DsArbiter *self, struct peer_conn *conn, struct qmsg *msg) {
    if (msg->cmd == CMD_HEARTBEAT) {
        int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
        if (cidx >= 0) {
            self->clients[cidx].last_seen = time(NULL);
        }
    } else if (msg->cmd == CMD_SET_THEME) {
        int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
        if (cidx >= 0) {
            self->clients[cidx].last_seen = time(NULL);
            int theme = (int)msg->msg_id;
            if (!self->clients[cidx].is_debug && theme >= 0 && theme < ds_theme_name_count) {
                ds_db_set_theme(self->db, self->clients[cidx].name, theme);
            }
        }
    } else if (msg->cmd == CMD_SET_GEOM) {
        msg->text[MAX_TEXT - 1] = '\0';
        int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
        if (cidx < 0) {
            send_reply(self, conn, msg->req_id, -1, "not logged in");
            return;
        }
        self->clients[cidx].last_seen = time(NULL);
        int ok = 0;
        if (!self->clients[cidx].is_debug) {
            struct client_config cfg;
            client_config_defaults(&cfg);
            if (client_config_unpack_geom(msg->text, &cfg) == 0 &&
                ds_db_set_geometry(self->db, self->clients[cidx].name,
                                   cfg.x_rel, cfg.y_rel, cfg.w_rel, cfg.h_rel,
                                   cfg.manual_font_size) == 0) {
                ok = 1;
            }
        }
        if (msg->req_id > 0) {
            send_reply(self, conn, msg->req_id, ok ? 1 : -1, ok ? "ok" : "invalid geometry");
        }
    } else if (msg->cmd == CMD_GET_GEOM) {
        int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
        if (cidx < 0) {
            send_reply(self, conn, msg->req_id, -1, "not logged in");
            return;
        }
        self->clients[cidx].last_seen = time(NULL);
        struct client_config cfg;
        client_config_defaults(&cfg);
        if (!self->clients[cidx].is_debug) {
            ds_db_get_geometry(self->db, self->clients[cidx].name,
                               &cfg.has_geometry, &cfg.x_rel, &cfg.y_rel,
                               &cfg.w_rel, &cfg.h_rel, &cfg.manual_font_size);
        }
        char packed[128] = "";
        if (cfg.has_geometry && client_config_pack_geom(&cfg, packed, sizeof(packed)) == 0) {
            send_reply(self, conn, msg->req_id, 1, packed);
        } else {
            send_reply(self, conn, msg->req_id, 0, "");
        }
    } else if (msg->cmd == CMD_MARK_READ) {
        msg->name[MAX_NAME - 1] = '\0';
        int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
        if (cidx >= 0 && !self->clients[cidx].is_debug && msg->name[0] != '\0') {
            self->clients[cidx].last_seen = time(NULL);
            if (msg->target_id != 0) {
                ds_db_mark_room_read(self->db, self->clients[cidx].name, msg->name);
            } else if (ds_db_mark_dm_read(self->db, self->clients[cidx].name, msg->name) > 0) {
                int tidx = find_client_by_name(self, msg->name);
                if (tidx >= 0 && self->clients[tidx].active) {
                    struct qmsg ack;
                    memset(&ack, 0, sizeof(ack));
                    ack.cmd = CMD_ACK;
                    ack.msg_id = 0;
                    snprintf(ack.sender_name, sizeof(ack.sender_name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
                    send_to_client(self, self->clients[tidx].id, &ack, NULL);
                }
            }
        }
    } else if (msg->cmd == CMD_TYPING) {
        msg->name[MAX_NAME - 1] = '\0';
        int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
        if (cidx >= 0 && msg->name[0] != '\0') {
            self->clients[cidx].last_seen = time(NULL);
            if (check_ctrl_rate_limit(&self->clients[cidx], 30)) {
                return;
            }
            if (msg->target_id != 0) {
                int ridx = find_room_by_name(self, msg->name);
                if (ridx >= 0 && find_room_member_pos(&self->rooms[ridx], msg->sender_id) >= 0) {
                    for (int j = 0; j < self->rooms[ridx].member_count; j++) {
                        long mid = self->rooms[ridx].members[j];
                        if (mid == msg->sender_id) continue;
                        struct qmsg out;
                        memset(&out, 0, sizeof(out));
                        out.cmd = CMD_TYPING;
                        out.target_id = 1;
                        snprintf(out.name, sizeof(out.name), "%.*s", MAX_NAME - 1, self->rooms[ridx].name);
                        snprintf(out.sender_name, sizeof(out.sender_name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
                        send_to_client(self, mid, &out, NULL);
                    }
                }
            } else {
                int tidx = find_client_by_name(self, msg->name);
                if (tidx >= 0 && self->clients[tidx].active && tidx != cidx) {
                    struct qmsg out;
                    memset(&out, 0, sizeof(out));
                    out.cmd = CMD_TYPING;
                    out.target_id = 0;
                    snprintf(out.name, sizeof(out.name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
                    snprintf(out.sender_name, sizeof(out.sender_name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
                    send_to_client(self, self->clients[tidx].id, &out, NULL);
                }
            }
        }
    } else if (msg->cmd == CMD_LOOKUP) {
        int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
        if (cidx < 0) {
            send_reply(self, conn, msg->req_id, -1, "not logged in");
        } else if (check_ctrl_rate_limit(&self->clients[cidx], 60)) {
            send_reply(self, conn, msg->req_id, -1, "rate limited");
        } else {
            self->clients[cidx].last_seen = time(NULL);
            int tidx = find_client_by_name(self, msg->name);
            long found_id = (tidx >= 0) ? self->clients[tidx].id : -1;
            send_reply(self, conn, msg->req_id, found_id, found_id > 0 ? "ok" : "offline");
        }
    } else if (msg->cmd == CMD_WHO) {
        int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
        if (cidx < 0) {
            send_reply(self, conn, msg->req_id, -1, "not logged in");
            return;
        }
        if (check_ctrl_rate_limit(&self->clients[cidx], 120)) {
            send_reply(self, conn, msg->req_id, -1, "rate limited");
            return;
        }
        self->clients[cidx].last_seen = time(NULL);
        struct ds_strbuf list = {0};
        long count = 0;
        for (int i = 0; i < self->client_count; i++) {
            if (self->clients[i].active) {
                strbuf_appendf(&list, "%s%s", count > 0 ? ", " : "", self->clients[i].name);
                count++;
            }
        }
        send_reply_strbuf(self, conn, msg->req_id, count, NULL, &list);
        strbuf_free(&list);
    } else if (msg->cmd == CMD_STORE) {
        if (msg->req_id > 0) {
            send_reply(self, conn, msg->req_id, -1, "unsupported command");
        }
    } else if (msg->cmd == CMD_ACK) {
        int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
        if (cidx >= 0) {
            self->clients[cidx].last_seen = time(NULL);
            msg->name[MAX_NAME - 1] = '\0';
            msg->sender_name[MAX_NAME - 1] = '\0';
            if (msg->name[0] == '\0') {
                return;
            }
            if (!self->clients[cidx].is_debug && !is_debug_username(msg->name) && msg->msg_id > 0) {
                int updated = ds_db_mark_dm_msg_read(self->db, self->clients[cidx].name, msg->name, msg->msg_id);
                if (updated <= 0) {
                    return;
                }
            }
            int tidx = find_client_by_name(self, msg->name);
            long sender_target = (tidx >= 0) ? self->clients[tidx].id : -1;
            if (sender_target > 0) {
                struct qmsg ack;
                memset(&ack, 0, sizeof(ack));
                ack.cmd = CMD_ACK;
                ack.msg_id = msg->msg_id;
                snprintf(ack.sender_name, sizeof(ack.sender_name), "%.*s", MAX_NAME - 1, self->clients[cidx].name);
                send_to_client(self, sender_target, &ack, NULL);
            }
            char safe_peer[MAX_NAME];
            log_safe_str(msg->name, safe_peer, sizeof(safe_peer));
            char ts[16];
            get_timestamp(ts, sizeof(ts));
            ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_BLUE "✓ ack: %s -> %s (#%ld)\n" CLR_RESET,
                      ts, self->clients[cidx].name, safe_peer, msg->msg_id);
            fflush(stdout);
        }
    } else if (msg->cmd == CMD_LOGOUT) {
        int cidx = find_authed_client(self, conn, msg->sender_id, msg->session_token, msg->cmd);
        if (cidx >= 0) {
            char ts[16];
            get_timestamp(ts, sizeof(ts));
            ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_YELLOW "- logout: %s (id=%ld)\n" CLR_RESET,
                      ts, self->clients[cidx].name, self->clients[cidx].id);
            fflush(stdout);
            if (salvage_conn_tx(self, conn, self->clients[cidx].name) > 0) {
                save_backlog(self);
            }
            remove_client_from_all_rooms(self, self->clients[cidx].id,
                                         self->clients[cidx].name, self->clients[cidx].is_debug);
            remove_client_at(self, cidx);
            conn->client_id = 0;
        }
    }
}

static void arbiter_dispatch(DsArbiter *self, struct peer_conn *conn,
                             struct qmsg *msg, const uint8_t *payload) {
    switch (msg->cmd) {
        case CMD_REGISTER:     handle_register(self, conn, msg); break;
        case CMD_LOGIN:
        case CMD_RECONNECT:    handle_login(self, conn, msg); break;
        case CMD_CHAT:         handle_chat(self, conn, msg); break;
        case CMD_HISTORY:      handle_history(self, conn, msg); break;
        case CMD_DELETE_CHAT:  handle_delete_chat(self, conn, msg); break;
        case CMD_DELETE_ROOM:  handle_delete_room(self, conn, msg); break;
        case CMD_PUBKEY_SET:
        case CMD_PUBKEY_GET:   handle_pubkey(self, conn, msg); break;
        case CMD_MSG_EDIT:     handle_msg_edit(self, conn, msg); break;
        case CMD_MSG_DELETE:   handle_msg_delete(self, conn, msg); break;
        case CMD_FILE_SEND:    handle_file_send(self, conn, msg, payload); break;
        case CMD_FILE_GET:     handle_file_get(self, conn, msg); break;
        case CMD_ROOM_JOIN:
        case CMD_ROOM_LEAVE:
        case CMD_ROOM_MSG:
        case CMD_ROOM_LIST:
        case CMD_ROOM_INFO:
        case CMD_ROOM_KICK:
        case CMD_ROOM_PIN:
        case CMD_ROOM_TOPIC:   handle_room_cmd(self, conn, msg); break;
        default:               handle_misc_cmd(self, conn, msg); break;
    }
}

static void format_tcp_peer_info(const struct sockaddr_storage *ss,
                                 char *ip_out, size_t ip_sz,
                                 char *addr_out, size_t addr_sz) {
    if (ip_out != NULL && ip_sz > 0) snprintf(ip_out, ip_sz, "tcp");
    if (addr_out != NULL && addr_sz > 0) snprintf(addr_out, addr_sz, "tcp");
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)ss;
        char ip[INET_ADDRSTRLEN] = "";
        if (inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip)) != NULL) {
            if (ip_out != NULL && ip_sz > 0) snprintf(ip_out, ip_sz, "%s", ip);
            if (addr_out != NULL && addr_sz > 0) snprintf(addr_out, addr_sz, "%s:%u", ip, (unsigned)ntohs(sin->sin_port));
        }
    } else if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ss;
        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            struct in_addr v4;
            memcpy(&v4, &sin6->sin6_addr.s6_addr[12], sizeof(v4));
            char ip[INET_ADDRSTRLEN] = "";
            if (inet_ntop(AF_INET, &v4, ip, sizeof(ip)) != NULL) {
                if (ip_out != NULL && ip_sz > 0) snprintf(ip_out, ip_sz, "%s", ip);
                if (addr_out != NULL && addr_sz > 0) snprintf(addr_out, addr_sz, "%s:%u", ip, (unsigned)ntohs(sin6->sin6_port));
            }
        } else {
            char ip[INET6_ADDRSTRLEN] = "";
            if (inet_ntop(AF_INET6, &sin6->sin6_addr, ip, sizeof(ip)) != NULL) {
                if (ip_out != NULL && ip_sz > 0) snprintf(ip_out, ip_sz, "%s", ip);
                if (addr_out != NULL && addr_sz > 0) snprintf(addr_out, addr_sz, "[%s]:%u", ip, (unsigned)ntohs(sin6->sin6_port));
            }
        }
    }
}

static int count_tcp_conns_from_ip(const DsArbiter *self, const char *ip) {
    int cnt = 0;
    for (int i = 0; i < self->conn_count; i++) {
        if (self->conns[i]->used && self->conns[i]->is_tcp &&
            strcmp(self->conns[i]->peer_ip, ip) == 0) {
            cnt++;
        }
    }
    return cnt;
}

static void arbiter_handle_accept(DsArbiter *self, int lfd, int is_tcp) {
    int max_conns = (self->effective_max_conns > 0) ? self->effective_max_conns : 1024;
    int max_per_ip = (self->cfg->max_conns_per_ip > 0) ? self->cfg->max_conns_per_ip : 16;

    for (;;) {
        struct sockaddr_storage ss;
        socklen_t slen = sizeof(ss);
        int cfd = accept4(lfd, is_tcp ? (struct sockaddr *)&ss : NULL,
                          is_tcp ? &slen : NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        if (self->conn_count >= max_conns) {
            close(cfd);
            continue;
        }

        char peer_ip[48] = "unix";
        char peer_addr[64] = "unix";
        uid_t peer_uid = 0;
        pid_t peer_pid = 0;
        if (is_tcp) {
            format_tcp_peer_info(&ss, peer_ip, sizeof(peer_ip), peer_addr, sizeof(peer_addr));
            if (count_tcp_conns_from_ip(self, peer_ip) >= max_per_ip) {
                close(cfd);
                continue;
            }
        } else {
            struct ucred cred;
            socklen_t clen = sizeof(cred);
            if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) == 0) {
                peer_uid = cred.uid;
                peer_pid = cred.pid;
                snprintf(peer_ip, sizeof(peer_ip), "unix:%lu", (unsigned long)cred.uid);
                snprintf(peer_addr, sizeof(peer_addr), "pid=%ld", (long)cred.pid);
            }
        }

        if (self->conn_count >= self->conn_cap) {
            struct peer_conn **nb = ds_grow_array(self->conns, &self->conn_cap,
                                                  self->conn_count + 1, 32, sizeof(*self->conns));
            if (nb == NULL) {
                close(cfd);
                continue;
            }
            self->conns = nb;
        }

        struct peer_conn *conn = calloc(1, sizeof(*conn));
        if (conn == NULL) {
            close(cfd);
            continue;
        }
        conn->used = 1;
        conn->fd = cfd;
        conn->is_tcp = is_tcp;
        conn->gen = ++self->next_conn_gen;
        conn->peer_uid = peer_uid;
        conn->peer_pid = peer_pid;
        conn->accepted_at = time(NULL);
        conn->last_io = conn->accepted_at;
        snprintf(conn->peer_ip, sizeof(conn->peer_ip), "%.*s", (int)sizeof(conn->peer_ip) - 1, peer_ip);
        snprintf(conn->peer_addr, sizeof(conn->peer_addr), "%.*s", (int)sizeof(conn->peer_addr) - 1, peer_addr);

        if (is_tcp) {
            int one = 1;
            setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
            setsockopt(cfd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
            if (self->ssl_ctx != NULL) {
                SSL *ssl = SSL_new(self->ssl_ctx);
                if (ssl == NULL || SSL_set_fd(ssl, cfd) != 1) {
                    if (ssl != NULL) {
                        SSL_free(ssl);
                    }
                    close(cfd);
                    free(conn);
                    continue;
                }
                SSL_set_accept_state(ssl);
                conn->ssl = ssl;
                conn->tls_enabled = 1;
                conn->tls_established = 0;
            }
        }

        struct epoll_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.events = EPOLLIN;
        ev.data.ptr = conn;
        if (epoll_ctl(self->epfd, EPOLL_CTL_ADD, cfd, &ev) < 0) {
            if (conn->ssl != NULL) {
                SSL_free(conn->ssl);
            }
            close(cfd);
            free(conn);
            continue;
        }
        conn->epoll_events = EPOLLIN;
        self->conns[self->conn_count++] = conn;
    }
}

static void arbiter_handle_conn_read(DsArbiter *self, struct peer_conn *conn);

static void arbiter_handle_tls_handshake(DsArbiter *self, struct peer_conn *conn) {
    if (conn == NULL || !conn->used || conn->ssl == NULL) {
        return;
    }
    ERR_clear_error();
    int rc = SSL_accept(conn->ssl);
    if (rc == 1) {
        conn->tls_established = 1;
        conn->tls_hs_want_write = 0;
        conn->last_io = time(NULL);
        conn_update_epoll(self, conn);
        if (SSL_pending(conn->ssl) > 0) {
            arbiter_handle_conn_read(self, conn);
        }
        return;
    }
    int se = SSL_get_error(conn->ssl, rc);
    if (se == SSL_ERROR_WANT_READ) {
        conn->tls_hs_want_write = 0;
        conn->last_io = time(NULL);
        conn_update_epoll(self, conn);
    } else if (se == SSL_ERROR_WANT_WRITE) {
        conn->tls_hs_want_write = 1;
        conn->last_io = time(NULL);
        conn_update_epoll(self, conn);
    } else {
        arbiter_drop_conn(self, conn, "tls handshake failed");
    }
}

static void arbiter_handle_conn_read(DsArbiter *self, struct peer_conn *conn) {
    int frames_read = 0;
    while (conn->used && !conn->closing && conn->fd >= 0 && frames_read < MAX_FRAMES_PER_POLL) {
        if (conn->prefix_have < DS_WIRE_PREFIX_SIZE) {
            ssize_t n = conn_raw_recv(conn, conn->prefix_buf + conn->prefix_have,
                                      DS_WIRE_PREFIX_SIZE - conn->prefix_have);
            if (n > 0) {
                if (conn->prefix_have == 0) {
                    conn->frame_start_ts = time(NULL);
                }
                conn->last_io = time(NULL);
                conn->prefix_have += (size_t)n;
                if (conn->prefix_have < DS_WIRE_PREFIX_SIZE) {
                    continue;
                }
                if (ds_wire_parse_prefix(conn->prefix_buf, &conn->rx_body_len) != 0) {
                    arbiter_drop_conn(self, conn, "invalid wire prefix");
                    return;
                }
                if (conn->client_id <= 0 && conn->rx_body_len > DS_PREAUTH_MAX_BODY) {
                    arbiter_drop_conn(self, conn, "oversized pre-auth frame");
                    return;
                }
                conn->rx_body = malloc(conn->rx_body_len);
                if (conn->rx_body == NULL) {
                    arbiter_drop_conn(self, conn, "oom");
                    return;
                }
                conn->rx_body_have = 0;
            } else if (n == 0) {
                arbiter_drop_conn(self, conn, "disconnected");
                return;
            } else if (n == -1) {
                conn_update_epoll(self, conn);
                return;
            } else {
                arbiter_drop_conn(self, conn, "read error");
                return;
            }
        }

        if (conn->prefix_have == DS_WIRE_PREFIX_SIZE && conn->rx_body != NULL) {
            size_t need = (size_t)conn->rx_body_len - conn->rx_body_have;
            ssize_t n = conn_raw_recv(conn, conn->rx_body + conn->rx_body_have, need);
            if (n > 0) {
                conn->last_io = time(NULL);
                conn->rx_body_have += (size_t)n;
                if (conn->rx_body_have == (size_t)conn->rx_body_len) {
                    uint8_t *body = conn->rx_body;
                    uint32_t blen = conn->rx_body_len;
                    conn->rx_body = NULL;
                    conn->rx_body_len = 0;
                    conn->rx_body_have = 0;
                    conn->prefix_have = 0;
                    conn->frame_start_ts = 0;

                    struct qmsg msg;
                    uint8_t *payload = NULL;
                    int dec_rc = ds_wire_decode_body(body, blen, &msg, &payload);
                    if (dec_rc == 0 && (msg.cmd == CMD_LOGIN || msg.cmd == CMD_REGISTER || msg.cmd == CMD_RECONNECT)) {
                        sodium_memzero(body, blen);
                    }
                    free(body);
                    if (dec_rc != 0) {
                        arbiter_drop_conn(self, conn, "malformed wire frame");
                        return;
                    }
                    arbiter_dispatch(self, conn, &msg, payload);
                    sodium_memzero(&msg, sizeof(msg));
                    free(payload);
                    frames_read++;
                }
            } else if (n == 0) {
                arbiter_drop_conn(self, conn, "disconnected");
                return;
            } else if (n == -1) {
                conn_update_epoll(self, conn);
                return;
            } else {
                arbiter_drop_conn(self, conn, "read error");
                return;
            }
        }
    }
    if (conn->used) {
        conn_update_epoll(self, conn);
    }
}

static void maybe_rotate_daemon_log(const struct server_config *cfg) {
    if (cfg == NULL || cfg->log_path[0] == '\0' || isatty(STDOUT_FILENO)) {
        return;
    }
    struct stat st_out;
    if (fstat(STDOUT_FILENO, &st_out) != 0 || !S_ISREG(st_out.st_mode) ||
        (long long)st_out.st_size < MAX_DAEMON_LOG_BYTES) {
        return;
    }
    struct stat st_path;
    if (stat(cfg->log_path, &st_path) != 0 ||
        st_path.st_dev != st_out.st_dev || st_path.st_ino != st_out.st_ino) {
        return;
    }
    char bak[CFG_PATH_MAX + 8];
    snprintf(bak, sizeof(bak), "%.*s.1", CFG_PATH_MAX - 1, cfg->log_path);
    if (rename(cfg->log_path, bak) != 0) {
        return;
    }
    int nfd = open(cfg->log_path, O_CREAT | O_WRONLY | O_APPEND | O_CLOEXEC, 0640);
    if (nfd >= 0) {
        fchmod(nfd, 0640);
        fflush(stdout);
        fflush(stderr);
        dup2(nfd, STDOUT_FILENO);
        dup2(nfd, STDERR_FILENO);
        if (nfd > STDERR_FILENO) {
            close(nfd);
        }
    }
}

static void arbiter_tick_maintenance(DsArbiter *self) {
    maybe_rotate_daemon_log(self->cfg);
    time_t now = time(NULL);
    if (expire_pending(self, now) > 0) {
        save_backlog(self);
    }
    sweep_expired_ip_limits(self, now);
    sweep_expired_auth_limits(self, now);

    int unauth_to = (self->cfg->unauth_timeout > 0) ? self->cfg->unauth_timeout : 15;
    for (int i = 0; i < self->conn_count; i++) {
        struct peer_conn *c = self->conns[i];
        if (!c->used) {
            continue;
        }
        if (c->client_id <= 0 && (now - c->accepted_at) > unauth_to) {
            arbiter_drop_conn(self, c, "auth timeout");
        } else if ((c->prefix_have > 0 || c->rx_body != NULL) &&
                   c->frame_start_ts > 0 && (now - c->frame_start_ts) > unauth_to) {
            arbiter_drop_conn(self, c, "incomplete frame timeout");
        }
    }

    for (int i = self->client_count - 1; i >= 0; i--) {
        if (self->clients[i].active && (now - self->clients[i].last_seen) > self->cfg->heartbeat_timeout) {
            struct peer_conn *c = self->clients[i].conn;
            if (c != NULL) {
                arbiter_drop_conn(self, c, "timeout");
            } else {
                char ts[16];
                get_timestamp(ts, sizeof(ts));
                ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_RED "- timeout: %s (id=%ld)\n" CLR_RESET,
                          ts, self->clients[i].name, self->clients[i].id);
                fflush(stdout);
                remove_client_from_all_rooms(self, self->clients[i].id,
                                             self->clients[i].name, self->clients[i].is_debug);
                remove_client_at(self, i);
            }
        }
    }
    sweep_closed_conns(self);
}

static void print_arbiter_banner(const DsArbiter *self, int restored) {
    const struct server_config *cfg = self->cfg;
    ds_printf(CLR_MAGENTA "╔══════════════════════════════════════════════════╗\n");
    ds_printf("║" CLR_BOLD "                DeepSpeak Arbiter                 " CLR_RESET CLR_MAGENTA "║\n");
    ds_printf("╚══════════════════════════════════════════════════╝\n" CLR_RESET);
    char ts[16];
    get_timestamp(ts, sizeof(ts));
    ds_printf(CLR_DIM "[%s] " CLR_RESET CLR_GREEN "started" CLR_RESET " (", ts);
    int need_comma = 0;
    if (self->unix_listen_fd >= 0) {
        ds_printf("sock=%s", cfg->socket_path);
        need_comma = 1;
    }
    if (self->tcp_listen_fd >= 0) {
        int port = (cfg->tcp_port > 0) ? cfg->tcp_port : DS_DEFAULT_TCP_PORT;
        if (self->ssl_ctx != NULL) {
            ds_printf("%stls=%s:%d (TLS 1.3, sha256=%.16s...)",
                      need_comma ? ", " : "", cfg->tcp_bind, port, self->tls_fp);
        } else {
            ds_printf("%stcp=%s:%d (PLAINTEXT)",
                      need_comma ? ", " : "", cfg->tcp_bind, port);
        }
    }
    ds_printf(", db=%s, heartbeat=%ds, offline_ttl=%ds, restored=%d)\n",
              cfg->db_path, cfg->heartbeat_timeout, cfg->offline_ttl, restored);
    if (self->tcp_listen_fd >= 0 && self->ssl_ctx == NULL) {
        ds_printf(CLR_YELLOW "! WARNING: TCP TLS is disabled (--no-tls / tcp_tls=0); traffic is unencrypted\n" CLR_RESET);
    }
    if (self->tcp_listen_fd >= 0 && cfg->allow_debug_users != 0) {
        ds_printf(CLR_YELLOW "! WARNING: TCP listener enabled with allow_debug_users=1 (unsafe on untrusted networks)\n" CLR_RESET);
    }
    fflush(stdout);
}

static int derive_sibling_path(const char *base_path, const char *filename,
                               char *out, size_t out_sz) {
    if (base_path == NULL || filename == NULL || out == NULL || out_sz == 0) {
        return -1;
    }
    const char *slash = strrchr(base_path, '/');
    if (slash == NULL) {
        int n = snprintf(out, out_sz, "%s", filename);
        return (n > 0 && (size_t)n < out_sz) ? 0 : -1;
    }
    size_t dlen = (size_t)(slash - base_path);
    if (dlen == 0) {
        int n = snprintf(out, out_sz, "/%s", filename);
        return (n > 0 && (size_t)n < out_sz) ? 0 : -1;
    }
    int n = snprintf(out, out_sz, "%.*s/%s", (int)dlen, base_path, filename);
    return (n > 0 && (size_t)n < out_sz) ? 0 : -1;
}

static int add_listener_epoll(int epfd, int lfd, void *tag) {
    if (set_nonblocking(lfd) < 0) {
        return -1;
    }
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.events = EPOLLIN;
    ev.data.ptr = tag;
    return epoll_ctl(epfd, EPOLL_CTL_ADD, lfd, &ev);
}

DsArbiter *ds_arbiter_create(int unix_listen_fd, int tcp_listen_fd,
                             const struct server_config *cfg,
                             volatile sig_atomic_t *running_flag) {
    if ((unix_listen_fd < 0 && tcp_listen_fd < 0) || cfg == NULL || running_flag == NULL) {
        return NULL;
    }
    if (sodium_init() < 0) {
        return NULL;
    }
    DsArbiter *self = calloc(1, sizeof(*self));
    if (self == NULL) {
        return NULL;
    }
    self->unix_listen_fd = unix_listen_fd;
    self->tcp_listen_fd = tcp_listen_fd;
    self->auth_pipe[0] = -1;
    self->auth_pipe[1] = -1;
    self->epfd = -1;
    self->cfg = cfg;
    self->running = running_flag;
    self->next_id = 2;
    self->next_conn_gen = 1;

    int req_max = (cfg->max_conns > 0) ? cfg->max_conns : 1024;
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 && rl.rlim_cur != RLIM_INFINITY) {
        int safe_cap = (rl.rlim_cur > 64) ? (int)(rl.rlim_cur - 64) : 16;
        if (safe_cap < 16) safe_cap = 16;
        if (req_max > safe_cap) {
            req_max = safe_cap;
        }
    }
    self->effective_max_conns = req_max;

    if (tcp_listen_fd >= 0 && cfg->tcp_tls) {
        ds_tls_init();
        char cert_path[CFG_PATH_MAX];
        char key_path[CFG_PATH_MAX];
        char tls_err[160];
        if (cfg->tls_cert[0] != '\0' && cfg->tls_key[0] != '\0') {
            snprintf(cert_path, sizeof(cert_path), "%.*s", CFG_PATH_MAX - 1, cfg->tls_cert);
            snprintf(key_path, sizeof(key_path), "%.*s", CFG_PATH_MAX - 1, cfg->tls_key);
        } else if (cfg->tls_cert[0] != '\0' || cfg->tls_key[0] != '\0') {
            fprintf(stderr, "TLS error: both tls_cert and tls_key must be set together.\n");
            free(self);
            return NULL;
        } else {
            if (derive_sibling_path(cfg->db_path, "server.crt", cert_path, sizeof(cert_path)) != 0 ||
                derive_sibling_path(cfg->db_path, "server.key", key_path, sizeof(key_path)) != 0 ||
                ds_tls_ensure_self_signed_cert(cert_path, key_path, tls_err, sizeof(tls_err)) != 0) {
                fprintf(stderr, "TLS auto-cert failed: %s\n", tls_err);
                free(self);
                return NULL;
            }
        }
        self->ssl_ctx = ds_tls_create_server_ctx(cert_path, key_path, tls_err, sizeof(tls_err));
        if (self->ssl_ctx == NULL) {
            fprintf(stderr, "TLS server context failed: %s\n", tls_err);
            free(self);
            return NULL;
        }
        if (ds_tls_cert_file_fingerprint(cert_path, self->tls_fp, sizeof(self->tls_fp)) != 0) {
            snprintf(self->tls_fp, sizeof(self->tls_fp), "unknown");
        }
    }

    self->epfd = epoll_create1(EPOLL_CLOEXEC);
    if (self->epfd < 0) {
        if (self->ssl_ctx != NULL) {
            SSL_CTX_free(self->ssl_ctx);
        }
        free(self);
        return NULL;
    }
    if ((unix_listen_fd >= 0 && add_listener_epoll(self->epfd, unix_listen_fd, &self->unix_listen_tag) < 0) ||
        (tcp_listen_fd >= 0 && add_listener_epoll(self->epfd, tcp_listen_fd, &self->tcp_listen_tag) < 0)) {
        if (self->ssl_ctx != NULL) {
            SSL_CTX_free(self->ssl_ctx);
        }
        close(self->epfd);
        free(self);
        return NULL;
    }

    self->db = ds_db_open(cfg->db_path, cfg->seed_demo_users);
    if (self->db == NULL) {
        ds_arbiter_destroy(self);
        return NULL;
    }

    if (pipe2(self->auth_pipe, O_CLOEXEC | O_NONBLOCK) != 0) {
        ds_arbiter_destroy(self);
        return NULL;
    }
    struct epoll_event aev;
    memset(&aev, 0, sizeof(aev));
    aev.events = EPOLLIN;
    aev.data.ptr = &self->auth_pipe_tag;
    if (epoll_ctl(self->epfd, EPOLL_CTL_ADD, self->auth_pipe[0], &aev) < 0) {
        ds_arbiter_destroy(self);
        return NULL;
    }
    if (pthread_mutex_init(&self->auth_mtx, NULL) != 0) {
        ds_arbiter_destroy(self);
        return NULL;
    }
    if (pthread_cond_init(&self->auth_cond, NULL) != 0) {
        pthread_mutex_destroy(&self->auth_mtx);
        ds_arbiter_destroy(self);
        return NULL;
    }
    self->auth_sync_init = 1;
    for (int i = 0; i < AUTH_WORKER_COUNT; i++) {
        if (pthread_create(&self->auth_threads[i], NULL, auth_worker_main, self) != 0) {
            ds_arbiter_destroy(self);
            return NULL;
        }
        self->auth_threads_started++;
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
    print_arbiter_banner(self, restored);

    time_t last_maint = time(NULL);
    struct epoll_event events[MAX_EPOLL_EVENTS];

    while (*self->running) {
        int has_ssl_pending = 0;
        for (int i = 0; i < self->conn_count; i++) {
            struct peer_conn *c = self->conns[i];
            if (c->used && !c->closing && c->tls_established && c->ssl != NULL &&
                SSL_pending(c->ssl) > 0) {
                arbiter_handle_conn_read(self, c);
                if (c->used && !c->closing && c->ssl != NULL && SSL_pending(c->ssl) > 0) {
                    has_ssl_pending = 1;
                }
            }
        }
        flush_closing_conns(self);

        int nfds = epoll_wait(self->epfd, events, MAX_EPOLL_EVENTS, has_ssl_pending ? 0 : 1000);
        if (nfds < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        for (int i = 0; i < nfds; i++) {
            if (events[i].data.ptr == &self->unix_listen_tag) {
                arbiter_handle_accept(self, self->unix_listen_fd, 0);
                continue;
            }
            if (events[i].data.ptr == &self->tcp_listen_tag) {
                arbiter_handle_accept(self, self->tcp_listen_fd, 1);
                continue;
            }
            if (events[i].data.ptr == &self->auth_pipe_tag) {
                arbiter_drain_auth_results(self);
                continue;
            }
            struct peer_conn *conn = (struct peer_conn *)events[i].data.ptr;
            if (!conn->used || conn->closing) {
                continue;
            }
            if ((events[i].events & (EPOLLERR | EPOLLHUP)) != 0 &&
                (events[i].events & EPOLLIN) == 0) {
                arbiter_drop_conn(self, conn, "disconnected");
                continue;
            }
            if (conn->tls_enabled && !conn->tls_established) {
                arbiter_handle_tls_handshake(self, conn);
                continue;
            }
            if (events[i].events & EPOLLIN) {
                if (conn->tls_tx_want_read) {
                    if (conn_flush_tx(self, conn) < 0) {
                        conn_mark_closing(conn, "write error");
                        continue;
                    }
                }
                if (conn->used && !conn->closing) {
                    arbiter_handle_conn_read(self, conn);
                }
            }
            if (conn->used && !conn->closing && (events[i].events & EPOLLOUT) != 0) {
                if (conn->tls_read_want_write) {
                    arbiter_handle_conn_read(self, conn);
                }
                if (conn->used && !conn->closing && conn->tx_head != NULL && !conn->tls_tx_want_read) {
                    if (conn_flush_tx(self, conn) < 0) {
                        conn_mark_closing(conn, "write error");
                    }
                }
            }
        }

        flush_closing_conns(self);

        time_t now = time(NULL);
        if (now != last_maint) {
            last_maint = now;
            arbiter_tick_maintenance(self);
        }
    }

    for (int i = 0; i < self->conn_count; i++) {
        if (self->conns[i]->used) {
            arbiter_drop_conn(self, self->conns[i], "shutdown");
        }
    }
    sweep_closed_conns(self);
    save_backlog(self);
    return 0;
}

void ds_arbiter_destroy(DsArbiter *self) {
    if (self == NULL) {
        return;
    }
    if (self->auth_sync_init) {
        pthread_mutex_lock(&self->auth_mtx);
        self->auth_stop = 1;
        pthread_cond_broadcast(&self->auth_cond);
        pthread_mutex_unlock(&self->auth_mtx);

        for (int i = 0; i < self->auth_threads_started; i++) {
            pthread_join(self->auth_threads[i], NULL);
        }
        while (self->auth_job_head != NULL) {
            struct auth_job *j = self->auth_job_head;
            self->auth_job_head = j->next;
            sodium_memzero(j, sizeof(*j));
            free(j);
        }
        while (self->auth_done_head != NULL) {
            struct auth_result *r = self->auth_done_head;
            self->auth_done_head = r->next;
            sodium_memzero(r, sizeof(*r));
            free(r);
        }
        pthread_cond_destroy(&self->auth_cond);
        pthread_mutex_destroy(&self->auth_mtx);
        self->auth_sync_init = 0;
    }
    if (self->auth_pipe[0] >= 0) {
        close(self->auth_pipe[0]);
        self->auth_pipe[0] = -1;
    }
    if (self->auth_pipe[1] >= 0) {
        close(self->auth_pipe[1]);
        self->auth_pipe[1] = -1;
    }
    for (int i = 0; i < self->conn_count; i++) {
        free(self->conns[i]);
    }
    free(self->conns);
    free(self->clients);
    free(self->pending);
    for (int i = 0; i < self->room_count; i++) {
        free(self->rooms[i].members);
    }
    free(self->rooms);
    free(self->auth_limits);
    free(self->ip_limits);
    if (self->db != NULL) {
        ds_db_close(self->db);
        self->db = NULL;
    }
    if (self->epfd >= 0) {
        close(self->epfd);
        self->epfd = -1;
    }
    if (self->unix_listen_fd >= 0) {
        close(self->unix_listen_fd);
        self->unix_listen_fd = -1;
        if (self->cfg->socket_path[0] != '\0') {
            unlink(self->cfg->socket_path);
        }
    }
    if (self->tcp_listen_fd >= 0) {
        close(self->tcp_listen_fd);
        self->tcp_listen_fd = -1;
    }
    if (self->ssl_ctx != NULL) {
        SSL_CTX_free(self->ssl_ctx);
        self->ssl_ctx = NULL;
    }
    char ts[16];
    get_timestamp(ts, sizeof(ts));
    ds_printf("\n" CLR_DIM "[%s] " CLR_RESET CLR_RED "stopped, backlog saved, db closed, socket removed\n" CLR_RESET, ts);
    free(self);
}
