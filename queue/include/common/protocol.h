#ifndef PROTOCOL_H
#define PROTOCOL_H

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define ARBITER_SOCK_DEFAULT ".deepspeak/arbiter.sock"
#define ARBITER_LOCK_PATH ".deepspeak/arbiter.lock"
#define USERS_DB_PATH "users.db"
#define DEBUG_PASS_DEFAULT "debug123"
#define UPLOADS_DIR "uploads"
#define DOWNLOADS_DIR "downloads"
#define MAX_FILE_SIZE (8 * 1024 * 1024)
#define MAX_WIRE_PAYLOAD (MAX_FILE_SIZE + 64)

#define MAX_NAME 32
#define MAX_PASS 64
#define MAX_TEXT 1024

#define HEARTBEAT_TIMEOUT 10
#define HEARTBEAT_INTERVAL 4
#define OFFLINE_TTL 60

enum msg_cmd {
    CMD_REGISTER = 1,
    CMD_HEARTBEAT = 2,
    CMD_LOOKUP = 3,
    CMD_LOGOUT = 4,
    CMD_CHAT = 5,
    CMD_REPLY = 6,
    CMD_STORE = 7,
    CMD_ACK = 8,
    CMD_WHO = 9,
    CMD_RECONNECT = 10,
    CMD_ROOM_JOIN = 11,
    CMD_ROOM_LEAVE = 12,
    CMD_ROOM_MSG = 13,
    CMD_ROOM_LIST = 14,
    CMD_LOGIN = 15,
    CMD_SET_THEME = 16,
    CMD_HISTORY = 17,
    CMD_HISTORY_ITEM = 18,
    CMD_DELETE_CHAT = 19,
    CMD_DELETE_ROOM = 20,
    CMD_MARK_READ = 21,
    CMD_FILE_SEND = 22,
    CMD_FILE_GET = 23,
    CMD_TYPING = 24,
    CMD_MSG_EDIT = 25,
    CMD_MSG_DELETE = 26,
    CMD_ROOM_INFO = 27,
    CMD_ROOM_KICK = 28,
    CMD_ROOM_PIN = 29,
    CMD_ROOM_TOPIC = 30,
    CMD_PUBKEY_SET = 31,
    CMD_PUBKEY_GET = 32,
    CMD_SET_GEOM = 33,
    CMD_GET_GEOM = 34
};

/*
 * In-memory message envelope serialized on the stream via common/wire.h (DSW1).
 * req_id > 0 correlates synchronous RPC requests to CMD_REPLY responses;
 * req_id == 0 denotes one-way notifications and server-initiated events.
 */
struct qmsg {
    int32_t cmd;
    uint32_t payload_len;
    uint64_t req_id;
    long sender_id;
    uint64_t session_token;
    long target_id;
    long msg_id;
    long timestamp;
    char name[MAX_NAME];
    char sender_name[MAX_NAME];
    char text[MAX_TEXT];
};

static inline int ds_utf8_seq_len(const char *s, size_t avail) {
    if (s == NULL || avail == 0) {
        return 0;
    }
    unsigned char c0 = (unsigned char)s[0];
    if (c0 < 0x80) {
        return 1;
    }
    if ((c0 & 0xE0) == 0xC0) {
        if (avail < 2 || c0 < 0xC2) return -1;
        unsigned char c1 = (unsigned char)s[1];
        if ((c1 & 0xC0) != 0x80) return -1;
        return 2;
    }
    if ((c0 & 0xF0) == 0xE0) {
        if (avail < 3) return -1;
        unsigned char c1 = (unsigned char)s[1];
        unsigned char c2 = (unsigned char)s[2];
        if ((c1 & 0xC0) != 0x80 || (c2 & 0xC0) != 0x80) return -1;
        if (c0 == 0xE0 && c1 < 0xA0) return -1;
        if (c0 == 0xED && c1 >= 0xA0) return -1;
        return 3;
    }
    if ((c0 & 0xF8) == 0xF0) {
        if (avail < 4 || c0 > 0xF4) return -1;
        unsigned char c1 = (unsigned char)s[1];
        unsigned char c2 = (unsigned char)s[2];
        unsigned char c3 = (unsigned char)s[3];
        if ((c1 & 0xC0) != 0x80 || (c2 & 0xC0) != 0x80 || (c3 & 0xC0) != 0x80) return -1;
        if (c0 == 0xF0 && c1 < 0x90) return -1;
        if (c0 == 0xF4 && c1 > 0x8F) return -1;
        return 4;
    }
    return -1;
}

static inline void copy_utf8_safe(char *dst, size_t dst_size, const char *src) {
    if (dst == NULL || dst_size == 0) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t max_out = dst_size - 1;
    size_t i = 0;
    size_t out = 0;
    while (src[i] != '\0' && out < max_out) {
        unsigned char c = (unsigned char)src[i];
        if (c < 0x80) {
            dst[out++] = src[i++];
            continue;
        }
        size_t rem_src = 0;
        while (rem_src < 4 && src[i + rem_src] != '\0') {
            rem_src++;
        }
        int slen = ds_utf8_seq_len(src + i, rem_src);
        if (slen > 1 && slen <= 4) {
            if (out + (size_t)slen > max_out) {
                break;
            }
            for (int k = 0; k < slen; k++) {
                dst[out++] = src[i + (size_t)k];
            }
            i += (size_t)slen;
        } else {
            dst[out++] = '?';
            i++;
        }
    }
    dst[out] = '\0';
}

static inline void get_timestamp(char *buf, size_t size) {
    time_t now = time(NULL);
    struct tm tm_now;
    localtime_r(&now, &tm_now);
    strftime(buf, size, "%H:%M:%S", &tm_now);
}

static inline void format_timestamp_from(time_t ts, char *buf, size_t size) {
    time_t now = time(NULL);
    if (ts <= 0) {
        ts = now;
    }
    struct tm tm_ts;
    struct tm tm_now;
    localtime_r(&ts, &tm_ts);
    localtime_r(&now, &tm_now);
    if (tm_ts.tm_year == tm_now.tm_year && tm_ts.tm_yday == tm_now.tm_yday) {
        strftime(buf, size, "%H:%M:%S", &tm_ts);
    } else {
        strftime(buf, size, "%d.%m %H:%M", &tm_ts);
    }
}

static inline int is_debug_username(const char *s) {
    if (s == NULL) {
        return 0;
    }
    return strncasecmp(s, "user", 4) == 0;
}

static inline int is_valid_ident(const char *s, size_t max_len) {
    if (s == NULL || s[0] == '\0' || strlen(s) >= max_len) {
        return 0;
    }
    for (size_t i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c <= 32 || c == 127 || c == '#' || c == ',' || c == '/' || c == '\\' ||
            c == '.' || c == '=') {
            return 0;
        }
    }
    return 1;
}

static inline void format_file_size(long bytes, char *out, size_t out_size) {
    if (bytes < 1024) {
        snprintf(out, out_size, "%ld B", bytes);
    } else if (bytes < 1024 * 1024) {
        snprintf(out, out_size, "%.1f KB", (double)bytes / 1024.0);
    } else {
        snprintf(out, out_size, "%.2f MB", (double)bytes / (1024.0 * 1024.0));
    }
}

static inline void sanitize_filename(const char *path, char *out, size_t out_size) {
    if (out == NULL || out_size == 0) {
        return;
    }
    if (path == NULL || path[0] == '\0') {
        snprintf(out, out_size, "file");
        return;
    }
    const char *base = strrchr(path, '/');
    base = (base != NULL) ? (base + 1) : path;
    if (base[0] == '\0') {
        base = "file";
    }
    size_t pos = 0;
    for (size_t i = 0; base[i] != '\0' && pos + 1 < out_size; i++) {
        unsigned char c = (unsigned char)base[i];
        if (c < 32 || c == '|' || c == '[' || c == ']' || c == '/' || c == '\\') {
            out[pos++] = '_';
        } else {
            out[pos++] = (char)c;
        }
    }
    out[pos] = '\0';
    if (out[0] == '\0' || strcmp(out, ".") == 0 || strcmp(out, "..") == 0) {
        snprintf(out, out_size, "file");
    }
}

static inline void make_safe_storage_suffix(const char *orig, char *out, size_t out_size) {
    if (out == NULL || out_size == 0) {
        return;
    }
    size_t pos = 0;
    for (size_t i = 0; orig != NULL && orig[i] != '\0' && pos + 1 < out_size; i++) {
        unsigned char c = (unsigned char)orig[i];
        if (isalnum(c) || c == '.' || c == '-' || c == '_') {
            if (c == '.' && pos > 0 && out[pos - 1] == '.') {
                out[pos++] = '_';
            } else {
                out[pos++] = (char)c;
            }
        } else {
            out[pos++] = '_';
        }
    }
    out[pos] = '\0';
    if (out[0] == '\0' || out[0] == '.' || strstr(out, "..") != NULL) {
        snprintf(out, out_size, "file.bin");
    }
}

static inline int is_safe_stored_name(const char *s) {
    if (s == NULL || s[0] == '\0' || strlen(s) >= 96) {
        return 0;
    }
    if (strstr(s, "..") != NULL) {
        return 0;
    }
    for (size_t i = 0; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (!(isalnum(c) || c == '.' || c == '-' || c == '_')) {
            return 0;
        }
    }
    return 1;
}

static inline int parse_file_marker_ex(const char *text, char *stored_out, size_t stored_sz,
                                       long *size_out, char *orig_out, size_t orig_sz,
                                       int *is_e2e_out) {
    if (is_e2e_out != NULL) {
        *is_e2e_out = 0;
    }
    if (text == NULL) {
        return 0;
    }
    int is_e2e = 0;
    if (strncmp(text, "[[E2EF:", 7) == 0) {
        is_e2e = 1;
    } else if (strncmp(text, "[[FILE:", 7) != 0) {
        return 0;
    }
    size_t tlen = strlen(text);
    if (tlen < 11 || strcmp(text + tlen - 2, "]]") != 0) {
        return 0;
    }
    const char *p1 = text + 7;
    const char *bar1 = strchr(p1, '|');
    if (bar1 == NULL || bar1 == p1) {
        return 0;
    }
    const char *p2 = bar1 + 1;
    const char *bar2 = strchr(p2, '|');
    if (bar2 == NULL || bar2 == p2) {
        return 0;
    }
    const char *p3 = bar2 + 1;
    const char *end = text + tlen - 2;
    if (p3 >= end) {
        return 0;
    }
    size_t slen = (size_t)(bar1 - p1);
    if (slen >= stored_sz) {
        slen = stored_sz - 1;
    }
    memcpy(stored_out, p1, slen);
    stored_out[slen] = '\0';
    if (size_out != NULL) {
        errno = 0;
        char *endp = NULL;
        long parsed = strtol(p2, &endp, 10);
        *size_out = (errno == 0 && endp == bar2 && parsed >= 0 && parsed <= MAX_FILE_SIZE)
                        ? parsed
                        : 0;
    }
    size_t olen = (size_t)(end - p3);
    char raw_orig[256];
    if (olen >= sizeof(raw_orig)) {
        olen = sizeof(raw_orig) - 1;
    }
    memcpy(raw_orig, p3, olen);
    raw_orig[olen] = '\0';
    sanitize_filename(raw_orig, orig_out, orig_sz);
    if (is_e2e_out != NULL) {
        *is_e2e_out = is_e2e;
    }
    return 1;
}

static inline int parse_file_marker(const char *text, char *stored_out, size_t stored_sz,
                                    long *size_out, char *orig_out, size_t orig_sz) {
    return parse_file_marker_ex(text, stored_out, stored_sz, size_out, orig_out, orig_sz, NULL);
}

static inline int format_file_marker(char *out, size_t out_sz, int is_e2e,
                                     const char *stored, long fsize, const char *orig) {
    if (out == NULL || out_sz == 0 || stored == NULL || orig == NULL) {
        return -1;
    }
    int n = snprintf(out, out_sz, "%s%.95s|%ld|%.95s]]",
                     is_e2e ? "[[E2EF:" : "[[FILE:", stored, fsize, orig);
    return (n > 0 && (size_t)n < out_sz) ? 0 : -1;
}

static inline int ds_read_file_bytes_limited(const char *filepath, long max_bytes,
                                             uint8_t **out_buf, long *out_size,
                                             char *err_buf, size_t err_size) {
    if (out_buf != NULL) {
        *out_buf = NULL;
    }
    if (filepath == NULL || filepath[0] == '\0' || out_buf == NULL || max_bytes <= 0) {
        if (err_buf != NULL && err_size > 0) snprintf(err_buf, err_size, "empty path");
        return -1;
    }
    struct stat st;
    if (stat(filepath, &st) != 0 || !S_ISREG(st.st_mode)) {
        if (err_buf != NULL && err_size > 0) snprintf(err_buf, err_size, "file not found");
        return -1;
    }
    if (st.st_size <= 0) {
        if (err_buf != NULL && err_size > 0) snprintf(err_buf, err_size, "file is empty");
        return -1;
    }
    if (st.st_size > max_bytes) {
        if (err_buf != NULL && err_size > 0) {
            snprintf(err_buf, err_size, "file too large (max %d MB)", MAX_FILE_SIZE / (1024 * 1024));
        }
        return -1;
    }
    FILE *fp = fopen(filepath, "rb");
    if (fp == NULL) {
        if (err_buf != NULL && err_size > 0) snprintf(err_buf, err_size, "cannot open file");
        return -1;
    }
    uint8_t *buf = malloc((size_t)st.st_size);
    if (buf == NULL) {
        fclose(fp);
        if (err_buf != NULL && err_size > 0) snprintf(err_buf, err_size, "out of memory");
        return -1;
    }
    size_t nread = fread(buf, 1, (size_t)st.st_size, fp);
    fclose(fp);
    if (nread != (size_t)st.st_size) {
        free(buf);
        if (err_buf != NULL && err_size > 0) snprintf(err_buf, err_size, "read error");
        return -1;
    }
    *out_buf = buf;
    if (out_size != NULL) {
        *out_size = (long)st.st_size;
    }
    return 0;
}

static inline int ds_read_file_bytes(const char *filepath, uint8_t **out_buf, long *out_size,
                                     char *err_buf, size_t err_size) {
    return ds_read_file_bytes_limited(filepath, MAX_WIRE_PAYLOAD, out_buf, out_size, err_buf, err_size);
}

static inline int ds_write_file_bytes(const char *dest_path, const void *data,
                                      long fsize, mode_t mode) {
    if (dest_path == NULL || data == NULL || fsize <= 0 || fsize > MAX_WIRE_PAYLOAD) {
        return -1;
    }
    int fd = open(dest_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) {
        return -1;
    }
    fchmod(fd, mode);
    const uint8_t *p = (const uint8_t *)data;
    size_t sent = 0;
    size_t total = (size_t)fsize;
    int ok = 1;
    while (sent < total) {
        ssize_t w = write(fd, p + sent, total - sent);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            ok = 0;
            break;
        }
        sent += (size_t)w;
    }
    if (close(fd) != 0) {
        ok = 0;
    }
    return ok ? 0 : -1;
}

static inline int parse_reply_prefix(const char *text, char *author_out, size_t author_sz,
                                     char *snippet_out, size_t snippet_sz, const char **body_out) {
    if (text == NULL || strncmp(text, "[[REPLY:", 8) != 0) {
        return 0;
    }
    const char *p1 = text + 8;
    const char *bar = strchr(p1, '|');
    if (bar == NULL || bar == p1) {
        return 0;
    }
    const char *p2 = bar + 1;
    const char *end = strstr(p2, "]]");
    if (end == NULL || end < p2) {
        return 0;
    }
    if (author_out != NULL && author_sz > 0) {
        size_t alen = (size_t)(bar - p1);
        if (alen >= author_sz) {
            alen = author_sz - 1;
        }
        memcpy(author_out, p1, alen);
        author_out[alen] = '\0';
    }
    if (snippet_out != NULL && snippet_sz > 0) {
        size_t slen = (size_t)(end - p2);
        if (slen >= snippet_sz) {
            slen = snippet_sz - 1;
        }
        memcpy(snippet_out, p2, slen);
        snippet_out[slen] = '\0';
    }
    if (body_out != NULL) {
        *body_out = end + 2;
    }
    return 1;
}

static inline void ds_format_reply_snippet(const char *raw_body, char *snip_out, size_t snip_sz) {
    if (snip_out == NULL || snip_sz == 0) {
        return;
    }
    snip_out[0] = '\0';
    if (raw_body == NULL) {
        return;
    }
    const char *src_body = raw_body;
    char dummy_author[MAX_NAME];
    char dummy_snip[64];
    if (parse_reply_prefix(src_body, dummy_author, sizeof(dummy_author),
                           dummy_snip, sizeof(dummy_snip), &src_body)) {
        /* use body without nested quote */
    }
    char fstored[96];
    char forig[96];
    char clean_src[112];
    if (parse_file_marker(src_body, fstored, sizeof(fstored), NULL, forig, sizeof(forig))) {
        snprintf(clean_src, sizeof(clean_src), "[File: %s]", forig);
    } else {
        copy_utf8_safe(clean_src, sizeof(clean_src), src_body);
    }
    size_t pos = 0;
    for (size_t i = 0; clean_src[i] != '\0' && pos + 1 < snip_sz && pos < 44; i++) {
        unsigned char c = (unsigned char)clean_src[i];
        if (c < 0x20 || c == 0x7F || c == '|' || c == '[' || c == ']') {
            snip_out[pos++] = ' ';
        } else {
            snip_out[pos++] = (char)c;
        }
    }
    snip_out[pos] = '\0';
    copy_utf8_safe(snip_out, snip_sz, snip_out);
}

static inline void *ds_grow_array(void *ptr, int *cap, int need, int init_cap, size_t elem_sz) {
    if (cap == NULL || elem_sz == 0) {
        return NULL;
    }
    if (*cap >= need) {
        return ptr;
    }
    int ncap = (*cap > 0) ? *cap : (init_cap > 0 ? init_cap : 16);
    while (ncap < need) {
        if (ncap > 0x3FFFFFFF) {
            return NULL;
        }
        ncap *= 2;
    }
    if ((size_t)ncap > SIZE_MAX / elem_sz) {
        return NULL;
    }
    void *nb = realloc(ptr, (size_t)ncap * elem_sz);
    if (nb == NULL) {
        return NULL;
    }
    *cap = ncap;
    return nb;
}

#endif
