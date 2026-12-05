#define _DEFAULT_SOURCE

#include "common/config.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

const char * const ds_theme_names[] = {
    "Catppuccin Mocha",
    "Nord Dark",
    "Gruvbox Dark",
    "Tokyo Night",
    "Cyber Dark"
};

const int ds_theme_name_count = (int)(sizeof(ds_theme_names) / sizeof(ds_theme_names[0]));

int ds_theme_find_by_name(const char *name_or_idx) {
    if (name_or_idx == NULL || name_or_idx[0] == '\0') {
        return -1;
    }
    char *end = NULL;
    long idx = strtol(name_or_idx, &end, 10);
    if (end != name_or_idx && *end == '\0') {
        return (idx >= 0 && idx < ds_theme_name_count) ? (int)idx : -1;
    }
    for (int i = 0; i < ds_theme_name_count; i++) {
        if (strcasecmp(name_or_idx, ds_theme_names[i]) == 0) {
            return i;
        }
    }
    size_t qlen = strlen(name_or_idx);
    for (int i = 0; i < ds_theme_name_count; i++) {
        if (strncasecmp(ds_theme_names[i], name_or_idx, qlen) == 0) {
            return i;
        }
    }
    return -1;
}

static char *trim_ws(char *s) {
    while (*s != '\0' && isspace((unsigned char)*s)) {
        s++;
    }
    size_t len = strlen(s);
    while (len > 0 && isspace((unsigned char)s[len - 1])) {
        s[--len] = '\0';
    }
    return s;
}

static int parse_int_clamped(const char *s, int min_v, int max_v, int *out) {

    if (s == NULL || s[0] == '\0' || out == NULL) {

        return -1;
    }
    char *end = NULL;
    long v = strtol(s, &end, 10);
    if (end == s || *end != '\0') {
        return -1;
    }
    if (v < min_v) {
        v = min_v;
    } else if (v > max_v) {
        v = max_v;
    }
    *out = (int)v;
    return 0;
}

static int parse_octal_mode(const char *s, int *out) {
    if (s == NULL || s[0] == '\0' || out == NULL) {
        return -1;
    }
    char *end = NULL;
    long v = strtol(s, &end, 8);
    if (end == s || *end != '\0') {
        return -1;
    }
    if (v != 0600 && v != 0660) {
        return -1;
    }
    *out = (int)v;
    return 0;
}

static double clamp_double(double v, double lo, double hi) {
    if (v < lo) {
        return lo;
    }
    if (v > hi) {
        return hi;
    }
    return v;
}

static void format_rel_coord(double v, char *buf, size_t sz) {
    double c = clamp_double(v, 0.0, 1.0);
    long scaled = (long)(c * 1000000.0 + 0.5);
    snprintf(buf, sz, "%ld.%06ld", scaled / 1000000L, scaled % 1000000L);
}

static int parse_rel_coord(const char *s, double *out) {
    if (s == NULL || s[0] == '\0' || out == NULL) {
        return -1;
    }
    double val = 0.0;
    double frac = 0.1;
    int seen_dot = 0;
    int seen_digit = 0;
    for (size_t i = 0; s[i] != '\0'; i++) {
        char c = s[i];
        if (c >= '0' && c <= '9') {
            seen_digit = 1;
            if (!seen_dot) {
                val = val * 10.0 + (double)(c - '0');
            } else {
                val += (double)(c - '0') * frac;
                frac *= 0.1;
            }
        } else if ((c == '.' || c == ',') && !seen_dot) {
            seen_dot = 1;
        } else {
            return -1;
        }
    }
    if (!seen_digit) {
        return -1;
    }
    *out = val;
    return 0;
}

int ds_is_safe_user_filename(const char *username) {
    if (username == NULL || username[0] == '\0') {
        return 0;
    }
    for (size_t i = 0; username[i] != '\0'; i++) {
        unsigned char c = (unsigned char)username[i];
        if (c == '/' || c == '\\' || c == '.' || c == '=' || c <= 32 || c == 127) {
            return 0;
        }
    }
    return 1;
}

int ds_build_user_data_paths(const char *username, const char *ext,
                             int ensure_dir,
                             char *path_out, size_t path_sz,
                             char *tmp_out, size_t tmp_sz) {
    if (!ds_is_safe_user_filename(username) || ext == NULL || ext[0] == '\0' ||
        path_out == NULL || path_sz == 0) {
        return -1;
    }
    char dir_path[1024];
    const char *home = getenv("HOME");
    int dn = (home != NULL && home[0] != '\0')
                 ? snprintf(dir_path, sizeof(dir_path), "%s/.deepspeak", home)
                 : snprintf(dir_path, sizeof(dir_path), ".deepspeak");
    if (dn < 0 || (size_t)dn >= sizeof(dir_path)) {
        return -1;
    }
    if (ensure_dir) {
        if (mkdir(dir_path, 0700) < 0 && errno != EEXIST) {
            return -1;
        }
        chmod(dir_path, 0700);
    }
    int pn = snprintf(path_out, path_sz, "%s/%s.%s", dir_path, username, ext);
    if (pn < 0 || (size_t)pn >= path_sz) {
        return -1;
    }
    if (tmp_out != NULL && tmp_sz > 0) {
        int tn = snprintf(tmp_out, tmp_sz, "%s/%s.%s.tmp", dir_path, username, ext);
        if (tn < 0 || (size_t)tn >= tmp_sz) {
            return -1;
        }
    }
    return 0;
}

static void resolve_default_runtime_dir(char *out, size_t out_sz) {
    /* sun_path on Linux is 108 bytes; leave room for "/arbiter.sock" + NUL */
    const size_t max_dir = 90;
    const char *xdg = getenv("XDG_RUNTIME_DIR");
    if (xdg != NULL && xdg[0] == '/') {
        int n = snprintf(out, out_sz, "%s/deepspeak", xdg);
        if (n > 0 && (size_t)n < out_sz && (size_t)n <= max_dir) {
            return;
        }
    }
    const char *home = getenv("HOME");
    if (home != NULL && home[0] != '\0') {
        int n = snprintf(out, out_sz, "%s/.deepspeak", home);
        if (n > 0 && (size_t)n < out_sz && (size_t)n <= max_dir) {
            return;
        }
    }
    snprintf(out, out_sz, ".deepspeak");
}

int ds_ensure_parent_dir(const char *file_path, unsigned int mode) {
    if (file_path == NULL || file_path[0] == '\0') {
        return -1;
    }
    const char *slash = strrchr(file_path, '/');
    if (slash == NULL || slash == file_path) {
        return 0;
    }
    size_t dlen = (size_t)(slash - file_path);
    char dir[CFG_PATH_MAX];
    if (dlen >= sizeof(dir)) {
        return -1;
    }
    memcpy(dir, file_path, dlen);
    dir[dlen] = '\0';
    if (mkdir(dir, (mode_t)mode) == 0) {
        chmod(dir, (mode_t)mode);
    } else if (errno != EEXIST) {
        return -1;
    }
    return 0;
}

void server_config_defaults(struct server_config *cfg) {
    if (cfg == NULL) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    char rt_dir[CFG_PATH_MAX - 32];
    resolve_default_runtime_dir(rt_dir, sizeof(rt_dir));
    snprintf(cfg->socket_path, sizeof(cfg->socket_path), "%s/arbiter.sock", rt_dir);
    cfg->ipc_mode = 0600;
    cfg->tcp_bind[0] = '\0';
    cfg->tcp_port = DS_DEFAULT_TCP_PORT;
    cfg->tcp_tls = 1;
    cfg->tls_cert[0] = '\0';
    cfg->tls_key[0] = '\0';
    cfg->tls_ca[0] = '\0';
    cfg->tls_pin[0] = '\0';
    cfg->server_addr[0] = '\0';
    snprintf(cfg->db_path, sizeof(cfg->db_path), "users.db");
    snprintf(cfg->uploads_dir, sizeof(cfg->uploads_dir), "uploads");
    snprintf(cfg->backlog_file, sizeof(cfg->backlog_file), "chat_backlog.dat");
    snprintf(cfg->lock_path, sizeof(cfg->lock_path), "%s/arbiter.lock", rt_dir);
    snprintf(cfg->log_path, sizeof(cfg->log_path), "arbiter.log");
    cfg->heartbeat_timeout = 10;
    cfg->heartbeat_interval = 4;
    cfg->offline_ttl = 60;
    cfg->flood_window_sec = 5;
    cfg->flood_max_msgs = 8;
    cfg->flood_mute_sec = 10;
    cfg->auth_max_fails = 5;
    cfg->auth_lock_sec = 30;
    cfg->max_conns = 1024;
    cfg->max_conns_per_ip = 16;
    cfg->unauth_timeout = 15;
    cfg->reg_window_sec = 60;
    cfg->reg_max_attempts = 12;

    cfg->allow_debug_users = 0;
    cfg->seed_demo_users = 0;
}

int server_config_load(const char *path, struct server_config *cfg) {
    if (path == NULL || path[0] == '\0' || cfg == NULL) {
        return -1;
    }
    FILE *fp = fopen(path, "r");
    if (fp == NULL) {
        return -1;
    }

    char line[512];
    while (fgets(line, sizeof(line), fp) != NULL) {
        size_t llen = strlen(line);
        if (llen > 0 && line[llen - 1] != '\n' && !feof(fp)) {
            int ch;
            while ((ch = fgetc(fp)) != EOF && ch != '\n') {
            }
        }
        char *p = trim_ws(line);
        if (p[0] == '\0' || p[0] == '#' || p[0] == ';') {
            continue;
        }
        char *eq = strchr(p, '=');
        if (eq == NULL) {
            continue;
        }
        *eq = '\0';
        char *key = trim_ws(p);
        char *val = trim_ws(eq + 1);
        if (key[0] == '\0' || val[0] == '\0') {
            continue;
        }

        if (strcmp(key, "socket_path") == 0) {
            if (strcasecmp(val, "none") == 0 || strcasecmp(val, "off") == 0) {
                cfg->socket_path[0] = '\0';
            } else {
                snprintf(cfg->socket_path, sizeof(cfg->socket_path), "%.*s", CFG_PATH_MAX - 1, val);
            }
        } else if (strcmp(key, "ipc_mode") == 0) {
            parse_octal_mode(val, &cfg->ipc_mode);
        } else if (strcmp(key, "tcp_bind") == 0) {
            if (strcasecmp(val, "none") == 0 || strcasecmp(val, "off") == 0) {
                cfg->tcp_bind[0] = '\0';
            } else {
                snprintf(cfg->tcp_bind, sizeof(cfg->tcp_bind), "%.*s", CFG_PATH_MAX - 1, val);
            }
        } else if (strcmp(key, "tcp_port") == 0) {
            parse_int_clamped(val, 1, 65535, &cfg->tcp_port);
        } else if (strcmp(key, "tcp_tls") == 0) {
            parse_int_clamped(val, 0, 1, &cfg->tcp_tls);
        } else if (strcmp(key, "tls_cert") == 0) {
            snprintf(cfg->tls_cert, sizeof(cfg->tls_cert), "%.*s", CFG_PATH_MAX - 1, val);
        } else if (strcmp(key, "tls_key") == 0) {
            snprintf(cfg->tls_key, sizeof(cfg->tls_key), "%.*s", CFG_PATH_MAX - 1, val);
        } else if (strcmp(key, "tls_ca") == 0) {
            snprintf(cfg->tls_ca, sizeof(cfg->tls_ca), "%.*s", CFG_PATH_MAX - 1, val);
        } else if (strcmp(key, "tls_pin") == 0) {
            snprintf(cfg->tls_pin, sizeof(cfg->tls_pin), "%.*s", (int)sizeof(cfg->tls_pin) - 1, val);
        } else if (strcmp(key, "server_addr") == 0) {
            snprintf(cfg->server_addr, sizeof(cfg->server_addr), "%.*s", CFG_PATH_MAX - 1, val);
        } else if (strcmp(key, "db_path") == 0) {
            snprintf(cfg->db_path, sizeof(cfg->db_path), "%.*s", CFG_PATH_MAX - 1, val);
        } else if (strcmp(key, "uploads_dir") == 0) {
            snprintf(cfg->uploads_dir, sizeof(cfg->uploads_dir), "%.*s", CFG_PATH_MAX - 1, val);
        } else if (strcmp(key, "backlog_file") == 0) {
            snprintf(cfg->backlog_file, sizeof(cfg->backlog_file), "%.*s", CFG_PATH_MAX - 1, val);
        } else if (strcmp(key, "lock_path") == 0) {
            snprintf(cfg->lock_path, sizeof(cfg->lock_path), "%.*s", CFG_PATH_MAX - 1, val);
        } else if (strcmp(key, "log_path") == 0) {
            snprintf(cfg->log_path, sizeof(cfg->log_path), "%.*s", CFG_PATH_MAX - 1, val);
        } else if (strcmp(key, "heartbeat_timeout") == 0) {
            parse_int_clamped(val, 4, 300, &cfg->heartbeat_timeout);
        } else if (strcmp(key, "heartbeat_interval") == 0) {
            parse_int_clamped(val, 1, 120, &cfg->heartbeat_interval);
        } else if (strcmp(key, "offline_ttl") == 0) {
            parse_int_clamped(val, 10, 86400, &cfg->offline_ttl);
        } else if (strcmp(key, "flood_window_sec") == 0) {
            parse_int_clamped(val, 1, 60, &cfg->flood_window_sec);
        } else if (strcmp(key, "flood_max_msgs") == 0) {
            parse_int_clamped(val, 1, 100, &cfg->flood_max_msgs);
        } else if (strcmp(key, "flood_mute_sec") == 0) {
            parse_int_clamped(val, 1, 600, &cfg->flood_mute_sec);
        } else if (strcmp(key, "auth_max_fails") == 0) {
            parse_int_clamped(val, 1, 50, &cfg->auth_max_fails);
        } else if (strcmp(key, "auth_lock_sec") == 0) {
            parse_int_clamped(val, 5, 3600, &cfg->auth_lock_sec);
        } else if (strcmp(key, "max_conns") == 0) {
            parse_int_clamped(val, 16, 16384, &cfg->max_conns);
        } else if (strcmp(key, "max_conns_per_ip") == 0) {
            parse_int_clamped(val, 1, 1024, &cfg->max_conns_per_ip);
        } else if (strcmp(key, "unauth_timeout") == 0) {
            parse_int_clamped(val, 3, 300, &cfg->unauth_timeout);
        } else if (strcmp(key, "reg_window_sec") == 0) {
            parse_int_clamped(val, 10, 3600, &cfg->reg_window_sec);
        } else if (strcmp(key, "reg_max_attempts") == 0) {
            parse_int_clamped(val, 1, 500, &cfg->reg_max_attempts);
        } else if (strcmp(key, "allow_debug_users") == 0) {
            parse_int_clamped(val, 0, 1, &cfg->allow_debug_users);
        } else if (strcmp(key, "seed_demo_users") == 0) {
            parse_int_clamped(val, 0, 1, &cfg->seed_demo_users);
        }
    }
    fclose(fp);
    return 0;
}   

void server_config_load_auto(struct server_config *cfg) {
    if (cfg == NULL) {
        return;
    }
    server_config_defaults(cfg);
    const char *env_path = getenv("DEEPSPEAK_CONF");
    if (env_path != NULL && env_path[0] != '\0') {
        if (server_config_load(env_path, cfg) == 0) {
            return;
        }
    }
    if (server_config_load(CFG_DEFAULT_SERVER_PATH, cfg) == 0) {
        return;
    }
    server_config_load(CFG_SYSTEM_SERVER_PATH, cfg);
}

void client_config_defaults(struct client_config *cfg) {
    if (cfg == NULL) {
        return;
    }
    memset(cfg, 0, sizeof(*cfg));
    cfg->has_geometry = 0;
    cfg->x_rel = 0.22;
    cfg->y_rel = 0.18;
    cfg->w_rel = 0.56;
    cfg->h_rel = 0.62;
    cfg->manual_font_size = 0;
}

int client_config_load(const char *username, struct client_config *cfg) {
    if (cfg == NULL) {
        return -1;
    }
    client_config_defaults(cfg);

    char cfg_path[1152];
    if (ds_build_user_data_paths(username, "conf", 0, cfg_path, sizeof(cfg_path), NULL, 0) != 0) {
        return -1;
    }

    FILE *fp = fopen(cfg_path, "r");
    if (fp == NULL) {
        return -1;
    }

    int got_x = 0;
    int got_y = 0;
    int got_w = 0;
    int got_h = 0;

    char line[256];
    while (fgets(line, sizeof(line), fp) != NULL) {
        char *p = trim_ws(line);
        if (p[0] == '\0' || p[0] == '#' || p[0] == ';') {
            continue;
        }
        char *eq = strchr(p, '=');
        if (eq == NULL) {
            continue;
        }
        *eq = '\0';
        char *key = trim_ws(p);
        char *val = trim_ws(eq + 1);
        if (key[0] == '\0' || val[0] == '\0') {
            continue;
        }

        double dv = 0.0;
        if (strcmp(key, "x_rel") == 0 && parse_rel_coord(val, &dv) == 0) {
            cfg->x_rel = clamp_double(dv, 0.0, 0.99);
            got_x = 1;
        } else if (strcmp(key, "y_rel") == 0 && parse_rel_coord(val, &dv) == 0) {
            cfg->y_rel = clamp_double(dv, 0.0, 0.99);
            got_y = 1;
        } else if (strcmp(key, "w_rel") == 0 && parse_rel_coord(val, &dv) == 0) {
            cfg->w_rel = clamp_double(dv, 0.15, 1.0);
            got_w = 1;
        } else if (strcmp(key, "h_rel") == 0 && parse_rel_coord(val, &dv) == 0) {
            cfg->h_rel = clamp_double(dv, 0.15, 1.0);
            got_h = 1;
        } else if (strcmp(key, "manual_font_size") == 0) {
            int fs = 0;
            if (parse_int_clamped(val, 0, 18, &fs) == 0) {
                if (fs == 0 || (fs >= 10 && fs <= 18)) {
                    cfg->manual_font_size = fs;
                }
            }
        }
    }

    fclose(fp);
    cfg->has_geometry = (got_x && got_y && got_w && got_h) ? 1 : 0;
    return 0;
}

int client_config_save(const char *username, const struct client_config *cfg) {
    if (cfg == NULL) {
        return -1;
    }

    char cfg_path[1152];
    char tmp_path[1168];
    if (ds_build_user_data_paths(username, "conf", 1,
                                 cfg_path, sizeof(cfg_path),
                                 tmp_path, sizeof(tmp_path)) != 0) {
        return -1;
    }

    char tmpl[1176];
    int tn = snprintf(tmpl, sizeof(tmpl), "%s.tmp.XXXXXX", cfg_path);
    if (tn < 0 || (size_t)tn >= sizeof(tmpl)) {
        return -1;
    }
    int fd = mkstemp(tmpl);
    if (fd < 0) {
        return -1;
    }
    fchmod(fd, 0600);

    FILE *fp = fdopen(fd, "w");
    if (fp == NULL) {
        close(fd);
        unlink(tmpl);
        return -1;
    }

    char sx[32];
    char sy[32];
    char sw[32];
    char sh[32];
    format_rel_coord(cfg->x_rel, sx, sizeof(sx));
    format_rel_coord(cfg->y_rel, sy, sizeof(sy));
    format_rel_coord(cfg->w_rel, sw, sizeof(sw));
    format_rel_coord(cfg->h_rel, sh, sizeof(sh));

    fprintf(fp, "x_rel=%s\n", sx);
    fprintf(fp, "y_rel=%s\n", sy);
    fprintf(fp, "w_rel=%s\n", sw);
    fprintf(fp, "h_rel=%s\n", sh);
    fprintf(fp, "manual_font_size=%d\n", cfg->manual_font_size);

    int ok = !ferror(fp);
    if (fclose(fp) != 0) {
        ok = 0;
    }
    if (!ok || rename(tmpl, cfg_path) != 0) {
        unlink(tmpl);
        return -1;
    }
    return 0;
}

int client_config_pack_geom(const struct client_config *cfg, char *buf, size_t sz) {
    if (cfg == NULL || buf == NULL || sz == 0 || !cfg->has_geometry) {
        if (buf != NULL && sz > 0) {
            buf[0] = '\0';
        }
        return -1;
    }
    char sx[32], sy[32], sw[32], sh[32];
    format_rel_coord(clamp_double(cfg->x_rel, 0.0, 0.99), sx, sizeof(sx));
    format_rel_coord(clamp_double(cfg->y_rel, 0.0, 0.99), sy, sizeof(sy));
    format_rel_coord(clamp_double(cfg->w_rel, 0.15, 1.0), sw, sizeof(sw));
    format_rel_coord(clamp_double(cfg->h_rel, 0.15, 1.0), sh, sizeof(sh));
    int fs = cfg->manual_font_size;
    if (fs != 0 && (fs < 10 || fs > 18)) {
        fs = 0;
    }
    int n = snprintf(buf, sz, "%s %s %s %s %d", sx, sy, sw, sh, fs);
    return (n > 0 && (size_t)n < sz) ? 0 : -1;
}

int client_config_unpack_geom(const char *buf, struct client_config *cfg) {
    if (buf == NULL || buf[0] == '\0' || cfg == NULL) {
        return -1;
    }
    char copy[192];
    snprintf(copy, sizeof(copy), "%.*s", (int)(sizeof(copy) - 1), buf);

    char *toks[5];
    int count = 0;
    char *p = copy;
    while (count < 5) {
        while (*p != '\0' && isspace((unsigned char)*p)) {
            p++;
        }
        if (*p == '\0') {
            break;
        }
        toks[count++] = p;
        while (*p != '\0' && !isspace((unsigned char)*p)) {
            p++;
        }
        if (*p != '\0') {
            *p++ = '\0';
        }
    }
    if (count < 4) {
        return -1;
    }
    double xr = 0.0, yr = 0.0, wr = 0.0, hr = 0.0;
    if (parse_rel_coord(toks[0], &xr) != 0 || parse_rel_coord(toks[1], &yr) != 0 ||
        parse_rel_coord(toks[2], &wr) != 0 || parse_rel_coord(toks[3], &hr) != 0) {
        return -1;
    }
    int fs = 0;
    if (count == 5 && parse_int_clamped(toks[4], 0, 18, &fs) == 0) {
        if (fs != 0 && (fs < 10 || fs > 18)) {
            fs = 0;
        }
    }
    cfg->x_rel = clamp_double(xr, 0.0, 0.99);
    cfg->y_rel = clamp_double(yr, 0.0, 0.99);
    cfg->w_rel = clamp_double(wr, 0.15, 1.0);
    cfg->h_rel = clamp_double(hr, 0.15, 1.0);
    cfg->manual_font_size = fs;
    cfg->has_geometry = 1;
    return 0;
}

static int parse_port_str(const char *s, int *out_port) {
    if (s == NULL || s[0] == '\0') {
        return -1;
    }
    long v = 0;
    for (size_t i = 0; s[i] != '\0'; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return -1;
        }
        v = v * 10 + (long)(s[i] - '0');
        if (v > 65535L) {
            return -1;
        }
    }
    if (v < 1L || v > 65535L) {
        return -1;
    }
    *out_port = (int)v;
    return 0;
}

static int has_sock_suffix(const char *s) {
    size_t len = strlen(s);
    return (len >= 5 && strcmp(s + len - 5, ".sock") == 0);
}

int ds_parse_endpoint_ex(const char *spec, int default_port,
                         char *host_out, size_t host_sz,
                         int *port_out, int *is_tcp_out, int *use_tls_out) {
    if (spec == NULL || spec[0] == '\0' || host_out == NULL || host_sz == 0) {
        return -1;
    }
    if (default_port <= 0 || default_port > 65535) {
        default_port = DS_DEFAULT_TCP_PORT;
    }

    int use_tls = 1;
    const char *p = spec;
    if (strncmp(p, "unix://", 7) == 0) {
        p += 7;
        if (p[0] == '\0' || strlen(p) >= host_sz) {
            return -1;
        }
        snprintf(host_out, host_sz, "%s", p);
        if (port_out != NULL) *port_out = 0;
        if (is_tcp_out != NULL) *is_tcp_out = 0;
        if (use_tls_out != NULL) *use_tls_out = 0;
        return 0;
    }
    if (strncmp(p, "tls://", 6) == 0) {
        use_tls = 1;
        p += 6;
    } else if (strncmp(p, "tcps://", 7) == 0) {
        use_tls = 1;
        p += 7;
    } else if (strncmp(p, "tcp://", 6) == 0) {
        use_tls = 0;
        p += 6;
    } else if (strstr(p, "://") != NULL) {
        return -1;
    } else if (p[0] == '/' || strncmp(p, "./", 2) == 0 ||
               (has_sock_suffix(p) && strchr(p, ':') == NULL)) {
        if (strlen(p) >= host_sz) {
            return -1;
        }
        snprintf(host_out, host_sz, "%s", p);
        if (port_out != NULL) *port_out = 0;
        if (is_tcp_out != NULL) *is_tcp_out = 0;
        if (use_tls_out != NULL) *use_tls_out = 0;
        return 0;
    }

    if (p[0] == '\0') {
        return -1;
    }

    int port = default_port;
    const char *host_start = p;
    size_t host_len = 0;

    if (p[0] == '[') {
        const char *rb = strchr(p + 1, ']');
        if (rb == NULL || rb == p + 1) {
            return -1;
        }
        host_start = p + 1;
        host_len = (size_t)(rb - host_start);
        if (rb[1] == ':') {
            if (parse_port_str(rb + 2, &port) != 0) {
                return -1;
            }
        } else if (rb[1] != '\0') {
            return -1;
        }
    } else {
        const char *first_c = strchr(p, ':');
        const char *last_c = strrchr(p, ':');
        if (first_c != NULL) {
            if (first_c != last_c || first_c == p) {
                return -1;
            }
            host_len = (size_t)(first_c - p);
            if (parse_port_str(first_c + 1, &port) != 0) {
                return -1;
            }
        } else {
            host_len = strlen(p);
        }
    }

    if (host_len == 0 || host_len >= host_sz) {
        return -1;
    }
    for (size_t i = 0; i < host_len; i++) {
        unsigned char c = (unsigned char)host_start[i];
        if (c <= 32 || c >= 127 || c == '/' || c == '\\' || c == '=') {
            return -1;
        }
    }

    memcpy(host_out, host_start, host_len);
    host_out[host_len] = '\0';
    if (port_out != NULL) *port_out = port;
    if (is_tcp_out != NULL) *is_tcp_out = 1;
    if (use_tls_out != NULL) *use_tls_out = use_tls;
    return 0;
}

int ds_parse_endpoint(const char *spec, int default_port,
                      char *host_out, size_t host_sz,
                      int *port_out, int *is_tcp_out) {
    return ds_parse_endpoint_ex(spec, default_port, host_out, host_sz, port_out, is_tcp_out, NULL);
}

void ds_resolve_client_endpoint(const struct server_config *cfg,
                                const char *cli_override,
                                char *out, size_t out_sz) {
    if (out == NULL || out_sz == 0) {
        return;
    }
    out[0] = '\0';
    if (cli_override != NULL && cli_override[0] != '\0') {
        snprintf(out, out_sz, "%.*s", (int)out_sz - 1, cli_override);
        return;
    }
    const char *env = getenv("DEEPSPEAK_CONNECT");
    if (env != NULL && env[0] != '\0') {
        snprintf(out, out_sz, "%.*s", (int)out_sz - 1, env);
        return;
    }
    if (cfg != NULL) {
        if (cfg->server_addr[0] != '\0') {
            snprintf(out, out_sz, "%.*s", (int)out_sz - 1, cfg->server_addr);
            return;
        }
        if (cfg->socket_path[0] != '\0') {
            snprintf(out, out_sz, "%.*s", (int)out_sz - 1, cfg->socket_path);
            return;
        }
        if (cfg->tcp_bind[0] != '\0') {
            int p = (cfg->tcp_port > 0) ? cfg->tcp_port : DS_DEFAULT_TCP_PORT;
            snprintf(out, out_sz, "%s127.0.0.1:%d", cfg->tcp_tls ? "tls://" : "tcp://", p);
            return;
        }
    }
    char rt_dir[CFG_PATH_MAX - 32];
    resolve_default_runtime_dir(rt_dir, sizeof(rt_dir));
    snprintf(out, out_sz, "%s/arbiter.sock", rt_dir);
}
