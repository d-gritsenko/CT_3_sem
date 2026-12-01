#ifndef CONFIG_H
#define CONFIG_H

#include <stddef.h>

#define CFG_PATH_MAX 256
#define CFG_DEFAULT_SERVER_PATH "deepspeak.conf"
#define CFG_SYSTEM_SERVER_PATH "/etc/deepspeak/deepspeak.conf"
#define DS_DEFAULT_TCP_PORT 9443

struct server_config {
    char socket_path[CFG_PATH_MAX];
    int ipc_mode;
    char tcp_bind[CFG_PATH_MAX];
    int tcp_port;
    int tcp_tls;
    char tls_cert[CFG_PATH_MAX];
    char tls_key[CFG_PATH_MAX];
    char tls_ca[CFG_PATH_MAX];
    char tls_pin[80];
    char server_addr[CFG_PATH_MAX];
    char db_path[CFG_PATH_MAX];
    char uploads_dir[CFG_PATH_MAX];
    char backlog_file[CFG_PATH_MAX];
    char lock_path[CFG_PATH_MAX];
    char log_path[CFG_PATH_MAX];
    int heartbeat_timeout;
    int heartbeat_interval;
    int offline_ttl;
    int flood_window_sec;
    int flood_max_msgs;
    int flood_mute_sec;
    int auth_max_fails;
    int auth_lock_sec;
    int max_conns;
    int max_conns_per_ip;
    int unauth_timeout;
    int reg_window_sec;
    int reg_max_attempts;

    int allow_debug_users;
    int seed_demo_users;
};

struct client_config {
    int has_geometry;
    double x_rel;
    double y_rel;
    double w_rel;
    double h_rel;
    int manual_font_size;
};

void server_config_defaults(struct server_config *cfg);
int server_config_load(const char *path, struct server_config *cfg);
void server_config_load_auto(struct server_config *cfg);

int ds_parse_endpoint_ex(const char *spec, int default_port,
                         char *host_out, size_t host_sz,
                         int *port_out, int *is_tcp_out, int *use_tls_out);
int ds_parse_endpoint(const char *spec, int default_port,
                      char *host_out, size_t host_sz,
                      int *port_out, int *is_tcp_out);
void ds_resolve_client_endpoint(const struct server_config *cfg,
                                const char *cli_override,
                                char *out, size_t out_sz);

void client_config_defaults(struct client_config *cfg);
int client_config_load(const char *username, struct client_config *cfg);
int client_config_save(const char *username, const struct client_config *cfg);
int client_config_pack_geom(const struct client_config *cfg, char *buf, size_t sz);
int client_config_unpack_geom(const char *buf, struct client_config *cfg);

int ds_is_safe_user_filename(const char *username);
int ds_ensure_parent_dir(const char *file_path, unsigned int mode);
int ds_build_user_data_paths(const char *username, const char *ext,
                             int ensure_dir,
                             char *path_out, size_t path_sz,
                             char *tmp_out, size_t tmp_sz);

extern const char * const ds_theme_names[];
extern const int ds_theme_name_count;
int ds_theme_find_by_name(const char *name_or_idx);

#endif
