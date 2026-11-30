#ifndef CONFIG_H
#define CONFIG_H

#include <stddef.h>

#define CFG_PATH_MAX 256
#define CFG_DEFAULT_SERVER_PATH "deepspeak.conf"
#define CFG_SYSTEM_SERVER_PATH "/etc/deepspeak/deepspeak.conf"

struct server_config {
    char queue_key_path[CFG_PATH_MAX];
    int queue_key_proj;
    int ipc_mode;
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
    char file_transport[16];
    char data_socket_path[CFG_PATH_MAX];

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

void client_config_defaults(struct client_config *cfg);
int client_config_load(const char *username, struct client_config *cfg);
int client_config_save(const char *username, const struct client_config *cfg);

#endif
