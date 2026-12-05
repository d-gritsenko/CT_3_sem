#ifndef SERVER_DB_H
#define SERVER_DB_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

#include "common/protocol.h"

#define DB_AUTH_HASH_MAX 256

typedef struct DsDatabase DsDatabase;

struct db_msg_record {
    long id;
    int is_room;
    int is_unread;
    int is_edited;
    char peer[MAX_NAME];
    char sender[MAX_NAME];
    char text[MAX_TEXT];
    long timestamp;
};

struct db_room_meta {
    char owner[MAX_NAME];
    char topic[MAX_TEXT];
    char pinned_text[MAX_TEXT];
};

struct db_auth_lookup {
    int found;
    int is_argon2;
    int has_dummy;
    int theme_id;
    char salt[64];
    char stored_hash[DB_AUTH_HASH_MAX];
};

DsDatabase *ds_db_open(const char *path, int seed_demo);
void ds_db_close(DsDatabase *db);

int ds_db_check_debug_pass(const char *password);

int ds_db_validate_register(DsDatabase *db, const char *username, const char *password,
                            char *err_buf, size_t err_size);
int ds_db_insert_user_with_hash(DsDatabase *db, const char *username, const char *argon_hash,
                                char *err_buf, size_t err_size);
int ds_db_prepare_verify_user(DsDatabase *db, const char *username,
                              struct db_auth_lookup *out, char *err_buf, size_t err_size);
int ds_db_verify_password_work(const struct db_auth_lookup *lookup, const char *password,
                               char *upgraded_hash_out, size_t upgraded_sz,
                               int *out_need_upgrade);
int ds_db_finish_legacy_upgrade(DsDatabase *db, const char *username, const char *new_argon_hash);

int ds_db_register_user(DsDatabase *db, const char *username, const char *password,
                        char *err_buf, size_t err_size);
int ds_db_verify_user(DsDatabase *db, const char *username, const char *password,
                      int *out_theme_id, char *err_buf, size_t err_size);

int ds_db_user_exists(DsDatabase *db, const char *username);
int ds_db_set_theme(DsDatabase *db, const char *username, int theme_id);
int ds_db_set_geometry(DsDatabase *db, const char *username,
                       double x_rel, double y_rel, double w_rel, double h_rel,
                       int font_size);
int ds_db_get_geometry(DsDatabase *db, const char *username,
                       int *out_has_geom, double *out_x_rel, double *out_y_rel,
                       double *out_w_rel, double *out_h_rel, int *out_font_size);

int ds_db_set_pubkey(DsDatabase *db, const char *username, const char *pubkey_hex);
int ds_db_get_pubkey(DsDatabase *db, const char *username, char *out_hex, size_t out_size);

long ds_db_save_dm(DsDatabase *db, const char *sender, const char *receiver,
                   const char *text, time_t ts);
int ds_db_load_dm_history(DsDatabase *db, const char *username, const char *peer_filter,
                          struct db_msg_record *out, int max_count);
int ds_db_load_dm_history_dyn(DsDatabase *db, const char *username, const char *peer_filter,
                              int max_count, struct db_msg_record **out, int *out_count);
int ds_db_delete_dm_for_user(DsDatabase *db, const char *username, const char *peer,
                             char (**purged_files_out)[96], int *purged_count_out);
int ds_db_mark_dm_read(DsDatabase *db, const char *username, const char *peer);
int ds_db_mark_dm_msg_read(DsDatabase *db, const char *receiver, const char *sender, long msg_id);

int ds_db_room_add_member(DsDatabase *db, const char *room, const char *username);
int ds_db_room_remove_member(DsDatabase *db, const char *room, const char *username);
int ds_db_load_user_rooms_dyn(DsDatabase *db, const char *username,
                              char (**rooms_out)[MAX_NAME], int *out_count);

long ds_db_save_room_msg(DsDatabase *db, const char *room, const char *sender,
                         const char *text, time_t ts);
int ds_db_load_room_history_dyn(DsDatabase *db, const char *room, const char *username,
                                int max_count, struct db_msg_record **out, int *out_count);
int ds_db_delete_room_for_user(DsDatabase *db, const char *username, const char *room,
                               int remaining_active_members,
                               char (**purged_files_out)[96], int *purged_count_out);
int ds_db_mark_room_read(DsDatabase *db, const char *username, const char *room);

int ds_db_edit_message(DsDatabase *db, int is_room, long msg_id,
                       const char *sender, const char *target, const char *new_text);
int ds_db_get_message_text(DsDatabase *db, int is_room, long msg_id,
                           const char *sender, const char *target,
                           char *out_text, size_t out_size);
int ds_db_delete_message(DsDatabase *db, int is_room, long msg_id,
                         const char *sender, const char *target);

int ds_db_room_ensure_meta(DsDatabase *db, const char *room, const char *default_owner);
int ds_db_room_get_meta(DsDatabase *db, const char *room, struct db_room_meta *out);
int ds_db_room_set_owner(DsDatabase *db, const char *room, const char *new_owner);
int ds_db_room_set_topic(DsDatabase *db, const char *room, const char *topic);
int ds_db_room_set_pin(DsDatabase *db, const char *room, const char *pinned_text);
int ds_db_room_load_members_dyn(DsDatabase *db, const char *room,
                                char (**members_out)[MAX_NAME], int *out_count);

int ds_db_register_file(DsDatabase *db, const char *stored_name, int is_room,
                        const char *owner, const char *target,
                        size_t file_size, time_t ts);
int ds_db_get_upload_usage(DsDatabase *db, const char *owner,
                           uint64_t *user_bytes_out, uint64_t *total_bytes_out);
int ds_db_delete_file_acl(DsDatabase *db, const char *stored_name);
int ds_db_get_file_acl(DsDatabase *db, const char *stored_name, int *is_room_out,
                       char *owner_out, size_t owner_sz,
                       char *target_out, size_t target_sz);

#endif
