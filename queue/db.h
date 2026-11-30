#ifndef DB_H
#define DB_H

#include <stddef.h>
#include <time.h>

#include "protocol.h"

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


int db_init(const char *path, int seed_demo);
void db_close(void);

int db_is_debug_name(const char *username);
int db_check_debug_pass(const char *password);

int db_register_user(const char *username, const char *password, char *err_buf, size_t err_size);
int db_verify_user(const char *username, const char *password, int *out_theme_id, char *err_buf, size_t err_size);

int db_user_exists(const char *username);
int db_set_theme(const char *username, int theme_id);

int db_set_pubkey(const char *username, const char *pubkey_hex);
int db_get_pubkey(const char *username, char *out_hex, size_t out_size);


long db_save_dm(const char *sender, const char *receiver, const char *text, time_t ts);
int db_load_dm_history(const char *username, const char *peer_filter,
                       struct db_msg_record *out, int max_count);
int db_delete_dm_for_user(const char *username, const char *peer);

int db_mark_dm_read(const char *username, const char *peer);

int db_room_add_member(const char *room, const char *username);
int db_room_remove_member(const char *room, const char *username);
int db_load_user_rooms(const char *username, char rooms_out[][MAX_NAME], int max_rooms);

long db_save_room_msg(const char *room, const char *sender, const char *text, time_t ts);
int db_load_room_history(const char *room, const char *username,
                         struct db_msg_record *out, int max_count);
int db_delete_room_for_user(const char *username, const char *room, int remaining_active_members);

int db_mark_room_read(const char *username, const char *room);


int db_edit_message(int is_room, long msg_id, const char *sender, const char *new_text);
int db_get_message_text(int is_room, long msg_id, const char *sender, char *out_text, size_t out_size);
int db_delete_message(int is_room, long msg_id, const char *sender);


int db_room_ensure_meta(const char *room, const char *default_owner);
int db_room_get_meta(const char *room, struct db_room_meta *out);
int db_room_set_owner(const char *room, const char *new_owner);
int db_room_set_topic(const char *room, const char *topic);
int db_room_set_pin(const char *room, const char *pinned_text);
int db_room_load_members(const char *room, char members_out[][MAX_NAME], int max_members);


int db_register_file(const char *stored_name, int is_room, const char *owner, const char *target, time_t ts);
int db_delete_file_acl(const char *stored_name);
int db_get_file_acl(const char *stored_name, int *is_room_out,
                    char *owner_out, size_t owner_sz,
                    char *target_out, size_t target_sz);

#endif
