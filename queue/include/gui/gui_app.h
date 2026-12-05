#ifndef GUI_APP_H
#define GUI_APP_H

#include <gtk/gtk.h>
#include <gdk/gdkkeysyms.h>
#include <pthread.h>
#include <stdint.h>
#include <time.h>

#include "common/client_ipc.h"
#include "common/config.h"
#include "common/crypto.h"
#include "common/protocol.h"

typedef struct DsGuiApp DsGuiApp;

enum ui_event_kind {
    EV_CHAT = 1,
    EV_ACK = 2,
    EV_LOST = 3,
    EV_WHO = 4,
    EV_ROOM_MSG = 5,
    EV_ROOMS = 6,
    EV_HISTORY_ITEM = 7,
    EV_TYPING = 8,
    EV_MSG_EDIT = 9,
    EV_MSG_DELETE = 10,
    EV_ROOM_INFO = 11,
    EV_ROOM_KICK = 12
};

struct ui_event {
    DsGuiApp *app;
    int kind;
    int gen;
    int is_room;
    int is_outgoing;
    int is_unread;
    int is_edited;
    long msg_id;
    long timestamp;
    char room[MAX_NAME];
    char sender[MAX_NAME];
    char text[MAX_TEXT];
    char *dyn_text;
};

struct pending_ack {
    long msg_id;
    char sender[MAX_NAME];
};

struct msg_slot {
    long msg_id;
    int is_outgoing;
    int is_file;
    char sender[MAX_NAME];
    char raw_text[MAX_TEXT];
    GtkTextMark *line_start;
    GtkTextMark *body_start;
    GtkTextMark *body_end;
    GtkTextMark *line_end;
    GtkTextChildAnchor *file_anchor;
};

struct dialog_entry {
    int is_room;
    int online;
    int joined;
    int member_count;
    int unread;
    char peer[MAX_NAME];
    GtkTextBuffer *buf;
    struct pending_ack *pending_acks;
    int pending_ack_count;
    int pending_ack_cap;
    long *unacked_ids;
    int unacked_count;
    int unacked_cap;
    char typing_user[MAX_NAME];
    time_t typing_until;
    struct msg_slot *msgs;
    int msg_count;
    int msg_cap;
    char owner[MAX_NAME];
    char topic[MAX_TEXT];
    char pinned[MAX_TEXT];
    int has_peer_pk;
    unsigned char peer_pk[E2E_PK_BYTES];
    int pk_mismatch;
    int history_mark_sent;
};

struct room_list_item {
    char name[MAX_NAME];
    int joined;
    int members;
};

struct ui_theme {
    const char *win_bg;
    const char *fg;
    const char *entry_bg;
    const char *border;
    const char *accent;
    const char *accent_hover;
    const char *btn_fg;
    const char *disabled_bg;
    const char *muted;
    const char *chat_bg;
    const char *row_hover;
    const char *row_sel_bg;
    const char *row_sel_fg;
    const char *leave_bg;
    const char *leave_hover;
    const char *incoming;
    const char *outgoing;
    const char *ack;
    const char *warn;
    const char *err;
    const char *sys;
    const char *online;
    const char *unread;
};

struct img_fetch_task;

struct DsGuiWidgets {
    GtkWidget *window;
    GtkWidget *main_stack;

    GtkWidget *auth_user;
    GtkWidget *auth_pass;
    GtkWidget *login_btn;
    GtkWidget *reg_btn;
    GtkWidget *auth_err;

    GtkWidget *menu_btn;
    GtkWidget *menu_popover;
    GtkWidget *acct_info_lbl;
    GtkWidget *scale_combo;
    GtkWidget *logout_btn;
    GtkWidget *status_lbl;
    GtkWidget *theme_combo;
    GtkWidget *chat_header;
    GtkWidget *chat_menu_btn;
    GtkWidget *chat_menu;

    GtkWidget *mi_enc_info;
    GtkWidget *mi_search;
    GtkWidget *mi_room_info;
    GtkWidget *mi_leave;
    GtkWidget *mi_delete;
    GtkWidget *chat_view;

    GtkWidget *search_bar;
    GtkWidget *search_entry;
    GtkWidget *search_count_lbl;
    GtkWidget *pin_bar;
    GtkWidget *pin_lbl;
    GtkWidget *pin_close;

    GtkWidget *tab_users;
    GtkWidget *tab_rooms;
    GtkWidget *sidebar_stack;
    GtkWidget *sidebar;

    GtkWidget *users_lbl;
    GtkWidget *users_list;

    GtkWidget *room_entry;
    GtkWidget *join_btn;
    GtkWidget *rooms_lbl;
    GtkWidget *rooms_list;

    GtkWidget *new_chat_btn;
    GtkWidget *msg_entry;
    GtkWidget *send_btn;
    GtkWidget *file_btn;
    GtkWidget *attach_menu;

    GtkWidget *compose_bar;
    GtkWidget *compose_lbl;
    GtkWidget *msg_menu;
    GtkWidget *mi_msg_reply;
    GtkWidget *mi_msg_edit;
    GtkWidget *mi_msg_delete;
    GtkWidget *mi_msg_pin;
};

struct DsGuiApp {
    _Atomic int running;
    _Atomic int conn_lost;
    _Atomic int auth_gen;
    _Atomic int who_force;

    struct server_config srv_cfg;
    struct client_config cli_cfg;
    int in_chat_mode;
    gint64 geom_lock_until;
    guint geom_restore_id;
    guint geom_restore_timer_id;
    guint geom_save_timer_id;
    int target_x;
    int target_y;
    int target_w;
    int target_h;
    int suppress_scale_save;

    DsClientConn *conn;
    long my_id;
    uint64_t session_token;
    int is_debug;
    long next_msg_id;
    char my_name[MAX_NAME];

    int e2e_ready;
    unsigned char my_pk[E2E_PK_BYTES];
    unsigned char my_sk[E2E_SK_BYTES];
    pthread_mutex_t mtx;

    pthread_mutex_t img_mtx;
    pthread_cond_t img_cv;
    struct img_fetch_task *img_head;
    struct img_fetch_task *img_tail;

    int suppress_select;
    int suppress_theme_save;
    int theme_idx;
    int font_size;
    int manual_font_size;
    int chat_col_margin;
    GtkCssProvider *css_provider;

    guint typing_timer_id;
    time_t last_typing_sent;
    char last_typing_peer[MAX_NAME];
    int last_typing_is_room;
    int sidebar_rebuild_pending;

    int auth_lock_secs;
    guint auth_lock_timer_id;

    long edit_msg_id;
    char edit_reply_prefix[128];
    char reply_author[MAX_NAME];
    char reply_snippet[64];
    long ctx_msg_id;
    char ctx_msg_sender[MAX_NAME];
    char ctx_msg_raw[MAX_TEXT];
    int search_cur;

    GtkTextBuffer *sys_buf;
    struct dialog_entry **dialogs;
    int dialog_count;
    int dialog_cap;
    char active_peer[MAX_NAME];
    int active_is_room;

    char (*online_users)[MAX_NAME];
    int online_count;
    int online_cap;
    struct room_list_item *rooms_cache;
    int rooms_cache_count;
    int rooms_cache_cap;

    struct DsGuiWidgets w;
};

extern const struct ui_theme g_themes[];
extern const int g_theme_count;

/* Lifecycle (gui_main.c) */
DsGuiApp *ds_gui_app_create(void);
int ds_gui_app_run(DsGuiApp *app, int argc, char *argv[]);
void ds_gui_app_destroy(DsGuiApp *app);
void ui_set_connected_state(DsGuiApp *app, int connected, const char *name, long id, int is_debug);

static inline gint ds_run_modal_dialog(GtkWidget *dlg) {
    if (dlg == NULL) {
        return GTK_RESPONSE_NONE;
    }
    g_object_ref(dlg);
    return gtk_dialog_run(GTK_DIALOG(dlg));
}

static inline void ds_finish_modal_dialog(GtkWidget *dlg) {
    if (dlg == NULL) {
        return;
    }
    if (GTK_IS_WIDGET(dlg) && !gtk_widget_in_destruction(dlg)) {
        gtk_widget_destroy(dlg);
    }
    g_object_unref(dlg);
}

/* gui_theme.c */
const struct ui_theme *current_theme(const DsGuiApp *app);
void apply_buffer_theme(const DsGuiApp *app, GtkTextBuffer *buf);
GtkTextBuffer *create_chat_buffer(const DsGuiApp *app);
void apply_theme(DsGuiApp *app, int idx);
void on_theme_changed(GtkComboBox *combo, gpointer data);
void apply_font_size(DsGuiApp *app, int new_size);
int compute_auto_font_size(int width, int height);
void on_scale_changed(GtkComboBox *combo, gpointer data);
void capture_chat_geometry_from_window(DsGuiApp *app);
void save_current_client_config(DsGuiApp *app);
void schedule_client_config_save(DsGuiApp *app);
void cancel_pending_geom_save(DsGuiApp *app);
void cancel_pending_geom_restore(DsGuiApp *app);
void load_user_client_config(DsGuiApp *app, const char *name, int is_debug, struct client_config *cfg);
void apply_auth_window_geometry(DsGuiApp *app);
void apply_chat_window_geometry(DsGuiApp *app, const struct client_config *cfg);
void update_chat_column_margins(DsGuiApp *app, int win_w);

/* gui_workers.c */
void send_logout(DsGuiApp *app);
void send_read_ack(DsGuiApp *app, long msg_id, const char *sender_name);
void send_mark_read(DsGuiApp *app, const char *peer, int is_room);
void send_typing(DsGuiApp *app);
int ensure_dialog_peer_pk(DsGuiApp *app, struct dialog_entry *d, int force_refresh);
void decrypt_dm_for_dialog(DsGuiApp *app, struct dialog_entry *d,
                           int is_outgoing, int is_edited,
                           const char *raw_text, char *out, size_t out_size);
gboolean ui_handle_event(gpointer user_data);
void *recv_worker(void *arg);
void *heartbeat_worker(void *arg);

/* gui_sidebar.c */
int is_user_online(const DsGuiApp *app, const char *name);
struct dialog_entry *find_dialog(DsGuiApp *app, const char *peer, int is_room);
struct dialog_entry *get_or_create_dialog(DsGuiApp *app, const char *peer, int is_room);
void remove_dialog(DsGuiApp *app, const char *peer, int is_room);
void clear_all_dialogs(DsGuiApp *app);
void flush_dialog_acks(DsGuiApp *app, struct dialog_entry *d);
void queue_dialog_ack(DsGuiApp *app, struct dialog_entry *d, long msg_id, const char *sender);
void ui_update_tab_labels(DsGuiApp *app);
void ui_select_sidebar_tab(DsGuiApp *app, const char *tab_name);
void ui_schedule_sidebar_rebuild(DsGuiApp *app);
void ui_rebuild_users_list(DsGuiApp *app);
void ui_rebuild_rooms_list(DsGuiApp *app);
void ui_update_users_list(DsGuiApp *app, long count, const char *list_text);
void ui_update_rooms_list(DsGuiApp *app, long count, const char *list_text);
void on_join_room_clicked(GtkWidget *widget, gpointer data);
void on_leave_room_clicked(GtkWidget *widget, gpointer data);
void on_delete_clicked(GtkWidget *widget, gpointer data);
void on_room_info_activate(GtkMenuItem *item, gpointer data);
void on_new_chat_clicked(GtkWidget *widget, gpointer data);
void on_user_row_selected(GtkListBox *box, GtkListBoxRow *row, gpointer data);
void on_room_row_selected(GtkListBox *box, GtkListBoxRow *row, gpointer data);
void on_tab_users_clicked(GtkWidget *widget, gpointer data);
void on_tab_rooms_clicked(GtkWidget *widget, gpointer data);

/* gui_chat.c */
void ui_scroll_if_active(DsGuiApp *app, GtkTextBuffer *buf);
void ui_append_line_ts(DsGuiApp *app, GtkTextBuffer *buf, time_t ts_val,
                       const char *tag_name, const char *prefix, const char *body);
void ui_append_line_to(DsGuiApp *app, GtkTextBuffer *buf,
                       const char *tag_name, const char *prefix, const char *body);
void ui_append_sys(DsGuiApp *app, const char *tag_name, const char *text);
void ui_append_error(DsGuiApp *app, const char *text);
void ui_append_dialog_msg_ts(DsGuiApp *app, struct dialog_entry *d, long msg_id, time_t ts_val,
                             int is_outgoing, int is_edited, int read_state,
                             const char *tag_name, const char *sender_name,
                             const char *prefix, const char *body);
void ui_append_outgoing_to(DsGuiApp *app, struct dialog_entry *d, long msg_id, const char *body);
void ui_apply_msg_edit(DsGuiApp *app, struct dialog_entry *d, long msg_id, const char *new_raw);
void ui_apply_msg_delete(DsGuiApp *app, struct dialog_entry *d, long msg_id);
void record_unacked_id(struct dialog_entry *d, long msg_id);
void ui_mark_delivered(DsGuiApp *app, long msg_id);
void ui_mark_all_delivered(DsGuiApp *app, const char *peer);
void ui_update_chat_header(DsGuiApp *app);
gboolean ui_typing_tick(gpointer data);
void ui_switch_dialog(DsGuiApp *app, const char *peer, int is_room, int set_target);
void ui_cancel_compose(DsGuiApp *app);
void on_msg_entry_changed(GtkEditable *editable, gpointer data);
void on_search_menu_activate(GtkMenuItem *item, gpointer data);
void on_search_entry_changed(GtkEditable *editable, gpointer data);
void on_search_prev_clicked(GtkWidget *widget, gpointer data);
void on_search_next_clicked(GtkWidget *widget, gpointer data);
void on_search_close_clicked(GtkWidget *widget, gpointer data);
gboolean on_search_entry_key_press(GtkWidget *widget, GdkEventKey *event, gpointer data);
void on_compose_cancel_clicked(GtkWidget *widget, gpointer data);
gboolean on_msg_entry_key_press(GtkWidget *widget, GdkEventKey *event, gpointer data);
void on_msg_reply_activate(GtkMenuItem *item, gpointer data);
void on_msg_edit_activate(GtkMenuItem *item, gpointer data);
void on_msg_delete_activate(GtkMenuItem *item, gpointer data);
void on_msg_pin_activate(GtkMenuItem *item, gpointer data);
void on_unpin_clicked(GtkWidget *widget, gpointer data);
gboolean on_chat_view_button_press(GtkWidget *widget, GdkEventButton *event, gpointer data);
void on_chat_menu_clicked(GtkWidget *widget, gpointer data);
void on_enc_info_activate(GtkMenuItem *item, gpointer data);
void on_send_clicked(GtkWidget *widget, gpointer data);
void on_menu_attach_photo(GtkMenuItem *item, gpointer data);
void on_menu_attach_file(GtkMenuItem *item, gpointer data);
void on_attach_clicked(GtkWidget *widget, gpointer data);
void *ds_gui_img_worker(void *arg);
void ds_gui_img_worker_wake(DsGuiApp *app);
void ds_gui_img_queue_clear(DsGuiApp *app);

#endif
