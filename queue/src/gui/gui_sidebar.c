#define _DEFAULT_SOURCE

#include "common/client_ipc.h"
#include "gui/gui_app.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

int is_user_online(const DsGuiApp *app, const char *name) {
    for (int i = 0; i < app->online_count; i++) {
        if (strcmp(app->online_users[i], name) == 0) {
            return 1;
        }
    }
    return 0;
}

struct dialog_entry *find_dialog(DsGuiApp *app, const char *peer, int is_room) {
    if (peer == NULL || peer[0] == '\0') {
        return NULL;
    }
    for (int i = 0; i < app->dialog_count; i++) {
        struct dialog_entry *d = app->dialogs[i];
        if (d != NULL && d->is_room == is_room && strcmp(d->peer, peer) == 0) {
            return d;
        }
    }
    return NULL;
}

struct dialog_entry *get_or_create_dialog(DsGuiApp *app, const char *peer, int is_room) {
    struct dialog_entry *d = find_dialog(app, peer, is_room);
    if (d != NULL) {
        return d;
    }
    if (app->dialog_count >= app->dialog_cap) {
        struct dialog_entry **nb = ds_grow_array(app->dialogs, &app->dialog_cap,
                                                 app->dialog_count + 1, 16, sizeof(*app->dialogs));
        if (nb == NULL) {
            return NULL;
        }
        app->dialogs = nb;
    }
    d = calloc(1, sizeof(*d));
    if (d == NULL) {
        return NULL;
    }
    d->is_room = is_room;
    d->online = is_room ? 0 : is_user_online(app, peer);
    snprintf(d->peer, sizeof(d->peer), "%.*s", MAX_NAME - 1, peer);
    d->buf = create_chat_buffer(app);
    app->dialogs[app->dialog_count++] = d;
    return d;
}

static void free_dialog_entry(struct dialog_entry *d) {
    if (d == NULL) {
        return;
    }
    e2e_zero(d->peer_pk, sizeof(d->peer_pk));
    if (d->msgs != NULL && d->msg_count > 0) {
        for (int i = 0; i < d->msg_count; i++) {
            if (d->msgs[i].file_anchor != NULL) {
                g_object_unref(d->msgs[i].file_anchor);
                d->msgs[i].file_anchor = NULL;
            }
            e2e_zero(d->msgs[i].raw_text, sizeof(d->msgs[i].raw_text));
        }
    }
    free(d->msgs);
    free(d->pending_acks);
    free(d->unacked_ids);
    if (d->buf != NULL) {
        g_object_unref(d->buf);
    }
    free(d);
}

void remove_dialog(DsGuiApp *app, const char *peer, int is_room) {
    if (peer == NULL || peer[0] == '\0') {
        return;
    }
    if (app->active_is_room == is_room && strcmp(app->active_peer, peer) == 0) {
        ui_switch_dialog(app, "", 0, 0);
    }
    for (int i = 0; i < app->dialog_count; i++) {
        struct dialog_entry *d = app->dialogs[i];
        if (d != NULL && d->is_room == is_room && strcmp(d->peer, peer) == 0) {
            free_dialog_entry(d);
            if (i < app->dialog_count - 1) {
                memmove(&app->dialogs[i], &app->dialogs[i + 1],
                        sizeof(*app->dialogs) * (size_t)(app->dialog_count - 1 - i));
            }
            app->dialog_count--;
            break;
        }
    }
}

void clear_all_dialogs(DsGuiApp *app) {
    ui_switch_dialog(app, "", 0, 0);
    for (int i = 0; i < app->dialog_count; i++) {
        free_dialog_entry(app->dialogs[i]);
        app->dialogs[i] = NULL;
    }
    app->dialog_count = 0;
    if (app->sys_buf != NULL) {
        gtk_text_buffer_set_text(app->sys_buf, "", -1);
    }
}

void flush_dialog_acks(DsGuiApp *app, struct dialog_entry *d) {
    if (d == NULL) {
        return;
    }
    for (int i = 0; i < d->pending_ack_count; i++) {
        send_read_ack(app, d->pending_acks[i].msg_id, d->pending_acks[i].sender);
    }
    d->pending_ack_count = 0;
}

void queue_dialog_ack(DsGuiApp *app, struct dialog_entry *d, long msg_id, const char *sender) {
    (void)app;
    if (d == NULL || msg_id <= 0 || sender == NULL || sender[0] == '\0') {
        return;
    }
    if (d->pending_ack_count >= d->pending_ack_cap) {
        struct pending_ack *nb = ds_grow_array(d->pending_acks, &d->pending_ack_cap,
                                               d->pending_ack_count + 1, 32, sizeof(*d->pending_acks));
        if (nb == NULL) {
            return;
        }
        d->pending_acks = nb;
    }
    d->pending_acks[d->pending_ack_count].msg_id = msg_id;
    snprintf(d->pending_acks[d->pending_ack_count].sender, MAX_NAME, "%.*s", MAX_NAME - 1, sender);
    d->pending_ack_count++;
}

void ui_update_tab_labels(DsGuiApp *app) {
    if (app->w.tab_users == NULL || app->w.tab_rooms == NULL) {
        return;
    }

    int unread_users = 0;
    int unread_rooms = 0;
    for (int i = 0; i < app->dialog_count; i++) {
        struct dialog_entry *d = app->dialogs[i];
        if (d == NULL || d->unread <= 0) {
            continue;
        }
        if (d->is_room) {
            unread_rooms += d->unread;
        } else {
            unread_users += d->unread;
        }
    }

    char u_lbl[32];
    char r_lbl[32];
    if (unread_users > 0) {
        snprintf(u_lbl, sizeof(u_lbl), "Users (%d)", unread_users);
    } else {
        snprintf(u_lbl, sizeof(u_lbl), "Users");
    }
    if (unread_rooms > 0) {
        snprintf(r_lbl, sizeof(r_lbl), "Rooms (%d)", unread_rooms);
    } else {
        snprintf(r_lbl, sizeof(r_lbl), "Rooms");
    }

    gtk_button_set_label(GTK_BUTTON(app->w.tab_users), u_lbl);
    gtk_button_set_label(GTK_BUTTON(app->w.tab_rooms), r_lbl);
}

void ui_select_sidebar_tab(DsGuiApp *app, const char *tab_name) {
    if (app->w.sidebar_stack == NULL || app->w.tab_users == NULL || app->w.tab_rooms == NULL) {
        return;
    }
    gtk_stack_set_visible_child_name(GTK_STACK(app->w.sidebar_stack), tab_name);

    GtkStyleContext *ctx_u = gtk_widget_get_style_context(app->w.tab_users);
    GtkStyleContext *ctx_r = gtk_widget_get_style_context(app->w.tab_rooms);
    if (strcmp(tab_name, "rooms") == 0) {
        gtk_style_context_remove_class(ctx_u, "tab-active");
        gtk_style_context_add_class(ctx_r, "tab-active");
    } else {
        gtk_style_context_add_class(ctx_u, "tab-active");
        gtk_style_context_remove_class(ctx_r, "tab-active");
    }
}

static gboolean ui_deferred_sidebar_rebuild(gpointer data) {
    DsGuiApp *app = (DsGuiApp *)data;
    if (app == NULL) {
        return G_SOURCE_REMOVE;
    }
    app->sidebar_rebuild_pending = 0;
    if (!app->running) {
        return G_SOURCE_REMOVE;
    }
    ui_rebuild_users_list(app);
    ui_rebuild_rooms_list(app);
    ui_update_tab_labels(app);
    return G_SOURCE_REMOVE;
}

void ui_schedule_sidebar_rebuild(DsGuiApp *app) {
    if (!app->sidebar_rebuild_pending) {
        app->sidebar_rebuild_pending = 1;
        g_idle_add(ui_deferred_sidebar_rebuild, app);
    }
}

static void destroy_row_cb(GtkWidget *widget, gpointer data) {
    (void)data;
    gtk_widget_destroy(widget);
}

static GtkWidget *make_sidebar_row(const char *markup_text, const char *key, const char *value) {
    GtkWidget *row = gtk_list_box_row_new();
    GtkWidget *lbl = gtk_label_new(NULL);
    gtk_label_set_markup(GTK_LABEL(lbl), markup_text);
    gtk_widget_set_halign(lbl, GTK_ALIGN_START);
    gtk_widget_set_margin_top(lbl, 4);
    gtk_widget_set_margin_bottom(lbl, 4);
    gtk_widget_set_margin_start(lbl, 8);
    gtk_widget_set_margin_end(lbl, 8);
    gtk_container_add(GTK_CONTAINER(row), lbl);
    g_object_set_data_full(G_OBJECT(row), key, g_strdup(value), g_free);
    return row;
}

void ui_rebuild_users_list(DsGuiApp *app) {
    if (app->w.users_list == NULL || app->w.users_lbl == NULL) {
        return;
    }

    const struct ui_theme *t = current_theme(app);

    char cur_name[MAX_NAME];
    pthread_mutex_lock(&app->mtx);
    snprintf(cur_name, sizeof(cur_name), "%.*s", MAX_NAME - 1, app->my_name);
    pthread_mutex_unlock(&app->mtx);

    int other_online = 0;
    for (int i = 0; i < app->online_count; i++) {
        if (cur_name[0] != '\0' && strcmp(app->online_users[i], cur_name) == 0) {
            continue;
        }
        other_online++;
    }

    char header[64];
    snprintf(header, sizeof(header), "Online (%d)", other_online);
    gtk_label_set_text(GTK_LABEL(app->w.users_lbl), header);

    app->suppress_select = 1;
    gtk_container_foreach(GTK_CONTAINER(app->w.users_list), destroy_row_cb, NULL);

    char sys_markup[128];
    snprintf(sys_markup, sizeof(sys_markup), "<span foreground='%s'>★</span> System", t->sys);
    GtkWidget *sys_row = make_sidebar_row(sys_markup, "username", "");
    gtk_list_box_insert(GTK_LIST_BOX(app->w.users_list), sys_row, -1);
    GtkListBoxRow *row_to_select =
        (!app->active_is_room && app->active_peer[0] == '\0') ? GTK_LIST_BOX_ROW(sys_row) : NULL;

    for (int i = 0; i < app->online_count; i++) {
        const char *uname = app->online_users[i];
        if (cur_name[0] != '\0' && strcmp(uname, cur_name) == 0) {
            continue;
        }
        struct dialog_entry *d = find_dialog(app, uname, 0);
        char *esc = g_markup_escape_text(uname, -1);
        char label_text[MAX_NAME * 6 + 160];

        if (d != NULL && d->unread > 0) {
            snprintf(label_text, sizeof(label_text),
                     "<span foreground='%s'>●</span> <span foreground='%s' weight='bold'>%s (%d)</span>",
                     t->online, t->unread, esc, d->unread);
        } else {
            snprintf(label_text, sizeof(label_text),
                     "<span foreground='%s'>●</span> %s", t->online, esc);
        }
        g_free(esc);

        GtkWidget *row = make_sidebar_row(label_text, "username", uname);
        gtk_list_box_insert(GTK_LIST_BOX(app->w.users_list), row, -1);
        if (!app->active_is_room && strcmp(app->active_peer, uname) == 0) {
            row_to_select = GTK_LIST_BOX_ROW(row);
        }
    }

    for (int i = 0; i < app->dialog_count; i++) {
        struct dialog_entry *d = app->dialogs[i];
        if (d == NULL || d->is_room) {
            continue;
        }
        if (is_user_online(app, d->peer)) {
            continue;
        }
        char *esc = g_markup_escape_text(d->peer, -1);
        char label_text[MAX_NAME * 6 + 160];
        if (d->unread > 0) {
            snprintf(label_text, sizeof(label_text),
                     "<span foreground='%s'>○</span> <span foreground='%s' weight='bold'>%s (%d)</span>",
                     t->muted, t->unread, esc, d->unread);
        } else {
            snprintf(label_text, sizeof(label_text),
                     "<span foreground='%s'>○ %s</span>", t->muted, esc);
        }
        g_free(esc);

        GtkWidget *row = make_sidebar_row(label_text, "username", d->peer);
        gtk_list_box_insert(GTK_LIST_BOX(app->w.users_list), row, -1);
        if (!app->active_is_room && strcmp(app->active_peer, d->peer) == 0) {
            row_to_select = GTK_LIST_BOX_ROW(row);
        }
    }

    gtk_widget_show_all(app->w.users_list);
    if (row_to_select != NULL) {
        gtk_list_box_select_row(GTK_LIST_BOX(app->w.users_list), row_to_select);
    } else {
        gtk_list_box_unselect_all(GTK_LIST_BOX(app->w.users_list));
    }
    app->suppress_select = 0;
}

void ui_rebuild_rooms_list(DsGuiApp *app) {
    if (app->w.rooms_list == NULL || app->w.rooms_lbl == NULL) {
        return;
    }

    const struct ui_theme *t = current_theme(app);

    char header[64];
    snprintf(header, sizeof(header), "Active rooms (%d)", app->rooms_cache_count);
    gtk_label_set_text(GTK_LABEL(app->w.rooms_lbl), header);

    app->suppress_select = 1;
    gtk_container_foreach(GTK_CONTAINER(app->w.rooms_list), destroy_row_cb, NULL);

    GtkListBoxRow *row_to_select = NULL;

    for (int i = 0; i < app->rooms_cache_count; i++) {
        const char *rname = app->rooms_cache[i].name;
        int joined = app->rooms_cache[i].joined;
        int members = app->rooms_cache[i].members;
        struct dialog_entry *d = find_dialog(app, rname, 1);
        char *esc = g_markup_escape_text(rname, -1);
        char label_text[MAX_NAME * 6 + 160];

        if (joined) {
            if (d != NULL && d->unread > 0) {
                snprintf(label_text, sizeof(label_text),
                         "<span foreground='%s' weight='bold'>#%s (%d) [%d]</span>",
                         t->unread, esc, members, d->unread);
            } else {
                snprintf(label_text, sizeof(label_text),
                         "<span foreground='%s'>#</span>%s <span foreground='%s'>(%d)</span>",
                         t->online, esc, t->muted, members);
            }
        } else {
            snprintf(label_text, sizeof(label_text),
                     "<span foreground='%s'>+ #%s (%d)</span>", t->muted, esc, members);
        }
        g_free(esc);

        GtkWidget *row = make_sidebar_row(label_text, "roomname", rname);
        g_object_set_data(G_OBJECT(row), "joined", GINT_TO_POINTER(joined));
        gtk_list_box_insert(GTK_LIST_BOX(app->w.rooms_list), row, -1);

        if (app->active_is_room && strcmp(app->active_peer, rname) == 0) {
            row_to_select = GTK_LIST_BOX_ROW(row);
        }
    }

    gtk_widget_show_all(app->w.rooms_list);
    if (row_to_select != NULL) {
        gtk_list_box_select_row(GTK_LIST_BOX(app->w.rooms_list), row_to_select);
    } else {
        gtk_list_box_unselect_all(GTK_LIST_BOX(app->w.rooms_list));
    }
    app->suppress_select = 0;
}

void ui_update_users_list(DsGuiApp *app, long count, const char *list_text) {
    (void)count;
    app->online_count = 0;

    if (list_text != NULL && list_text[0] != '\0') {
        char *copy = strdup(list_text);
        if (copy != NULL) {
            char *saveptr = NULL;
            char *tok = strtok_r(copy, ",", &saveptr);
            while (tok != NULL) {
                while (*tok == ' ') {
                    tok++;
                }
                if (*tok != '\0') {
                    if (app->online_count >= app->online_cap) {
                        char (*nb)[MAX_NAME] = ds_grow_array(app->online_users, &app->online_cap,
                                                             app->online_count + 1, 32,
                                                             sizeof(*app->online_users));
                        if (nb == NULL) {
                            break;
                        }
                        app->online_users = nb;
                    }
                    snprintf(app->online_users[app->online_count], MAX_NAME, "%.*s", MAX_NAME - 1, tok);
                    app->online_count++;
                }
                tok = strtok_r(NULL, ",", &saveptr);
            }
            free(copy);
        }
    }

    for (int i = 0; i < app->dialog_count; i++) {
        if (app->dialogs[i] != NULL && !app->dialogs[i]->is_room) {
            app->dialogs[i]->online = is_user_online(app, app->dialogs[i]->peer);
        }
    }

    ui_rebuild_users_list(app);
    ui_update_chat_header(app);
    ui_update_tab_labels(app);
}

void ui_update_rooms_list(DsGuiApp *app, long count, const char *list_text) {
    (void)count;
    app->rooms_cache_count = 0;

    for (int i = 0; i < app->dialog_count; i++) {
        if (app->dialogs[i] != NULL && app->dialogs[i]->is_room) {
            app->dialogs[i]->joined = 0;
            app->dialogs[i]->member_count = 0;
        }
    }

    if (list_text != NULL && list_text[0] != '\0') {
        char *copy = strdup(list_text);
        if (copy != NULL) {
            char *saveptr = NULL;
            char *tok = strtok_r(copy, ",", &saveptr);
            while (tok != NULL) {
                while (*tok == ' ') {
                    tok++;
                }
                if (*tok != '\0') {
                    int joined = 0;
                    if (*tok == '*') {
                        joined = 1;
                        tok++;
                    }
                    int members = 0;
                    char *lp = strrchr(tok, '(');
                    if (lp != NULL) {
                        members = atoi(lp + 1);
                        *lp = '\0';
                    }
                    if (*tok != '\0') {
                        if (app->rooms_cache_count >= app->rooms_cache_cap) {
                            struct room_list_item *nb = ds_grow_array(
                                app->rooms_cache, &app->rooms_cache_cap,
                                app->rooms_cache_count + 1, 16, sizeof(*app->rooms_cache));
                            if (nb == NULL) {
                                break;
                            }
                            app->rooms_cache = nb;
                        }
                        struct room_list_item *item = &app->rooms_cache[app->rooms_cache_count++];
                        snprintf(item->name, sizeof(item->name), "%.*s", MAX_NAME - 1, tok);
                        item->joined = joined;
                        item->members = members;

                        struct dialog_entry *d = find_dialog(app, item->name, 1);
                        if (d != NULL) {
                            d->joined = joined;
                            d->member_count = members;
                        }
                    }
                }
                tok = strtok_r(NULL, ",", &saveptr);
            }
            free(copy);
        }
    }

    ui_rebuild_rooms_list(app);
    ui_update_chat_header(app);
    ui_update_tab_labels(app);
}

static int do_join_room(DsGuiApp *app, const char *raw_name) {
    pthread_mutex_lock(&app->mtx);
    long cur_id = app->my_id;
    uint64_t cur_tok = app->session_token;
    pthread_mutex_unlock(&app->mtx);

    if (cur_id <= 0) {
        ui_append_error(app, "Login first.");
        return 0;
    }

    if (raw_name == NULL) {
        return 0;
    }
    while (*raw_name == ' ' || *raw_name == '#') {
        raw_name++;
    }
    if (raw_name[0] == '\0' || strchr(raw_name, '#') != NULL ||
        strchr(raw_name, ',') != NULL || strchr(raw_name, ' ') != NULL ||
        strlen(raw_name) >= MAX_NAME - 1) {
        ui_append_error(app, "Invalid room name (no spaces, '#' or ',').");
        return 0;
    }

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = CMD_ROOM_JOIN;
    req.sender_id = cur_id;
    req.session_token = cur_tok;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 2, raw_name);

    struct qmsg rep;
    if (ds_conn_request(app->conn, &req, NULL, &rep, NULL, 2000) < 0) {
        ui_append_error(app, "No response from arbiter.");
        return 0;
    }
    rep.text[MAX_TEXT - 1] = '\0';

    if (rep.target_id > 0) {
        struct dialog_entry *d = get_or_create_dialog(app, req.name, 1);
        if (d != NULL) {
            d->joined = 1;
            d->member_count = (int)rep.target_id;
            char note[MAX_TEXT + MAX_NAME + 16];
            snprintf(note, sizeof(note), "Room #%s: %s.", req.name, rep.text);
            ui_append_sys(app, "sys", note);
        }
        app->who_force = 1;
        ui_switch_dialog(app, req.name, 1, 1);
        ui_select_sidebar_tab(app, "rooms");
        if (app->w.msg_entry != NULL) {
            gtk_widget_grab_focus(app->w.msg_entry);
        }
        return 1;
    }

    char err[MAX_TEXT + 32];
    snprintf(err, sizeof(err), "Room error: %s", rep.text);
    ui_append_error(app, err);
    return 0;
}

void on_join_room_clicked(GtkWidget *widget, gpointer data) {
    (void)widget;
    DsGuiApp *app = (DsGuiApp *)data;
    if (app->w.room_entry == NULL) {
        return;
    }
    const char *rname = gtk_entry_get_text(GTK_ENTRY(app->w.room_entry));
    if (do_join_room(app, rname)) {
        gtk_entry_set_text(GTK_ENTRY(app->w.room_entry), "");
    }
}

void on_leave_room_clicked(GtkWidget *widget, gpointer data) {
    (void)widget;
    DsGuiApp *app = (DsGuiApp *)data;
    if (!app->active_is_room || app->active_peer[0] == '\0') {
        return;
    }

    pthread_mutex_lock(&app->mtx);
    long cur_id = app->my_id;
    uint64_t cur_tok = app->session_token;
    pthread_mutex_unlock(&app->mtx);

    if (cur_id <= 0) {
        return;
    }

    char rname[MAX_NAME];
    snprintf(rname, sizeof(rname), "%.*s", MAX_NAME - 1, app->active_peer);

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = CMD_ROOM_LEAVE;
    req.sender_id = cur_id;
    req.session_token = cur_tok;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 2, rname);

    struct qmsg rep;
    if (ds_conn_request(app->conn, &req, NULL, &rep, NULL, 2000) < 0) {
        ui_append_error(app, "No response from arbiter.");
        return;
    }
    rep.text[MAX_TEXT - 1] = '\0';

    if (rep.target_id > 0) {
        struct dialog_entry *d = find_dialog(app, rname, 1);
        if (d != NULL) {
            d->joined = 0;
            d->unread = 0;
            d->pending_ack_count = 0;
        }
        char note[MAX_NAME + 32];
        snprintf(note, sizeof(note), "Left #%s.", rname);
        ui_append_sys(app, "warn", note);
        app->who_force = 1;
        ui_switch_dialog(app, "", 0, 0);
    } else {
        char err[MAX_TEXT + 32];
        snprintf(err, sizeof(err), "Leave failed: %s", rep.text);
        ui_append_error(app, err);
    }
}

void on_delete_clicked(GtkWidget *widget, gpointer data) {
    (void)widget;
    DsGuiApp *app = (DsGuiApp *)data;
    if (app->active_peer[0] == '\0') {
        return;
    }

    pthread_mutex_lock(&app->mtx);
    long cur_id = app->my_id;
    uint64_t cur_tok = app->session_token;
    pthread_mutex_unlock(&app->mtx);

    if (cur_id <= 0) {
        return;
    }

    char peer[MAX_NAME];
    int is_room = app->active_is_room;
    snprintf(peer, sizeof(peer), "%.*s", MAX_NAME - 1, app->active_peer);

    GtkWidget *confirm = gtk_message_dialog_new(
        GTK_WINDOW(app->w.window),
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
        GTK_MESSAGE_QUESTION,
        GTK_BUTTONS_NONE,
        is_room ? "Delete room #%s?" : "Delete chat with %s?",
        peer
    );
    gtk_message_dialog_format_secondary_text(
        GTK_MESSAGE_DIALOG(confirm),
        is_room ? "You will leave this room and clear its history for yourself."
                : "Chat history will be removed for you."
    );
    gtk_dialog_add_buttons(GTK_DIALOG(confirm),
                           "_Cancel", GTK_RESPONSE_CANCEL,
                           "_Delete", GTK_RESPONSE_ACCEPT,
                           NULL);
    int expected_gen = __atomic_load_n(&app->auth_gen, __ATOMIC_SEQ_CST);
    gint cresp = ds_run_modal_dialog(confirm);
    ds_finish_modal_dialog(confirm);
    if (!app->running || cresp != GTK_RESPONSE_ACCEPT ||
        __atomic_load_n(&app->auth_gen, __ATOMIC_SEQ_CST) != expected_gen) {
        return;
    }

    pthread_mutex_lock(&app->mtx);
    long now_id = app->my_id;
    uint64_t now_tok = app->session_token;
    pthread_mutex_unlock(&app->mtx);
    if (now_id <= 0 || now_id != cur_id || now_tok != cur_tok) {
        return;
    }

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = is_room ? CMD_DELETE_ROOM : CMD_DELETE_CHAT;
    req.sender_id = cur_id;
    req.session_token = cur_tok;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, peer);

    struct qmsg rep;
    if (ds_conn_request(app->conn, &req, NULL, &rep, NULL, 2000) < 0) {
        ui_append_error(app, "No response from arbiter.");
        return;
    }
    rep.text[MAX_TEXT - 1] = '\0';

    if (rep.target_id > 0) {
        remove_dialog(app, peer, is_room);
        char note[MAX_NAME + 48];
        if (is_room) {
            snprintf(note, sizeof(note), "Deleted room #%s.", peer);
        } else {
            snprintf(note, sizeof(note), "Deleted chat with %s.", peer);
        }
        ui_append_sys(app, "warn", note);
        app->who_force = 1;
        ui_rebuild_users_list(app);
        ui_rebuild_rooms_list(app);
        ui_update_tab_labels(app);
    } else {
        char err[MAX_TEXT + 32];
        snprintf(err, sizeof(err), "Delete failed: %s", rep.text);
        ui_append_error(app, err);
    }
}

static void on_kick_member_clicked(GtkWidget *btn, gpointer data) {
    GtkWidget *row = GTK_WIDGET(data);
    DsGuiApp *app = (DsGuiApp *)g_object_get_data(G_OBJECT(btn), "app");
    const char *room = g_object_get_data(G_OBJECT(btn), "room");
    const char *target = g_object_get_data(G_OBJECT(btn), "target");
    if (app == NULL || room == NULL || target == NULL || room[0] == '\0' || target[0] == '\0') {
        return;
    }

    pthread_mutex_lock(&app->mtx);
    long cur_id = app->my_id;
    uint64_t cur_tok = app->session_token;
    pthread_mutex_unlock(&app->mtx);
    if (cur_id <= 0) {
        return;
    }

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = CMD_ROOM_KICK;
    req.sender_id = cur_id;
    req.session_token = cur_tok;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, room);
    snprintf(req.text, sizeof(req.text), "%.*s", MAX_NAME - 1, target);

    struct qmsg rep;
    if (ds_conn_request(app->conn, &req, NULL, &rep, NULL, 2000) < 0) {
        ui_append_error(app, "No response from arbiter.");
        return;
    }
    if (rep.target_id > 0) {
        if (row != NULL) {
            gtk_widget_destroy(row);
        }
        app->who_force = 1;
    } else {
        rep.text[MAX_TEXT - 1] = '\0';
        char err[MAX_TEXT + 32];
        snprintf(err, sizeof(err), "Kick failed: %s", rep.text);
        ui_append_error(app, err);
    }
}

void on_room_info_activate(GtkMenuItem *item, gpointer data) {
    (void)item;
    DsGuiApp *app = (DsGuiApp *)data;
    if (!app->active_is_room || app->active_peer[0] == '\0') {
        return;
    }

    char cur_name[MAX_NAME];
    pthread_mutex_lock(&app->mtx);
    long cur_id = app->my_id;
    uint64_t cur_tok = app->session_token;
    snprintf(cur_name, sizeof(cur_name), "%.*s", MAX_NAME - 1, app->my_name);
    pthread_mutex_unlock(&app->mtx);
    if (cur_id <= 0) {
        return;
    }

    char rname[MAX_NAME];
    snprintf(rname, sizeof(rname), "%.*s", MAX_NAME - 1, app->active_peer);

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = CMD_ROOM_INFO;
    req.sender_id = cur_id;
    req.session_token = cur_tok;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, rname);

    struct qmsg rep;
    uint8_t *rep_payload = NULL;
    if (ds_conn_request(app->conn, &req, NULL, &rep, &rep_payload, 2000) < 0 || rep.target_id < 0) {
        free(rep_payload);
        ui_append_error(app, "Failed to load room info.");
        return;
    }
    rep.sender_name[MAX_NAME - 1] = '\0';
    rep.text[MAX_TEXT - 1] = '\0';
    const char *members_str = ds_reply_text(&rep, rep_payload);

    struct dialog_entry *d = find_dialog(app, rname, 1);
    if (d != NULL && rep.sender_name[0] != '\0') {
        snprintf(d->owner, sizeof(d->owner), "%.*s", MAX_NAME - 1, rep.sender_name);
    }
    const char *owner = (rep.sender_name[0] != '\0') ? rep.sender_name : (d != NULL ? d->owner : "");
    int is_owner = (owner[0] != '\0' && strcmp(owner, cur_name) == 0);
    const struct ui_theme *t = current_theme(app);

    char title[MAX_NAME + 32];
    snprintf(title, sizeof(title), "Room #%s — Info & Members", rname);
    GtkWidget *dlg = gtk_dialog_new_with_buttons(
        title,
        GTK_WINDOW(app->w.window),
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
        "_Close", GTK_RESPONSE_CLOSE,
        NULL
    );
    gtk_window_set_default_size(GTK_WINDOW(dlg), 380, 400);

    GtkWidget *content = gtk_dialog_get_content_area(GTK_DIALOG(dlg));
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_margin_top(box, 12);
    gtk_widget_set_margin_bottom(box, 12);
    gtk_widget_set_margin_start(box, 14);
    gtk_widget_set_margin_end(box, 14);

    char owner_txt[MAX_NAME + 32];
    snprintf(owner_txt, sizeof(owner_txt), "Owner: ★ %s", owner[0] != '\0' ? owner : "unknown");
    GtkWidget *owner_lbl = gtk_label_new(owner_txt);
    gtk_widget_set_halign(owner_lbl, GTK_ALIGN_START);
    gtk_style_context_add_class(gtk_widget_get_style_context(owner_lbl), "acct-info");
    gtk_box_pack_start(GTK_BOX(box), owner_lbl, FALSE, FALSE, 0);

    GtkWidget *topic_hdr = gtk_label_new("Topic:");
    gtk_widget_set_halign(topic_hdr, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(box), topic_hdr, FALSE, FALSE, 0);

    GtkWidget *topic_entry = NULL;
    if (is_owner) {
        topic_entry = gtk_entry_new();
        gtk_entry_set_placeholder_text(GTK_ENTRY(topic_entry), "Set room topic...");
        gtk_entry_set_max_length(GTK_ENTRY(topic_entry), 120);
        if (d != NULL && d->topic[0] != '\0') {
            gtk_entry_set_text(GTK_ENTRY(topic_entry), d->topic);
        }
        gtk_box_pack_start(GTK_BOX(box), topic_entry, FALSE, FALSE, 0);
        gtk_dialog_add_button(GTK_DIALOG(dlg), "_Save Topic", GTK_RESPONSE_APPLY);
    } else {
        GtkWidget *t_lbl = gtk_label_new((d != NULL && d->topic[0] != '\0') ? d->topic : "No topic set");
        gtk_widget_set_halign(t_lbl, GTK_ALIGN_START);
        gtk_label_set_line_wrap(GTK_LABEL(t_lbl), TRUE);
        gtk_box_pack_start(GTK_BOX(box), t_lbl, FALSE, FALSE, 0);
    }

    char mhdr[48];
    snprintf(mhdr, sizeof(mhdr), "Members (%ld):", rep.target_id);
    GtkWidget *mem_hdr = gtk_label_new(mhdr);
    gtk_widget_set_halign(mem_hdr, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(box), mem_hdr, FALSE, FALSE, 0);

    GtkWidget *m_scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(m_scroll), GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_min_content_height(GTK_SCROLLED_WINDOW(m_scroll), 180);
    gtk_widget_set_vexpand(m_scroll, TRUE);
    GtkWidget *m_list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(m_list), GTK_SELECTION_NONE);

    char *copy = strdup(members_str);
    free(rep_payload);
    char *saveptr = NULL;
    char *tok = (copy != NULL) ? strtok_r(copy, ",", &saveptr) : NULL;
    while (tok != NULL) {
        int is_on = (tok[0] == '1');
        const char *uname = (tok[0] != '\0' && tok[1] == ' ') ? (tok + 2) : tok;
        if (uname[0] != '\0') {
            GtkWidget *row = gtk_list_box_row_new();
            GtkWidget *rbox = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
            gtk_widget_set_margin_top(rbox, 4);
            gtk_widget_set_margin_bottom(rbox, 4);
            gtk_widget_set_margin_start(rbox, 8);
            gtk_widget_set_margin_end(rbox, 8);

            char *esc = g_markup_escape_text(uname, -1);
            char markup[MAX_NAME * 6 + 128];
            int row_is_owner = (owner[0] != '\0' && strcmp(uname, owner) == 0);
            snprintf(markup, sizeof(markup),
                     "<span foreground='%s'>%s</span> %s%s",
                     is_on ? t->online : t->muted,
                     is_on ? "●" : "○",
                     esc,
                     row_is_owner ? "  ★" : "");
            g_free(esc);

            GtkWidget *lbl = gtk_label_new(NULL);
            gtk_label_set_markup(GTK_LABEL(lbl), markup);
            gtk_widget_set_halign(lbl, GTK_ALIGN_START);
            gtk_box_pack_start(GTK_BOX(rbox), lbl, TRUE, TRUE, 0);

            if (is_owner && strcmp(uname, cur_name) != 0) {
                GtkWidget *kbtn = gtk_button_new_with_label("Kick");
                gtk_style_context_add_class(gtk_widget_get_style_context(kbtn), "leave-btn");
                g_object_set_data(G_OBJECT(kbtn), "app", app);
                g_object_set_data_full(G_OBJECT(kbtn), "room", g_strdup(rname), g_free);
                g_object_set_data_full(G_OBJECT(kbtn), "target", g_strdup(uname), g_free);
                g_signal_connect(kbtn, "clicked", G_CALLBACK(on_kick_member_clicked), row);
                gtk_box_pack_end(GTK_BOX(rbox), kbtn, FALSE, FALSE, 0);
            }

            gtk_container_add(GTK_CONTAINER(row), rbox);
            gtk_list_box_insert(GTK_LIST_BOX(m_list), row, -1);
        }
        tok = strtok_r(NULL, ",", &saveptr);
    }
    free(copy);

    gtk_container_add(GTK_CONTAINER(m_scroll), m_list);
    gtk_box_pack_start(GTK_BOX(box), m_scroll, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(content), box, TRUE, TRUE, 0);
    gtk_widget_show_all(dlg);

    int expected_gen = __atomic_load_n(&app->auth_gen, __ATOMIC_SEQ_CST);
    gint resp = ds_run_modal_dialog(dlg);
    char new_topic_buf[MAX_TEXT] = "";
    int do_apply = (resp == GTK_RESPONSE_APPLY && is_owner && topic_entry != NULL &&
                    app->running && GTK_IS_WIDGET(topic_entry) &&
                    !gtk_widget_in_destruction(topic_entry));
    if (do_apply) {
        const char *new_topic = gtk_entry_get_text(GTK_ENTRY(topic_entry));
        if (new_topic != NULL) {
            copy_utf8_safe(new_topic_buf, sizeof(new_topic_buf), new_topic);
        }
    }
    ds_finish_modal_dialog(dlg);
    if (!app->running || !do_apply ||
        __atomic_load_n(&app->auth_gen, __ATOMIC_SEQ_CST) != expected_gen) {
        return;
    }

    pthread_mutex_lock(&app->mtx);
    long now_id = app->my_id;
    uint64_t now_tok = app->session_token;
    pthread_mutex_unlock(&app->mtx);
    if (now_id <= 0 || now_id != cur_id || now_tok != cur_tok) {
        return;
    }

    struct qmsg treq;
    memset(&treq, 0, sizeof(treq));
    treq.cmd = CMD_ROOM_TOPIC;
    treq.sender_id = cur_id;
    treq.session_token = cur_tok;
    snprintf(treq.name, sizeof(treq.name), "%.*s", MAX_NAME - 1, rname);
    copy_utf8_safe(treq.text, sizeof(treq.text), new_topic_buf);
    struct qmsg trep;
    if (ds_conn_request(app->conn, &treq, NULL, &trep, NULL, 2000) == 0 && trep.target_id > 0) {
        struct dialog_entry *cur_d = find_dialog(app, rname, 1);
        if (cur_d != NULL) {
            copy_utf8_safe(cur_d->topic, sizeof(cur_d->topic), new_topic_buf);
            ui_update_chat_header(app);
        }
    }
}

void on_new_chat_clicked(GtkWidget *widget, gpointer data) {
    (void)widget;
    DsGuiApp *app = (DsGuiApp *)data;

    pthread_mutex_lock(&app->mtx);
    long cur_id = app->my_id;
    char cur_name[MAX_NAME];
    snprintf(cur_name, sizeof(cur_name), "%.*s", MAX_NAME - 1, app->my_name);
    pthread_mutex_unlock(&app->mtx);

    if (cur_id <= 0) {
        ui_append_error(app, "Login first.");
        return;
    }

    GtkWidget *dlg = gtk_dialog_new_with_buttons(
        "New Chat",
        GTK_WINDOW(app->w.window),
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
        "_Cancel", GTK_RESPONSE_CANCEL,
        "_Open", GTK_RESPONSE_ACCEPT,
        NULL
    );
    gtk_dialog_set_default_response(GTK_DIALOG(dlg), GTK_RESPONSE_ACCEPT);

    GtkWidget *content = gtk_dialog_get_content_area(GTK_DIALOG(dlg));
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_widget_set_margin_top(box, 12);
    gtk_widget_set_margin_bottom(box, 12);
    gtk_widget_set_margin_start(box, 14);
    gtk_widget_set_margin_end(box, 14);

    GtkWidget *lbl = gtk_label_new("Enter username or #room:");
    gtk_widget_set_halign(lbl, GTK_ALIGN_START);

    GtkWidget *entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(entry), "alice or #general");
    gtk_entry_set_max_length(GTK_ENTRY(entry), MAX_NAME);
    gtk_entry_set_activates_default(GTK_ENTRY(entry), TRUE);

    gtk_box_pack_start(GTK_BOX(box), lbl, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), entry, FALSE, FALSE, 0);
    gtk_container_add(GTK_CONTAINER(content), box);
    gtk_widget_show_all(dlg);

    int expected_gen = __atomic_load_n(&app->auth_gen, __ATOMIC_SEQ_CST);
    char input[MAX_NAME + 2] = "";
    gint resp = ds_run_modal_dialog(dlg);
    if (resp == GTK_RESPONSE_ACCEPT && app->running &&
        GTK_IS_WIDGET(entry) && !gtk_widget_in_destruction(entry)) {
        const char *txt = gtk_entry_get_text(GTK_ENTRY(entry));
        if (txt != NULL) {
            snprintf(input, sizeof(input), "%.*s", MAX_NAME, txt);
        }
    }
    ds_finish_modal_dialog(dlg);
    if (!app->running || resp != GTK_RESPONSE_ACCEPT ||
        __atomic_load_n(&app->auth_gen, __ATOMIC_SEQ_CST) != expected_gen) {
        return;
    }

    const char *p = input;
    while (*p == ' ') {
        p++;
    }
    if (*p == '\0') {
        return;
    }

    if (*p == '#') {
        do_join_room(app, p);
        return;
    }

    if (!is_valid_ident(p, MAX_NAME)) {
        ui_append_error(app, "Invalid username (no spaces, '#' or ',').");
        return;
    }
    if (strcmp(p, cur_name) == 0) {
        ui_append_error(app, "Cannot start chat with yourself.");
        return;
    }
    if (strcasecmp(p, "arbiter") == 0) {
        ui_append_error(app, "Cannot start chat with arbiter.");
        return;
    }

    pthread_mutex_lock(&app->mtx);
    uint64_t cur_tok = app->session_token;
    pthread_mutex_unlock(&app->mtx);

    int not_found = 0;
    client_ipc_fetch_pubkey(app->conn, cur_id, cur_tok, p, NULL, &not_found);
    if (not_found) {
        ui_append_error(app, "User not found.");
        return;
    }

    ui_switch_dialog(app, p, 0, 1);
    ui_select_sidebar_tab(app, "users");
    if (app->w.msg_entry != NULL) {
        gtk_widget_grab_focus(app->w.msg_entry);
    }
}

void on_user_row_selected(GtkListBox *box, GtkListBoxRow *row, gpointer data) {
    DsGuiApp *app = (DsGuiApp *)data;
    if (app->suppress_select || row == NULL) {
        return;
    }

    const char *uname = g_object_get_data(G_OBJECT(row), "username");
    if (uname == NULL) {
        return;
    }

    if (uname[0] == '\0') {
        ui_switch_dialog(app, "", 0, 0);
        return;
    }

    char cur_name[MAX_NAME];
    pthread_mutex_lock(&app->mtx);
    snprintf(cur_name, sizeof(cur_name), "%.*s", MAX_NAME - 1, app->my_name);
    pthread_mutex_unlock(&app->mtx);

    if (strcmp(uname, cur_name) == 0) {
        gtk_list_box_unselect_row(box, row);
        return;
    }

    ui_switch_dialog(app, uname, 0, 1);
    if (app->w.msg_entry != NULL) {
        gtk_widget_grab_focus(app->w.msg_entry);
    }
}

void on_room_row_selected(GtkListBox *box, GtkListBoxRow *row, gpointer data) {
    (void)box;
    DsGuiApp *app = (DsGuiApp *)data;
    if (app->suppress_select || row == NULL) {
        return;
    }

    const char *rname = g_object_get_data(G_OBJECT(row), "roomname");
    if (rname == NULL || rname[0] == '\0') {
        return;
    }

    int joined = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(row), "joined"));
    if (!joined) {
        do_join_room(app, rname);
        return;
    }

    ui_switch_dialog(app, rname, 1, 1);
    if (app->w.msg_entry != NULL) {
        gtk_widget_grab_focus(app->w.msg_entry);
    }
}

void on_tab_users_clicked(GtkWidget *widget, gpointer data) {
    (void)widget;
    DsGuiApp *app = (DsGuiApp *)data;
    ui_select_sidebar_tab(app, "users");
}

void on_tab_rooms_clicked(GtkWidget *widget, gpointer data) {
    (void)widget;
    DsGuiApp *app = (DsGuiApp *)data;
    ui_select_sidebar_tab(app, "rooms");
}
