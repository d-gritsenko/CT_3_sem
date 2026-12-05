#define _DEFAULT_SOURCE

#include "common/client_ipc.h"
#include "gui/gui_app.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void on_menu_btn_clicked(GtkWidget *widget, gpointer data) {
    (void)widget;
    DsGuiApp *app = (DsGuiApp *)data;
    if (app->w.menu_popover != NULL) {
        gtk_popover_popup(GTK_POPOVER(app->w.menu_popover));
    }
}

void ui_set_connected_state(DsGuiApp *app, int connected, const char *name, long id, int is_debug) {
    if (connected) {
        char status[128];
        char title[128];

        snprintf(status, sizeof(status), "%s%s", name, is_debug ? " [DEBUG]" : "");
        snprintf(title, sizeof(title), "DeepSpeak — %s%s", name, is_debug ? " [DEBUG]" : "");
        gtk_label_set_text(GTK_LABEL(app->w.status_lbl), status);
        gtk_window_set_title(GTK_WINDOW(app->w.window), title);
        gtk_label_set_text(GTK_LABEL(app->w.auth_err), "");
        gtk_entry_set_text(GTK_ENTRY(app->w.auth_pass), "");
        gtk_stack_set_visible_child_full(GTK_STACK(app->w.main_stack), "chat",
                                         GTK_STACK_TRANSITION_TYPE_NONE);

        load_user_client_config(app, name, is_debug, &app->cli_cfg);
        apply_chat_window_geometry(app, &app->cli_cfg);

        if (app->w.acct_info_lbl != NULL) {
            char acct[128];
            snprintf(acct, sizeof(acct), "%s%s\nID: %ld", name, is_debug ? " [DEBUG]" : "", id);
            gtk_label_set_text(GTK_LABEL(app->w.acct_info_lbl), acct);
        }
        ui_switch_dialog(app, "", 0, 0);
    } else {
        __atomic_fetch_add(&app->auth_gen, 1, __ATOMIC_SEQ_CST);
        ds_gui_img_queue_clear(app);
        app->edit_msg_id = 0;
        app->edit_reply_prefix[0] = '\0';
        app->reply_author[0] = '\0';
        app->reply_snippet[0] = '\0';
        app->ctx_msg_id = 0;
        app->ctx_msg_sender[0] = '\0';
        e2e_zero(app->ctx_msg_raw, sizeof(app->ctx_msg_raw));
        if (app->w.menu_popover != NULL) {
            gtk_popover_popdown(GTK_POPOVER(app->w.menu_popover));
        }
        clear_all_dialogs(app);
        ui_update_users_list(app, 0, "");
        ui_update_rooms_list(app, 0, "");
        gtk_stack_set_visible_child_full(GTK_STACK(app->w.main_stack), "auth",
                                         GTK_STACK_TRANSITION_TYPE_NONE);

        gtk_window_set_title(GTK_WINDOW(app->w.window), "DeepSpeak");
        apply_auth_window_geometry(app);
        gtk_widget_grab_focus(app->w.auth_user);
    }
}

static void ui_stop_auth_lock_timer(DsGuiApp *app) {
    if (app->auth_lock_timer_id > 0) {
        if (g_main_context_find_source_by_id(NULL, app->auth_lock_timer_id) != NULL) {
            g_source_remove(app->auth_lock_timer_id);
        }
        app->auth_lock_timer_id = 0;
    }
    app->auth_lock_secs = 0;
}

static gboolean ui_auth_lock_tick(gpointer data) {
    DsGuiApp *app = (DsGuiApp *)data;
    if (app == NULL || !app->running || app->w.auth_err == NULL) {
        if (app != NULL) {
            app->auth_lock_timer_id = 0;
            app->auth_lock_secs = 0;
        }
        return G_SOURCE_REMOVE;
    }
    if (app->auth_lock_secs > 1) {
        app->auth_lock_secs--;
        char buf[64];
        snprintf(buf, sizeof(buf), "too many attempts, wait %ds", app->auth_lock_secs);
        gtk_label_set_text(GTK_LABEL(app->w.auth_err), buf);
        return G_SOURCE_CONTINUE;
    }
    app->auth_lock_secs = 0;
    app->auth_lock_timer_id = 0;
    gtk_label_set_text(GTK_LABEL(app->w.auth_err), "");
    return G_SOURCE_REMOVE;
}

static void do_auth(DsGuiApp *app, int is_login) {
    pthread_mutex_lock(&app->mtx);
    long cur_id = app->my_id;
    pthread_mutex_unlock(&app->mtx);

    if (cur_id > 0) {
        return;
    }

    const char *name = gtk_entry_get_text(GTK_ENTRY(app->w.auth_user));
    const char *pass = gtk_entry_get_text(GTK_ENTRY(app->w.auth_pass));

    if (name == NULL || name[0] == '\0' || strchr(name, '#') != NULL ||
        strchr(name, ',') != NULL || strchr(name, ' ') != NULL || strlen(name) >= MAX_NAME) {
        gtk_label_set_text(GTK_LABEL(app->w.auth_err), "Invalid username (1..31 chars, no spaces, '#' or ',').");
        gtk_widget_grab_focus(app->w.auth_user);
        return;
    }
    if (pass == NULL || pass[0] == '\0' || strlen(pass) >= MAX_PASS) {
        if (app->auth_lock_secs <= 0) {
            gtk_label_set_text(GTK_LABEL(app->w.auth_err), "Enter password.");
            gtk_widget_grab_focus(app->w.auth_pass);
        }
        return;
    }

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = is_login ? CMD_LOGIN : CMD_REGISTER;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, name);
    snprintf(req.text, sizeof(req.text), "%.*s", MAX_PASS - 1, pass);

    struct qmsg rep;
    int auth_rc = ds_conn_request(app->conn, &req, NULL, &rep, NULL, 3000);
    e2e_zero(&req, sizeof(req));
    if (auth_rc < 0) {
        gtk_label_set_text(GTK_LABEL(app->w.auth_err),
            ds_conn_is_closed(app->conn)
                ? "Connection lost (arbiter stopped)."
                : "No response from arbiter.");
        return;
    }
    rep.text[MAX_TEXT - 1] = '\0';

    if (rep.target_id > 0) {
        ui_stop_auth_lock_timer(app);
        int is_dbg = (rep.sender_id != 0);
        int saved_theme = (int)rep.msg_id;
        if (saved_theme < 0 || saved_theme >= g_theme_count) {
            saved_theme = 0;
        }

        unsigned char pk[E2E_PK_BYTES];
        unsigned char sk[E2E_SK_BYTES];
        int e2e_ok = 0;
        int e2e_failed = 0;
        if (!is_dbg) {
            if (e2e_load_or_create_keypair(name, pk, sk, NULL) == 0) {
                e2e_ok = 1;
            } else {
                e2e_failed = 1;
            }
        }

        pthread_mutex_lock(&app->mtx);
        __atomic_fetch_add(&app->auth_gen, 1, __ATOMIC_SEQ_CST);
        app->my_id = rep.target_id;
        app->is_debug = is_dbg;
        app->next_msg_id = 1;
        snprintf(app->my_name, sizeof(app->my_name), "%.*s", MAX_NAME - 1, name);
        app->session_token = rep.session_token;
        app->e2e_ready = e2e_ok;
        if (e2e_ok) {
            memcpy(app->my_pk, pk, E2E_PK_BYTES);
            memcpy(app->my_sk, sk, E2E_SK_BYTES);
        } else {
            e2e_zero(app->my_pk, sizeof(app->my_pk));
            e2e_zero(app->my_sk, sizeof(app->my_sk));
        }
        pthread_mutex_unlock(&app->mtx);

        app->suppress_theme_save = 1;
        gtk_combo_box_set_active(GTK_COMBO_BOX(app->w.theme_combo), saved_theme);
        apply_theme(app, saved_theme);
        app->suppress_theme_save = 0;

        ui_set_connected_state(app, 1, name, rep.target_id, is_dbg);
        app->who_force = 1;

        char info[128];
        snprintf(info, sizeof(info), "%s as %s%s (id=%ld).",
                 is_login ? "Logged in" : "Registered", name,
                 is_dbg ? " [DEBUG]" : "", rep.target_id);
        ui_append_sys(app, "sys", info);

        if (!is_dbg) {
            if (e2e_ok) {
                client_ipc_send_pubkey_set(app->conn, rep.target_id, rep.session_token, pk);
            } else if (e2e_failed) {
                ui_append_error(app, "Failed to load/create E2EE keypair; encrypted messages cannot be decrypted.");
            }
            e2e_zero(pk, sizeof(pk));
            e2e_zero(sk, sizeof(sk));

            struct qmsg hreq;
            memset(&hreq, 0, sizeof(hreq));
            hreq.cmd = CMD_HISTORY;
            hreq.session_token = rep.session_token;
            hreq.sender_id = rep.target_id;
            ds_conn_send(app->conn, &hreq, NULL);
        } else {
            e2e_zero(pk, sizeof(pk));
            e2e_zero(sk, sizeof(sk));
        }
    } else {
        ui_stop_auth_lock_timer(app);
        int wait_sec = 0;
        if (sscanf(rep.text, "too many attempts, wait %ds", &wait_sec) == 1 && wait_sec > 0) {
            app->auth_lock_secs = wait_sec;
            char info[64];
            snprintf(info, sizeof(info), "too many attempts, wait %ds", app->auth_lock_secs);
            gtk_label_set_text(GTK_LABEL(app->w.auth_err), info);
            app->auth_lock_timer_id = g_timeout_add(1000, ui_auth_lock_tick, app);
        } else {
            char info[MAX_TEXT + 32];
            snprintf(info, sizeof(info), "%s", rep.text[0] != '\0' ? rep.text : "Auth failed");
            gtk_label_set_text(GTK_LABEL(app->w.auth_err), info);
        }
        gtk_entry_set_text(GTK_ENTRY(app->w.auth_pass), "");
        gtk_widget_grab_focus(app->w.auth_pass);
    }
}

static void on_login_clicked(GtkWidget *widget, gpointer data) {
    (void)widget;
    do_auth((DsGuiApp *)data, 1);
}

static void on_register_clicked(GtkWidget *widget, gpointer data) {
    (void)widget;
    do_auth((DsGuiApp *)data, 0);
}

static void on_auth_user_activate(GtkWidget *widget, gpointer data) {
    (void)widget;
    DsGuiApp *app = (DsGuiApp *)data;
    gtk_widget_grab_focus(app->w.auth_pass);
}

static void on_auth_pass_activate(GtkWidget *widget, gpointer data) {
    (void)widget;
    do_auth((DsGuiApp *)data, 1);
}

static void on_logout_clicked(GtkWidget *widget, gpointer data) {
    (void)widget;
    DsGuiApp *app = (DsGuiApp *)data;

    if (app->w.menu_popover != NULL) {
        gtk_popover_popdown(GTK_POPOVER(app->w.menu_popover));
    }

    save_current_client_config(app);
    send_logout(app);
    ui_set_connected_state(app, 0, "", 0, 0);
}

static gboolean on_window_configure(GtkWidget *widget, GdkEventConfigure *event, gpointer data) {
    DsGuiApp *app = (DsGuiApp *)data;
    if (app == NULL || widget == NULL || event == NULL) {
        return FALSE;
    }
    if (event->window != gtk_widget_get_window(widget)) {
        return FALSE;
    }
    int w = 0;
    int h = 0;
    gtk_window_get_size(GTK_WINDOW(widget), &w, &h);
    if (w <= 0 || h <= 0) {
        return FALSE;
    }

    if (!app->in_chat_mode || g_get_monotonic_time() < app->geom_lock_until) {
        return FALSE;
    }
    if (app->manual_font_size <= 0) {
        apply_font_size(app, compute_auto_font_size(w, h));
    }
    update_chat_column_margins(app, w);
    capture_chat_geometry_from_window(app);
    schedule_client_config_save(app);
    return FALSE;
}

static gboolean on_window_delete_event(GtkWidget *widget, GdkEvent *event, gpointer data) {
    (void)widget;
    (void)event;
    save_current_client_config((DsGuiApp *)data);
    return FALSE;
}

static void on_window_destroy(GtkWidget *widget, gpointer data) {
    (void)widget;
    DsGuiApp *app = (DsGuiApp *)data;

    app->w.chat_view = NULL;
    app->w.chat_header = NULL;
    app->w.auth_err = NULL;
    app->w.menu_btn = NULL;
    app->w.menu_popover = NULL;
    app->w.acct_info_lbl = NULL;
    app->w.scale_combo = NULL;
    app->w.chat_menu_btn = NULL;
    app->w.mi_search = NULL;
    app->w.mi_enc_info = NULL;
    app->w.mi_room_info = NULL;
    app->w.pin_bar = NULL;
    app->w.pin_lbl = NULL;
    app->w.pin_close = NULL;
    app->w.search_bar = NULL;
    app->w.search_entry = NULL;
    app->w.search_count_lbl = NULL;
    app->w.mi_leave = NULL;
    app->w.mi_delete = NULL;
    app->w.new_chat_btn = NULL;
    app->w.msg_entry = NULL;
    app->w.send_btn = NULL;
    app->w.file_btn = NULL;
    app->w.theme_combo = NULL;
    app->w.compose_bar = NULL;
    app->w.compose_lbl = NULL;
    app->w.mi_msg_reply = NULL;
    app->w.mi_msg_edit = NULL;
    app->w.mi_msg_delete = NULL;
    app->w.mi_msg_pin = NULL;
    app->w.users_list = NULL;
    app->w.users_lbl = NULL;
    app->w.rooms_list = NULL;
    app->w.rooms_lbl = NULL;
    app->w.room_entry = NULL;
    app->w.join_btn = NULL;
    app->w.tab_users = NULL;
    app->w.tab_rooms = NULL;
    app->w.sidebar_stack = NULL;
    app->w.sidebar = NULL;

    if (app->typing_timer_id > 0) {
        if (g_main_context_find_source_by_id(NULL, app->typing_timer_id) != NULL) {
            g_source_remove(app->typing_timer_id);
        }
        app->typing_timer_id = 0;
    }

    ui_stop_auth_lock_timer(app);
    cancel_pending_geom_restore(app);
    cancel_pending_geom_save(app);
    send_logout(app);

    if (app->w.chat_menu != NULL) {
        gtk_widget_destroy(app->w.chat_menu);
        app->w.chat_menu = NULL;
    }
    if (app->w.msg_menu != NULL) {
        gtk_widget_destroy(app->w.msg_menu);
        app->w.msg_menu = NULL;
    }
    if (app->w.attach_menu != NULL) {
        gtk_widget_destroy(app->w.attach_menu);
        app->w.attach_menu = NULL;
    }
    app->running = 0;
    gtk_main_quit();
}

static void build_ui(DsGuiApp *app) {
    app->sys_buf = create_chat_buffer(app);

    app->w.window = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_window_set_title(GTK_WINDOW(app->w.window), "DeepSpeak");
    gtk_window_set_default_size(GTK_WINDOW(app->w.window), 420, 400);
    gtk_window_set_position(GTK_WINDOW(app->w.window), GTK_WIN_POS_CENTER);
    g_signal_connect(app->w.window, "destroy", G_CALLBACK(on_window_destroy), app);
    g_signal_connect(app->w.window, "delete-event", G_CALLBACK(on_window_delete_event), app);
    g_signal_connect(app->w.window, "configure-event", G_CALLBACK(on_window_configure), app);

    app->w.main_stack = gtk_stack_new();
    gtk_stack_set_homogeneous(GTK_STACK(app->w.main_stack), FALSE);
    gtk_stack_set_transition_type(GTK_STACK(app->w.main_stack), GTK_STACK_TRANSITION_TYPE_CROSSFADE);
    gtk_stack_set_transition_duration(GTK_STACK(app->w.main_stack), 150);
    gtk_container_add(GTK_CONTAINER(app->w.window), app->w.main_stack);

    /* Auth screen */
    GtkWidget *auth_outer = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_widget_set_halign(auth_outer, GTK_ALIGN_CENTER);
    gtk_widget_set_valign(auth_outer, GTK_ALIGN_CENTER);

    GtkWidget *auth_card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 12);
    gtk_widget_set_size_request(auth_card, 340, -1);
    gtk_style_context_add_class(gtk_widget_get_style_context(auth_card), "auth-card");

    GtkWidget *auth_title = gtk_label_new("DeepSpeak");
    gtk_style_context_add_class(gtk_widget_get_style_context(auth_title), "auth-title");
    gtk_box_pack_start(GTK_BOX(auth_card), auth_title, FALSE, FALSE, 0);

    GtkWidget *auth_sub = gtk_label_new("Sign in or create a new account");
    gtk_style_context_add_class(gtk_widget_get_style_context(auth_sub), "auth-hint");
    gtk_box_pack_start(GTK_BOX(auth_card), auth_sub, FALSE, FALSE, 4);

    app->w.auth_user = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(app->w.auth_user), "Username");
    gtk_entry_set_max_length(GTK_ENTRY(app->w.auth_user), MAX_NAME - 1);
    g_signal_connect(app->w.auth_user, "activate", G_CALLBACK(on_auth_user_activate), app);
    gtk_box_pack_start(GTK_BOX(auth_card), app->w.auth_user, FALSE, FALSE, 0);

    app->w.auth_pass = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(app->w.auth_pass), "Password");
    gtk_entry_set_max_length(GTK_ENTRY(app->w.auth_pass), MAX_PASS - 1);
    gtk_entry_set_visibility(GTK_ENTRY(app->w.auth_pass), FALSE);
    gtk_entry_set_invisible_char(GTK_ENTRY(app->w.auth_pass), 0x2022);
    g_signal_connect(app->w.auth_pass, "activate", G_CALLBACK(on_auth_pass_activate), app);
    gtk_box_pack_start(GTK_BOX(auth_card), app->w.auth_pass, FALSE, FALSE, 0);

    GtkWidget *auth_btns = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    gtk_box_set_homogeneous(GTK_BOX(auth_btns), TRUE);

    app->w.login_btn = gtk_button_new_with_label("Log In");
    g_signal_connect(app->w.login_btn, "clicked", G_CALLBACK(on_login_clicked), app);

    app->w.reg_btn = gtk_button_new_with_label("Register");
    gtk_style_context_add_class(gtk_widget_get_style_context(app->w.reg_btn), "tab-btn");
    g_signal_connect(app->w.reg_btn, "clicked", G_CALLBACK(on_register_clicked), app);

    gtk_box_pack_start(GTK_BOX(auth_btns), app->w.login_btn, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(auth_btns), app->w.reg_btn, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(auth_card), auth_btns, FALSE, FALSE, 4);

    app->w.auth_err = gtk_label_new("");
    gtk_label_set_line_wrap(GTK_LABEL(app->w.auth_err), TRUE);
    gtk_style_context_add_class(gtk_widget_get_style_context(app->w.auth_err), "auth-err");
    gtk_box_pack_start(GTK_BOX(auth_card), app->w.auth_err, FALSE, FALSE, 0);

    if (app->srv_cfg.allow_debug_users) {
        GtkWidget *dbg_hint = gtk_label_new("Debug accounts: user* with debug password");
        gtk_style_context_add_class(gtk_widget_get_style_context(dbg_hint), "auth-hint");
        gtk_box_pack_start(GTK_BOX(auth_card), dbg_hint, FALSE, FALSE, 0);
    }

    gtk_box_pack_start(GTK_BOX(auth_outer), auth_card, FALSE, FALSE, 0);
    gtk_stack_add_named(GTK_STACK(app->w.main_stack), auth_outer, "auth");

    /* Chat screen */
    GtkWidget *root = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_set_margin_top(root, 12);
    gtk_widget_set_margin_bottom(root, 12);
    gtk_widget_set_margin_start(root, 12);
    gtk_widget_set_margin_end(root, 12);

    GtkWidget *top_bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);

    app->w.menu_btn = gtk_button_new_with_label("☰");
    gtk_widget_set_tooltip_text(app->w.menu_btn, "Menu");
    gtk_style_context_add_class(gtk_widget_get_style_context(app->w.menu_btn), "tab-btn");
    g_signal_connect(app->w.menu_btn, "clicked", G_CALLBACK(on_menu_btn_clicked), app);

    app->w.menu_popover = gtk_popover_new(app->w.menu_btn);
    GtkWidget *pop_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_widget_set_size_request(pop_box, 220, -1);

    app->w.acct_info_lbl = gtk_label_new("Not logged in");
    gtk_widget_set_halign(app->w.acct_info_lbl, GTK_ALIGN_START);
    gtk_style_context_add_class(gtk_widget_get_style_context(app->w.acct_info_lbl), "acct-info");
    gtk_box_pack_start(GTK_BOX(pop_box), app->w.acct_info_lbl, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(pop_box), gtk_separator_new(GTK_ORIENTATION_HORIZONTAL), FALSE, FALSE, 0);

    GtkWidget *scale_lbl = gtk_label_new("Scale");
    gtk_widget_set_halign(scale_lbl, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(pop_box), scale_lbl, FALSE, FALSE, 0);

    app->w.scale_combo = gtk_combo_box_text_new();
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->w.scale_combo), "Auto");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->w.scale_combo), "Small (10pt)");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->w.scale_combo), "Normal (12pt)");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->w.scale_combo), "Large (14pt)");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->w.scale_combo), "XL (16pt)");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->w.scale_combo), "XXL (18pt)");
    gtk_combo_box_set_active(GTK_COMBO_BOX(app->w.scale_combo), 0);
    g_signal_connect(app->w.scale_combo, "changed", G_CALLBACK(on_scale_changed), app);
    gtk_box_pack_start(GTK_BOX(pop_box), app->w.scale_combo, FALSE, FALSE, 0);

    GtkWidget *theme_lbl = gtk_label_new("Theme");
    gtk_widget_set_halign(theme_lbl, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(pop_box), theme_lbl, FALSE, FALSE, 0);

    app->w.theme_combo = gtk_combo_box_text_new();
    int nthemes = (g_theme_count < ds_theme_name_count) ? g_theme_count : ds_theme_name_count;
    for (int i = 0; i < nthemes; i++) {
        gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->w.theme_combo), ds_theme_names[i]);
    }
    gtk_combo_box_set_active(GTK_COMBO_BOX(app->w.theme_combo), app->theme_idx);
    g_signal_connect(app->w.theme_combo, "changed", G_CALLBACK(on_theme_changed), app);
    gtk_box_pack_start(GTK_BOX(pop_box), app->w.theme_combo, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(pop_box), gtk_separator_new(GTK_ORIENTATION_HORIZONTAL), FALSE, FALSE, 0);

    app->w.logout_btn = gtk_button_new_with_label("Logout");
    gtk_style_context_add_class(gtk_widget_get_style_context(app->w.logout_btn), "leave-btn");
    g_signal_connect(app->w.logout_btn, "clicked", G_CALLBACK(on_logout_clicked), app);
    gtk_box_pack_start(GTK_BOX(pop_box), app->w.logout_btn, FALSE, FALSE, 0);

    gtk_widget_show_all(pop_box);
    gtk_container_add(GTK_CONTAINER(app->w.menu_popover), pop_box);

    app->w.status_lbl = gtk_label_new("DeepSpeak");
    gtk_widget_set_halign(app->w.status_lbl, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(top_bar), app->w.menu_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(top_bar), app->w.status_lbl, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(root), top_bar, FALSE, FALSE, 0);

    GtkWidget *mid_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    GtkWidget *chat_col = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);

    GtkWidget *header_bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);
    app->w.chat_header = gtk_label_new("★ System");
    gtk_widget_set_halign(app->w.chat_header, GTK_ALIGN_START);

    app->w.chat_menu = gtk_menu_new();
    app->w.mi_search = gtk_menu_item_new_with_label("🔍  Search");
    g_signal_connect(app->w.mi_search, "activate", G_CALLBACK(on_search_menu_activate), app);

    app->w.mi_enc_info = gtk_menu_item_new_with_label("🔒  Encryption Info");
    g_signal_connect(app->w.mi_enc_info, "activate", G_CALLBACK(on_enc_info_activate), app);
    gtk_menu_shell_append(GTK_MENU_SHELL(app->w.chat_menu), app->w.mi_enc_info);

    app->w.mi_room_info = gtk_menu_item_new_with_label("👥  Members & Info");
    g_signal_connect(app->w.mi_room_info, "activate", G_CALLBACK(on_room_info_activate), app);
    gtk_menu_shell_append(GTK_MENU_SHELL(app->w.chat_menu), app->w.mi_room_info);
    gtk_menu_shell_append(GTK_MENU_SHELL(app->w.chat_menu), app->w.mi_search);
    app->w.mi_leave = gtk_menu_item_new_with_label("Leave Room");
    app->w.mi_delete = gtk_menu_item_new_with_label("Delete Chat");
    g_signal_connect(app->w.mi_leave, "activate", G_CALLBACK(on_leave_room_clicked), app);
    g_signal_connect(app->w.mi_delete, "activate", G_CALLBACK(on_delete_clicked), app);
    gtk_menu_shell_append(GTK_MENU_SHELL(app->w.chat_menu), app->w.mi_leave);
    gtk_menu_shell_append(GTK_MENU_SHELL(app->w.chat_menu), app->w.mi_delete);

    app->w.chat_menu_btn = gtk_button_new_with_label("⋮");
    gtk_widget_set_tooltip_text(app->w.chat_menu_btn, "Chat options");
    gtk_style_context_add_class(gtk_widget_get_style_context(app->w.chat_menu_btn), "tab-btn");
    g_signal_connect(app->w.chat_menu_btn, "clicked", G_CALLBACK(on_chat_menu_clicked), app);

    gtk_box_pack_start(GTK_BOX(header_bar), app->w.chat_header, TRUE, TRUE, 0);
    gtk_box_pack_end(GTK_BOX(header_bar), app->w.chat_menu_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(chat_col), header_bar, FALSE, FALSE, 0);

    app->w.pin_bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_style_context_add_class(gtk_widget_get_style_context(app->w.pin_bar), "pin-bar");
    app->w.pin_lbl = gtk_label_new("");
    gtk_widget_set_halign(app->w.pin_lbl, GTK_ALIGN_START);
    gtk_label_set_ellipsize(GTK_LABEL(app->w.pin_lbl), PANGO_ELLIPSIZE_END);
    app->w.pin_close = gtk_button_new_with_label("✕");
    gtk_widget_set_tooltip_text(app->w.pin_close, "Unpin message");
    gtk_style_context_add_class(gtk_widget_get_style_context(app->w.pin_close), "tab-btn");
    g_signal_connect(app->w.pin_close, "clicked", G_CALLBACK(on_unpin_clicked), app);
    gtk_box_pack_start(GTK_BOX(app->w.pin_bar), app->w.pin_lbl, TRUE, TRUE, 0);
    gtk_box_pack_end(GTK_BOX(app->w.pin_bar), app->w.pin_close, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(chat_col), app->w.pin_bar, FALSE, FALSE, 0);

    app->w.search_bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    app->w.search_entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(app->w.search_entry), "Search in chat...");
    g_signal_connect(app->w.search_entry, "changed", G_CALLBACK(on_search_entry_changed), app);
    g_signal_connect(app->w.search_entry, "activate", G_CALLBACK(on_search_prev_clicked), app);
    g_signal_connect(app->w.search_entry, "key-press-event", G_CALLBACK(on_search_entry_key_press), app);

    app->w.search_count_lbl = gtk_label_new("");

    GtkWidget *s_prev = gtk_button_new_with_label("▲");
    gtk_widget_set_tooltip_text(s_prev, "Previous match");
    gtk_style_context_add_class(gtk_widget_get_style_context(s_prev), "tab-btn");
    g_signal_connect(s_prev, "clicked", G_CALLBACK(on_search_prev_clicked), app);

    GtkWidget *s_next = gtk_button_new_with_label("▼");
    gtk_widget_set_tooltip_text(s_next, "Next match");
    gtk_style_context_add_class(gtk_widget_get_style_context(s_next), "tab-btn");
    g_signal_connect(s_next, "clicked", G_CALLBACK(on_search_next_clicked), app);

    GtkWidget *s_close = gtk_button_new_with_label("✕");
    gtk_widget_set_tooltip_text(s_close, "Close search");
    gtk_style_context_add_class(gtk_widget_get_style_context(s_close), "tab-btn");
    g_signal_connect(s_close, "clicked", G_CALLBACK(on_search_close_clicked), app);

    gtk_box_pack_start(GTK_BOX(app->w.search_bar), app->w.search_entry, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(app->w.search_bar), app->w.search_count_lbl, FALSE, FALSE, 4);
    gtk_box_pack_start(GTK_BOX(app->w.search_bar), s_prev, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(app->w.search_bar), s_next, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(app->w.search_bar), s_close, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(chat_col), app->w.search_bar, FALSE, FALSE, 0);

    GtkWidget *scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(scroll), GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);

    app->w.chat_view = gtk_text_view_new_with_buffer(app->sys_buf);
    gtk_text_view_set_editable(GTK_TEXT_VIEW(app->w.chat_view), FALSE);
    gtk_text_view_set_cursor_visible(GTK_TEXT_VIEW(app->w.chat_view), FALSE);
    gtk_text_view_set_wrap_mode(GTK_TEXT_VIEW(app->w.chat_view), GTK_WRAP_WORD_CHAR);
    g_signal_connect(app->w.chat_view, "button-press-event", G_CALLBACK(on_chat_view_button_press), app);
    gtk_text_view_set_left_margin(GTK_TEXT_VIEW(app->w.chat_view), 10);
    gtk_text_view_set_right_margin(GTK_TEXT_VIEW(app->w.chat_view), 10);
    gtk_text_view_set_top_margin(GTK_TEXT_VIEW(app->w.chat_view), 8);
    gtk_text_view_set_bottom_margin(GTK_TEXT_VIEW(app->w.chat_view), 8);

    gtk_container_add(GTK_CONTAINER(scroll), app->w.chat_view);
    gtk_box_pack_start(GTK_BOX(chat_col), scroll, TRUE, TRUE, 0);

    app->w.msg_menu = gtk_menu_new();
    app->w.mi_msg_reply = gtk_menu_item_new_with_label("↩  Reply");
    app->w.mi_msg_edit = gtk_menu_item_new_with_label("✏  Edit");
    app->w.mi_msg_delete = gtk_menu_item_new_with_label("🗑  Delete");
    g_signal_connect(app->w.mi_msg_reply, "activate", G_CALLBACK(on_msg_reply_activate), app);
    g_signal_connect(app->w.mi_msg_edit, "activate", G_CALLBACK(on_msg_edit_activate), app);
    g_signal_connect(app->w.mi_msg_delete, "activate", G_CALLBACK(on_msg_delete_activate), app);
    gtk_menu_shell_append(GTK_MENU_SHELL(app->w.msg_menu), app->w.mi_msg_reply);
    gtk_menu_shell_append(GTK_MENU_SHELL(app->w.msg_menu), app->w.mi_msg_edit);

    app->w.mi_msg_pin = gtk_menu_item_new_with_label("📌  Pin");
    g_signal_connect(app->w.mi_msg_pin, "activate", G_CALLBACK(on_msg_pin_activate), app);
    gtk_menu_shell_append(GTK_MENU_SHELL(app->w.msg_menu), app->w.mi_msg_pin);
    gtk_menu_shell_append(GTK_MENU_SHELL(app->w.msg_menu), app->w.mi_msg_delete);
    gtk_box_pack_start(GTK_BOX(mid_box), chat_col, TRUE, TRUE, 0);

    GtkWidget *sidebar = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    app->w.sidebar = sidebar;
    gtk_widget_set_size_request(sidebar, 210, -1);

    GtkWidget *tab_bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_box_set_homogeneous(GTK_BOX(tab_bar), TRUE);

    app->w.tab_users = gtk_button_new_with_label("Users");
    gtk_style_context_add_class(gtk_widget_get_style_context(app->w.tab_users), "tab-btn");
    g_signal_connect(app->w.tab_users, "clicked", G_CALLBACK(on_tab_users_clicked), app);

    app->w.tab_rooms = gtk_button_new_with_label("Rooms");
    gtk_style_context_add_class(gtk_widget_get_style_context(app->w.tab_rooms), "tab-btn");
    g_signal_connect(app->w.tab_rooms, "clicked", G_CALLBACK(on_tab_rooms_clicked), app);

    gtk_box_pack_start(GTK_BOX(tab_bar), app->w.tab_users, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(tab_bar), app->w.tab_rooms, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(sidebar), tab_bar, FALSE, FALSE, 0);

    app->w.sidebar_stack = gtk_stack_new();
    gtk_stack_set_transition_type(GTK_STACK(app->w.sidebar_stack), GTK_STACK_TRANSITION_TYPE_NONE);

    GtkWidget *users_page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    app->w.users_lbl = gtk_label_new("Online (0)");
    gtk_widget_set_halign(app->w.users_lbl, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(users_page), app->w.users_lbl, FALSE, FALSE, 0);

    GtkWidget *users_scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(users_scroll), GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);

    app->w.users_list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(app->w.users_list), GTK_SELECTION_SINGLE);
    g_signal_connect(app->w.users_list, "row-selected", G_CALLBACK(on_user_row_selected), app);

    gtk_container_add(GTK_CONTAINER(users_scroll), app->w.users_list);
    gtk_box_pack_start(GTK_BOX(users_page), users_scroll, TRUE, TRUE, 0);
    gtk_stack_add_named(GTK_STACK(app->w.sidebar_stack), users_page, "users");

    GtkWidget *rooms_page = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6);
    GtkWidget *join_bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 4);

    app->w.room_entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(app->w.room_entry), "room");
    gtk_entry_set_max_length(GTK_ENTRY(app->w.room_entry), MAX_NAME - 2);
    gtk_entry_set_width_chars(GTK_ENTRY(app->w.room_entry), 10);
    g_signal_connect(app->w.room_entry, "activate", G_CALLBACK(on_join_room_clicked), app);

    app->w.join_btn = gtk_button_new_with_label("Join");
    g_signal_connect(app->w.join_btn, "clicked", G_CALLBACK(on_join_room_clicked), app);

    gtk_box_pack_start(GTK_BOX(join_bar), app->w.room_entry, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(join_bar), app->w.join_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(rooms_page), join_bar, FALSE, FALSE, 0);

    app->w.rooms_lbl = gtk_label_new("Active rooms (0)");
    gtk_widget_set_halign(app->w.rooms_lbl, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(rooms_page), app->w.rooms_lbl, FALSE, FALSE, 0);

    GtkWidget *rooms_scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(rooms_scroll), GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);

    app->w.rooms_list = gtk_list_box_new();
    gtk_list_box_set_selection_mode(GTK_LIST_BOX(app->w.rooms_list), GTK_SELECTION_SINGLE);
    g_signal_connect(app->w.rooms_list, "row-selected", G_CALLBACK(on_room_row_selected), app);

    gtk_container_add(GTK_CONTAINER(rooms_scroll), app->w.rooms_list);
    gtk_box_pack_start(GTK_BOX(rooms_page), rooms_scroll, TRUE, TRUE, 0);
    gtk_stack_add_named(GTK_STACK(app->w.sidebar_stack), rooms_page, "rooms");

    gtk_box_pack_start(GTK_BOX(sidebar), app->w.sidebar_stack, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(mid_box), sidebar, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(root), mid_box, TRUE, TRUE, 0);

    app->w.compose_bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    gtk_style_context_add_class(gtk_widget_get_style_context(app->w.compose_bar), "compose-bar");
    app->w.compose_lbl = gtk_label_new("");
    gtk_widget_set_halign(app->w.compose_lbl, GTK_ALIGN_START);
    gtk_label_set_ellipsize(GTK_LABEL(app->w.compose_lbl), PANGO_ELLIPSIZE_END);
    GtkWidget *c_close = gtk_button_new_with_label("✕");
    gtk_style_context_add_class(gtk_widget_get_style_context(c_close), "tab-btn");
    g_signal_connect(c_close, "clicked", G_CALLBACK(on_compose_cancel_clicked), app);
    gtk_box_pack_start(GTK_BOX(app->w.compose_bar), app->w.compose_lbl, TRUE, TRUE, 0);
    gtk_box_pack_end(GTK_BOX(app->w.compose_bar), c_close, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(root), app->w.compose_bar, FALSE, FALSE, 0);

    GtkWidget *bottom_bar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 8);

    app->w.new_chat_btn = gtk_button_new_with_label("+");
    gtk_widget_set_tooltip_text(app->w.new_chat_btn, "New chat or #room");
    gtk_style_context_add_class(gtk_widget_get_style_context(app->w.new_chat_btn), "tab-btn");
    g_signal_connect(app->w.new_chat_btn, "clicked", G_CALLBACK(on_new_chat_clicked), app);

    app->w.attach_menu = gtk_menu_new();
    GtkWidget *mi_photo = gtk_menu_item_new_with_label("📷  Photo");
    GtkWidget *mi_file = gtk_menu_item_new_with_label("📄  File");
    g_signal_connect(mi_photo, "activate", G_CALLBACK(on_menu_attach_photo), app);
    g_signal_connect(mi_file, "activate", G_CALLBACK(on_menu_attach_file), app);
    gtk_menu_shell_append(GTK_MENU_SHELL(app->w.attach_menu), mi_photo);
    gtk_menu_shell_append(GTK_MENU_SHELL(app->w.attach_menu), mi_file);

    app->w.file_btn = gtk_button_new_with_label("📎");
    gtk_widget_set_tooltip_text(app->w.file_btn, "Attach photo or file");
    gtk_style_context_add_class(gtk_widget_get_style_context(app->w.file_btn), "tab-btn");
    g_signal_connect(app->w.file_btn, "clicked", G_CALLBACK(on_attach_clicked), app);

    app->w.msg_entry = gtk_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(app->w.msg_entry), "Select a chat or click '+' to start...");
    gtk_entry_set_max_length(GTK_ENTRY(app->w.msg_entry), MAX_TEXT - 1);
    g_signal_connect(app->w.msg_entry, "activate", G_CALLBACK(on_send_clicked), app);
    g_signal_connect(app->w.msg_entry, "changed", G_CALLBACK(on_msg_entry_changed), app);
    g_signal_connect(app->w.msg_entry, "key-press-event", G_CALLBACK(on_msg_entry_key_press), app);

    app->w.send_btn = gtk_button_new_with_label("Send");
    g_signal_connect(app->w.send_btn, "clicked", G_CALLBACK(on_send_clicked), app);

    gtk_box_pack_start(GTK_BOX(bottom_bar), app->w.new_chat_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(bottom_bar), app->w.file_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(bottom_bar), app->w.msg_entry, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(bottom_bar), app->w.send_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(root), bottom_bar, FALSE, FALSE, 0);
    gtk_stack_add_named(GTK_STACK(app->w.main_stack), root, "chat");

    apply_theme(app, app->theme_idx);
    gtk_widget_show_all(app->w.window);
    ui_select_sidebar_tab(app, "users");
    ui_set_connected_state(app, 0, "", 0, 0);

    app->typing_timer_id = g_timeout_add(1000, ui_typing_tick, app);
}

DsGuiApp *ds_gui_app_create(void) {
    DsGuiApp *app = calloc(1, sizeof(*app));
    if (app == NULL) {
        return NULL;
    }
    app->running = 1;
    app->conn = NULL;
    app->next_msg_id = 1;
    app->font_size = 11;
    app->chat_col_margin = 140;
    app->search_cur = -1;
    pthread_mutex_init(&app->mtx, NULL);
    pthread_mutex_init(&app->img_mtx, NULL);
    pthread_cond_init(&app->img_cv, NULL);
    return app;
}

static void print_gui_usage(const char *prog) {
    printf("Usage: %s [-d|--detach] [--connect <host:port|tls://host:port|tcp://host:port|unix:///path>] "
           "[--tls-ca <path>] [--tls-pin <sha256>] [--tls-trust]\n", prog);
}

int ds_gui_app_run(DsGuiApp *app, int argc, char *argv[]) {
    if (app == NULL) {
        return 1;
    }

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_gui_usage(argv[0]);
            return 0;
        }
    }

    signal(SIGPIPE, SIG_IGN);
    const char *gdk_env = getenv("GDK_BACKEND");
    const char *disp_env = getenv("DISPLAY");
    if ((gdk_env == NULL || gdk_env[0] == '\0') && disp_env != NULL && disp_env[0] != '\0') {
        /*
         * Wayland xdg-shell forbids reading/setting global window coordinates
         * (gtk_window_get_position / gtk_window_move). Prefer X11/XWayland when
         * available so each user's window position persists across restarts.
         */
        gdk_set_allowed_backends("x11,wayland");
    }
    gtk_init(&argc, &argv);

    if (e2e_init() != 0) {
        fprintf(stderr, "Failed to initialize libsodium.\n");
        return 1;
    }

    server_config_load_auto(&app->srv_cfg);

    const char *cli_ep = NULL;
    struct ds_tls_client_opts tls_opts;
    memset(&tls_opts, 0, sizeof(tls_opts));
    tls_opts.allow_tofu = 1;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--connect") == 0 && i + 1 < argc) {
            cli_ep = argv[++i];
        } else if (strncmp(argv[i], "--connect=", 10) == 0 && argv[i][10] != '\0') {
            cli_ep = argv[i] + 10;
        } else if (strcmp(argv[i], "--tls-ca") == 0 && i + 1 < argc) {
            tls_opts.ca_file = argv[++i];
        } else if (strncmp(argv[i], "--tls-ca=", 9) == 0 && argv[i][9] != '\0') {
            tls_opts.ca_file = argv[i] + 9;
        } else if (strcmp(argv[i], "--tls-pin") == 0 && i + 1 < argc) {
            tls_opts.pin_hex = argv[++i];
        } else if (strncmp(argv[i], "--tls-pin=", 10) == 0 && argv[i][10] != '\0') {
            tls_opts.pin_hex = argv[i] + 10;
        } else if (strcmp(argv[i], "--tls-trust") == 0) {
            tls_opts.trust_new = 1;
        } else if (strcmp(argv[i], "-d") == 0 || strcmp(argv[i], "--detach") == 0) {
            /* handled before gtk_init in main() */
        } else if (argv[i][0] != '-' && cli_ep == NULL) {
            cli_ep = argv[i];
        }
    }

    if (tls_opts.ca_file == NULL && app->srv_cfg.tls_ca[0] != '\0') {
        tls_opts.ca_file = app->srv_cfg.tls_ca;
    }
    if (tls_opts.pin_hex == NULL && app->srv_cfg.tls_pin[0] != '\0') {
        tls_opts.pin_hex = app->srv_cfg.tls_pin;
    }
    if (tls_opts.ca_file != NULL || tls_opts.pin_hex != NULL) {
        tls_opts.allow_tofu = 0;
    }

    char endpoint[CFG_PATH_MAX];
    ds_resolve_client_endpoint(&app->srv_cfg, cli_ep, endpoint, sizeof(endpoint));

    while (app->conn == NULL) {
        tls_opts.err_buf[0] = '\0';
        app->conn = ds_conn_connect_tls(endpoint, 5000, &tls_opts);
        if (app->conn != NULL) {
            break;
        }

        GtkWidget *dlg = gtk_dialog_new_with_buttons(
            "DeepSpeak — Connect to Server",
            NULL,
            GTK_DIALOG_MODAL,
            "_Quit", GTK_RESPONSE_CANCEL,
            "_Connect", GTK_RESPONSE_ACCEPT,
            NULL
        );
        gtk_dialog_set_default_response(GTK_DIALOG(dlg), GTK_RESPONSE_ACCEPT);

        GtkWidget *area = gtk_dialog_get_content_area(GTK_DIALOG(dlg));
        gtk_container_set_border_width(GTK_CONTAINER(area), 12);
        gtk_box_set_spacing(GTK_BOX(area), 8);

        char msg_buf[512];
        const char *reason = (tls_opts.err_buf[0] != '\0') ? tls_opts.err_buf : strerror(errno);
        snprintf(msg_buf, sizeof(msg_buf),
                 "Cannot connect to server (%s): %s\nEnter endpoint (tls://host:port, tcp://host:port, or unix:///path):",
                 endpoint, reason);
        GtkWidget *lbl = gtk_label_new(msg_buf);
        gtk_label_set_line_wrap(GTK_LABEL(lbl), TRUE);
        gtk_box_pack_start(GTK_BOX(area), lbl, FALSE, FALSE, 0);

        GtkWidget *ep_entry = gtk_entry_new();
        gtk_entry_set_text(GTK_ENTRY(ep_entry), endpoint);
        gtk_entry_set_activates_default(GTK_ENTRY(ep_entry), TRUE);
        gtk_box_pack_start(GTK_BOX(area), ep_entry, FALSE, FALSE, 0);

        gtk_widget_show_all(area);
        gint resp = gtk_dialog_run(GTK_DIALOG(dlg));
        if (resp == GTK_RESPONSE_ACCEPT) {
            const char *txt = gtk_entry_get_text(GTK_ENTRY(ep_entry));
            if (txt != NULL && txt[0] != '\0') {
                snprintf(endpoint, sizeof(endpoint), "%.*s", CFG_PATH_MAX - 1, txt);
            }
            gtk_widget_destroy(dlg);
        } else {
            gtk_widget_destroy(dlg);
            return 1;
        }
    }

    build_ui(app);

    pthread_t t_recv;
    pthread_t t_hb;
    pthread_t t_img;
    if (pthread_create(&t_recv, NULL, recv_worker, app) != 0) {
        app->running = 0;
        if (app->w.window != NULL && !gtk_widget_in_destruction(app->w.window)) {
            gtk_widget_destroy(app->w.window);
        }
        perror("pthread_create");
        return 1;
    }
    if (pthread_create(&t_hb, NULL, heartbeat_worker, app) != 0) {
        app->running = 0;
        ds_conn_close(app->conn);
        pthread_join(t_recv, NULL);
        if (app->w.window != NULL && !gtk_widget_in_destruction(app->w.window)) {
            gtk_widget_destroy(app->w.window);
        }
        perror("pthread_create");
        return 1;
    }
    if (pthread_create(&t_img, NULL, ds_gui_img_worker, app) != 0) {
        app->running = 0;
        ds_conn_close(app->conn);
        pthread_join(t_hb, NULL);
        pthread_join(t_recv, NULL);
        if (app->w.window != NULL && !gtk_widget_in_destruction(app->w.window)) {
            gtk_widget_destroy(app->w.window);
        }
        perror("pthread_create");
        return 1;
    }

    gtk_main();

    send_logout(app);
    app->running = 0;
    ds_conn_close(app->conn);
    ds_gui_img_worker_wake(app);
    pthread_join(t_img, NULL);
    pthread_join(t_hb, NULL);
    pthread_join(t_recv, NULL);
    return 0;
}

void ds_gui_app_destroy(DsGuiApp *app) {
    if (app == NULL) {
        return;
    }
    ds_gui_img_queue_clear(app);
    ds_conn_destroy(app->conn);
    app->conn = NULL;
    clear_all_dialogs(app);
    free(app->dialogs);
    app->dialogs = NULL;
    app->dialog_cap = 0;
    free(app->online_users);
    app->online_users = NULL;
    app->online_cap = 0;
    free(app->rooms_cache);
    app->rooms_cache = NULL;
    app->rooms_cache_cap = 0;
    e2e_zero(app->my_pk, sizeof(app->my_pk));
    e2e_zero(app->my_sk, sizeof(app->my_sk));
    if (app->css_provider != NULL) {
        g_object_unref(app->css_provider);
        app->css_provider = NULL;
    }
    if (app->sys_buf != NULL) {
        g_object_unref(app->sys_buf);
        app->sys_buf = NULL;
    }
    pthread_cond_destroy(&app->img_cv);
    pthread_mutex_destroy(&app->img_mtx);
    pthread_mutex_destroy(&app->mtx);
    free(app);
}

int main(int argc, char *argv[]) {
    int detach = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) {
            print_gui_usage(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "-d") == 0 || strcmp(argv[i], "--detach") == 0) {
            detach = 1;
        }
    }

    if (detach) {
        pid_t pid = fork();
        if (pid < 0) {
            perror("fork");
            return 1;
        }
        if (pid > 0) {
            return 0;
        }
        setsid();
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                close(devnull);
            }
        }
    }

    DsGuiApp *app = ds_gui_app_create();
    if (app == NULL) {
        fprintf(stderr, "Failed to allocate GUI application context.\n");
        return 1;
    }
    int rc = ds_gui_app_run(app, argc, argv);
    ds_gui_app_destroy(app);
    return rc;
}
