#define _DEFAULT_SOURCE

#include "gui/gui_app.h"

#include <stdio.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/msg.h>

const struct ui_theme g_themes[] = {
    {
        "Catppuccin Mocha",
        "#1e1e2e", "#cdd6f4", "#313244", "#45475a",
        "#89b4fa", "#b4befe", "#11111b", "#313244",
        "#7f849c", "#181825", "#313244", "#45475a", "#ffffff",
        "#f38ba8", "#eba0ac",
        "#89dceb", "#a6e3a1", "#89b4fa", "#f9e2af", "#f38ba8", "#94e2d5",
        "#a6e3a1", "#f9e2af"
    },
    {
        "Nord Dark",
        "#2e3440", "#eceff4", "#3b4252", "#4c566a",
        "#88c0d0", "#8fbcbb", "#2e3440", "#3b4252",
        "#7b88a1", "#242933", "#3b4252", "#4c566a", "#ffffff",
        "#bf616a", "#d08770",
        "#88c0d0", "#a3be8c", "#81a1c1", "#ebcb8b", "#bf616a", "#8fbcbb",
        "#a3be8c", "#ebcb8b"
    },
    {
        "Gruvbox Dark",
        "#282828", "#ebdbb2", "#3c3836", "#504945",
        "#fabd2f", "#fe8019", "#1d2021", "#3c3836",
        "#928374", "#1d2021", "#3c3836", "#504945", "#fbf1c7",
        "#fb4934", "#cc241d",
        "#83a598", "#b8bb26", "#8ec07c", "#fabd2f", "#fb4934", "#fe8019",
        "#b8bb26", "#fabd2f"
    },
    {
        "Tokyo Night",
        "#1a1b26", "#c0caf5", "#24283b", "#414868",
        "#7aa2f7", "#bb9af7", "#15161e", "#24283b",
        "#787c99", "#16161e", "#24283b", "#414868", "#ffffff",
        "#f7768e", "#ff9e64",
        "#7dcfff", "#9ece6a", "#7aa2f7", "#e0af68", "#f7768e", "#2ac3de",
        "#9ece6a", "#e0af68"
    },
    {
        "Cyber Dark",
        "#222426", "#f8f8f2", "#2e3236", "#494d52",
        "#a6e22e", "#66d9ef", "#1b1d1e", "#2e3236",
        "#75715e", "#1a1c1d", "#2e3236", "#494d52", "#ffffff",
        "#f92672", "#fd971f",
        "#66d9ef", "#a6e22e", "#ae81ff", "#e6db74", "#f92672", "#a6e22e",
        "#a6e22e", "#e6db74"
    }
};

const int g_theme_count = (int)(sizeof(g_themes) / sizeof(g_themes[0]));

const struct ui_theme *current_theme(const DsGuiApp *app) {
    if (app == NULL || app->theme_idx < 0 || app->theme_idx >= g_theme_count) {
        return &g_themes[0];
    }
    return &g_themes[app->theme_idx];
}

void apply_buffer_theme(const DsGuiApp *app, GtkTextBuffer *buf) {
    if (app == NULL || buf == NULL) {
        return;
    }
    const struct ui_theme *t = current_theme(app);
    GtkTextTagTable *table = gtk_text_buffer_get_tag_table(buf);
    GtkTextTag *tag;

    if ((tag = gtk_text_tag_table_lookup(table, "time")) != NULL) {
        g_object_set(tag, "foreground", t->muted, NULL);
    }
    if ((tag = gtk_text_tag_table_lookup(table, "quote")) != NULL) {
        g_object_set(tag, "foreground", t->muted, NULL);
    }
    if ((tag = gtk_text_tag_table_lookup(table, "edited")) != NULL) {
        g_object_set(tag, "foreground", t->muted, NULL);
    }
    if ((tag = gtk_text_tag_table_lookup(table, "incoming")) != NULL) {
        g_object_set(tag, "foreground", t->incoming, NULL);
    }
    if ((tag = gtk_text_tag_table_lookup(table, "outgoing")) != NULL) {
        g_object_set(tag, "foreground", t->outgoing, NULL);
    }
    if ((tag = gtk_text_tag_table_lookup(table, "ack")) != NULL) {
        g_object_set(tag, "foreground", t->ack, NULL);
    }
    if ((tag = gtk_text_tag_table_lookup(table, "warn")) != NULL) {
        g_object_set(tag, "foreground", t->warn, NULL);
    }
    if ((tag = gtk_text_tag_table_lookup(table, "err")) != NULL) {
        g_object_set(tag, "foreground", t->err, NULL);
    }
    if ((tag = gtk_text_tag_table_lookup(table, "sys")) != NULL) {
        g_object_set(tag, "foreground", t->sys, NULL);
    }
    if ((tag = gtk_text_tag_table_lookup(table, "search_hit")) != NULL) {
        g_object_set(tag, "background", t->row_sel_bg, "foreground", t->row_sel_fg, NULL);
    }
    if ((tag = gtk_text_tag_table_lookup(table, "search_cur")) != NULL) {
        g_object_set(tag, "background", t->accent, "foreground", t->btn_fg, NULL);
    }
    if ((tag = gtk_text_tag_table_lookup(table, "msg_in")) != NULL) {
        g_object_set(tag, "right-margin", app->chat_col_margin, NULL);
    }
    if ((tag = gtk_text_tag_table_lookup(table, "msg_out")) != NULL) {
        g_object_set(tag, "left-margin", app->chat_col_margin, NULL);
    }
}

GtkTextBuffer *create_chat_buffer(const DsGuiApp *app) {
    const struct ui_theme *t = current_theme(app);
    GtkTextBuffer *buf = gtk_text_buffer_new(NULL);
    gtk_text_buffer_create_tag(buf, "time", "foreground", t->muted, NULL);
    gtk_text_buffer_create_tag(buf, "quote", "foreground", t->muted, "style", PANGO_STYLE_ITALIC, NULL);
    gtk_text_buffer_create_tag(buf, "edited", "foreground", t->muted, "style", PANGO_STYLE_ITALIC, NULL);
    gtk_text_buffer_create_tag(buf, "incoming", "foreground", t->incoming, "weight", PANGO_WEIGHT_BOLD, NULL);
    gtk_text_buffer_create_tag(buf, "outgoing", "foreground", t->outgoing, "weight", PANGO_WEIGHT_BOLD, NULL);
    gtk_text_buffer_create_tag(buf, "ack", "foreground", t->ack, NULL);
    gtk_text_buffer_create_tag(buf, "warn", "foreground", t->warn, NULL);
    gtk_text_buffer_create_tag(buf, "err", "foreground", t->err, "weight", PANGO_WEIGHT_BOLD, NULL);
    gtk_text_buffer_create_tag(buf, "sys", "foreground", t->sys, NULL);
    gtk_text_buffer_create_tag(buf, "search_hit", "background", t->row_sel_bg, "foreground", t->row_sel_fg, NULL);
    gtk_text_buffer_create_tag(buf, "search_cur", "background", t->accent, "foreground", t->btn_fg, "weight", PANGO_WEIGHT_BOLD, NULL);

    gtk_text_buffer_create_tag(buf, "msg_in",
                               "justification", GTK_JUSTIFY_LEFT,
                               "left-margin", 4,
                               "right-margin", app->chat_col_margin,
                               "pixels-above-lines", 2,
                               "pixels-below-lines", 2,
                               NULL);
    gtk_text_buffer_create_tag(buf, "msg_out",
                               "justification", GTK_JUSTIFY_RIGHT,
                               "left-margin", app->chat_col_margin,
                               "right-margin", 4,
                               "pixels-above-lines", 2,
                               "pixels-below-lines", 2,
                               NULL);
    return buf;
}

static void apply_css(DsGuiApp *app) {
    const struct ui_theme *t = current_theme(app);
    int chat_pt = app->font_size;
    int ui_pt = (chat_pt > 10) ? (chat_pt - 1) : 9;
    int title_pt = chat_pt + 7;
    int hint_pt = (chat_pt > 10) ? (chat_pt - 2) : 8;

    if (app->css_provider == NULL) {
        app->css_provider = gtk_css_provider_new();
        gtk_style_context_add_provider_for_screen(
            gdk_screen_get_default(),
            GTK_STYLE_PROVIDER(app->css_provider),
            GTK_STYLE_PROVIDER_PRIORITY_APPLICATION
        );
    }

    char css_data[8192];
    snprintf(css_data, sizeof(css_data),
        "window { background-color: %s; color: %s; font-size: %dpt; }\n"
        "label { color: %s; font-size: %dpt; }\n"
        ".auth-card { background-color: %s; border: 1px solid %s; border-radius: 10px; padding: 24px 28px; }\n"
        ".auth-title { font-size: %dpt; font-weight: bold; color: %s; }\n"
        ".auth-hint { font-size: %dpt; color: %s; }\n"
        ".auth-err { font-weight: bold; color: %s; }\n"
        "entry { background-color: %s; color: %s; border: 1px solid %s; border-radius: 6px; padding: 6px 10px; font-size: %dpt; }\n"
        "entry:focus { border-color: %s; }\n"
        "button { background-image: none; background-color: %s; border-radius: 6px; padding: 6px 14px; border: none; font-size: %dpt; }\n"
        "button, button label { color: %s; font-weight: bold; }\n"
        "button:hover { background-image: none; background-color: %s; }\n"
        "button:disabled { background-image: none; background-color: %s; }\n"
        "button:disabled, button:disabled label { color: %s; }\n"
        "button.tab-btn { background-image: none; background-color: %s; border-radius: 6px; padding: 5px 8px; border: 1px solid %s; }\n"
        "button.tab-btn, button.tab-btn label { color: %s; font-weight: bold; }\n"
        "button.tab-btn:hover { background-image: none; background-color: %s; }\n"
        "button.tab-active { background-image: none; background-color: %s; border: 1px solid %s; }\n"
        "button.tab-active, button.tab-active label { color: %s; }\n"
        "button.tab-active:hover { background-image: none; background-color: %s; }\n"
        "button.leave-btn { background-image: none; background-color: %s; padding: 3px 10px; }\n"
        "button.leave-btn, button.leave-btn label { color: %s; }\n"
        "button.leave-btn:hover { background-image: none; background-color: %s; }\n"
        "combobox button { background-image: none; background-color: %s; border: 1px solid %s; border-radius: 6px; padding: 4px 10px; }\n"
        "combobox button, combobox button label, combobox button cellview { color: %s; font-weight: normal; }\n"
        "combobox button:hover { background-image: none; background-color: %s; }\n"
        "textview text { background-color: %s; color: %s; font-family: monospace; font-size: %dpt; }\n"
        "scrolledwindow { border: 1px solid %s; border-radius: 6px; }\n"
        "list { background-color: %s; color: %s; font-size: %dpt; }\n"
        "list row { padding: 2px 4px; }\n"
        "list row:hover { background-color: %s; }\n"
        "list row:selected { background-color: %s; color: %s; }\n"
        "button.file-btn { background-image: none; background-color: %s; border: 1px solid %s; border-radius: 6px; padding: 3px 10px; }\n"
        "button.file-btn, button.file-btn label { color: %s; font-weight: bold; }\n"
        "button.file-btn:hover { background-image: none; background-color: %s; }\n"
        "button.photo-btn { background-image: none; background-color: %s; border: 1px solid %s; border-radius: 8px; padding: 6px; }\n"
        "button.photo-btn label { color: %s; font-weight: normal; font-size: %dpt; }\n"
        "button.photo-btn:hover { background-image: none; background-color: %s; border-color: %s; }\n"
        "menu { background-color: %s; color: %s; border: 1px solid %s; padding: 4px; }\n"
        "menuitem { padding: 6px 14px; color: %s; }\n"
        "menuitem:hover { background-color: %s; color: %s; }\n"
        "popover, popover.background { background-color: %s; color: %s; border: 1px solid %s; border-radius: 8px; padding: 12px; }\n"
        ".acct-info { font-weight: bold; color: %s; }\n"
        ".compose-bar { background-color: %s; border: 1px solid %s; border-radius: 6px; padding: 4px 8px; }\n"
        ".pin-bar { background-color: %s; border: 1px solid %s; border-radius: 6px; padding: 4px 8px; }\n",
        t->win_bg, t->fg, ui_pt,
        t->fg, ui_pt,
        t->chat_bg, t->border,
        title_pt, t->accent,
        hint_pt, t->muted,
        t->err,
        t->entry_bg, t->fg, t->border, ui_pt,
        t->accent,
        t->accent, ui_pt,
        t->btn_fg,
        t->accent_hover,
        t->disabled_bg,
        t->muted,
        t->entry_bg, t->border,
        t->fg,
        t->row_hover,
        t->accent, t->accent,
        t->btn_fg,
        t->accent_hover,
        t->leave_bg,
        t->btn_fg,
        t->leave_hover,
        t->entry_bg, t->border,
        t->fg,
        t->row_hover,
        t->chat_bg, t->fg, chat_pt,
        t->border,
        t->chat_bg, t->fg, ui_pt,
        t->row_hover,
        t->row_sel_bg, t->row_sel_fg,
        t->entry_bg, t->border, t->accent, t->row_hover,
        t->entry_bg, t->border,
        t->muted, hint_pt,
        t->row_hover, t->accent,
        t->entry_bg, t->fg, t->border,
        t->fg,
        t->row_sel_bg, t->row_sel_fg,
        t->chat_bg, t->fg, t->border,
        t->accent, t->entry_bg, t->accent, t->entry_bg, t->warn
    );

    gtk_css_provider_load_from_data(app->css_provider, css_data, -1, NULL);
}

void apply_theme(DsGuiApp *app, int idx) {
    if (idx < 0 || idx >= g_theme_count) {
        idx = 0;
    }
    app->theme_idx = idx;

    apply_css(app);

    apply_buffer_theme(app, app->sys_buf);
    for (int i = 0; i < MAX_DIALOGS; i++) {
        if (app->dialogs[i].used && app->dialogs[i].buf != NULL) {
            apply_buffer_theme(app, app->dialogs[i].buf);
        }
    }

    ui_rebuild_users_list(app);
    ui_rebuild_rooms_list(app);
}

void on_theme_changed(GtkComboBox *combo, gpointer data) {
    DsGuiApp *app = (DsGuiApp *)data;
    int idx = gtk_combo_box_get_active(combo);
    if (idx < 0 || idx >= g_theme_count) {
        return;
    }
    apply_theme(app, idx);

    if (app->suppress_theme_save) {
        return;
    }

    pthread_mutex_lock(&app->mtx);
    long my_id = app->my_id;
    uint64_t my_tok = app->session_token;
    int is_dbg = app->is_debug;
    pthread_mutex_unlock(&app->mtx);

    if (my_id > 0 && !is_dbg && app->msqid >= 0) {
        struct qmsg req;
        memset(&req, 0, sizeof(req));
        req.mtype = ARBITER_TYPE;
        req.cmd = CMD_SET_THEME;
        req.sender_id = my_id;
        req.session_token = my_tok;
        req.msg_id = idx;
        msgsnd(app->msqid, &req, MSG_SIZE, IPC_NOWAIT);
    }
}

void apply_font_size(DsGuiApp *app, int new_size) {
    if (new_size < 10) {
        new_size = 10;
    } else if (new_size > 18) {
        new_size = 18;
    }
    if (new_size != app->font_size) {
        app->font_size = new_size;
        apply_css(app);
        if (app->w.sidebar != NULL) {
            int sb_w = 210 + (app->font_size > 11 ? (app->font_size - 11) * 16 : 0);
            gtk_widget_set_size_request(app->w.sidebar, sb_w, -1);
        }
    }
}

int compute_auto_font_size(int width, int height) {
    if (width <= 0 || height <= 0) {
        return 11;
    }
    double scale_w = (double)width / 820.0;
    double scale_h = (double)height / 500.0;
    double scale = (scale_w < scale_h) ? scale_w : scale_h;
    double delta = (scale - 1.0) * 4.5;
    int sz = 11 + (int)(delta >= 0.0 ? (delta + 0.5) : (delta - 0.5));
    if (sz < 10) {
        sz = 10;
    } else if (sz > 18) {
        sz = 18;
    }
    return sz;
}

static int scale_size_to_combo_idx(int sz) {
    static const int sizes[] = { 0, 10, 12, 14, 16, 18 };
    for (int i = 0; i < (int)(sizeof(sizes) / sizeof(sizes[0])); i++) {
        if (sizes[i] == sz) {
            return i;
        }
    }
    return 0;
}

void on_scale_changed(GtkComboBox *combo, gpointer data) {
    DsGuiApp *app = (DsGuiApp *)data;
    if (app->suppress_scale_save) {
        return;
    }
    int idx = gtk_combo_box_get_active(combo);
    static const int sizes[] = { 0, 10, 12, 14, 16, 18 };
    if (idx < 0 || idx >= (int)(sizeof(sizes) / sizeof(sizes[0]))) {
        return;
    }
    app->manual_font_size = sizes[idx];
    if (app->manual_font_size > 0) {
        apply_font_size(app, app->manual_font_size);
    } else if (app->w.window != NULL) {
        int w = 0;
        int h = 0;
        gtk_window_get_size(GTK_WINDOW(app->w.window), &w, &h);
        apply_font_size(app, compute_auto_font_size(w, h));
    }
    app->cli_cfg.manual_font_size = app->manual_font_size;
    save_current_client_config(app);
}

static void get_monitor_workarea(GtkWidget *win, GdkRectangle *wa) {
    wa->x = 0;
    wa->y = 0;
    wa->width = 1920;
    wa->height = 1080;
    GdkDisplay *disp = gdk_display_get_default();
    if (disp == NULL) {
        return;
    }
    GdkMonitor *mon = NULL;
    if (win != NULL && gtk_widget_get_window(win) != NULL) {
        mon = gdk_display_get_monitor_at_window(disp, gtk_widget_get_window(win));
    }
    if (mon == NULL) {
        mon = gdk_display_get_primary_monitor(disp);
    }
    if (mon == NULL) {
        mon = gdk_display_get_monitor(disp, 0);
    }
    if (mon != NULL) {
        GdkRectangle tmp;
        gdk_monitor_get_workarea(mon, &tmp);
        if (tmp.width > 0 && tmp.height > 0) {
            *wa = tmp;
        }
    }
}

void capture_chat_geometry_from_window(DsGuiApp *app) {
    if (!app->in_chat_mode || app->w.window == NULL) {
        return;
    }
    if (gtk_widget_get_window(app->w.window) == NULL) {
        return;
    }
    GdkRectangle wa;
    get_monitor_workarea(app->w.window, &wa);
    if (wa.width <= 0 || wa.height <= 0) {
        return;
    }
    int x = 0;
    int y = 0;
    int w = 0;
    int h = 0;
    gtk_window_get_position(GTK_WINDOW(app->w.window), &x, &y);
    gtk_window_get_size(GTK_WINDOW(app->w.window), &w, &h);
    if (w < 300 || h < 250) {
        return;
    }
    double xr = (double)(x - wa.x) / (double)wa.width;
    double yr = (double)(y - wa.y) / (double)wa.height;
    double wr = (double)w / (double)wa.width;
    double hr = (double)h / (double)wa.height;
    if (xr < 0.0) xr = 0.0;
    if (xr > 0.95) xr = 0.95;
    if (yr < 0.0) yr = 0.0;
    if (yr > 0.95) yr = 0.95;
    if (wr < 0.15) wr = 0.15;
    if (wr > 1.0) wr = 1.0;
    if (hr < 0.15) hr = 0.15;
    if (hr > 1.0) hr = 1.0;
    app->cli_cfg.x_rel = xr;
    app->cli_cfg.y_rel = yr;
    app->cli_cfg.w_rel = wr;
    app->cli_cfg.h_rel = hr;
    app->cli_cfg.manual_font_size = app->manual_font_size;
    app->cli_cfg.has_geometry = 1;
}

void save_current_client_config(DsGuiApp *app) {
    char cur_name[MAX_NAME];
    long cur_id = 0;
    int is_dbg = 0;
    pthread_mutex_lock(&app->mtx);
    cur_id = app->my_id;
    is_dbg = app->is_debug;
    snprintf(cur_name, sizeof(cur_name), "%.*s", MAX_NAME - 1, app->my_name);
    pthread_mutex_unlock(&app->mtx);

    if (cur_id <= 0 || is_dbg || cur_name[0] == '\0' || !app->in_chat_mode) {
        return;
    }
    if (g_get_monotonic_time() >= app->geom_lock_until) {
        capture_chat_geometry_from_window(app);
    }
    app->cli_cfg.manual_font_size = app->manual_font_size;
    if (app->cli_cfg.has_geometry) {
        client_config_save(cur_name, &app->cli_cfg);
    }
}

void apply_auth_window_geometry(DsGuiApp *app) {
    app->in_chat_mode = 0;
    app->geom_lock_until = g_get_monotonic_time() + 300000;
    if (app->w.window == NULL) {
        return;
    }
    app->manual_font_size = 0;
    apply_font_size(app, 11);
    gtk_window_unmaximize(GTK_WINDOW(app->w.window));
    GdkRectangle wa;
    get_monitor_workarea(app->w.window, &wa);
    int w = 420;
    int h = 400;
    if (w > wa.width - 40) {
        w = wa.width - 40;
    }
    if (h > wa.height - 40) {
        h = wa.height - 40;
    }
    int x = wa.x + (wa.width - w) / 2;
    int y = wa.y + (wa.height - h) / 2;
    gtk_window_resize(GTK_WINDOW(app->w.window), w, h);
    gtk_window_move(GTK_WINDOW(app->w.window), x, y);
}

void apply_chat_window_geometry(DsGuiApp *app, const struct client_config *cfg) {
    if (app->w.window == NULL || cfg == NULL) {
        return;
    }
    GdkRectangle wa;
    get_monitor_workarea(app->w.window, &wa);

    double wr = cfg->w_rel;
    double hr = cfg->h_rel;
    if (wr < 0.25) wr = 0.25;
    if (wr > 1.0) wr = 1.0;
    if (hr < 0.25) hr = 0.25;
    if (hr > 1.0) hr = 1.0;

    int w = (int)(wr * (double)wa.width + 0.5);
    int h = (int)(hr * (double)wa.height + 0.5);
    if (w < 640) w = 640;
    if (w > wa.width) w = wa.width;
    if (h < 420) h = 420;
    if (h > wa.height) h = wa.height;

    int x = 0;
    int y = 0;
    if (cfg->has_geometry) {
        x = wa.x + (int)(cfg->x_rel * (double)wa.width + 0.5);
        y = wa.y + (int)(cfg->y_rel * (double)wa.height + 0.5);
    } else {
        x = wa.x + (wa.width - w) / 2;
        y = wa.y + (wa.height - h) / 2;
    }
    if (x < wa.x) x = wa.x;
    if (y < wa.y) y = wa.y;
    if (x + w > wa.x + wa.width) x = wa.x + wa.width - w;
    if (y + h > wa.y + wa.height) y = wa.y + wa.height - h;
    if (x < wa.x) x = wa.x;
    if (y < wa.y) y = wa.y;

    app->geom_lock_until = g_get_monotonic_time() + 300000;
    app->in_chat_mode = 1;

    gtk_window_resize(GTK_WINDOW(app->w.window), w, h);
    gtk_window_move(GTK_WINDOW(app->w.window), x, y);

    app->manual_font_size = cfg->manual_font_size;
    if (app->w.scale_combo != NULL) {
        app->suppress_scale_save = 1;
        gtk_combo_box_set_active(GTK_COMBO_BOX(app->w.scale_combo), scale_size_to_combo_idx(app->manual_font_size));
        app->suppress_scale_save = 0;
    }
    if (app->manual_font_size > 0) {
        apply_font_size(app, app->manual_font_size);
    } else {
        apply_font_size(app, compute_auto_font_size(w, h));
    }
    update_chat_column_margins(app, w);

    app->cli_cfg.x_rel = (double)(x - wa.x) / (double)wa.width;
    app->cli_cfg.y_rel = (double)(y - wa.y) / (double)wa.height;
    app->cli_cfg.w_rel = (double)w / (double)wa.width;
    app->cli_cfg.h_rel = (double)h / (double)wa.height;
    app->cli_cfg.manual_font_size = app->manual_font_size;
    app->cli_cfg.has_geometry = 1;
}

void update_chat_column_margins(DsGuiApp *app, int win_w) {
    int sb_w = 210 + (app->font_size > 11 ? (app->font_size - 11) * 16 : 0);
    int chat_w = win_w - sb_w - 40;
    int margin = (chat_w * 30) / 100;
    if (margin < 80) {
        margin = 80;
    } else if (margin > 500) {
        margin = 500;
    }
    if (margin - app->chat_col_margin >= 12 || app->chat_col_margin - margin >= 12) {
        app->chat_col_margin = margin;
        for (int i = 0; i < MAX_DIALOGS; i++) {
            if (app->dialogs[i].used && app->dialogs[i].buf != NULL) {
                apply_buffer_theme(app, app->dialogs[i].buf);
            }
        }
    }
}
