#define _DEFAULT_SOURCE

#include "common/client_ipc.h"
#include "gui/gui_app.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

void ui_scroll_if_active(DsGuiApp *app, GtkTextBuffer *buf) {
    if (app->w.chat_view == NULL || buf == NULL) {
        return;
    }
    if (gtk_text_view_get_buffer(GTK_TEXT_VIEW(app->w.chat_view)) != buf) {
        return;
    }
    GtkTextIter end;
    gtk_text_buffer_get_end_iter(buf, &end);
    /* Use a dedicated mark so scrolling never moves insert away from selection_bound. */
    GtkTextMark *mark = gtk_text_buffer_get_mark(buf, "scroll_end");
    if (mark == NULL) {
        mark = gtk_text_buffer_create_mark(buf, "scroll_end", &end, FALSE);
    } else {
        gtk_text_buffer_move_mark(buf, mark, &end);
    }
    gtk_text_view_scroll_to_mark(GTK_TEXT_VIEW(app->w.chat_view), mark, 0.0, TRUE, 0.0, 1.0);
}

void ui_append_line_ts(DsGuiApp *app, GtkTextBuffer *buf, time_t ts_val,
                       const char *tag_name, const char *prefix, const char *body) {
    if (buf == NULL) {
        return;
    }

    char ts[24];
    if (ts_val > 0) {
        format_timestamp_from(ts_val, ts, sizeof(ts));
    } else {
        get_timestamp(ts, sizeof(ts));
    }

    GtkTextIter end;
    gtk_text_buffer_get_end_iter(buf, &end);

    char ts_str[32];
    snprintf(ts_str, sizeof(ts_str), "[%s] ", ts);
    gtk_text_buffer_insert_with_tags_by_name(buf, &end, ts_str, -1, "time", NULL);

    if (prefix != NULL && prefix[0] != '\0') {
        gtk_text_buffer_insert_with_tags_by_name(buf, &end, prefix, -1, tag_name, NULL);
    }

    if (body != NULL && body[0] != '\0') {
        gtk_text_buffer_insert(buf, &end, body, -1);
    }

    gtk_text_buffer_insert(buf, &end, "\n", -1);
    ui_scroll_if_active(app, buf);
}

void ui_append_line_to(DsGuiApp *app, GtkTextBuffer *buf,
                       const char *tag_name, const char *prefix, const char *body) {
    ui_append_line_ts(app, buf, 0, tag_name, prefix, body);
}

void ui_append_sys(DsGuiApp *app, const char *tag_name, const char *text) {
    ui_append_line_to(app, app->sys_buf, tag_name, text, NULL);
}

void ui_append_error(DsGuiApp *app, const char *text) {
    GtkTextBuffer *cur = (app->w.chat_view != NULL)
        ? gtk_text_view_get_buffer(GTK_TEXT_VIEW(app->w.chat_view))
        : app->sys_buf;
    ui_append_line_to(app, cur != NULL ? cur : app->sys_buf, "err", text, NULL);
}

struct img_fetch_task {
    DsGuiApp *app;
    GtkTextChildAnchor *anchor;
    int gen;
    char stored[96];
    char orig[96];
    char peer[MAX_NAME];
    char sz_str[32];
    int is_e2e;
    int is_outgoing;
    int has_peer_pk;
    unsigned char peer_pk[E2E_PK_BYTES];
    GdkPixbuf *pixbuf;
    struct img_fetch_task *next;
};

static gboolean ui_unref_anchor_idle(gpointer data) {
    GtkTextChildAnchor *anchor = (GtkTextChildAnchor *)data;
    if (anchor != NULL) {
        g_object_unref(anchor);
    }
    return G_SOURCE_REMOVE;
}

static void pixbuf_task_free(gpointer data) {
    struct img_fetch_task *t = (struct img_fetch_task *)data;
    if (t == NULL) {
        return;
    }
    if (t->pixbuf != NULL) {
        g_object_unref(t->pixbuf);
    }
    if (t->anchor != NULL) {
        g_object_unref(t->anchor);
    }
    e2e_zero(t->peer_pk, sizeof(t->peer_pk));
    free(t);
}

static int fetch_and_decrypt_attachment(DsGuiApp *app, int expected_gen,
                                        const char *stored, int is_e2e, int is_outgoing,
                                        const char *peer, const unsigned char *known_peer_pk,
                                        int allow_dialog_lookup,
                                        uint8_t **out_data, size_t *out_len,
                                        char *err_buf, size_t err_size) {
    if (out_data != NULL) *out_data = NULL;
    if (out_len != NULL) *out_len = 0;
    if (app == NULL || app->conn == NULL || stored == NULL || stored[0] == '\0' ||
        out_data == NULL || out_len == NULL) {
        if (err_buf != NULL && err_size > 0) snprintf(err_buf, err_size, "invalid request");
        return -1;
    }

    int e2e_ok = 0;
    unsigned char my_sk[E2E_SK_BYTES];
    char cur_name[MAX_NAME];
    pthread_mutex_lock(&app->mtx);
    int gen_mismatch = (expected_gen >= 0 &&
                        __atomic_load_n(&app->auth_gen, __ATOMIC_SEQ_CST) != expected_gen);
    long cur_id = app->my_id;
    uint64_t cur_tok = app->session_token;
    e2e_ok = app->e2e_ready;
    if (e2e_ok && !gen_mismatch) {
        memcpy(my_sk, app->my_sk, E2E_SK_BYTES);
    }
    snprintf(cur_name, sizeof(cur_name), "%.*s", MAX_NAME - 1, app->my_name);
    pthread_mutex_unlock(&app->mtx);

    if (gen_mismatch || cur_id <= 0) {
        e2e_zero(my_sk, sizeof(my_sk));
        if (err_buf != NULL && err_size > 0) snprintf(err_buf, err_size, "login first");
        return -1;
    }

    unsigned char peer_pk[E2E_PK_BYTES];
    if (is_e2e) {
        if (!e2e_ok || peer == NULL || peer[0] == '\0') {
            e2e_zero(my_sk, sizeof(my_sk));
            if (err_buf != NULL && err_size > 0) snprintf(err_buf, err_size, "E2EE key unavailable");
            return -1;
        }
        struct dialog_entry *d = allow_dialog_lookup ? find_dialog(app, peer, 0) : NULL;
        if (known_peer_pk != NULL) {
            memcpy(peer_pk, known_peer_pk, E2E_PK_BYTES);
        } else if (d != NULL) {
            if (!ensure_dialog_peer_pk(app, d, 0) || d->pk_mismatch) {
                e2e_zero(my_sk, sizeof(my_sk));
                if (err_buf != NULL && err_size > 0) {
                    snprintf(err_buf, err_size,
                             d->pk_mismatch ? "key changed for peer (TOFU mismatch)" : "peer public key unavailable");
                }
                return -1;
            }
            memcpy(peer_pk, d->peer_pk, E2E_PK_BYTES);
        } else {
            if (!client_ipc_fetch_pubkey(app->conn, cur_id, cur_tok, peer, peer_pk, NULL)) {
                e2e_zero(my_sk, sizeof(my_sk));
                if (err_buf != NULL && err_size > 0) snprintf(err_buf, err_size, "peer public key unavailable");
                return -1;
            }
            if (e2e_tofu_verify_for(ds_conn_tofu_server_id(app->conn),
                                    cur_name, peer, peer_pk) == E2E_TOFU_MISMATCH) {
                e2e_zero(my_sk, sizeof(my_sk));
                if (err_buf != NULL && err_size > 0) snprintf(err_buf, err_size, "key changed for peer (TOFU mismatch)");
                return -1;
            }
        }
    }

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = CMD_FILE_GET;
    req.sender_id = cur_id;
    req.session_token = cur_tok;
    snprintf(req.text, sizeof(req.text), "%.*s", MAX_TEXT - 1, stored);

    struct qmsg rep;
    uint8_t *file_buf = NULL;
    if (ds_conn_request(app->conn, &req, NULL, &rep, &file_buf, 5000) < 0) {
        free(file_buf);
        e2e_zero(my_sk, sizeof(my_sk));
        if (err_buf != NULL && err_size > 0) snprintf(err_buf, err_size, "No response from arbiter.");
        return -1;
    }
    rep.text[MAX_TEXT - 1] = '\0';

    long fsize = (long)rep.payload_len;
    if (rep.target_id < 0 || file_buf == NULL || fsize <= 0 || fsize > MAX_WIRE_PAYLOAD) {
        free(file_buf);
        e2e_zero(my_sk, sizeof(my_sk));
        if (err_buf != NULL && err_size > 0) {
            snprintf(err_buf, err_size, "Download failed: %s",
                     rep.text[0] != '\0' ? rep.text : "empty payload");
        }
        return -1;
    }

    if (is_e2e) {
        if (!e2e_ok || peer == NULL || peer[0] == '\0') {
            e2e_zero(file_buf, (size_t)fsize);
            free(file_buf);
            e2e_zero(my_sk, sizeof(my_sk));
            if (err_buf != NULL && err_size > 0) snprintf(err_buf, err_size, "Decryption failed (missing key)");
            return -1;
        }
        uint8_t *plain = NULL;
        size_t plain_len = 0;
        int drc = e2e_decrypt_blob_dir(file_buf, (size_t)fsize, is_outgoing,
                                       peer_pk, my_sk, &plain, &plain_len);
        e2e_zero(file_buf, (size_t)fsize);
        free(file_buf);
        e2e_zero(my_sk, sizeof(my_sk));
        if (drc != 0) {
            if (err_buf != NULL && err_size > 0) snprintf(err_buf, err_size, "E2EE decryption failed");
            return -1;
        }
        *out_data = plain;
        *out_len = plain_len;
        return 0;
    }

    e2e_zero(my_sk, sizeof(my_sk));
    *out_data = file_buf;
    *out_len = (size_t)fsize;
    return 0;
}

static void on_file_download_clicked(GtkWidget *btn, gpointer data) {
    DsGuiApp *app = (DsGuiApp *)data;
    const char *stored_p = g_object_get_data(G_OBJECT(btn), "stored");
    const char *orig_p = g_object_get_data(G_OBJECT(btn), "orig");
    const char *peer_p = g_object_get_data(G_OBJECT(btn), "peer");
    int is_e2e = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(btn), "is_e2e"));
    int is_outgoing = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(btn), "is_outgoing"));
    if (app == NULL || stored_p == NULL || stored_p[0] == '\0') {
        return;
    }

    char stored[96];
    char orig[96];
    char peer[MAX_NAME];
    snprintf(stored, sizeof(stored), "%.*s", (int)sizeof(stored) - 1, stored_p);
    snprintf(orig, sizeof(orig), "%.*s", (int)sizeof(orig) - 1, orig_p ? orig_p : "");
    snprintf(peer, sizeof(peer), "%.*s", MAX_NAME - 1, peer_p ? peer_p : "");

    pthread_mutex_lock(&app->mtx);
    long cur_id = app->my_id;
    pthread_mutex_unlock(&app->mtx);
    if (cur_id <= 0) {
        ui_append_error(app, "Login first.");
        return;
    }

    GtkWidget *dlg = gtk_file_chooser_dialog_new(
        "Save File",
        GTK_WINDOW(app->w.window),
        GTK_FILE_CHOOSER_ACTION_SAVE,
        "_Cancel", GTK_RESPONSE_CANCEL,
        "_Save", GTK_RESPONSE_ACCEPT,
        NULL
    );
    gtk_file_chooser_set_do_overwrite_confirmation(GTK_FILE_CHOOSER(dlg), TRUE);
    gtk_file_chooser_set_current_name(GTK_FILE_CHOOSER(dlg), (orig[0] != '\0') ? orig : stored);

    int expected_gen = __atomic_load_n(&app->auth_gen, __ATOMIC_SEQ_CST);
    char *save_path = NULL;
    gint resp = ds_run_modal_dialog(dlg);
    if (resp == GTK_RESPONSE_ACCEPT && app->running &&
        GTK_IS_WIDGET(dlg) && !gtk_widget_in_destruction(dlg)) {
        save_path = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(dlg));
    }
    ds_finish_modal_dialog(dlg);

    if (save_path == NULL || !app->running ||
        __atomic_load_n(&app->auth_gen, __ATOMIC_SEQ_CST) != expected_gen) {
        g_free(save_path);
        return;
    }

    uint8_t *plain_buf = NULL;
    size_t plain_len = 0;
    char err[MAX_TEXT + 64] = "";
    if (fetch_and_decrypt_attachment(app, expected_gen, stored, is_e2e, is_outgoing,
                                     peer, NULL, 1,
                                     &plain_buf, &plain_len, err, sizeof(err)) != 0) {
        ui_append_error(app, err[0] != '\0' ? err : "Download failed.");
    } else if (ds_write_file_bytes(save_path, plain_buf, (long)plain_len, 0600) == 0) {
        char note[320];
        snprintf(note, sizeof(note), "Saved%s file to %s", is_e2e ? " decrypted (E2EE)" : "", save_path);
        ui_append_sys(app, "sys", note);
    } else {
        ui_append_error(app, "Failed to save file to disk.");
    }
    if (plain_buf != NULL) {
        e2e_zero(plain_buf, plain_len);
        free(plain_buf);
    }
    g_free(save_path);
}

static int is_image_filename(const char *name) {
    if (name == NULL) {
        return 0;
    }
    const char *dot = strrchr(name, '.');
    if (dot == NULL || dot[1] == '\0') {
        return 0;
    }
    return strcasecmp(dot, ".png") == 0 ||
           strcasecmp(dot, ".jpg") == 0 ||
           strcasecmp(dot, ".jpeg") == 0 ||
           strcasecmp(dot, ".gif") == 0 ||
           strcasecmp(dot, ".bmp") == 0 ||
           strcasecmp(dot, ".webp") == 0;
}

struct pixbuf_load_ctx {
    int max_w;
    int max_h;
    int rejected;
};

static void on_pixbuf_size_prepared(GdkPixbufLoader *loader, gint width, gint height, gpointer data) {
    struct pixbuf_load_ctx *ctx = (struct pixbuf_load_ctx *)data;
    if (width <= 0 || height <= 0 || width > 8192 || height > 8192 ||
        (int64_t)width * (int64_t)height > 16777216LL) {
        ctx->rejected = 1;
        gdk_pixbuf_loader_set_size(loader, 1, 1);
        return;
    }
    if (width > ctx->max_w || height > ctx->max_h) {
        double sx = (double)ctx->max_w / (double)width;
        double sy = (double)ctx->max_h / (double)height;
        double sc = (sx < sy) ? sx : sy;
        int nw = (int)(width * sc);
        int nh = (int)(height * sc);
        if (nw < 1) nw = 1;
        if (nh < 1) nh = 1;
        gdk_pixbuf_loader_set_size(loader, nw, nh);
    }
}

static const char *pixbuf_type_for_filename(const char *name) {
    if (name == NULL) {
        return NULL;
    }
    const char *dot = strrchr(name, '.');
    if (dot == NULL) {
        return NULL;
    }
    if (strcasecmp(dot, ".png") == 0) return "png";
    if (strcasecmp(dot, ".jpg") == 0 || strcasecmp(dot, ".jpeg") == 0) return "jpeg";
    if (strcasecmp(dot, ".gif") == 0) return "gif";
    if (strcasecmp(dot, ".webp") == 0) return "webp";
    if (strcasecmp(dot, ".bmp") == 0) return "bmp";
    return NULL;
}

static GdkPixbuf *conn_fetch_pixbuf(DsGuiApp *app, int expected_gen,
                                    const char *stored, const char *orig,
                                    int is_e2e, int is_outgoing,
                                    const char *peer, const unsigned char *known_peer_pk) {
    const char *img_type = pixbuf_type_for_filename(orig);
    if (img_type == NULL) {
        return NULL;
    }
    uint8_t *file_buf = NULL;
    size_t fsize = 0;
    if (fetch_and_decrypt_attachment(app, expected_gen, stored, is_e2e, is_outgoing,
                                     peer, known_peer_pk, 0,
                                     &file_buf, &fsize, NULL, 0) != 0) {
        return NULL;
    }

    struct pixbuf_load_ctx ctx = { 260, 220, 0 };
    GdkPixbufLoader *loader = gdk_pixbuf_loader_new_with_type(img_type, NULL);
    if (loader == NULL) {
        e2e_zero(file_buf, fsize);
        free(file_buf);
        return NULL;
    }
    g_signal_connect(loader, "size-prepared", G_CALLBACK(on_pixbuf_size_prepared), &ctx);
    gboolean ok = TRUE;
    size_t off = 0;
    while (off < fsize && ok && !ctx.rejected) {
        size_t chunk = fsize - off;
        if (chunk > 16384) {
            chunk = 16384;
        }
        ok = gdk_pixbuf_loader_write(loader, (const guchar *)(file_buf + off), (gsize)chunk, NULL);
        off += chunk;
    }
    if (ok && !ctx.rejected) {
        if (!gdk_pixbuf_loader_close(loader, NULL)) {
            ok = FALSE;
        }
    } else {
        gdk_pixbuf_loader_close(loader, NULL);
        ok = FALSE;
    }
    e2e_zero(file_buf, fsize);
    free(file_buf);

    GdkPixbuf *result = NULL;
    if (ok && !ctx.rejected) {
        GdkPixbuf *raw = gdk_pixbuf_loader_get_pixbuf(loader);
        if (raw != NULL) {
            result = g_object_ref(raw);
        }
    }

    g_object_unref(loader);
    return result;
}

static void populate_photo_button(GtkWidget *btn, GdkPixbuf *pb,
                                      const char *orig, const char *sz_str, int is_e2e) {
    GtkStyleContext *sc = gtk_widget_get_style_context(btn);
    gtk_style_context_remove_class(sc, "file-btn");
    gtk_style_context_add_class(sc, "photo-btn");
    gtk_widget_set_tooltip_text(btn, is_e2e ? "Click to save photo (E2EE)" : "Click to save photo");

    GtkWidget *old = gtk_bin_get_child(GTK_BIN(btn));
    if (old != NULL) {
        gtk_container_remove(GTK_CONTAINER(btn), old);
    }

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 4);
    GtkWidget *img = gtk_image_new_from_pixbuf(pb);
    char cap[168];
    snprintf(cap, sizeof(cap), "%s%s (%s)", is_e2e ? "🔒 " : "", orig, sz_str);
    GtkWidget *lbl = gtk_label_new(cap);
    gtk_box_pack_start(GTK_BOX(box), img, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), lbl, FALSE, FALSE, 0);
    gtk_container_add(GTK_CONTAINER(btn), box);
    gtk_widget_show_all(btn);
}

static gboolean ui_on_pixbuf_ready(gpointer data) {
    struct img_fetch_task *t = (struct img_fetch_task *)data;
    if (t == NULL || t->app == NULL || !t->app->running || t->anchor == NULL) {
        return G_SOURCE_REMOVE;
    }
    if (t->gen != __atomic_load_n(&t->app->auth_gen, __ATOMIC_SEQ_CST) ||
        gtk_text_child_anchor_get_deleted(t->anchor)) {
        return G_SOURCE_REMOVE;
    }

    g_object_set_data(G_OBJECT(t->anchor), "pb_done", GINT_TO_POINTER(1));
    if (t->pixbuf != NULL) {
        g_object_set_data_full(G_OBJECT(t->anchor), "pixbuf",
                               g_object_ref(t->pixbuf), g_object_unref);
    }

    GList *widgets = gtk_text_child_anchor_get_widgets(t->anchor);
    if (widgets != NULL) {
        GtkWidget *btn = GTK_WIDGET(widgets->data);
        g_list_free(widgets);
        if (GTK_IS_BUTTON(btn)) {
            if (t->pixbuf != NULL) {
                populate_photo_button(btn, t->pixbuf, t->orig, t->sz_str, t->is_e2e);
            } else {
                char label[168];
                snprintf(label, sizeof(label), "%sFile: %s (%s)",
                         t->is_e2e ? "🔒 " : "", t->orig, t->sz_str);
                gtk_button_set_label(GTK_BUTTON(btn), label);
            }
        }
    }
    return G_SOURCE_REMOVE;
}

void *ds_gui_img_worker(void *arg) {
    DsGuiApp *app = (DsGuiApp *)arg;
    while (app->running) {
        pthread_mutex_lock(&app->img_mtx);
        while (app->running && app->img_head == NULL) {
            pthread_cond_wait(&app->img_cv, &app->img_mtx);
        }
        if (!app->running) {
            pthread_mutex_unlock(&app->img_mtx);
            break;
        }
        struct img_fetch_task *t = app->img_head;
        app->img_head = t->next;
        if (app->img_head == NULL) {
            app->img_tail = NULL;
        }
        t->next = NULL;
        pthread_mutex_unlock(&app->img_mtx);

        if (app->running &&
            t->gen == __atomic_load_n(&app->auth_gen, __ATOMIC_SEQ_CST)) {
            t->pixbuf = conn_fetch_pixbuf(app, t->gen, t->stored, t->orig,
                                          t->is_e2e, t->is_outgoing, t->peer,
                                          t->has_peer_pk ? t->peer_pk : NULL);
        }
        if (app->running &&
            t->gen == __atomic_load_n(&app->auth_gen, __ATOMIC_SEQ_CST)) {
            g_idle_add_full(G_PRIORITY_DEFAULT_IDLE, ui_on_pixbuf_ready, t, pixbuf_task_free);
        } else {
            if (app->running && t->anchor != NULL) {
                g_idle_add(ui_unref_anchor_idle, t->anchor);
                t->anchor = NULL;
            }
            pixbuf_task_free(t);
        }
    }
    return NULL;
}

void ds_gui_img_worker_wake(DsGuiApp *app) {
    if (app == NULL) {
        return;
    }
    pthread_mutex_lock(&app->img_mtx);
    pthread_cond_broadcast(&app->img_cv);
    pthread_mutex_unlock(&app->img_mtx);
}

void ds_gui_img_queue_clear(DsGuiApp *app) {
    if (app == NULL) {
        return;
    }
    pthread_mutex_lock(&app->img_mtx);
    struct img_fetch_task *cur = app->img_head;
    app->img_head = NULL;
    app->img_tail = NULL;
    pthread_mutex_unlock(&app->img_mtx);
    while (cur != NULL) {
        struct img_fetch_task *nx = cur->next;
        pixbuf_task_free(cur);
        cur = nx;
    }
}

static void ui_attach_file_widget(DsGuiApp *app, GtkTextChildAnchor *anchor) {
    if (app->w.chat_view == NULL || anchor == NULL) {
        return;
    }
    GList *widgets = gtk_text_child_anchor_get_widgets(anchor);
    if (widgets != NULL) {
        g_list_free(widgets);
        return;
    }
    const char *stored = g_object_get_data(G_OBJECT(anchor), "stored");
    const char *orig = g_object_get_data(G_OBJECT(anchor), "orig");
    const char *peer = g_object_get_data(G_OBJECT(anchor), "peer");
    int is_e2e = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(anchor), "is_e2e"));
    int is_outgoing = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(anchor), "is_outgoing"));
    long fsize = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(anchor), "fsize"));
    if (stored == NULL || orig == NULL) {
        return;
    }

    char sz_str[32];
    format_file_size(fsize, sz_str, sizeof(sz_str));

    GtkWidget *btn = NULL;
    int loading = 0;
    if (is_image_filename(orig)) {
        GdkPixbuf *pb = g_object_get_data(G_OBJECT(anchor), "pixbuf");
        if (pb != NULL) {
            btn = gtk_button_new();
            populate_photo_button(btn, pb, orig, sz_str, is_e2e);
        } else if (g_object_get_data(G_OBJECT(anchor), "pb_tried") == NULL) {
            g_object_set_data(G_OBJECT(anchor), "pb_tried", GINT_TO_POINTER(1));
            struct img_fetch_task *t = app->running ? calloc(1, sizeof(*t)) : NULL;
            if (t != NULL) {
                t->app = app;
                t->anchor = g_object_ref(anchor);
                t->gen = __atomic_load_n(&app->auth_gen, __ATOMIC_SEQ_CST);
                snprintf(t->stored, sizeof(t->stored), "%.*s", (int)sizeof(t->stored) - 1, stored);
                snprintf(t->orig, sizeof(t->orig), "%.*s", (int)sizeof(t->orig) - 1, orig);
                snprintf(t->sz_str, sizeof(t->sz_str), "%.*s", (int)sizeof(t->sz_str) - 1, sz_str);
                t->is_e2e = is_e2e;
                t->is_outgoing = is_outgoing;
                if (peer != NULL) {
                    snprintf(t->peer, sizeof(t->peer), "%.*s", MAX_NAME - 1, peer);
                }
                if (is_e2e && peer != NULL && peer[0] != '\0') {
                    struct dialog_entry *d = find_dialog(app, peer, 0);
                    if (d != NULL && d->has_peer_pk && !d->pk_mismatch) {
                        memcpy(t->peer_pk, d->peer_pk, E2E_PK_BYTES);
                        t->has_peer_pk = 1;
                    }
                }
                pthread_mutex_lock(&app->img_mtx);
                if (app->img_tail != NULL) {
                    app->img_tail->next = t;
                } else {
                    app->img_head = t;
                }
                app->img_tail = t;
                pthread_cond_signal(&app->img_cv);
                pthread_mutex_unlock(&app->img_mtx);
                loading = 1;
            }
        } else if (g_object_get_data(G_OBJECT(anchor), "pb_done") == NULL) {
            loading = 1;
        }
    }

    if (btn == NULL) {
        char label[184];
        if (loading) {
            snprintf(label, sizeof(label), "%s⏳ Loading %s (%s)...",
                     is_e2e ? "🔒 " : "", orig, sz_str);
        } else {
            snprintf(label, sizeof(label), "%sFile: %s (%s)",
                     is_e2e ? "🔒 " : "", orig, sz_str);
        }
        btn = gtk_button_new_with_label(label);
        gtk_style_context_add_class(gtk_widget_get_style_context(btn), "file-btn");
        gtk_widget_set_tooltip_text(btn, is_e2e ? "Click to save encrypted file (E2EE)" : "Click to save file");
    }

    g_object_set_data_full(G_OBJECT(btn), "stored", g_strdup(stored), g_free);
    g_object_set_data_full(G_OBJECT(btn), "orig", g_strdup(orig), g_free);
    g_object_set_data(G_OBJECT(btn), "is_e2e", GINT_TO_POINTER(is_e2e));
    g_object_set_data(G_OBJECT(btn), "is_outgoing", GINT_TO_POINTER(is_outgoing));
    if (peer != NULL) {
        g_object_set_data_full(G_OBJECT(btn), "peer", g_strdup(peer), g_free);
    }
    g_signal_connect(btn, "clicked", G_CALLBACK(on_file_download_clicked), app);

    gtk_text_view_add_child_at_anchor(GTK_TEXT_VIEW(app->w.chat_view), btn, anchor);
    gtk_widget_show_all(btn);
}

static void ui_attach_dialog_widgets(DsGuiApp *app, struct dialog_entry *d) {
    if (d == NULL || app->w.chat_view == NULL) {
        return;
    }
    if (gtk_text_view_get_buffer(GTK_TEXT_VIEW(app->w.chat_view)) != d->buf) {
        return;
    }
    for (int i = 0; i < d->msg_count; i++) {
        GtkTextChildAnchor *anc = d->msgs[i].file_anchor;
        if (anc != NULL && !gtk_text_child_anchor_get_deleted(anc)) {
            ui_attach_file_widget(app, anc);
        }
    }
}

static GtkTextChildAnchor *ui_insert_file_or_text(DsGuiApp *app, struct dialog_entry *d,
                                                   GtkTextBuffer *buf, GtkTextIter *end,
                                                   int is_outgoing, const char *body) {
    char stored[96];
    char orig[96];
    long fsize = 0;
    int is_e2e = 0;
    if (d != NULL && parse_file_marker_ex(body, stored, sizeof(stored), &fsize, orig, sizeof(orig), &is_e2e)) {
        int is_dbg = 0;
        pthread_mutex_lock(&app->mtx);
        is_dbg = app->is_debug;
        pthread_mutex_unlock(&app->mtx);
        if (d->is_room || is_dbg || is_debug_username(d->peer)) {
            is_e2e = 0;
        }
        GtkTextChildAnchor *anchor = gtk_text_buffer_create_child_anchor(buf, end);
        g_object_set_data_full(G_OBJECT(anchor), "stored", g_strdup(stored), g_free);
        g_object_set_data_full(G_OBJECT(anchor), "orig", g_strdup(orig), g_free);
        g_object_set_data(G_OBJECT(anchor), "fsize", GINT_TO_POINTER((int)fsize));
        g_object_set_data(G_OBJECT(anchor), "is_e2e", GINT_TO_POINTER(is_e2e));
        g_object_set_data(G_OBJECT(anchor), "is_outgoing", GINT_TO_POINTER(is_outgoing));
        g_object_set_data_full(G_OBJECT(anchor), "peer", g_strdup(d->peer), g_free);
        if (app->w.chat_view != NULL && gtk_text_view_get_buffer(GTK_TEXT_VIEW(app->w.chat_view)) == buf) {
            ui_attach_file_widget(app, anchor);
        }
        return anchor;
    } else if (body != NULL && body[0] != '\0') {
        gtk_text_buffer_insert(buf, end, body, -1);
    }
    return NULL;
}

static void ui_record_msg_slot(struct dialog_entry *d, long msg_id, int is_outgoing, int is_file,
                               const char *sender, const char *raw_text,
                               GtkTextMark *ls, GtkTextMark *bs, GtkTextMark *be, GtkTextMark *le,
                               GtkTextChildAnchor *file_anchor) {
    if (d == NULL || ls == NULL || bs == NULL || be == NULL || le == NULL) {
        return;
    }
    if (d->msg_count >= d->msg_cap) {
        struct msg_slot *nb = ds_grow_array(d->msgs, &d->msg_cap,
                                            d->msg_count + 1, 64, sizeof(*d->msgs));
        if (nb == NULL) {
            return;
        }
        d->msgs = nb;
    }
    struct msg_slot *s = &d->msgs[d->msg_count++];
    memset(s, 0, sizeof(*s));
    s->msg_id = msg_id;
    s->is_outgoing = is_outgoing;
    s->is_file = is_file;
    snprintf(s->sender, sizeof(s->sender), "%.*s", MAX_NAME - 1, sender != NULL ? sender : "");
    copy_utf8_safe(s->raw_text, sizeof(s->raw_text), raw_text != NULL ? raw_text : "");
    s->line_start = ls;
    s->body_start = bs;
    s->body_end = be;
    s->line_end = le;
    if (file_anchor != NULL) {
        s->file_anchor = g_object_ref(file_anchor);
    }
}

void ui_apply_msg_edit(DsGuiApp *app, struct dialog_entry *d, long msg_id, const char *new_raw) {
    (void)app;
    if (d == NULL || d->buf == NULL || msg_id <= 0 || new_raw == NULL) {
        return;
    }
    for (int i = 0; i < d->msg_count; i++) {
        if (d->msgs[i].msg_id == msg_id) {
            struct msg_slot *slot = &d->msgs[i];
            copy_utf8_safe(slot->raw_text, sizeof(slot->raw_text), new_raw);

            char rauthor[MAX_NAME];
            char rsnip[64];
            const char *display_body = new_raw;
            if (parse_reply_prefix(new_raw, rauthor, sizeof(rauthor), rsnip, sizeof(rsnip), &display_body)) {
                /* display_body points past reply prefix */
            }

            GtkTextIter s;
            GtkTextIter e;
            gtk_text_buffer_get_iter_at_mark(d->buf, &s, slot->body_start);
            gtk_text_buffer_get_iter_at_mark(d->buf, &e, slot->body_end);
            gtk_text_buffer_delete(d->buf, &s, &e);
            gtk_text_buffer_insert(d->buf, &s, display_body, -1);
            gtk_text_buffer_insert_with_tags_by_name(d->buf, &s, " (edited)", -1, "edited", NULL);
            gtk_text_buffer_move_mark(d->buf, slot->body_end, &s);

            GtkTextIter ls_it;
            GtkTextIter le_it;
            gtk_text_buffer_get_iter_at_mark(d->buf, &ls_it, slot->line_start);
            gtk_text_buffer_get_iter_at_mark(d->buf, &le_it, slot->line_end);
            gtk_text_buffer_apply_tag_by_name(d->buf, slot->is_outgoing ? "msg_out" : "msg_in", &ls_it, &le_it);
            return;
        }
    }
}

void ui_apply_msg_delete(DsGuiApp *app, struct dialog_entry *d, long msg_id) {
    (void)app;
    if (d == NULL || d->buf == NULL || msg_id <= 0) {
        return;
    }
    for (int i = 0; i < d->msg_count; i++) {
        if (d->msgs[i].msg_id == msg_id) {
            struct msg_slot *slot = &d->msgs[i];
            GtkTextIter s;
            GtkTextIter e;
            gtk_text_buffer_get_iter_at_mark(d->buf, &s, slot->line_start);
            gtk_text_buffer_get_iter_at_mark(d->buf, &e, slot->line_end);
            gtk_text_buffer_delete(d->buf, &s, &e);
            gtk_text_buffer_delete_mark(d->buf, slot->line_start);
            gtk_text_buffer_delete_mark(d->buf, slot->body_start);
            gtk_text_buffer_delete_mark(d->buf, slot->body_end);
            gtk_text_buffer_delete_mark(d->buf, slot->line_end);
            if (slot->file_anchor != NULL) {
                g_object_unref(slot->file_anchor);
                slot->file_anchor = NULL;
            }
            for (int k = i; k < d->msg_count - 1; k++) {
                d->msgs[k] = d->msgs[k + 1];
            }
            d->msg_count--;
            return;
        }
    }
}

void ui_append_dialog_msg_ts(DsGuiApp *app, struct dialog_entry *d, long msg_id, time_t ts_val,
                             int is_outgoing, int is_edited, int read_state,
                             const char *tag_name, const char *sender_name,
                             const char *prefix, const char *body) {
    if (d == NULL || d->buf == NULL) {
        return;
    }

    char ts[24];
    if (ts_val > 0) {
        format_timestamp_from(ts_val, ts, sizeof(ts));
    } else {
        get_timestamp(ts, sizeof(ts));
    }

    GtkTextIter end;
    gtk_text_buffer_get_end_iter(d->buf, &end);
    GtkTextMark *ls = gtk_text_buffer_create_mark(d->buf, NULL, &end, TRUE);

    char rauthor[MAX_NAME];
    char rsnip[64];
    const char *display_body = (body != NULL) ? body : "";
    if (parse_reply_prefix(display_body, rauthor, sizeof(rauthor), rsnip, sizeof(rsnip), &display_body)) {
        char qline[MAX_NAME + 80];
        snprintf(qline, sizeof(qline), "  ↳ %s: %s\n", rauthor, rsnip);
        gtk_text_buffer_insert_with_tags_by_name(d->buf, &end, qline, -1, "quote", NULL);
    }

    char ts_str[32];
    snprintf(ts_str, sizeof(ts_str), "[%s] ", ts);
    gtk_text_buffer_insert_with_tags_by_name(d->buf, &end, ts_str, -1, "time", NULL);

    if (prefix != NULL && prefix[0] != '\0') {
        gtk_text_buffer_insert_with_tags_by_name(d->buf, &end, prefix, -1, tag_name, NULL);
    }

    gtk_text_buffer_get_end_iter(d->buf, &end);
    GtkTextMark *bs = gtk_text_buffer_create_mark(d->buf, NULL, &end, TRUE);

    char dummy_s[96];
    char dummy_o[96];
    int is_file = parse_file_marker(display_body, dummy_s, sizeof(dummy_s), NULL, dummy_o, sizeof(dummy_o));
    GtkTextChildAnchor *anc = ui_insert_file_or_text(app, d, d->buf, &end, is_outgoing, display_body);

    if (is_edited && !is_file) {
        gtk_text_buffer_get_end_iter(d->buf, &end);
        gtk_text_buffer_insert_with_tags_by_name(d->buf, &end, " (edited)", -1, "edited", NULL);
    }

    gtk_text_buffer_get_end_iter(d->buf, &end);
    GtkTextMark *be = gtk_text_buffer_create_mark(d->buf, NULL, &end, TRUE);

    if (is_outgoing && read_state == 1) {
        gtk_text_buffer_insert_with_tags_by_name(d->buf, &end, " ✓✓", -1, "ack", NULL);
    } else if (is_outgoing && read_state == 0 && msg_id > 0) {
        char m_start[32];
        char m_end[32];
        snprintf(m_start, sizeof(m_start), "ms_%ld", msg_id);
        snprintf(m_end, sizeof(m_end), "me_%ld", msg_id);

        gtk_text_buffer_create_mark(d->buf, m_start, &end, TRUE);
        gtk_text_buffer_insert_with_tags_by_name(d->buf, &end, " ✓", -1, "time", NULL);
        gtk_text_buffer_get_end_iter(d->buf, &end);
        gtk_text_buffer_create_mark(d->buf, m_end, &end, TRUE);
    }

    gtk_text_buffer_insert(d->buf, &end, "\n", -1);
    gtk_text_buffer_get_end_iter(d->buf, &end);
    GtkTextMark *le = gtk_text_buffer_create_mark(d->buf, NULL, &end, TRUE);

    GtkTextIter ls_it;
    gtk_text_buffer_get_iter_at_mark(d->buf, &ls_it, ls);
    gtk_text_buffer_apply_tag_by_name(d->buf, is_outgoing ? "msg_out" : "msg_in", &ls_it, &end);

    ui_record_msg_slot(d, msg_id, is_outgoing, is_file, sender_name, body, ls, bs, be, le, anc);
    ui_scroll_if_active(app, d->buf);
}

void ui_append_outgoing_to(DsGuiApp *app, struct dialog_entry *d, long msg_id, const char *body) {
    char cur_name[MAX_NAME];
    pthread_mutex_lock(&app->mtx);
    snprintf(cur_name, sizeof(cur_name), "%.*s", MAX_NAME - 1, app->my_name);
    pthread_mutex_unlock(&app->mtx);

    ui_append_dialog_msg_ts(app, d, msg_id, 0, 1, 0, 0, "outgoing", cur_name, "you: ", body);
}

void record_unacked_id(struct dialog_entry *d, long msg_id) {
    if (d == NULL || msg_id <= 0) {
        return;
    }
    if (d->unacked_count >= d->unacked_cap) {
        long *nb = ds_grow_array(d->unacked_ids, &d->unacked_cap,
                                 d->unacked_count + 1, 32, sizeof(*d->unacked_ids));
        if (nb == NULL) {
            return;
        }
        d->unacked_ids = nb;
    }
    d->unacked_ids[d->unacked_count++] = msg_id;
}

void ui_mark_delivered(DsGuiApp *app, long msg_id) {
    char m_start[32];
    char m_end[32];
    snprintf(m_start, sizeof(m_start), "ms_%ld", msg_id);
    snprintf(m_end, sizeof(m_end), "me_%ld", msg_id);

    for (int i = 0; i < app->dialog_count; i++) {
        struct dialog_entry *d = app->dialogs[i];
        if (d == NULL || d->buf == NULL) {
            continue;
        }
        GtkTextMark *ms = gtk_text_buffer_get_mark(d->buf, m_start);
        GtkTextMark *me = gtk_text_buffer_get_mark(d->buf, m_end);
        if (ms != NULL && me != NULL) {
            GtkTextIter s;
            GtkTextIter e;
            gtk_text_buffer_get_iter_at_mark(d->buf, &s, ms);
            gtk_text_buffer_get_iter_at_mark(d->buf, &e, me);
            gtk_text_buffer_delete(d->buf, &s, &e);
            gtk_text_buffer_insert_with_tags_by_name(d->buf, &s, " ✓✓", -1, "ack", NULL);
            gtk_text_buffer_delete_mark(d->buf, ms);
            gtk_text_buffer_delete_mark(d->buf, me);
            for (int j = 0; j < d->unacked_count; j++) {
                if (d->unacked_ids[j] == msg_id) {
                    for (int k = j; k < d->unacked_count - 1; k++) {
                        d->unacked_ids[k] = d->unacked_ids[k + 1];
                    }
                    d->unacked_count--;
                    break;
                }
            }
            return;
        }
    }
}

void ui_mark_all_delivered(DsGuiApp *app, const char *peer) {
    struct dialog_entry *d = find_dialog(app, peer, 0);
    if (d == NULL) {
        return;
    }
    while (d->unacked_count > 0) {
        long mid = d->unacked_ids[0];
        int prev_count = d->unacked_count;
        ui_mark_delivered(app, mid);
        if (d->unacked_count == prev_count) {
            for (int k = 0; k < d->unacked_count - 1; k++) {
                d->unacked_ids[k] = d->unacked_ids[k + 1];
            }
            d->unacked_count--;
        }
    }
}

void ui_update_chat_header(DsGuiApp *app) {
    if (app->w.chat_header == NULL) {
        return;
    }

    if (app->active_peer[0] == '\0') {
        gtk_label_set_text(GTK_LABEL(app->w.chat_header), "★ System");
        if (app->w.chat_menu_btn != NULL) {
            gtk_widget_set_visible(app->w.chat_menu_btn, FALSE);
        }
        if (app->w.pin_bar != NULL) {
            gtk_widget_set_visible(app->w.pin_bar, FALSE);
        }
        return;
    }

    time_t now = time(NULL);
    if (app->active_is_room) {
        char header[MAX_NAME * 2 + MAX_TEXT + 64];
        struct dialog_entry *d = find_dialog(app, app->active_peer, 1);
        int members = (d != NULL && d->member_count > 0) ? d->member_count : 1;
        if (d != NULL && d->typing_until > now && d->typing_user[0] != '\0') {
            snprintf(header, sizeof(header), "#%s (%d %s) — %s is typing...",
                     app->active_peer, members, members == 1 ? "member" : "members", d->typing_user);
        } else if (d != NULL && d->topic[0] != '\0') {
            snprintf(header, sizeof(header), "#%s (%d %s) — %s",
                     app->active_peer, members, members == 1 ? "member" : "members", d->topic);
        } else {
            snprintf(header, sizeof(header), "#%s (%d %s)",
                     app->active_peer, members, members == 1 ? "member" : "members");
        }
        gtk_label_set_text(GTK_LABEL(app->w.chat_header), header);

        if (app->w.pin_bar != NULL && app->w.pin_lbl != NULL) {
            if (d != NULL && d->pinned[0] != '\0') {
                char plbl[MAX_TEXT + 16];
                snprintf(plbl, sizeof(plbl), "📌 %s", d->pinned);
                gtk_label_set_text(GTK_LABEL(app->w.pin_lbl), plbl);
                gtk_widget_set_visible(app->w.pin_bar, TRUE);
                if (app->w.pin_close != NULL) {
                    char cur_name[MAX_NAME];
                    pthread_mutex_lock(&app->mtx);
                    snprintf(cur_name, sizeof(cur_name), "%.*s", MAX_NAME - 1, app->my_name);
                    pthread_mutex_unlock(&app->mtx);
                    int is_owner = (d->owner[0] != '\0' && strcmp(d->owner, cur_name) == 0);
                    gtk_widget_set_visible(app->w.pin_close, is_owner ? TRUE : FALSE);
                }
            } else {
                gtk_widget_set_visible(app->w.pin_bar, FALSE);
            }
        }
    } else {
        char header[MAX_NAME * 2 + 96];
        struct dialog_entry *d = find_dialog(app, app->active_peer, 0);
        int online = is_user_online(app, app->active_peer);

        pthread_mutex_lock(&app->mtx);
        int e2e_on = app->e2e_ready && !app->is_debug;
        pthread_mutex_unlock(&app->mtx);

        const char *lock = "";
        if (e2e_on && !is_debug_username(app->active_peer) && d != NULL && d->has_peer_pk) {
            lock = d->pk_mismatch ? "⚠ " : "🔒 ";
        }
        if (d != NULL && d->pk_mismatch) {
            snprintf(header, sizeof(header), "%sChat with %s [KEY CHANGED]", lock, app->active_peer);
        } else if (d != NULL && d->typing_until > now) {
            snprintf(header, sizeof(header), "%sChat with %s — typing...", lock, app->active_peer);
        } else {
            snprintf(header, sizeof(header), "%sChat with %s (%s)",
                     lock, app->active_peer, online ? "online" : "offline");
        }
        gtk_label_set_text(GTK_LABEL(app->w.chat_header), header);
        if (app->w.pin_bar != NULL) {
            gtk_widget_set_visible(app->w.pin_bar, FALSE);
        }
    }
    if (app->w.chat_menu_btn != NULL) {
        gtk_widget_set_visible(app->w.chat_menu_btn, TRUE);
    }
}

gboolean ui_typing_tick(gpointer data) {
    DsGuiApp *app = (DsGuiApp *)data;
    if (app == NULL || !app->running) {
        if (app != NULL) {
            app->typing_timer_id = 0;
        }
        return G_SOURCE_REMOVE;
    }
    time_t now = time(NULL);
    int need_header = 0;
    for (int i = 0; i < app->dialog_count; i++) {
        struct dialog_entry *d = app->dialogs[i];
        if (d != NULL && d->typing_until > 0 && now >= d->typing_until) {
            d->typing_until = 0;
            d->typing_user[0] = '\0';
            if (app->active_is_room == d->is_room &&
                strcmp(app->active_peer, d->peer) == 0) {
                need_header = 1;
            }
        }
    }
    if (need_header) {
        ui_update_chat_header(app);
    }
    return G_SOURCE_CONTINUE;
}

static void ui_clear_search_tags(GtkTextBuffer *buf) {
    if (buf == NULL) {
        return;
    }
    GtkTextIter start;
    GtkTextIter end;
    gtk_text_buffer_get_bounds(buf, &start, &end);
    gtk_text_buffer_remove_tag_by_name(buf, "search_hit", &start, &end);
    gtk_text_buffer_remove_tag_by_name(buf, "search_cur", &start, &end);
}

static void ui_search_run(DsGuiApp *app, int jump_dir) {
    if (app->w.chat_view == NULL || app->w.search_entry == NULL || app->w.search_count_lbl == NULL) {
        return;
    }
    GtkTextBuffer *buf = gtk_text_view_get_buffer(GTK_TEXT_VIEW(app->w.chat_view));
    if (buf == NULL) {
        return;
    }
    ui_clear_search_tags(buf);

    const char *query = gtk_entry_get_text(GTK_ENTRY(app->w.search_entry));
    if (query == NULL || query[0] == '\0') {
        app->search_cur = -1;
        gtk_label_set_text(GTK_LABEL(app->w.search_count_lbl), "");
        return;
    }

    GtkTextIter iter;
    GtkTextIter m_start;
    GtkTextIter m_end;
    gtk_text_buffer_get_start_iter(buf, &iter);

    int total = 0;
    while (gtk_text_iter_forward_search(&iter, query, GTK_TEXT_SEARCH_CASE_INSENSITIVE, &m_start, &m_end, NULL)) {
        gtk_text_buffer_apply_tag_by_name(buf, "search_hit", &m_start, &m_end);
        total++;
        iter = m_end;
    }

    if (total == 0) {
        app->search_cur = -1;
        gtk_label_set_text(GTK_LABEL(app->w.search_count_lbl), "0 / 0");
        return;
    }

    if (jump_dir == 0 || app->search_cur < 0 || app->search_cur >= total) {
        app->search_cur = total - 1;
    } else if (jump_dir < 0) {
        app->search_cur = (app->search_cur - 1 + total) % total;
    } else {
        app->search_cur = (app->search_cur + 1) % total;
    }

    gtk_text_buffer_get_start_iter(buf, &iter);
    int idx = 0;
    while (gtk_text_iter_forward_search(&iter, query, GTK_TEXT_SEARCH_CASE_INSENSITIVE, &m_start, &m_end, NULL)) {
        if (idx == app->search_cur) {
            gtk_text_buffer_apply_tag_by_name(buf, "search_cur", &m_start, &m_end);
            gtk_text_view_scroll_to_iter(GTK_TEXT_VIEW(app->w.chat_view), &m_start, 0.1, TRUE, 0.0, 0.5);
            break;
        }
        idx++;
        iter = m_end;
    }

    char cnt[32];
    snprintf(cnt, sizeof(cnt), "%d / %d", app->search_cur + 1, total);
    gtk_label_set_text(GTK_LABEL(app->w.search_count_lbl), cnt);
}

static void ui_close_search(DsGuiApp *app) {
    if (app->w.chat_view != NULL) {
        ui_clear_search_tags(gtk_text_view_get_buffer(GTK_TEXT_VIEW(app->w.chat_view)));
    }
    app->search_cur = -1;
    if (app->w.search_entry != NULL) {
        gtk_entry_set_text(GTK_ENTRY(app->w.search_entry), "");
    }
    if (app->w.search_count_lbl != NULL) {
        gtk_label_set_text(GTK_LABEL(app->w.search_count_lbl), "");
    }
    if (app->w.search_bar != NULL) {
        gtk_widget_set_visible(app->w.search_bar, FALSE);
    }
    if (app->active_peer[0] != '\0' && app->w.msg_entry != NULL) {
        gtk_widget_grab_focus(app->w.msg_entry);
    }
}

void on_search_menu_activate(GtkMenuItem *item, gpointer data) {
    (void)item;
    DsGuiApp *app = (DsGuiApp *)data;
    if (app->w.search_bar == NULL || app->w.search_entry == NULL || app->active_peer[0] == '\0') {
        return;
    }
    gtk_widget_set_visible(app->w.search_bar, TRUE);
    gtk_widget_grab_focus(app->w.search_entry);
    gtk_editable_select_region(GTK_EDITABLE(app->w.search_entry), 0, -1);
}

void on_search_entry_changed(GtkEditable *editable, gpointer data) {
    (void)editable;
    DsGuiApp *app = (DsGuiApp *)data;
    ui_search_run(app, 0);
}

void on_search_prev_clicked(GtkWidget *widget, gpointer data) {
    (void)widget;
    DsGuiApp *app = (DsGuiApp *)data;
    ui_search_run(app, -1);
}

void on_search_next_clicked(GtkWidget *widget, gpointer data) {
    (void)widget;
    DsGuiApp *app = (DsGuiApp *)data;
    ui_search_run(app, 1);
}

void on_search_close_clicked(GtkWidget *widget, gpointer data) {
    (void)widget;
    DsGuiApp *app = (DsGuiApp *)data;
    ui_close_search(app);
}

gboolean on_search_entry_key_press(GtkWidget *widget, GdkEventKey *event, gpointer data) {
    (void)widget;
    DsGuiApp *app = (DsGuiApp *)data;
    if (event != NULL && event->keyval == GDK_KEY_Escape) {
        ui_close_search(app);
        return TRUE;
    }
    return FALSE;
}

void ui_cancel_compose(DsGuiApp *app) {
    app->edit_msg_id = 0;
    app->edit_reply_prefix[0] = '\0';
    app->reply_author[0] = '\0';
    app->reply_snippet[0] = '\0';
    if (app->w.compose_lbl != NULL) {
        gtk_label_set_text(GTK_LABEL(app->w.compose_lbl), "");
    }
    if (app->w.compose_bar != NULL) {
        gtk_widget_set_visible(app->w.compose_bar, FALSE);
    }
    if (app->w.send_btn != NULL) {
        gtk_button_set_label(GTK_BUTTON(app->w.send_btn), "Send");
    }
}

void on_compose_cancel_clicked(GtkWidget *widget, gpointer data) {
    (void)widget;
    DsGuiApp *app = (DsGuiApp *)data;
    int was_edit = (app->edit_msg_id > 0);
    ui_cancel_compose(app);
    if (was_edit && app->w.msg_entry != NULL) {
        gtk_entry_set_text(GTK_ENTRY(app->w.msg_entry), "");
    }
    if (app->w.msg_entry != NULL) {
        gtk_widget_grab_focus(app->w.msg_entry);
    }
}

gboolean on_msg_entry_key_press(GtkWidget *widget, GdkEventKey *event, gpointer data) {
    (void)widget;
    DsGuiApp *app = (DsGuiApp *)data;
    if (event != NULL && event->keyval == GDK_KEY_Escape &&
        (app->edit_msg_id > 0 || app->reply_author[0] != '\0')) {
        on_compose_cancel_clicked(NULL, app);
        return TRUE;
    }
    return FALSE;
}

void on_msg_entry_changed(GtkEditable *editable, gpointer data) {
    DsGuiApp *app = (DsGuiApp *)data;
    const char *txt = gtk_entry_get_text(GTK_ENTRY(editable));
    if (txt != NULL && txt[0] != '\0') {
        send_typing(app);
    }
}

void on_msg_reply_activate(GtkMenuItem *item, gpointer data) {
    (void)item;
    DsGuiApp *app = (DsGuiApp *)data;
    if (app->ctx_msg_sender[0] == '\0') {
        return;
    }
    ui_cancel_compose(app);

    snprintf(app->reply_author, sizeof(app->reply_author), "%.*s", MAX_NAME - 1, app->ctx_msg_sender);
    ds_format_reply_snippet(app->ctx_msg_raw, app->reply_snippet, sizeof(app->reply_snippet));

    if (app->w.compose_lbl != NULL && app->w.compose_bar != NULL) {
        char lbl[MAX_NAME + 96];
        snprintf(lbl, sizeof(lbl), "↩ Replying to %s: %s", app->reply_author, app->reply_snippet);
        gtk_label_set_text(GTK_LABEL(app->w.compose_lbl), lbl);
        gtk_widget_set_visible(app->w.compose_bar, TRUE);
    }
    if (app->w.msg_entry != NULL) {
        gtk_widget_grab_focus(app->w.msg_entry);
    }
}

void on_msg_edit_activate(GtkMenuItem *item, gpointer data) {
    (void)item;
    DsGuiApp *app = (DsGuiApp *)data;
    if (app->ctx_msg_id <= 0) {
        return;
    }
    ui_cancel_compose(app);
    app->edit_msg_id = app->ctx_msg_id;

    char rauthor[MAX_NAME];
    char rsnip[64];
    const char *body_only = app->ctx_msg_raw;
    if (parse_reply_prefix(app->ctx_msg_raw, rauthor, sizeof(rauthor), rsnip, sizeof(rsnip), &body_only)) {
        size_t plen = (size_t)(body_only - app->ctx_msg_raw);
        if (plen >= sizeof(app->edit_reply_prefix)) {
            plen = sizeof(app->edit_reply_prefix) - 1;
        }
        memcpy(app->edit_reply_prefix, app->ctx_msg_raw, plen);
        app->edit_reply_prefix[plen] = '\0';
    } else {
        app->edit_reply_prefix[0] = '\0';
    }

    if (app->w.compose_lbl != NULL && app->w.compose_bar != NULL) {
        gtk_label_set_text(GTK_LABEL(app->w.compose_lbl), "✏ Editing message...");
        gtk_widget_set_visible(app->w.compose_bar, TRUE);
    }
    if (app->w.send_btn != NULL) {
        gtk_button_set_label(GTK_BUTTON(app->w.send_btn), "Save");
    }
    if (app->w.msg_entry != NULL) {
        gtk_entry_set_text(GTK_ENTRY(app->w.msg_entry), body_only);
        gtk_widget_grab_focus(app->w.msg_entry);
        gtk_editable_set_position(GTK_EDITABLE(app->w.msg_entry), -1);
    }
}

void on_msg_delete_activate(GtkMenuItem *item, gpointer data) {
    (void)item;
    DsGuiApp *app = (DsGuiApp *)data;
    if (app->ctx_msg_id <= 0 || app->active_peer[0] == '\0') {
        return;
    }

    pthread_mutex_lock(&app->mtx);
    long cur_id = app->my_id;
    uint64_t cur_tok = app->session_token;
    pthread_mutex_unlock(&app->mtx);
    if (cur_id <= 0) {
        return;
    }

    long del_id = app->ctx_msg_id;
    int is_room = app->active_is_room;
    char peer[MAX_NAME];
    snprintf(peer, sizeof(peer), "%.*s", MAX_NAME - 1, app->active_peer);

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = CMD_MSG_DELETE;
    req.sender_id = cur_id;
    req.session_token = cur_tok;
    req.target_id = is_room ? 1 : 0;
    req.msg_id = del_id;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, peer);

    const char *del_src = app->ctx_msg_raw;
    char rauthor[MAX_NAME];
    char rsnip[64];
    if (parse_reply_prefix(del_src, rauthor, sizeof(rauthor), rsnip, sizeof(rsnip), &del_src)) {
        /* strip reply prefix before checking attachment marker */
    }
    char del_stored[96];
    char del_orig[96];
    if (parse_file_marker(del_src, del_stored, sizeof(del_stored), NULL, del_orig, sizeof(del_orig)) &&
        is_safe_stored_name(del_stored)) {
        snprintf(req.text, sizeof(req.text), "%.*s", MAX_TEXT - 1, del_stored);
    }

    struct qmsg rep;
    if (ds_conn_request(app->conn, &req, NULL, &rep, NULL, 2000) < 0) {
        ui_append_error(app, "No response from arbiter.");
        return;
    }
    if (rep.target_id > 0) {
        struct dialog_entry *d = find_dialog(app, peer, is_room);
        ui_apply_msg_delete(app, d, del_id);
        if (app->edit_msg_id == del_id) {
            on_compose_cancel_clicked(NULL, app);
        }
    } else {
        rep.text[MAX_TEXT - 1] = '\0';
        char err[MAX_TEXT + 32];
        snprintf(err, sizeof(err), "Delete failed: %s", rep.text);
        ui_append_error(app, err);
    }
}

static void send_room_pin_text(DsGuiApp *app, const char *room, const char *pin_text) {
    if (room == NULL || room[0] == '\0') {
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
    req.cmd = CMD_ROOM_PIN;
    req.sender_id = cur_id;
    req.session_token = cur_tok;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, room);
    if (pin_text != NULL && pin_text[0] != '\0') {
        copy_utf8_safe(req.text, sizeof(req.text), pin_text);
    }

    struct qmsg rep;
    if (ds_conn_request(app->conn, &req, NULL, &rep, NULL, 2000) < 0) {
        ui_append_error(app, "No response from arbiter.");
        return;
    }
    if (rep.target_id > 0) {
        struct dialog_entry *d = find_dialog(app, room, 1);
        if (d != NULL) {
            copy_utf8_safe(d->pinned, sizeof(d->pinned), pin_text != NULL ? pin_text : "");
            ui_update_chat_header(app);
        }
    } else {
        rep.text[MAX_TEXT - 1] = '\0';
        char err[MAX_TEXT + 32];
        snprintf(err, sizeof(err), "Pin failed: %s", rep.text);
        ui_append_error(app, err);
    }
}

void on_msg_pin_activate(GtkMenuItem *item, gpointer data) {
    (void)item;
    DsGuiApp *app = (DsGuiApp *)data;
    if (!app->active_is_room || app->active_peer[0] == '\0') {
        return;
    }
    char rauthor[MAX_NAME];
    char rsnip[64];
    const char *src = app->ctx_msg_raw;
    if (parse_reply_prefix(src, rauthor, sizeof(rauthor), rsnip, sizeof(rsnip), &src)) {
        /* strip reply prefix */
    }
    char fstored[96];
    char forig[96];
    char pin_buf[180];
    if (parse_file_marker(src, fstored, sizeof(fstored), NULL, forig, sizeof(forig))) {
        snprintf(pin_buf, sizeof(pin_buf), "%s: [File: %.90s]", app->ctx_msg_sender, forig);
    } else {
        char body_trim[128];
        copy_utf8_safe(body_trim, sizeof(body_trim), src);
        snprintf(pin_buf, sizeof(pin_buf), "%s: %s", app->ctx_msg_sender, body_trim);
    }
    send_room_pin_text(app, app->active_peer, pin_buf);
}

void on_unpin_clicked(GtkWidget *widget, gpointer data) {
    (void)widget;
    DsGuiApp *app = (DsGuiApp *)data;
    if (!app->active_is_room || app->active_peer[0] == '\0') {
        return;
    }
    send_room_pin_text(app, app->active_peer, "");
}

gboolean on_chat_view_button_press(GtkWidget *widget, GdkEventButton *event, gpointer data) {
    DsGuiApp *app = (DsGuiApp *)data;
    if (event == NULL || event->type != GDK_BUTTON_PRESS || event->button != 3) {
        return FALSE;
    }
    if (app->active_peer[0] == '\0' || app->w.msg_menu == NULL) {
        return FALSE;
    }
    struct dialog_entry *d = find_dialog(app, app->active_peer, app->active_is_room);
    if (d == NULL || d->buf == NULL) {
        return FALSE;
    }

    gint bx = 0;
    gint by = 0;
    gtk_text_view_window_to_buffer_coords(GTK_TEXT_VIEW(widget), GTK_TEXT_WINDOW_WIDGET,
                                          (gint)event->x, (gint)event->y, &bx, &by);
    GtkTextIter click_it;
    gtk_text_view_get_iter_at_location(GTK_TEXT_VIEW(widget), &click_it, bx, by);

    struct msg_slot *hit = NULL;
    for (int i = 0; i < d->msg_count; i++) {
        GtkTextIter ls;
        GtkTextIter le;
        gtk_text_buffer_get_iter_at_mark(d->buf, &ls, d->msgs[i].line_start);
        gtk_text_buffer_get_iter_at_mark(d->buf, &le, d->msgs[i].line_end);
        if (gtk_text_iter_compare(&click_it, &ls) >= 0 && gtk_text_iter_compare(&click_it, &le) < 0) {
            hit = &d->msgs[i];
            break;
        }
    }
    if (hit == NULL) {
        return FALSE;
    }

    app->ctx_msg_id = hit->msg_id;
    snprintf(app->ctx_msg_sender, sizeof(app->ctx_msg_sender), "%.*s", MAX_NAME - 1, hit->sender);
    copy_utf8_safe(app->ctx_msg_raw, sizeof(app->ctx_msg_raw), hit->raw_text);

    pthread_mutex_lock(&app->mtx);
    int is_dbg = app->is_debug;
    char cur_name[MAX_NAME];
    snprintf(cur_name, sizeof(cur_name), "%.*s", MAX_NAME - 1, app->my_name);
    pthread_mutex_unlock(&app->mtx);

    gtk_widget_set_visible(app->w.mi_msg_reply, TRUE);
    gtk_widget_set_visible(app->w.mi_msg_edit,
                           (hit->is_outgoing && !hit->is_file && hit->msg_id > 0 && !is_dbg) ? TRUE : FALSE);
    gtk_widget_set_visible(app->w.mi_msg_delete,
                           (hit->is_outgoing && hit->msg_id > 0 && !is_dbg) ? TRUE : FALSE);
    int can_pin = (app->active_is_room && d->owner[0] != '\0' && strcmp(d->owner, cur_name) == 0);
    if (app->w.mi_msg_pin != NULL) {
        gtk_widget_set_visible(app->w.mi_msg_pin, can_pin ? TRUE : FALSE);
    }

    gtk_menu_popup_at_pointer(GTK_MENU(app->w.msg_menu), (GdkEvent *)event);
    return TRUE;
}

void ui_switch_dialog(DsGuiApp *app, const char *peer, int is_room, int set_target) {
    (void)set_target;
    if (app->w.chat_view == NULL) {
        return;
    }

    ui_cancel_compose(app);
    ui_close_search(app);

    if (peer == NULL || peer[0] == '\0') {
        app->active_peer[0] = '\0';
        app->active_is_room = 0;
        gtk_text_view_set_buffer(GTK_TEXT_VIEW(app->w.chat_view), app->sys_buf);
        ui_scroll_if_active(app, app->sys_buf);
        ui_update_chat_header(app);
        if (app->w.new_chat_btn != NULL) {
            gtk_widget_set_visible(app->w.new_chat_btn, TRUE);
        }
        if (app->w.file_btn != NULL) {
            gtk_widget_set_visible(app->w.file_btn, FALSE);
        }
        if (app->w.msg_entry != NULL) {
            gtk_widget_set_sensitive(app->w.msg_entry, FALSE);
            gtk_entry_set_placeholder_text(GTK_ENTRY(app->w.msg_entry), "Select a chat or click '+' to start...");
        }
        if (app->w.send_btn != NULL) {
            gtk_widget_set_sensitive(app->w.send_btn, FALSE);
        }
        return;
    }

    struct dialog_entry *d = get_or_create_dialog(app, peer, is_room);
    if (d == NULL) {
        return;
    }

    snprintf(app->active_peer, sizeof(app->active_peer), "%.*s", MAX_NAME - 1, d->peer);
    app->active_is_room = is_room;
    d->unread = 0;
    d->history_mark_sent = 0;
    if (!is_room) {
        flush_dialog_acks(app, d);
    }
    send_mark_read(app, d->peer, is_room);

    if (!is_room && !d->has_peer_pk) {
        ensure_dialog_peer_pk(app, d, 0);
    }

    gtk_text_view_set_buffer(GTK_TEXT_VIEW(app->w.chat_view), d->buf);
    ui_attach_dialog_widgets(app, d);
    ui_scroll_if_active(app, d->buf);
    ui_update_chat_header(app);

    if (app->w.new_chat_btn != NULL) {
        gtk_widget_set_visible(app->w.new_chat_btn, FALSE);
    }
    if (app->w.file_btn != NULL) {
        gtk_widget_set_visible(app->w.file_btn, TRUE);
    }
    if (app->w.msg_entry != NULL) {
        gtk_widget_set_sensitive(app->w.msg_entry, TRUE);
        gtk_entry_set_placeholder_text(GTK_ENTRY(app->w.msg_entry), "Message...");
    }
    if (app->w.send_btn != NULL) {
        gtk_widget_set_sensitive(app->w.send_btn, TRUE);
    }

    ui_schedule_sidebar_rebuild(app);
}

void on_chat_menu_clicked(GtkWidget *widget, gpointer data) {
    DsGuiApp *app = (DsGuiApp *)data;
    if (app->w.chat_menu == NULL || app->active_peer[0] == '\0') {
        return;
    }

    if (app->active_is_room) {
        struct dialog_entry *d = find_dialog(app, app->active_peer, 1);
        gtk_widget_set_visible(app->w.mi_leave, (d != NULL && d->joined) ? TRUE : FALSE);
        gtk_menu_item_set_label(GTK_MENU_ITEM(app->w.mi_delete), "Delete Room");
    } else {
        gtk_widget_set_visible(app->w.mi_leave, FALSE);
        gtk_menu_item_set_label(GTK_MENU_ITEM(app->w.mi_delete), "Delete Chat");
    }
    if (app->w.mi_room_info != NULL) {
        gtk_widget_set_visible(app->w.mi_room_info, app->active_is_room ? TRUE : FALSE);
    }

    if (app->w.mi_enc_info != NULL) {
        struct dialog_entry *dm = app->active_is_room ? NULL : find_dialog(app, app->active_peer, 0);
        pthread_mutex_lock(&app->mtx);
        int e2e_on = app->e2e_ready;
        pthread_mutex_unlock(&app->mtx);
        gtk_widget_set_visible(app->w.mi_enc_info, (dm != NULL && dm->has_peer_pk && e2e_on) ? TRUE : FALSE);
    }
    gtk_widget_show(app->w.mi_delete);

    if (app->w.mi_search != NULL) {
        gtk_widget_show(app->w.mi_search);
    }

    gtk_menu_popup_at_widget(
        GTK_MENU(app->w.chat_menu),
        widget,
        GDK_GRAVITY_SOUTH_EAST,
        GDK_GRAVITY_NORTH_EAST,
        NULL
    );
}

void on_enc_info_activate(GtkMenuItem *item, gpointer data) {
    (void)item;
    DsGuiApp *app = (DsGuiApp *)data;
    if (app->active_is_room || app->active_peer[0] == '\0' ||
        is_debug_username(app->active_peer)) {
        return;
    }
    struct dialog_entry *d = find_dialog(app, app->active_peer, 0);
    if (d == NULL || !ensure_dialog_peer_pk(app, d, 0)) {
        return;
    }

    unsigned char my_pk[E2E_PK_BYTES];
    unsigned char peer_pk_copy[E2E_PK_BYTES];
    char cur_name[MAX_NAME];
    char peer_copy[MAX_NAME];
    int ready = 0;
    int mismatch_copy = d->pk_mismatch;
    int expected_gen = __atomic_load_n(&app->auth_gen, __ATOMIC_SEQ_CST);
    snprintf(peer_copy, sizeof(peer_copy), "%.*s", MAX_NAME - 1, d->peer);
    memcpy(peer_pk_copy, d->peer_pk, E2E_PK_BYTES);

    pthread_mutex_lock(&app->mtx);
    ready = app->e2e_ready;
    snprintf(cur_name, sizeof(cur_name), "%.*s", MAX_NAME - 1, app->my_name);
    if (ready) {
        memcpy(my_pk, app->my_pk, E2E_PK_BYTES);
    }
    pthread_mutex_unlock(&app->mtx);
    if (!ready) {
        return;
    }

    char fp[32];
    e2e_fingerprint(my_pk, peer_pk_copy, fp, sizeof(fp));

    if (mismatch_copy) {
        GtkWidget *dlg = gtk_message_dialog_new(
            GTK_WINDOW(app->w.window),
            GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
            GTK_MESSAGE_WARNING,
            GTK_BUTTONS_NONE,
            "Public key for %s has changed!",
            peer_copy
        );
        gtk_message_dialog_format_secondary_text(
            GTK_MESSAGE_DIALOG(dlg),
            "The server returned a different public key than the one previously pinned (TOFU).\n"
            "Verify the new fingerprint out-of-band before trusting:\n\n%s",
            fp
        );
        gtk_dialog_add_buttons(GTK_DIALOG(dlg),
                               "_Cancel", GTK_RESPONSE_CANCEL,
                               "_Trust New Key", GTK_RESPONSE_ACCEPT,
                               NULL);
        gint resp = ds_run_modal_dialog(dlg);
        ds_finish_modal_dialog(dlg);
        if (!app->running || resp != GTK_RESPONSE_ACCEPT ||
            __atomic_load_n(&app->auth_gen, __ATOMIC_SEQ_CST) != expected_gen) {
            return;
        }
        pthread_mutex_lock(&app->mtx);
        long now_id = app->my_id;
        pthread_mutex_unlock(&app->mtx);
        if (now_id <= 0) {
            return;
        }
        if (e2e_tofu_trust_for(ds_conn_tofu_server_id(app->conn),
                               cur_name, peer_copy, peer_pk_copy) == 0) {
            struct dialog_entry *cur_d = find_dialog(app, peer_copy, 0);
            if (cur_d != NULL) {
                memcpy(cur_d->peer_pk, peer_pk_copy, E2E_PK_BYTES);
                cur_d->has_peer_pk = 1;
                cur_d->pk_mismatch = 0;
                ui_update_chat_header(app);
            }
            char note[MAX_NAME + 48];
            snprintf(note, sizeof(note), "Trusted new public key for %s.", peer_copy);
            ui_append_sys(app, "sys", note);
        }
        return;
    }

    GtkWidget *dlg = gtk_message_dialog_new(
        GTK_WINDOW(app->w.window),
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
        GTK_MESSAGE_INFO,
        GTK_BUTTONS_OK,
        "End-to-End Encryption with %s",
        peer_copy
    );
    gtk_message_dialog_format_secondary_text(
        GTK_MESSAGE_DIALOG(dlg),
        "Algorithm: X25519 + XSalsa20-Poly1305\nShared key fingerprint (TOFU verified):\n\n%s",
        fp
    );
    ds_run_modal_dialog(dlg);
    ds_finish_modal_dialog(dlg);
}

static int prepare_dm_wire_text(DsGuiApp *app, struct dialog_entry *d, const char *target,
                                const char *plain_text, int is_edit,
                                char *wire_out, size_t wire_size) {
    unsigned char my_sk[E2E_SK_BYTES];
    int ready = 0;
    int is_dbg = 0;
    pthread_mutex_lock(&app->mtx);
    ready = app->e2e_ready;
    is_dbg = app->is_debug;
    if (ready) {
        memcpy(my_sk, app->my_sk, E2E_SK_BYTES);
    }
    pthread_mutex_unlock(&app->mtx);

    int is_dbg_pair = is_dbg || is_debug_username(target);
    if (!is_dbg_pair) {
        if (!ready || d == NULL || !ensure_dialog_peer_pk(app, d, 0)) {
            e2e_zero(my_sk, sizeof(my_sk));
            ui_append_error(app, is_edit
                ? "Recipient public key unavailable; edit not sent in plaintext."
                : "Recipient public key unavailable; message not sent in plaintext.");
            return -1;
        }
        if (d->pk_mismatch) {
            e2e_zero(my_sk, sizeof(my_sk));
            ui_update_chat_header(app);
            ui_append_error(app, is_edit
                ? "Recipient key changed (TOFU mismatch)! Verify via Encryption Info before editing."
                : "Recipient key changed (TOFU mismatch)! Verify via Encryption Info before sending.");
            return -1;
        }
        if (e2e_encrypt_dm_ctx(plain_text, is_edit ? "edit" : "dm",
                               d->peer_pk, my_sk, wire_out, wire_size) != 0) {
            e2e_zero(my_sk, sizeof(my_sk));
            ui_append_error(app, "Message too long for encryption (max ~719 bytes).");
            return -1;
        }
    } else {
        copy_utf8_safe(wire_out, wire_size, plain_text);
    }
    e2e_zero(my_sk, sizeof(my_sk));
    return 0;
}

void on_send_clicked(GtkWidget *widget, gpointer data) {
    (void)widget;
    DsGuiApp *app = (DsGuiApp *)data;

    pthread_mutex_lock(&app->mtx);
    long cur_id = app->my_id;
    uint64_t cur_tok = app->session_token;
    char cur_name[MAX_NAME];
    snprintf(cur_name, sizeof(cur_name), "%.*s", MAX_NAME - 1, app->my_name);
    pthread_mutex_unlock(&app->mtx);

    if (cur_id <= 0) {
        ui_append_error(app, "Login first.");
        return;
    }
    if (app->active_peer[0] == '\0') {
        ui_append_error(app, "Select a chat or click '+' to start a new one.");
        return;
    }
    const char *text = gtk_entry_get_text(GTK_ENTRY(app->w.msg_entry));
    if (text == NULL || text[0] == '\0') {
        return;
    }

    if (app->edit_msg_id > 0) {
        char final_text[MAX_TEXT];
        if (app->edit_reply_prefix[0] != '\0') {
            char combined[MAX_TEXT + 128];
            snprintf(combined, sizeof(combined), "%s%s", app->edit_reply_prefix, text);
            copy_utf8_safe(final_text, sizeof(final_text), combined);
        } else {
            copy_utf8_safe(final_text, sizeof(final_text), text);
        }

        struct qmsg req;
        memset(&req, 0, sizeof(req));
        req.cmd = CMD_MSG_EDIT;
        req.sender_id = cur_id;
        req.session_token = cur_tok;
        req.target_id = app->active_is_room ? 1 : 0;
        req.msg_id = app->edit_msg_id;
        snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, app->active_peer);

        if (!app->active_is_room) {
            struct dialog_entry *ed = find_dialog(app, app->active_peer, 0);
            if (prepare_dm_wire_text(app, ed, app->active_peer, final_text, 1, req.text, sizeof(req.text)) != 0) {
                return;
            }
        } else {
            copy_utf8_safe(req.text, sizeof(req.text), final_text);
        }

        struct qmsg rep;
        if (ds_conn_request(app->conn, &req, NULL, &rep, NULL, 2000) < 0) {
            ui_append_error(app, "No response from arbiter.");
            return;
        }
        if (rep.target_id > 0) {
            struct dialog_entry *d = find_dialog(app, app->active_peer, app->active_is_room);
            ui_apply_msg_edit(app, d, app->edit_msg_id, final_text);
            gtk_entry_set_text(GTK_ENTRY(app->w.msg_entry), "");
            ui_cancel_compose(app);
        } else {
            rep.text[MAX_TEXT - 1] = '\0';
            char err[MAX_TEXT + 32];
            snprintf(err, sizeof(err), "Edit failed: %s", rep.text);
            ui_append_error(app, err);
        }
        gtk_widget_grab_focus(app->w.msg_entry);
        return;
    }

    char payload[MAX_TEXT];
    if (app->reply_author[0] != '\0') {
        char combined[MAX_TEXT + 128];
        snprintf(combined, sizeof(combined), "[[REPLY:%s|%s]]%s",
                 app->reply_author, app->reply_snippet, text);
        copy_utf8_safe(payload, sizeof(payload), combined);
    } else {
        copy_utf8_safe(payload, sizeof(payload), text);
    }

    if (app->active_is_room) {
        const char *rname = app->active_peer;
        long msg_id = app->next_msg_id++;

        struct qmsg req;
        memset(&req, 0, sizeof(req));
        req.cmd = CMD_ROOM_MSG;
        req.sender_id = cur_id;
        req.msg_id = msg_id;
        req.session_token = cur_tok;
        snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 2, rname);
        copy_utf8_safe(req.text, sizeof(req.text), payload);

        struct qmsg rep;
        if (ds_conn_request(app->conn, &req, NULL, &rep, NULL, 2000) < 0) {
            ui_append_error(app, "No response from arbiter.");
            return;
        }
        rep.text[MAX_TEXT - 1] = '\0';

        if (rep.target_id < 0) {
            char err[MAX_TEXT + 32];
            snprintf(err, sizeof(err), "Room send failed: %s", rep.text);
            ui_append_error(app, err);
            return;
        }

        struct dialog_entry *d = get_or_create_dialog(app, rname, 1);
        if (d == NULL) {
            return;
        }
        d->joined = 1;
        if (!app->active_is_room || strcmp(app->active_peer, d->peer) != 0) {
            ui_switch_dialog(app, d->peer, 1, 0);
        }

        long eff_id = (rep.msg_id > 0) ? rep.msg_id : msg_id;
        ui_append_outgoing_to(app, d, eff_id, payload);
        gtk_entry_set_text(GTK_ENTRY(app->w.msg_entry), "");
        ui_cancel_compose(app);
        gtk_widget_grab_focus(app->w.msg_entry);
        return;
    }

    const char *target = app->active_peer;
    if (strcmp(target, cur_name) == 0) {
        ui_append_error(app, "Cannot send message to yourself.");
        return;
    }
    if (strcasecmp(target, "arbiter") == 0) {
        ui_append_error(app, "Cannot send message to arbiter.");
        return;
    }

    long msg_id = app->next_msg_id++;

    struct qmsg chat;
    memset(&chat, 0, sizeof(chat));
    chat.cmd = CMD_CHAT;
    chat.sender_id = cur_id;
    chat.msg_id = msg_id;
    chat.session_token = cur_tok;
    snprintf(chat.name, sizeof(chat.name), "%.*s", MAX_NAME - 1, target);
    snprintf(chat.sender_name, sizeof(chat.sender_name), "%.*s", MAX_NAME - 1, cur_name);

    struct dialog_entry *d = get_or_create_dialog(app, target, 0);
    if (d == NULL) {
        return;
    }

    if (prepare_dm_wire_text(app, d, target, payload, 0, chat.text, sizeof(chat.text)) != 0) {
        return;
    }

    struct qmsg rep;
    if (ds_conn_request(app->conn, &chat, NULL, &rep, NULL, 2000) < 0) {
        ui_append_error(app, "No response from arbiter.");
        return;
    }
    rep.text[MAX_TEXT - 1] = '\0';

    if (rep.target_id < 0) {
        char err[MAX_TEXT + 32];
        snprintf(err, sizeof(err), "Send failed: %s", rep.text);
        ui_append_error(app, err);
        return;
    }

    d->online = (rep.target_id > 0);

    if (app->active_is_room || strcmp(app->active_peer, d->peer) != 0) {
        ui_switch_dialog(app, d->peer, 0, 0);
    } else {
        ui_update_chat_header(app);
    }

    long eff_id = (rep.msg_id > 0) ? rep.msg_id : msg_id;
    ui_append_outgoing_to(app, d, eff_id, payload);
    record_unacked_id(d, eff_id);
    gtk_entry_set_text(GTK_ENTRY(app->w.msg_entry), "");
    ui_cancel_compose(app);
    gtk_widget_grab_focus(app->w.msg_entry);
}

static void do_send_attachment(DsGuiApp *app, int images_only) {
    pthread_mutex_lock(&app->mtx);
    long cur_id = app->my_id;
    uint64_t cur_tok = app->session_token;
    char cur_name[MAX_NAME];
    snprintf(cur_name, sizeof(cur_name), "%.*s", MAX_NAME - 1, app->my_name);
    pthread_mutex_unlock(&app->mtx);

    if (cur_id <= 0) {
        ui_append_error(app, "Login first.");
        return;
    }
    if (app->active_peer[0] == '\0') {
        ui_append_error(app, "Select a chat or click '+' to start a new one.");
        return;
    }
    int is_room = app->active_is_room;
    char peer[MAX_NAME];
    snprintf(peer, sizeof(peer), "%.*s", MAX_NAME - 1, app->active_peer);
    char target[MAX_NAME + 2];
    if (is_room) {
        snprintf(target, sizeof(target), "#%s", peer);
    } else {
        snprintf(target, sizeof(target), "%s", peer);
    }
    if (!is_room && (strcmp(peer, cur_name) == 0 || strcasecmp(peer, "arbiter") == 0)) {
        ui_append_error(app, "Cannot send file to yourself or arbiter.");
        return;
    }

    GtkWidget *dlg = gtk_file_chooser_dialog_new(
        images_only ? "Send Photo" : "Send File",
        GTK_WINDOW(app->w.window),
        GTK_FILE_CHOOSER_ACTION_OPEN,
        "_Cancel", GTK_RESPONSE_CANCEL,
        "_Send", GTK_RESPONSE_ACCEPT,
        NULL
    );

    if (images_only) {
        GtkFileFilter *img_filter = gtk_file_filter_new();
        gtk_file_filter_set_name(img_filter, "Images (PNG, JPG, GIF, WebP, BMP)");
        gtk_file_filter_add_pixbuf_formats(img_filter);
        gtk_file_chooser_add_filter(GTK_FILE_CHOOSER(dlg), img_filter);

        GtkFileFilter *all_filter = gtk_file_filter_new();
        gtk_file_filter_set_name(all_filter, "All files");
        gtk_file_filter_add_pattern(all_filter, "*");
        gtk_file_chooser_add_filter(GTK_FILE_CHOOSER(dlg), all_filter);
    }

    int expected_gen = __atomic_load_n(&app->auth_gen, __ATOMIC_SEQ_CST);
    char *fpath = NULL;
    gint resp = ds_run_modal_dialog(dlg);
    if (resp == GTK_RESPONSE_ACCEPT && app->running &&
        GTK_IS_WIDGET(dlg) && !gtk_widget_in_destruction(dlg)) {
        fpath = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(dlg));
    }
    ds_finish_modal_dialog(dlg);

    if (fpath == NULL || !app->running ||
        __atomic_load_n(&app->auth_gen, __ATOMIC_SEQ_CST) != expected_gen) {
        g_free(fpath);
        return;
    }

    pthread_mutex_lock(&app->mtx);
    long now_id = app->my_id;
    uint64_t now_tok = app->session_token;
    pthread_mutex_unlock(&app->mtx);
    if (now_id <= 0 || now_id != cur_id || now_tok != cur_tok) {
        g_free(fpath);
        return;
    }

    uint8_t *file_buf = NULL;
    long fsize = 0;
    char err[64] = "";
    if (ds_read_file_bytes_limited(fpath, MAX_FILE_SIZE, &file_buf, &fsize, err, sizeof(err)) != 0) {
        char msg[128];
        snprintf(msg, sizeof(msg), "File error: %s", err);
        ui_append_error(app, msg);
        g_free(fpath);
        return;
    }

    char fname[64];
    sanitize_filename(fpath, fname, sizeof(fname));
    g_free(fpath);

    pthread_mutex_lock(&app->mtx);
    int e2e_ok = app->e2e_ready;
    unsigned char my_sk[E2E_SK_BYTES];
    if (e2e_ok) {
        memcpy(my_sk, app->my_sk, E2E_SK_BYTES);
    }
    pthread_mutex_unlock(&app->mtx);

    int use_e2e = (!is_room && !is_debug_username(cur_name) && !is_debug_username(peer));
    struct dialog_entry *d = get_or_create_dialog(app, peer, is_room);
    if (d == NULL) {
        e2e_zero(file_buf, (size_t)fsize);
        free(file_buf);
        e2e_zero(my_sk, sizeof(my_sk));
        return;
    }

    uint8_t *upload_buf = file_buf;
    size_t upload_len = (size_t)fsize;
    if (use_e2e) {
        if (!e2e_ok || !ensure_dialog_peer_pk(app, d, 0) || d->pk_mismatch) {
            e2e_zero(file_buf, (size_t)fsize);
            free(file_buf);
            e2e_zero(my_sk, sizeof(my_sk));
            if (d->pk_mismatch) {
                ui_append_error(app, "Key mismatch (TOFU)! File NOT sent. Trust the new key via header info first.");
            } else {
                ui_append_error(app, "Recipient public key unavailable; file not sent in plaintext.");
            }
            return;
        }
        uint8_t *enc_buf = NULL;
        size_t enc_len = 0;
        if (e2e_encrypt_blob(file_buf, (size_t)fsize, d->peer_pk, my_sk, &enc_buf, &enc_len) != 0) {
            e2e_zero(file_buf, (size_t)fsize);
            free(file_buf);
            e2e_zero(my_sk, sizeof(my_sk));
            ui_append_error(app, "Failed to encrypt attachment.");
            return;
        }
        e2e_zero(file_buf, (size_t)fsize);
        free(file_buf);
        upload_buf = enc_buf;
        upload_len = enc_len;
    }

    long msg_id = app->next_msg_id++;

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = CMD_FILE_SEND;
    req.sender_id = cur_id;
    req.target_id = use_e2e ? 1 : 0;
    req.msg_id = msg_id;
    req.session_token = cur_tok;
    req.timestamp = (long)upload_len;
    req.payload_len = (uint32_t)upload_len;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, target);
    snprintf(req.sender_name, sizeof(req.sender_name), "%.*s", MAX_NAME - 1, cur_name);
    snprintf(req.text, sizeof(req.text), "%.*s", MAX_TEXT - 1, use_e2e ? "encrypted.bin" : fname);

    struct qmsg rep;
    int rrc = ds_conn_request(app->conn, &req, upload_buf, &rep, NULL, 5000);
    e2e_zero(upload_buf, upload_len);
    free(upload_buf);
    if (rrc < 0) {
        e2e_zero(my_sk, sizeof(my_sk));
        ui_append_error(app, "No response from arbiter.");
        return;
    }
    rep.text[MAX_TEXT - 1] = '\0';

    if (rep.target_id < 0) {
        e2e_zero(my_sk, sizeof(my_sk));
        char emsg[MAX_TEXT + 32];
        snprintf(emsg, sizeof(emsg), "File send failed: %s", rep.text);
        ui_append_error(app, emsg);
        return;
    }

    char display_marker[MAX_TEXT];
    long eff_id = (rep.msg_id > 0) ? rep.msg_id : msg_id;
    int online = (rep.target_id > 0);

    if (use_e2e) {
        format_file_marker(display_marker, sizeof(display_marker), 1, rep.text, fsize, fname);

        struct qmsg chat_req;
        memset(&chat_req, 0, sizeof(chat_req));
        chat_req.cmd = CMD_CHAT;
        chat_req.sender_id = cur_id;
        chat_req.msg_id = msg_id;
        chat_req.session_token = cur_tok;
        snprintf(chat_req.name, sizeof(chat_req.name), "%.*s", MAX_NAME - 1, peer);
        snprintf(chat_req.sender_name, sizeof(chat_req.sender_name), "%.*s", MAX_NAME - 1, cur_name);
        if (e2e_encrypt_dm(display_marker, d->peer_pk, my_sk, chat_req.text, sizeof(chat_req.text)) != 0) {
            e2e_zero(my_sk, sizeof(my_sk));
            ui_append_error(app, "Failed to encrypt attachment marker.");
            return;
        }
        e2e_zero(my_sk, sizeof(my_sk));

        struct qmsg chat_rep;
        if (ds_conn_request(app->conn, &chat_req, NULL, &chat_rep, NULL, 3000) < 0) {
            ui_append_error(app, "No response from arbiter sending file message.");
            return;
        }
        chat_rep.text[MAX_TEXT - 1] = '\0';
        if (chat_rep.target_id < 0) {
            char emsg[MAX_TEXT + 32];
            snprintf(emsg, sizeof(emsg), "File send failed: %s", chat_rep.text);
            ui_append_error(app, emsg);
            return;
        }
        eff_id = (chat_rep.msg_id > 0) ? chat_rep.msg_id : msg_id;
        online = (chat_rep.target_id > 0);
    } else {
        e2e_zero(my_sk, sizeof(my_sk));
        copy_utf8_safe(display_marker, sizeof(display_marker), rep.text);
    }

    if (is_room) {
        d->joined = 1;
    } else {
        d->online = online;
    }

    if (app->active_is_room != is_room || strcmp(app->active_peer, d->peer) != 0) {
        ui_switch_dialog(app, d->peer, is_room, 0);
    } else {
        ui_update_chat_header(app);
    }

    ui_append_outgoing_to(app, d, eff_id, display_marker);
    if (!is_room) {
        record_unacked_id(d, eff_id);
    }
    gtk_widget_grab_focus(app->w.msg_entry);
}

void on_menu_attach_photo(GtkMenuItem *item, gpointer data) {
    (void)item;
    DsGuiApp *app = (DsGuiApp *)data;
    do_send_attachment(app, 1);
}

void on_menu_attach_file(GtkMenuItem *item, gpointer data) {
    (void)item;
    DsGuiApp *app = (DsGuiApp *)data;
    do_send_attachment(app, 0);
}

void on_attach_clicked(GtkWidget *widget, gpointer data) {
    DsGuiApp *app = (DsGuiApp *)data;
    if (app->w.attach_menu == NULL) {
        return;
    }
    gtk_widget_show_all(app->w.attach_menu);
    gtk_menu_popup_at_widget(
        GTK_MENU(app->w.attach_menu),
        widget,
        GDK_GRAVITY_NORTH_WEST,
        GDK_GRAVITY_SOUTH_WEST,
        NULL
    );
}
