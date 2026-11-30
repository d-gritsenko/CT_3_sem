#define _DEFAULT_SOURCE

#include "common/client_ipc.h"
#include "gui/gui_app.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <unistd.h>

static struct ui_event *ui_event_new(DsGuiApp *app, int kind) {
    struct ui_event *ev = calloc(1, sizeof(*ev));
    if (ev != NULL) {
        ev->app = app;
        ev->kind = kind;
    }
    return ev;
}

void send_logout(DsGuiApp *app) {
    pthread_mutex_lock(&app->mtx);
    long my_id = app->my_id;
    uint64_t my_tok = app->session_token;
    app->session_token = 0;
    app->my_id = 0;
    app->is_debug = 0;
    app->my_name[0] = '\0';
    app->e2e_ready = 0;
    e2e_zero(app->my_pk, sizeof(app->my_pk));
    e2e_zero(app->my_sk, sizeof(app->my_sk));
    pthread_mutex_unlock(&app->mtx);

    client_ipc_send_logout(app->msqid, my_id, my_tok, app->reply_type);
}

void send_read_ack(DsGuiApp *app, long msg_id, const char *sender_name) {
    char cur_name[MAX_NAME];
    pthread_mutex_lock(&app->mtx);
    long my_id = app->my_id;
    uint64_t my_tok = app->session_token;
    snprintf(cur_name, sizeof(cur_name), "%.*s", MAX_NAME - 1, app->my_name);
    pthread_mutex_unlock(&app->mtx);

    client_ipc_send_ack(app->msqid, my_id, my_tok, msg_id, sender_name, cur_name);
}

void send_mark_read(DsGuiApp *app, const char *peer, int is_room) {
    if (peer == NULL || peer[0] == '\0' || app->msqid < 0) {
        return;
    }

    pthread_mutex_lock(&app->mtx);
    long my_id = app->my_id;
    uint64_t my_tok = app->session_token;
    int is_dbg = app->is_debug;
    pthread_mutex_unlock(&app->mtx);

    if (my_id <= 0 || is_dbg) {
        return;
    }

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.mtype = ARBITER_TYPE;
    req.cmd = CMD_MARK_READ;
    req.sender_id = my_id;
    req.target_id = is_room ? 1 : 0;
    req.session_token = my_tok;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, peer);
    msgsnd(app->msqid, &req, MSG_SIZE, IPC_NOWAIT);
}

void send_typing(DsGuiApp *app) {
    if (app->active_peer[0] == '\0' || app->msqid < 0) {
        return;
    }

    pthread_mutex_lock(&app->mtx);
    long my_id = app->my_id;
    uint64_t my_tok = app->session_token;
    pthread_mutex_unlock(&app->mtx);

    if (my_id <= 0) {
        return;
    }

    time_t now = time(NULL);
    if ((now - app->last_typing_sent) < 2 &&
        app->last_typing_is_room == app->active_is_room &&
        strcmp(app->last_typing_peer, app->active_peer) == 0) {
        return;
    }

    app->last_typing_sent = now;
    app->last_typing_is_room = app->active_is_room;
    snprintf(app->last_typing_peer, sizeof(app->last_typing_peer), "%.*s", MAX_NAME - 1, app->active_peer);

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.mtype = ARBITER_TYPE;
    req.cmd = CMD_TYPING;
    req.sender_id = my_id;
    req.target_id = app->active_is_room ? 1 : 0;
    req.session_token = my_tok;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, app->active_peer);
    msgsnd(app->msqid, &req, MSG_SIZE, IPC_NOWAIT);
}

int ensure_dialog_peer_pk(DsGuiApp *app, struct dialog_entry *d, int force_refresh) {
    if (d == NULL || d->is_room) {
        return 0;
    }

    char cur_name[MAX_NAME];
    int ready = 0;
    long cur_id = 0;
    uint64_t cur_tok = 0;
    int is_dbg = 0;
    pthread_mutex_lock(&app->mtx);
    ready = app->e2e_ready;
    cur_id = app->my_id;
    cur_tok = app->session_token;
    is_dbg = app->is_debug;
    snprintf(cur_name, sizeof(cur_name), "%.*s", MAX_NAME - 1, app->my_name);
    pthread_mutex_unlock(&app->mtx);

    if (!ready || is_dbg || cur_id <= 0) {
        d->has_peer_pk = 0;
        d->pk_mismatch = 0;
        return 0;
    }
    if (d->has_peer_pk && !force_refresh) {
        return 1;
    }

    unsigned char pk[E2E_PK_BYTES];
    if (client_ipc_fetch_pubkey(app->msqid, cur_id, cur_tok, app->reply_type, d->peer, pk, NULL)) {
        memcpy(d->peer_pk, pk, E2E_PK_BYTES);
        d->has_peer_pk = 1;
        int tofu = e2e_tofu_verify(cur_name, d->peer, pk);
        d->pk_mismatch = (tofu == E2E_TOFU_MISMATCH) ? 1 : 0;
        return 1;
    }
    if (force_refresh) {
        d->has_peer_pk = 0;
        d->pk_mismatch = 0;
    }
    return 0;
}

void decrypt_dm_for_dialog(DsGuiApp *app, struct dialog_entry *d, const char *raw_text,
                           char *out, size_t out_size) {
    if (raw_text == NULL || out == NULL || out_size == 0) {
        return;
    }
    if (!e2e_is_encrypted(raw_text)) {
        copy_utf8_safe(out, out_size, raw_text);
        return;
    }

    unsigned char my_sk[E2E_SK_BYTES];
    int ready = 0;
    pthread_mutex_lock(&app->mtx);
    ready = app->e2e_ready;
    if (ready) {
        memcpy(my_sk, app->my_sk, E2E_SK_BYTES);
    }
    pthread_mutex_unlock(&app->mtx);

    if (!ready || d == NULL || d->is_room) {
        e2e_zero(my_sk, sizeof(my_sk));
        snprintf(out, out_size, "[🔒 Decryption failed]");
        return;
    }

    if (ensure_dialog_peer_pk(app, d, 0) &&
        e2e_decrypt_dm(raw_text, d->peer_pk, my_sk, out, out_size) == 0) {
        e2e_zero(my_sk, sizeof(my_sk));
        return;
    }

    unsigned char prev_pk[E2E_PK_BYTES];
    int had_prev = d->has_peer_pk;
    if (had_prev) {
        memcpy(prev_pk, d->peer_pk, E2E_PK_BYTES);
    }

    if (ensure_dialog_peer_pk(app, d, 1) &&
        (!had_prev || memcmp(prev_pk, d->peer_pk, E2E_PK_BYTES) != 0) &&
        e2e_decrypt_dm(raw_text, d->peer_pk, my_sk, out, out_size) == 0) {
        e2e_zero(my_sk, sizeof(my_sk));
        return;
    }

    e2e_zero(my_sk, sizeof(my_sk));
    snprintf(out, out_size, "[🔒 Decryption failed]");
}

gboolean ui_handle_event(gpointer user_data) {
    struct ui_event *ev = (struct ui_event *)user_data;
    DsGuiApp *app = (ev != NULL) ? ev->app : NULL;

    if (ev == NULL || app == NULL || !app->running || app->w.chat_view == NULL) {
        free(ev);
        return G_SOURCE_REMOVE;
    }

    if (ev->kind == EV_CHAT) {
        struct dialog_entry *d = get_or_create_dialog(app, ev->sender, 0);
        if (d != NULL) {
            char prefix[MAX_NAME + 8];
            snprintf(prefix, sizeof(prefix), "%s: ", ev->sender);

            char plain[MAX_TEXT];
            decrypt_dm_for_dialog(app, d, ev->text, plain, sizeof(plain));
            ui_append_dialog_msg_ts(app, d, ev->msg_id, (time_t)ev->timestamp, 0, 0,
                                    "incoming", ev->sender, prefix, plain);

            if (d->typing_until > 0 && strcmp(d->typing_user, ev->sender) == 0) {
                d->typing_until = 0;
                d->typing_user[0] = '\0';
                if (!app->active_is_room && strcmp(app->active_peer, d->peer) == 0) {
                    ui_update_chat_header(app);
                }
            }

            if (!app->active_is_room && strcmp(app->active_peer, d->peer) == 0) {
                send_read_ack(app, ev->msg_id, ev->sender);
                ui_update_chat_header(app);
                send_mark_read(app, d->peer, 0);
            } else {
                d->unread++;
                queue_dialog_ack(app, d, ev->msg_id, ev->sender);
                ui_rebuild_users_list(app);
                ui_update_tab_labels(app);
            }
        }
    } else if (ev->kind == EV_HISTORY_ITEM) {
        struct dialog_entry *d = get_or_create_dialog(app, ev->room, ev->is_room);
        if (d != NULL) {
            if (ev->is_room) {
                d->joined = 1;
            }

            char plain[MAX_TEXT];
            if (!ev->is_room) {
                decrypt_dm_for_dialog(app, d, ev->text, plain, sizeof(plain));
            } else {
                copy_utf8_safe(plain, sizeof(plain), ev->text);
            }
            if (ev->is_outgoing) {
                ui_append_dialog_msg_ts(app, d, ev->msg_id, (time_t)ev->timestamp, 1, ev->is_edited,
                                        "outgoing", ev->sender, "you: ", plain);
            } else {
                char prefix[MAX_NAME + 8];
                snprintf(prefix, sizeof(prefix), "%s: ", ev->sender);
                ui_append_dialog_msg_ts(app, d, ev->msg_id, (time_t)ev->timestamp, 0, ev->is_edited,
                                        "incoming", ev->sender, prefix, plain);

                if (ev->is_unread) {
                    if (app->active_is_room == ev->is_room && strcmp(app->active_peer, d->peer) == 0) {
                        send_read_ack(app, ev->msg_id, ev->sender);
                        send_mark_read(app, d->peer, ev->is_room);
                    } else {
                        d->unread++;
                        queue_dialog_ack(app, d, ev->msg_id, ev->sender);
                    }
                }
            }
            ui_schedule_sidebar_rebuild(app);
        }
    } else if (ev->kind == EV_ROOM_MSG) {
        struct dialog_entry *d = get_or_create_dialog(app, ev->room, 1);
        if (d != NULL) {
            d->joined = 1;
            if (strcmp(ev->sender, "arbiter") == 0) {
                ui_append_line_to(app, d->buf, "sys", "* ", ev->text);
                app->who_force = 1;
            } else {
                char prefix[MAX_NAME + 8];
                snprintf(prefix, sizeof(prefix), "%s: ", ev->sender);
                ui_append_dialog_msg_ts(app, d, ev->msg_id, (time_t)ev->timestamp, 0, 0,
                                        "incoming", ev->sender, prefix, ev->text);

                if (d->typing_until > 0 && strcmp(d->typing_user, ev->sender) == 0) {
                    d->typing_until = 0;
                    d->typing_user[0] = '\0';
                    if (app->active_is_room && strcmp(app->active_peer, d->peer) == 0) {
                        ui_update_chat_header(app);
                    }
                }

                if (app->active_is_room && strcmp(app->active_peer, d->peer) == 0) {
                    send_read_ack(app, ev->msg_id, ev->sender);
                    send_mark_read(app, d->peer, 1);
                } else {
                    d->unread++;
                    queue_dialog_ack(app, d, ev->msg_id, ev->sender);
                    ui_rebuild_rooms_list(app);
                    ui_update_tab_labels(app);
                }
            }
        }
    } else if (ev->kind == EV_ACK) {
        if (ev->msg_id == 0) {
            ui_mark_all_delivered(app, ev->sender);
        } else {
            ui_mark_delivered(app, ev->msg_id);
        }
    } else if (ev->kind == EV_TYPING) {
        struct dialog_entry *d = find_dialog(app, ev->room, ev->is_room);
        if (d != NULL) {
            d->typing_until = time(NULL) + 3;
            snprintf(d->typing_user, sizeof(d->typing_user), "%.*s", MAX_NAME - 1, ev->sender);
            if (app->active_is_room == ev->is_room && strcmp(app->active_peer, d->peer) == 0) {
                ui_update_chat_header(app);
            }
        }
    } else if (ev->kind == EV_MSG_EDIT) {
        struct dialog_entry *d = find_dialog(app, ev->room, ev->is_room);
        if (d != NULL) {
            char plain[MAX_TEXT];
            if (!ev->is_room) {
                decrypt_dm_for_dialog(app, d, ev->text, plain, sizeof(plain));
            } else {
                copy_utf8_safe(plain, sizeof(plain), ev->text);
            }
            ui_apply_msg_edit(app, d, ev->msg_id, plain);
        }
    } else if (ev->kind == EV_MSG_DELETE) {
        struct dialog_entry *d = find_dialog(app, ev->room, ev->is_room);
        ui_apply_msg_delete(app, d, ev->msg_id);
    } else if (ev->kind == EV_ROOM_INFO) {
        struct dialog_entry *d = get_or_create_dialog(app, ev->room, 1);
        if (d != NULL) {
            d->joined = 1;
            if (ev->sender[0] != '\0') {
                snprintf(d->owner, sizeof(d->owner), "%.*s", MAX_NAME - 1, ev->sender);
            }
            if (ev->msg_id == 0) {
                copy_utf8_safe(d->topic, sizeof(d->topic), ev->text);
            } else if (ev->msg_id == 1) {
                copy_utf8_safe(d->pinned, sizeof(d->pinned), ev->text);
            }
            if (app->active_is_room && strcmp(app->active_peer, d->peer) == 0) {
                ui_update_chat_header(app);
            }
        }
    } else if (ev->kind == EV_ROOM_KICK) {
        remove_dialog(app, ev->room, 1);
        char note[MAX_NAME * 2 + 48];
        snprintf(note, sizeof(note), "You were kicked from #%s by %s.", ev->room, ev->sender);
        ui_append_sys(app, "err", note);
        app->who_force = 1;
        ui_rebuild_rooms_list(app);
        ui_update_tab_labels(app);
    } else if (ev->kind == EV_WHO) {
        ui_update_users_list(app, ev->msg_id, ev->text);
    } else if (ev->kind == EV_ROOMS) {
        ui_update_rooms_list(app, ev->msg_id, ev->text);
    } else if (ev->kind == EV_LOST) {
        save_current_client_config(app);
        pthread_mutex_lock(&app->mtx);
        app->my_id = 0;
        app->is_debug = 0;
        app->my_name[0] = '\0';
        app->session_token = 0;
        app->e2e_ready = 0;
        e2e_zero(app->my_pk, sizeof(app->my_pk));
        e2e_zero(app->my_sk, sizeof(app->my_sk));
        pthread_mutex_unlock(&app->mtx);
        ui_set_connected_state(app, 0, "", 0, 0);
        gtk_widget_set_sensitive(app->w.auth_user, FALSE);
        gtk_widget_set_sensitive(app->w.auth_pass, FALSE);
        gtk_widget_set_sensitive(app->w.login_btn, FALSE);
        gtk_widget_set_sensitive(app->w.reg_btn, FALSE);
        gtk_label_set_text(GTK_LABEL(app->w.auth_err), "Connection lost (arbiter stopped).");
    }

    free(ev);
    return G_SOURCE_REMOVE;
}

void *recv_worker(void *arg) {
    DsGuiApp *app = (DsGuiApp *)arg;
    struct qmsg msg;

    while (app->running) {
        pthread_mutex_lock(&app->mtx);
        long my_id = app->my_id;
        pthread_mutex_unlock(&app->mtx);

        if (my_id <= 0) {
            usleep(50000);
            continue;
        }

        ssize_t n = msgrcv(app->msqid, &msg, MSG_SIZE, my_id, IPC_NOWAIT);
        if (n >= 0) {
            if (msg.cmd == CMD_CHAT) {
                msg.sender_name[MAX_NAME - 1] = '\0';
                msg.text[MAX_TEXT - 1] = '\0';
                struct ui_event *ev = ui_event_new(app, EV_CHAT);
                if (ev != NULL) {
                    ev->msg_id = msg.msg_id;
                    ev->timestamp = msg.timestamp;
                    copy_utf8_safe(ev->sender, sizeof(ev->sender), msg.sender_name);
                    copy_utf8_safe(ev->text, sizeof(ev->text), msg.text);
                    g_idle_add(ui_handle_event, ev);
                }
            } else if (msg.cmd == CMD_HISTORY_ITEM) {
                msg.name[MAX_NAME - 1] = '\0';
                msg.sender_name[MAX_NAME - 1] = '\0';
                msg.text[MAX_TEXT - 1] = '\0';
                struct ui_event *ev = ui_event_new(app, EV_HISTORY_ITEM);
                if (ev != NULL) {
                    ev->is_room = (msg.target_id != 0);
                    ev->is_outgoing = (msg.sender_id & 1) != 0;
                    ev->is_unread = (msg.sender_id & 2) != 0;
                    ev->is_edited = (msg.sender_id & 4) != 0;
                    ev->msg_id = msg.msg_id;
                    ev->timestamp = msg.timestamp;
                    copy_utf8_safe(ev->room, sizeof(ev->room), msg.name);
                    copy_utf8_safe(ev->sender, sizeof(ev->sender), msg.sender_name);
                    copy_utf8_safe(ev->text, sizeof(ev->text), msg.text);
                    g_idle_add(ui_handle_event, ev);
                }
            } else if (msg.cmd == CMD_ROOM_MSG) {
                msg.name[MAX_NAME - 1] = '\0';
                msg.sender_name[MAX_NAME - 1] = '\0';
                msg.text[MAX_TEXT - 1] = '\0';
                struct ui_event *ev = ui_event_new(app, EV_ROOM_MSG);
                if (ev != NULL) {
                    ev->msg_id = msg.msg_id;
                    ev->timestamp = msg.timestamp;
                    copy_utf8_safe(ev->room, sizeof(ev->room), msg.name);
                    copy_utf8_safe(ev->sender, sizeof(ev->sender), msg.sender_name);
                    copy_utf8_safe(ev->text, sizeof(ev->text), msg.text);
                    g_idle_add(ui_handle_event, ev);
                }
            } else if (msg.cmd == CMD_ACK) {
                msg.sender_name[MAX_NAME - 1] = '\0';
                struct ui_event *ev = ui_event_new(app, EV_ACK);
                if (ev != NULL) {
                    ev->msg_id = msg.msg_id;
                    copy_utf8_safe(ev->sender, sizeof(ev->sender), msg.sender_name);
                    g_idle_add(ui_handle_event, ev);
                }
            } else if (msg.cmd == CMD_TYPING) {
                msg.sender_name[MAX_NAME - 1] = '\0';
                struct ui_event *ev = ui_event_new(app, EV_TYPING);
                if (ev != NULL) {
                    ev->is_room = (msg.target_id != 0);
                    copy_utf8_safe(ev->room, sizeof(ev->room), msg.name);
                    copy_utf8_safe(ev->sender, sizeof(ev->sender), msg.sender_name);
                    g_idle_add(ui_handle_event, ev);
                }
            } else if (msg.cmd == CMD_MSG_EDIT) {
                msg.name[MAX_NAME - 1] = '\0';
                msg.sender_name[MAX_NAME - 1] = '\0';
                msg.text[MAX_TEXT - 1] = '\0';
                struct ui_event *ev = ui_event_new(app, EV_MSG_EDIT);
                if (ev != NULL) {
                    ev->is_room = (msg.target_id != 0);
                    ev->msg_id = msg.msg_id;
                    copy_utf8_safe(ev->room, sizeof(ev->room), msg.name);
                    copy_utf8_safe(ev->sender, sizeof(ev->sender), msg.sender_name);
                    copy_utf8_safe(ev->text, sizeof(ev->text), msg.text);
                    g_idle_add(ui_handle_event, ev);
                }
            } else if (msg.cmd == CMD_MSG_DELETE) {
                msg.name[MAX_NAME - 1] = '\0';
                msg.sender_name[MAX_NAME - 1] = '\0';
                struct ui_event *ev = ui_event_new(app, EV_MSG_DELETE);
                if (ev != NULL) {
                    ev->is_room = (msg.target_id != 0);
                    ev->msg_id = msg.msg_id;
                    copy_utf8_safe(ev->room, sizeof(ev->room), msg.name);
                    copy_utf8_safe(ev->sender, sizeof(ev->sender), msg.sender_name);
                    g_idle_add(ui_handle_event, ev);
                }
            } else if (msg.cmd == CMD_ROOM_INFO) {
                msg.name[MAX_NAME - 1] = '\0';
                msg.sender_name[MAX_NAME - 1] = '\0';
                msg.text[MAX_TEXT - 1] = '\0';
                struct ui_event *ev = ui_event_new(app, EV_ROOM_INFO);
                if (ev != NULL) {
                    ev->is_room = 1;
                    ev->msg_id = msg.msg_id;
                    copy_utf8_safe(ev->room, sizeof(ev->room), msg.name);
                    copy_utf8_safe(ev->sender, sizeof(ev->sender), msg.sender_name);
                    copy_utf8_safe(ev->text, sizeof(ev->text), msg.text);
                    g_idle_add(ui_handle_event, ev);
                }
            } else if (msg.cmd == CMD_ROOM_KICK) {
                msg.name[MAX_NAME - 1] = '\0';
                msg.sender_name[MAX_NAME - 1] = '\0';
                struct ui_event *ev = ui_event_new(app, EV_ROOM_KICK);
                if (ev != NULL) {
                    ev->is_room = 1;
                    copy_utf8_safe(ev->room, sizeof(ev->room), msg.name);
                    copy_utf8_safe(ev->sender, sizeof(ev->sender), msg.sender_name);
                    g_idle_add(ui_handle_event, ev);
                }
            }
        } else {
            if (errno == ENOMSG) {
                usleep(50000);
            } else if (errno == EINTR) {
                continue;
            } else {
                struct ui_event *ev = ui_event_new(app, EV_LOST);
                if (ev != NULL) {
                    g_idle_add(ui_handle_event, ev);
                }
                app->running = 0;
                break;
            }
        }
    }

    return NULL;
}

void *heartbeat_worker(void *arg) {
    DsGuiApp *app = (DsGuiApp *)arg;
    int hb_ticks = 0;
    int poll_ticks = 0;

    long last_who_count = -1;
    char last_who_list[MAX_TEXT];
    last_who_list[0] = '\0';

    long last_room_count = -1;
    char last_room_list[MAX_TEXT];
    last_room_list[0] = '\0';

    while (app->running) {
        usleep(100000);
        hb_ticks++;
        poll_ticks++;

        pthread_mutex_lock(&app->mtx);
        long my_id = app->my_id;
        uint64_t my_tok = app->session_token;
        pthread_mutex_unlock(&app->mtx);

        if (my_id <= 0) {
            last_who_count = -1;
            last_who_list[0] = '\0';
            last_room_count = -1;
            last_room_list[0] = '\0';
            continue;
        }

        if (hb_ticks >= app->srv_cfg.heartbeat_interval * 10) {
            hb_ticks = 0;
            if (client_ipc_send_heartbeat(app->msqid, my_id, my_tok, 1) < 0 &&
                errno != EINTR && errno != EAGAIN) {
                app->running = 0;
                break;
            }
        }

        int forced = __atomic_exchange_n(&app->who_force, 0, __ATOMIC_SEQ_CST);
        if (forced || poll_ticks >= 20) {
            poll_ticks = 0;

            drain_type(app->msqid, app->who_reply_type);

            struct qmsg req;
            memset(&req, 0, sizeof(req));
            req.mtype = ARBITER_TYPE;
            req.cmd = CMD_WHO;
            req.sender_id = my_id;
            req.session_token = my_tok;
            req.reply_type = app->who_reply_type;

            if (msgsnd(app->msqid, &req, MSG_SIZE, IPC_NOWAIT) == 0) {
                struct qmsg rep;
                if (ipc_wait_reply(app->msqid, app->who_reply_type, &rep, 50) == 0) {
                    rep.text[MAX_TEXT - 1] = '\0';
                    if (forced || rep.target_id != last_who_count || strcmp(rep.text, last_who_list) != 0) {
                        last_who_count = rep.target_id;
                        snprintf(last_who_list, sizeof(last_who_list), "%.*s", MAX_TEXT - 1, rep.text);

                        struct ui_event *ev = ui_event_new(app, EV_WHO);
                        if (ev != NULL) {
                            ev->msg_id = rep.target_id;
                            snprintf(ev->text, sizeof(ev->text), "%.*s", MAX_TEXT - 1, rep.text);
                            g_idle_add(ui_handle_event, ev);
                        }
                    }
                }
            }

            drain_type(app->msqid, app->who_reply_type);

            memset(&req, 0, sizeof(req));
            req.mtype = ARBITER_TYPE;
            req.cmd = CMD_ROOM_LIST;
            req.sender_id = my_id;
            req.session_token = my_tok;
            req.reply_type = app->who_reply_type;

            if (msgsnd(app->msqid, &req, MSG_SIZE, IPC_NOWAIT) == 0) {
                struct qmsg rep;
                if (ipc_wait_reply(app->msqid, app->who_reply_type, &rep, 50) == 0) {
                    rep.text[MAX_TEXT - 1] = '\0';
                    if (forced || rep.target_id != last_room_count || strcmp(rep.text, last_room_list) != 0) {
                        last_room_count = rep.target_id;
                        snprintf(last_room_list, sizeof(last_room_list), "%.*s", MAX_TEXT - 1, rep.text);

                        struct ui_event *ev = ui_event_new(app, EV_ROOMS);
                        if (ev != NULL) {
                            ev->msg_id = rep.target_id;
                            snprintf(ev->text, sizeof(ev->text), "%.*s", MAX_TEXT - 1, rep.text);
                            g_idle_add(ui_handle_event, ev);
                        }
                    }
                }
            }
        }
    }

    drain_type(app->msqid, app->who_reply_type);
    return NULL;
}
