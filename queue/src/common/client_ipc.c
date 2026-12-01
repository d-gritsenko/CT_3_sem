#define _DEFAULT_SOURCE

#include "common/client_ipc.h"
#include "common/config.h"
#include "common/wire.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

struct pending_rpc {
    int done;
    uint64_t req_id;
    struct qmsg rep;
    uint8_t *payload;
    struct pending_rpc *next;
};

struct ev_node {
    struct qmsg msg;
    uint8_t *payload;
    struct ev_node *next;
};

struct DsClientConn {
    int fd;
    int is_tcp;
    int closed;
    int reader_started;
    char endpoint[CFG_PATH_MAX];
    pthread_t reader_tid;
    uint64_t next_req_id;
    pthread_mutex_t send_mtx;
    pthread_mutex_t state_mtx;
    pthread_cond_t wait_cv;
    pthread_cond_t ev_cv;
    struct pending_rpc *pending_head;
    struct ev_node *ev_head;
    struct ev_node *ev_tail;
};

static int send_all_fd(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, MSG_NOSIGNAL);
        if (n > 0) {
            sent += (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return -1;
        }
    }
    return 0;
}

static int recv_all_fd(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, p + got, len - got, 0);
        if (n > 0) {
            got += (size_t)n;
        } else if (n == 0) {
            return -1;
        } else if (errno == EINTR) {
            continue;
        } else {
            return -1;
        }
    }
    return 0;
}

static void mark_conn_closed(DsClientConn *conn) {
    pthread_mutex_lock(&conn->state_mtx);
    conn->closed = 1;
    pthread_cond_broadcast(&conn->wait_cv);
    pthread_cond_broadcast(&conn->ev_cv);
    pthread_mutex_unlock(&conn->state_mtx);
}

static void calc_deadline(struct timespec *dl, int timeout_ms) {
    clock_gettime(CLOCK_MONOTONIC, dl);
    dl->tv_sec += timeout_ms / 1000;
    dl->tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (dl->tv_nsec >= 1000000000L) {
        dl->tv_sec += 1;
        dl->tv_nsec -= 1000000000L;
    }
}

static void *conn_reader_thread(void *arg) {
    DsClientConn *conn = (DsClientConn *)arg;

    for (;;) {
        if (ds_conn_is_closed(conn)) {
            break;
        }

        struct pollfd pfd;
        pfd.fd = conn->fd;
        pfd.events = POLLIN;
        pfd.revents = 0;

        int prc = poll(&pfd, 1, 200);
        if (prc == 0) {
            continue;
        }
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            mark_conn_closed(conn);
            break;
        }
        if ((pfd.revents & (POLLERR | POLLNVAL)) != 0 && (pfd.revents & POLLIN) == 0) {
            mark_conn_closed(conn);
            break;
        }

        uint8_t prefix[DS_WIRE_PREFIX_SIZE];
        if (recv_all_fd(conn->fd, prefix, DS_WIRE_PREFIX_SIZE) < 0) {
            mark_conn_closed(conn);
            break;
        }
        uint32_t body_len = 0;
        if (ds_wire_parse_prefix(prefix, &body_len) != 0) {
            mark_conn_closed(conn);
            break;
        }
        uint8_t *body = malloc(body_len);
        if (body == NULL || recv_all_fd(conn->fd, body, body_len) < 0) {
            free(body);
            mark_conn_closed(conn);
            break;
        }

        struct qmsg hdr;
        uint8_t *payload = NULL;
        int dec_rc = ds_wire_decode_body(body, body_len, &hdr, &payload);
        free(body);
        if (dec_rc != 0) {
            mark_conn_closed(conn);
            break;
        }

        if (hdr.cmd == CMD_REPLY && hdr.req_id != 0) {
            pthread_mutex_lock(&conn->state_mtx);
            int matched = 0;
            for (struct pending_rpc *r = conn->pending_head; r != NULL; r = r->next) {
                if (!r->done && r->req_id == hdr.req_id) {
                    r->rep = hdr;
                    r->payload = payload;
                    r->done = 1;
                    matched = 1;
                    break;
                }
            }
            if (matched) {
                pthread_cond_broadcast(&conn->wait_cv);
            } else {
                free(payload);
            }
            pthread_mutex_unlock(&conn->state_mtx);
        } else {
            struct ev_node *node = malloc(sizeof(*node));
            if (node == NULL) {
                free(payload);
                mark_conn_closed(conn);
                break;
            }
            node->msg = hdr;
            node->payload = payload;
            node->next = NULL;

            pthread_mutex_lock(&conn->state_mtx);
            if (conn->ev_tail != NULL) {
                conn->ev_tail->next = node;
            } else {
                conn->ev_head = node;
            }
            conn->ev_tail = node;
            pthread_cond_signal(&conn->ev_cv);
            pthread_mutex_unlock(&conn->state_mtx);
        }
    }

    return NULL;
}

static int connect_unix_endpoint(const char *sock_path) {
    if (sock_path == NULL || sock_path[0] == '\0' ||
        strlen(sock_path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        errno = EINVAL;
        return -1;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

static int connect_tcp_endpoint(const char *host, int port, int timeout_ms) {
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    int gai = getaddrinfo(host, port_str, &hints, &res);
    if (gai != 0) {
        errno = EHOSTUNREACH;
        return -1;
    }

    int last_err = ECONNREFUSED;
    int fd = -1;
    for (struct addrinfo *rp = res; rp != NULL; rp = rp->ai_next) {
        int sfd = socket(rp->ai_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, rp->ai_protocol);
        if (sfd < 0) {
            last_err = errno;
            continue;
        }
        int crc = connect(sfd, rp->ai_addr, rp->ai_addrlen);
        if (crc == 0) {
            fd = sfd;
            break;
        }
        if (errno == EINPROGRESS) {
            struct pollfd pfd;
            pfd.fd = sfd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            int wait_ms = (timeout_ms > 0) ? timeout_ms : 5000;
            int prc = poll(&pfd, 1, wait_ms);
            if (prc > 0) {
                int so_err = 0;
                socklen_t slen = sizeof(so_err);
                if (getsockopt(sfd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
                    fd = sfd;
                    break;
                }
                last_err = (so_err != 0) ? so_err : ECONNREFUSED;
            } else if (prc == 0) {
                last_err = ETIMEDOUT;
            } else {
                last_err = errno;
            }
        } else {
            last_err = errno;
        }
        close(sfd);
    }
    freeaddrinfo(res);

    if (fd < 0) {
        errno = last_err;
        return -1;
    }

    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
    return fd;
}

DsClientConn *ds_conn_connect_timeout(const char *endpoint, int timeout_ms) {
    char host[CFG_PATH_MAX];
    int port = 0;
    int is_tcp = 0;
    if (ds_parse_endpoint(endpoint, DS_DEFAULT_TCP_PORT, host, sizeof(host), &port, &is_tcp) != 0) {
        errno = EINVAL;
        return NULL;
    }

    int fd = is_tcp
                 ? connect_tcp_endpoint(host, port, timeout_ms)
                 : connect_unix_endpoint(host);
    if (fd < 0) {
        return NULL;
    }

    DsClientConn *conn = calloc(1, sizeof(*conn));
    if (conn == NULL) {
        close(fd);
        errno = ENOMEM;
        return NULL;
    }

    conn->fd = fd;
    conn->is_tcp = is_tcp;
    snprintf(conn->endpoint, sizeof(conn->endpoint), "%.*s", CFG_PATH_MAX - 1, endpoint);
    conn->next_req_id = 1;
    pthread_mutex_init(&conn->send_mtx, NULL);
    pthread_mutex_init(&conn->state_mtx, NULL);

    pthread_condattr_t attr;
    pthread_condattr_init(&attr);
    pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    pthread_cond_init(&conn->wait_cv, &attr);
    pthread_cond_init(&conn->ev_cv, &attr);
    pthread_condattr_destroy(&attr);

    if (pthread_create(&conn->reader_tid, NULL, conn_reader_thread, conn) != 0) {
        pthread_cond_destroy(&conn->ev_cv);
        pthread_cond_destroy(&conn->wait_cv);
        pthread_mutex_destroy(&conn->state_mtx);
        pthread_mutex_destroy(&conn->send_mtx);
        close(fd);
        free(conn);
        return NULL;
    }
    conn->reader_started = 1;
    return conn;
}

DsClientConn *ds_conn_connect(const char *endpoint) {
    return ds_conn_connect_timeout(endpoint, 5000);
}

const char *ds_conn_endpoint(const DsClientConn *conn) {
    return (conn != NULL) ? conn->endpoint : "";
}

int ds_conn_is_tcp(const DsClientConn *conn) {
    return (conn != NULL) ? conn->is_tcp : 0;
}

void ds_conn_close(DsClientConn *conn) {
    if (conn == NULL) {
        return;
    }
    mark_conn_closed(conn);
    if (conn->fd >= 0) {
        shutdown(conn->fd, SHUT_RDWR);
    }
}

void ds_conn_destroy(DsClientConn *conn) {
    if (conn == NULL) {
        return;
    }
    ds_conn_close(conn);
    if (conn->reader_started) {
        pthread_join(conn->reader_tid, NULL);
        conn->reader_started = 0;
    }
    if (conn->fd >= 0) {
        close(conn->fd);
        conn->fd = -1;
    }
    struct pending_rpc *pr = conn->pending_head;
    while (pr != NULL) {
        struct pending_rpc *next = pr->next;
        free(pr->payload);
        free(pr);
        pr = next;
    }
    conn->pending_head = NULL;
    struct ev_node *cur = conn->ev_head;
    while (cur != NULL) {
        struct ev_node *next = cur->next;
        free(cur->payload);
        free(cur);
        cur = next;
    }
    conn->ev_head = NULL;
    conn->ev_tail = NULL;

    pthread_cond_destroy(&conn->ev_cv);
    pthread_cond_destroy(&conn->wait_cv);
    pthread_mutex_destroy(&conn->state_mtx);
    pthread_mutex_destroy(&conn->send_mtx);
    free(conn);
}

int ds_conn_is_closed(DsClientConn *conn) {
    if (conn == NULL) {
        return 1;
    }
    pthread_mutex_lock(&conn->state_mtx);
    int c = conn->closed;
    pthread_mutex_unlock(&conn->state_mtx);
    return c;
}

static int send_frame_locked(DsClientConn *conn, const struct qmsg *msg, const void *payload) {
    size_t total = ds_wire_encoded_size(msg);
    if (total == 0) {
        return -1;
    }

    uint8_t stack_buf[1536];
    uint8_t *heap_buf = NULL;
    uint8_t *buf = stack_buf;
    if (total > sizeof(stack_buf)) {
        heap_buf = malloc(total);
        if (heap_buf == NULL) {
            return -1;
        }
        buf = heap_buf;
    }

    size_t enc_len = 0;
    int rc = -1;
    if (ds_wire_encode_into(msg, payload, buf, total, &enc_len) == 0) {
        rc = send_all_fd(conn->fd, buf, enc_len);
    }
    free(heap_buf);
    return rc;
}

int ds_conn_send(DsClientConn *conn, const struct qmsg *msg, const void *payload) {
    if (conn == NULL || msg == NULL || conn->fd < 0) {
        return -1;
    }
    if (msg->payload_len > MAX_WIRE_PAYLOAD || (msg->payload_len > 0 && payload == NULL)) {
        return -1;
    }

    pthread_mutex_lock(&conn->send_mtx);
    int rc = -1;
    if (!ds_conn_is_closed(conn)) {
        rc = send_frame_locked(conn, msg, payload);
        if (rc < 0) {
            mark_conn_closed(conn);
        }
    }
    pthread_mutex_unlock(&conn->send_mtx);
    return rc;
}

int ds_conn_request(DsClientConn *conn, struct qmsg *req, const void *send_payload,
                    struct qmsg *rep, uint8_t **rep_payload, int timeout_ms) {
    if (rep_payload != NULL) {
        *rep_payload = NULL;
    }
    if (conn == NULL || req == NULL || rep == NULL || conn->fd < 0) {
        return -1;
    }
    if (req->payload_len > MAX_WIRE_PAYLOAD || (req->payload_len > 0 && send_payload == NULL)) {
        return -1;
    }

    struct pending_rpc *rpc = calloc(1, sizeof(*rpc));
    if (rpc == NULL) {
        return -1;
    }

    pthread_mutex_lock(&conn->state_mtx);
    if (conn->closed) {
        pthread_mutex_unlock(&conn->state_mtx);
        free(rpc);
        return -1;
    }

    uint64_t rid = conn->next_req_id++;
    if (rid == 0) {
        rid = conn->next_req_id++;
    }
    req->req_id = rid;

    rpc->req_id = rid;
    rpc->next = conn->pending_head;
    conn->pending_head = rpc;
    pthread_mutex_unlock(&conn->state_mtx);

    pthread_mutex_lock(&conn->send_mtx);
    int s_rc = send_frame_locked(conn, req, send_payload);
    pthread_mutex_unlock(&conn->send_mtx);

    if (s_rc < 0) {
        pthread_mutex_lock(&conn->state_mtx);
        struct pending_rpc **pp = &conn->pending_head;
        while (*pp != NULL) {
            if (*pp == rpc) {
                *pp = rpc->next;
                break;
            }
            pp = &(*pp)->next;
        }
        conn->closed = 1;
        pthread_cond_broadcast(&conn->wait_cv);
        pthread_cond_broadcast(&conn->ev_cv);
        pthread_mutex_unlock(&conn->state_mtx);
        free(rpc->payload);
        free(rpc);
        return -1;
    }

    struct timespec deadline;
    calc_deadline(&deadline, timeout_ms);

    pthread_mutex_lock(&conn->state_mtx);
    while (!rpc->done && !conn->closed) {
        int rc = pthread_cond_timedwait(&conn->wait_cv, &conn->state_mtx, &deadline);
        if (rc == ETIMEDOUT) {
            break;
        }
    }

    struct pending_rpc **pp = &conn->pending_head;
    while (*pp != NULL) {
        if (*pp == rpc) {
            *pp = rpc->next;
            break;
        }
        pp = &(*pp)->next;
    }

    int got = rpc->done;
    if (got) {
        *rep = rpc->rep;
        if (rep_payload != NULL) {
            *rep_payload = rpc->payload;
        } else {
            free(rpc->payload);
        }
        rpc->payload = NULL;
    } else {
        free(rpc->payload);
        rpc->payload = NULL;
    }
    pthread_mutex_unlock(&conn->state_mtx);
    free(rpc);

    return got ? 0 : -1;
}

int ds_conn_recv_event(DsClientConn *conn, struct qmsg *out_msg,
                       uint8_t **out_payload, int timeout_ms) {
    if (out_payload != NULL) {
        *out_payload = NULL;
    }
    if (conn == NULL) {
        return -1;
    }

    struct timespec deadline;
    calc_deadline(&deadline, timeout_ms);

    pthread_mutex_lock(&conn->state_mtx);
    while (conn->ev_head == NULL && !conn->closed) {
        int rc = pthread_cond_timedwait(&conn->ev_cv, &conn->state_mtx, &deadline);
        if (rc == ETIMEDOUT) {
            break;
        }
    }

    if (conn->ev_head != NULL) {
        struct ev_node *node = conn->ev_head;
        conn->ev_head = node->next;
        if (conn->ev_head == NULL) {
            conn->ev_tail = NULL;
        }
        pthread_mutex_unlock(&conn->state_mtx);

        if (out_msg != NULL) {
            *out_msg = node->msg;
        }
        if (out_payload != NULL) {
            *out_payload = node->payload;
        } else {
            free(node->payload);
        }
        free(node);
        return 1;
    }

    int is_closed = conn->closed;
    pthread_mutex_unlock(&conn->state_mtx);
    return is_closed ? -1 : 0;
}

int client_ipc_fetch_pubkey(DsClientConn *conn, long sender_id, uint64_t session_token,
                            const char *peer, unsigned char out_pk[E2E_PK_BYTES],
                            int *out_not_found) {
    if (out_not_found != NULL) {
        *out_not_found = 0;
    }
    if (conn == NULL || sender_id <= 0 || peer == NULL || peer[0] == '\0' ||
        is_debug_username(peer)) {
        return 0;
    }

    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = CMD_PUBKEY_GET;
    req.sender_id = sender_id;
    req.session_token = session_token;
    snprintf(req.name, sizeof(req.name), "%.*s", MAX_NAME - 1, peer);

    struct qmsg rep;
    if (ds_conn_request(conn, &req, NULL, &rep, NULL, 2000) < 0) {
        return 0;
    }
    rep.text[MAX_TEXT - 1] = '\0';

    if (rep.target_id == -2 && out_not_found != NULL) {
        *out_not_found = 1;
    }
    if (out_pk == NULL) {
        return (rep.target_id >= 0) ? 1 : 0;
    }
    return (rep.target_id > 0 && e2e_hex_to_pk(rep.text, out_pk) == 0) ? 1 : 0;
}

int client_ipc_send_pubkey_set(DsClientConn *conn, long sender_id, uint64_t session_token,
                               const unsigned char pk[E2E_PK_BYTES]) {
    if (conn == NULL || sender_id <= 0 || pk == NULL) {
        return -1;
    }
    struct qmsg pkreq;
    memset(&pkreq, 0, sizeof(pkreq));
    pkreq.cmd = CMD_PUBKEY_SET;
    pkreq.sender_id = sender_id;
    pkreq.session_token = session_token;
    e2e_pk_to_hex(pk, pkreq.text);
    return ds_conn_send(conn, &pkreq, NULL);
}

void client_ipc_send_logout(DsClientConn *conn, long sender_id, uint64_t session_token) {
    if (conn == NULL || sender_id <= 0) {
        return;
    }
    struct qmsg req;
    memset(&req, 0, sizeof(req));
    req.cmd = CMD_LOGOUT;
    req.sender_id = sender_id;
    req.session_token = session_token;
    ds_conn_send(conn, &req, NULL);
}

int client_ipc_send_heartbeat(DsClientConn *conn, long sender_id, uint64_t session_token) {
    if (conn == NULL || sender_id <= 0) {
        return -1;
    }
    struct qmsg hb;
    memset(&hb, 0, sizeof(hb));
    hb.cmd = CMD_HEARTBEAT;
    hb.sender_id = sender_id;
    hb.session_token = session_token;
    return ds_conn_send(conn, &hb, NULL);
}

void client_ipc_send_ack(DsClientConn *conn, long sender_id, uint64_t session_token,
                         long msg_id, const char *target_name, const char *sender_name) {
    if (conn == NULL || sender_id <= 0 || target_name == NULL || target_name[0] == '\0') {
        return;
    }
    struct qmsg ack;
    memset(&ack, 0, sizeof(ack));
    ack.cmd = CMD_ACK;
    ack.sender_id = sender_id;
    ack.session_token = session_token;
    ack.msg_id = msg_id;
    snprintf(ack.name, sizeof(ack.name), "%.*s", MAX_NAME - 1, target_name);
    snprintf(ack.sender_name, sizeof(ack.sender_name), "%.*s", MAX_NAME - 1,
             sender_name != NULL ? sender_name : "");
    ds_conn_send(conn, &ack, NULL);
}
