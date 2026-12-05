#define _DEFAULT_SOURCE

#include "common/client_ipc.h"
#include "common/config.h"
#include "common/tls_util.h"
#include "common/wire.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <poll.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define CLIENT_MAX_EV_COUNT 4096U
#define CLIENT_MAX_EV_BYTES (32U * 1024U * 1024U)
#define CLIENT_MAX_TX_CHUNKS 4096U
#define CLIENT_MAX_TX_BYTES (32U * 1024U * 1024U)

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

struct client_tx_chunk {
    size_t len;
    size_t sent;
    struct client_tx_chunk *next;
    uint8_t data[];
};

struct DsClientConn {
    int fd;
    int wake_pipe[2];
    int is_tcp;
    int is_tls;
    int closed;
    int reader_started;
    char endpoint[CFG_PATH_MAX];
    char tofu_server_id[CFG_PATH_MAX];
    SSL_CTX *ssl_ctx;
    SSL *ssl;
    pthread_t reader_tid;
    uint64_t next_req_id;
    pthread_mutex_t send_mtx;
    pthread_mutex_t state_mtx;
    pthread_cond_t wait_cv;
    pthread_cond_t ev_cv;
    struct client_tx_chunk *tx_head;
    struct client_tx_chunk *tx_tail;
    _Atomic size_t tx_queued_chunks;
    _Atomic size_t tx_queued_bytes;
    struct pending_rpc *pending_head;
    struct ev_node *ev_head;
    struct ev_node *ev_tail;
    size_t ev_count;
    size_t ev_bytes;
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

static void wakeup_io_thread(DsClientConn *conn) {
    if (conn != NULL && conn->wake_pipe[1] >= 0) {
        uint8_t b = 1;
        ssize_t r = write(conn->wake_pipe[1], &b, 1);
        (void)r;
    }
}

static void mark_conn_closed(DsClientConn *conn) {
    pthread_mutex_lock(&conn->state_mtx);
    conn->closed = 1;
    pthread_cond_broadcast(&conn->wait_cv);
    pthread_cond_broadcast(&conn->ev_cv);
    pthread_mutex_unlock(&conn->state_mtx);
    wakeup_io_thread(conn);
}

static void calc_deadline(struct timespec *dl, int timeout_ms) {
    if (timeout_ms < 0) {
        timeout_ms = 0;
    }
    clock_gettime(CLOCK_MONOTONIC, dl);
    dl->tv_sec += timeout_ms / 1000;
    dl->tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (dl->tv_nsec >= 1000000000L) {
        dl->tv_sec += 1;
        dl->tv_nsec -= 1000000000L;
    }
}

static int deliver_decoded_frame(DsClientConn *conn, const uint8_t *body, uint32_t body_len) {
    struct qmsg hdr;
    uint8_t *payload = NULL;
    if (ds_wire_decode_body(body, body_len, &hdr, &payload) != 0) {
        return -1;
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
        return 0;
    }

    struct ev_node *node = malloc(sizeof(*node));
    if (node == NULL) {
        free(payload);
        return -1;
    }
    node->msg = hdr;
    node->payload = payload;
    node->next = NULL;

    pthread_mutex_lock(&conn->state_mtx);
    size_t pay_sz = (payload != NULL) ? (size_t)hdr.payload_len : 0U;
    if (conn->ev_count >= CLIENT_MAX_EV_COUNT ||
        pay_sz > CLIENT_MAX_EV_BYTES ||
        conn->ev_bytes > CLIENT_MAX_EV_BYTES - pay_sz) {
        pthread_mutex_unlock(&conn->state_mtx);
        if (payload != NULL) {
            e2e_zero(payload, pay_sz);
            free(payload);
        }
        e2e_zero(node, sizeof(*node));
        free(node);
        return -1;
    }
    if (conn->ev_tail != NULL) {
        conn->ev_tail->next = node;
    } else {
        conn->ev_head = node;
    }
    conn->ev_tail = node;
    conn->ev_count++;
    conn->ev_bytes += pay_sz;
    pthread_cond_signal(&conn->ev_cv);
    pthread_mutex_unlock(&conn->state_mtx);
    return 0;
}

static void free_tx_list(DsClientConn *conn, struct client_tx_chunk *head) {
    while (head != NULL) {
        struct client_tx_chunk *nx = head->next;
        if (conn != NULL) {
            __atomic_fetch_sub(&conn->tx_queued_chunks, 1, __ATOMIC_RELAXED);
            __atomic_fetch_sub(&conn->tx_queued_bytes, head->len, __ATOMIC_RELAXED);
        }
        e2e_zero(head->data, head->len);
        free(head);
        head = nx;
    }
}

static void *conn_tls_io_thread(DsClientConn *conn) {
    struct client_tx_chunk *local_tx_head = NULL;
    struct client_tx_chunk *local_tx_tail = NULL;
    uint8_t prefix[DS_WIRE_PREFIX_SIZE];
    size_t prefix_have = 0;
    uint8_t *rx_body = NULL;
    uint32_t rx_body_len = 0;
    size_t rx_body_have = 0;
    int tx_want_write = 0;
    int tx_want_read = 0;
    int rx_want_write = 0;
    int fatal_ssl_err = 0;

    for (;;) {
        if (ds_conn_is_closed(conn)) {
            break;
        }

        /* Splice any newly queued outbound chunks owned by send_mtx */
        pthread_mutex_lock(&conn->send_mtx);
        if (conn->tx_head != NULL) {
            if (local_tx_tail != NULL) {
                local_tx_tail->next = conn->tx_head;
            } else {
                local_tx_head = conn->tx_head;
            }
            local_tx_tail = conn->tx_tail;
            conn->tx_head = NULL;
            conn->tx_tail = NULL;
        }
        pthread_mutex_unlock(&conn->send_mtx);

        /* Flush outbound TLS chunks exclusively from this I/O owner thread */
        while (local_tx_head != NULL) {
            struct client_tx_chunk *ch = local_tx_head;
            size_t rem = ch->len - ch->sent;
            int chunk = (rem > 65536U) ? 65536 : (int)rem;
            ERR_clear_error();
            int n = SSL_write(conn->ssl, ch->data + ch->sent, chunk);
            if (n > 0) {
                ch->sent += (size_t)n;
                tx_want_write = 0;
                tx_want_read = 0;
                if (ch->sent == ch->len) {
                    local_tx_head = ch->next;
                    if (local_tx_head == NULL) {
                        local_tx_tail = NULL;
                    }
                    __atomic_fetch_sub(&conn->tx_queued_chunks, 1, __ATOMIC_RELAXED);
                    __atomic_fetch_sub(&conn->tx_queued_bytes, ch->len, __ATOMIC_RELAXED);
                    e2e_zero(ch->data, ch->len);
                    free(ch);
                }
            } else {
                int serr = SSL_get_error(conn->ssl, n);
                if (serr == SSL_ERROR_WANT_WRITE) {
                    tx_want_write = 1;
                    tx_want_read = 0;
                    break;
                } else if (serr == SSL_ERROR_WANT_READ) {
                    tx_want_read = 1;
                    tx_want_write = 0;
                    break;
                } else {
                    fatal_ssl_err = 1;
                    mark_conn_closed(conn);
                    goto done;
                }
            }
        }

        /* Drain inbound TLS records exclusively from this I/O owner thread */
        rx_want_write = 0;
        for (;;) {
            if (prefix_have < DS_WIRE_PREFIX_SIZE) {
                ERR_clear_error();
                int n = SSL_read(conn->ssl, prefix + prefix_have,
                                 (int)(DS_WIRE_PREFIX_SIZE - prefix_have));
                if (n > 0) {
                    prefix_have += (size_t)n;
                    if (prefix_have < DS_WIRE_PREFIX_SIZE) {
                        continue;
                    }
                    if (ds_wire_parse_prefix(prefix, &rx_body_len) != 0) {
                        mark_conn_closed(conn);
                        goto done;
                    }
                    rx_body = malloc(rx_body_len);
                    if (rx_body == NULL) {
                        mark_conn_closed(conn);
                        goto done;
                    }
                    rx_body_have = 0;
                } else {
                    int serr = SSL_get_error(conn->ssl, n);
                    if (serr == SSL_ERROR_WANT_READ) {
                        break;
                    }
                    if (serr == SSL_ERROR_WANT_WRITE) {
                        rx_want_write = 1;
                        break;
                    }
                    mark_conn_closed(conn);
                    goto done;
                }
            }

            if (prefix_have == DS_WIRE_PREFIX_SIZE && rx_body != NULL) {
                size_t need = (size_t)rx_body_len - rx_body_have;
                int chunk = (need > 65536U) ? 65536 : (int)need;
                ERR_clear_error();
                int n = SSL_read(conn->ssl, rx_body + rx_body_have, chunk);
                if (n > 0) {
                    rx_body_have += (size_t)n;
                    if (rx_body_have == (size_t)rx_body_len) {
                        uint8_t *done_body = rx_body;
                        uint32_t done_len = rx_body_len;
                        rx_body = NULL;
                        rx_body_len = 0;
                        rx_body_have = 0;
                        prefix_have = 0;
                        if (deliver_decoded_frame(conn, done_body, done_len) != 0) {
                            e2e_zero(done_body, done_len);
                            free(done_body);
                            mark_conn_closed(conn);
                            goto done;
                        }
                        e2e_zero(done_body, done_len);
                        free(done_body);
                    }
                } else {
                    int serr = SSL_get_error(conn->ssl, n);
                    if (serr == SSL_ERROR_WANT_READ) {
                        break;
                    }
                    if (serr == SSL_ERROR_WANT_WRITE) {
                        rx_want_write = 1;
                        break;
                    }
                    fatal_ssl_err = 1;
                    mark_conn_closed(conn);
                    goto done;
                }
            }
        }

        if (ds_conn_is_closed(conn)) {
            break;
        }

        pthread_mutex_lock(&conn->send_mtx);
        int more_tx = (conn->tx_head != NULL);
        pthread_mutex_unlock(&conn->send_mtx);
        if (more_tx && !tx_want_write && !tx_want_read) {
            continue;
        }

        struct pollfd pfds[2];
        pfds[0].fd = conn->fd;
        pfds[0].events = 0;
        if (!rx_want_write || tx_want_read) {
            pfds[0].events |= POLLIN;
        }
        if ((local_tx_head != NULL && !tx_want_read) || rx_want_write) {
            pfds[0].events |= POLLOUT;
        }
        pfds[0].revents = 0;

        pfds[1].fd = conn->wake_pipe[0];
        pfds[1].events = POLLIN;
        pfds[1].revents = 0;

        nfds_t nfds = (conn->wake_pipe[0] >= 0) ? 2 : 1;
        int prc = poll(pfds, nfds, 1000);
        if (prc < 0) {
            if (errno == EINTR) {
                continue;
            }
            mark_conn_closed(conn);
            break;
        }
        if (nfds == 2 && (pfds[1].revents & POLLIN) != 0) {
            uint8_t drain[64];
            while (read(conn->wake_pipe[0], drain, sizeof(drain)) > 0) {}
        }
        if ((pfds[0].revents & (POLLERR | POLLNVAL)) != 0 &&
            (pfds[0].revents & (POLLIN | POLLOUT)) == 0) {
            mark_conn_closed(conn);
            break;
        }
    }

done:
    if (!fatal_ssl_err && conn->ssl != NULL) {
        ERR_clear_error();
        SSL_shutdown(conn->ssl);
        ERR_clear_error();
    }
    if (rx_body != NULL) {
        e2e_zero(rx_body, rx_body_len);
        free(rx_body);
    }
    free_tx_list(conn, local_tx_head);
    return NULL;
}

static void *conn_reader_thread(void *arg) {
    DsClientConn *conn = (DsClientConn *)arg;
    if (conn->is_tls) {
        return conn_tls_io_thread(conn);
    }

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

        int dec_rc = deliver_decoded_frame(conn, body, body_len);
        e2e_zero(body, body_len);
        free(body);
        if (dec_rc != 0) {
            mark_conn_closed(conn);
            break;
        }
    }

    return NULL;
}

static int connect_unix_endpoint(const char *sock_path) {
    if (sock_path == NULL || sock_path[0] == '\0') {
        errno = EINVAL;
        return -1;
    }
    size_t slen = strlen(sock_path);
    if (slen >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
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
    memcpy(addr.sun_path, sock_path, slen + 1);
    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        int saved = errno;
        close(fd);
        errno = saved;
        return -1;
    }
    return fd;
}

static int connect_tcp_endpoint(const char *host, int port, int timeout_ms, int keep_nonblock) {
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
            struct timespec dl;
            calc_deadline(&dl, (timeout_ms > 0) ? timeout_ms : 5000);
            int connected = 0;
            for (;;) {
                struct timespec now;
                clock_gettime(CLOCK_MONOTONIC, &now);
                long rem = (dl.tv_sec - now.tv_sec) * 1000L +
                           (dl.tv_nsec - now.tv_nsec) / 1000000L;
                if (rem <= 0) {
                    last_err = ETIMEDOUT;
                    break;
                }
                struct pollfd pfd;
                pfd.fd = sfd;
                pfd.events = POLLOUT;
                pfd.revents = 0;
                int prc = poll(&pfd, 1, (int)rem);
                if (prc < 0 && errno == EINTR) {
                    continue;
                }
                if (prc > 0) {
                    int so_err = 0;
                    socklen_t slen = sizeof(so_err);
                    if (getsockopt(sfd, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
                        connected = 1;
                    } else {
                        last_err = (so_err != 0) ? so_err : ECONNREFUSED;
                    }
                } else {
                    last_err = (prc == 0) ? ETIMEDOUT : errno;
                }
                break;
            }
            if (connected) {
                fd = sfd;
                break;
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

    if (!keep_nonblock) {
        int flags = fcntl(fd, F_GETFL, 0);
        if (flags >= 0) {
            fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
        }
    }
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof(one));
    return fd;
}

static int perform_tls_connect(int fd, const char *host, int port, int timeout_ms,
                               struct ds_tls_client_opts *opts,
                               SSL_CTX **out_ctx, SSL **out_ssl) {
    char dummy_err[160] = "";
    char *ebuf = (opts != NULL) ? opts->err_buf : dummy_err;
    size_t esz = (opts != NULL) ? sizeof(opts->err_buf) : sizeof(dummy_err);
    const char *ca_file = (opts != NULL) ? opts->ca_file : NULL;
    const char *pin_hex = (opts != NULL) ? opts->pin_hex : NULL;
    int has_ca = (ca_file != NULL && ca_file[0] != '\0');
    int allow_tofu = (!has_ca && (opts == NULL || opts->allow_tofu != 0));
    int trust_new = (opts != NULL) ? opts->trust_new : 0;

    SSL_CTX *ctx = ds_tls_create_client_ctx(ca_file, ebuf, esz);
    if (ctx == NULL) {
        errno = EPROTO;
        return -1;
    }
    SSL *ssl = SSL_new(ctx);
    if (ssl == NULL) {
        SSL_CTX_free(ctx);
        snprintf(ebuf, esz, "SSL_new failed");
        errno = ENOMEM;
        return -1;
    }
    if (SSL_set_fd(ssl, fd) != 1) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        snprintf(ebuf, esz, "SSL_set_fd failed");
        errno = EPROTO;
        return -1;
    }
    int host_ok = 0;
    if (ds_tls_is_ip_literal(host)) {
        host_ok = (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), host) == 1);
    } else {
        host_ok = (SSL_set_tlsext_host_name(ssl, host) == 1 &&
                   SSL_set1_host(ssl, host) == 1);
    }
    if (!host_ok) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        snprintf(ebuf, esz, "TLS hostname/IP verification setup failed");
        errno = EINVAL;
        return -1;
    }

    struct timespec start;
    clock_gettime(CLOCK_MONOTONIC, &start);
    int wait_total = (timeout_ms > 0) ? timeout_ms : 5000;

    for (;;) {
        ERR_clear_error();
        int rc = SSL_connect(ssl);
        if (rc == 1) {
            break;
        }
        int serr = SSL_get_error(ssl, rc);
        if (serr == SSL_ERROR_WANT_READ || serr == SSL_ERROR_WANT_WRITE) {
            struct timespec now;
            clock_gettime(CLOCK_MONOTONIC, &now);
            long elapsed = (now.tv_sec - start.tv_sec) * 1000L +
                           (now.tv_nsec - start.tv_nsec) / 1000000L;
            long rem = (long)wait_total - elapsed;
            if (rem <= 0) {
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                snprintf(ebuf, esz, "TLS handshake timed out");
                errno = ETIMEDOUT;
                return -1;
            }
            struct pollfd pfd;
            pfd.fd = fd;
            pfd.events = (short)((serr == SSL_ERROR_WANT_WRITE) ? POLLOUT : POLLIN);
            pfd.revents = 0;
            int prc = poll(&pfd, 1, (int)rem);
            if (prc <= 0) {
                if (prc < 0 && errno == EINTR) {
                    continue;
                }
                SSL_free(ssl);
                SSL_CTX_free(ctx);
                snprintf(ebuf, esz, prc == 0 ? "TLS handshake timed out" : "TLS poll error");
                errno = (prc == 0) ? ETIMEDOUT : EIO;
                return -1;
            }
        } else {
            SSL_free(ssl);
            SSL_CTX_free(ctx);
            snprintf(ebuf, esz, "TLS 1.3 handshake failed");
            errno = EPROTO;
            return -1;
        }
    }

    char *fp_out = (opts != NULL) ? opts->server_fp : NULL;
    size_t fp_sz = (opts != NULL) ? sizeof(opts->server_fp) : 0;
    int *tofu_out = (opts != NULL) ? &opts->tofu_status : NULL;
    if (ds_tls_verify_peer_cert(ssl, host, port, pin_hex, allow_tofu, trust_new,
                                fp_out, fp_sz, tofu_out, ebuf, esz) != 0) {
        SSL_shutdown(ssl);
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        errno = EACCES;
        return -1;
    }

    *out_ctx = ctx;
    *out_ssl = ssl;
    return 0;
}

DsClientConn *ds_conn_connect_tls(const char *endpoint, int timeout_ms,
                                  struct ds_tls_client_opts *tls_opts) {
    char host[CFG_PATH_MAX];
    int port = 0;
    int is_tcp = 0;
    int use_tls = 0;
    if (ds_parse_endpoint_ex(endpoint, DS_DEFAULT_TCP_PORT, host, sizeof(host),
                             &port, &is_tcp, &use_tls) != 0) {
        if (tls_opts != NULL) {
            snprintf(tls_opts->err_buf, sizeof(tls_opts->err_buf), "invalid endpoint '%s'",
                     endpoint ? endpoint : "");
        }
        errno = EINVAL;
        return NULL;
    }

    int fd = is_tcp
                 ? connect_tcp_endpoint(host, port, timeout_ms, use_tls)
                 : connect_unix_endpoint(host);
    if (fd < 0) {
        if (tls_opts != NULL) {
            snprintf(tls_opts->err_buf, sizeof(tls_opts->err_buf), "%s", strerror(errno));
        }
        return NULL;
    }

    SSL_CTX *ssl_ctx = NULL;
    SSL *ssl = NULL;
    if (use_tls) {
        if (perform_tls_connect(fd, host, port, timeout_ms, tls_opts, &ssl_ctx, &ssl) != 0) {
            int saved = errno;
            close(fd);
            errno = saved;
            return NULL;
        }
    }

    DsClientConn *conn = calloc(1, sizeof(*conn));
    if (conn == NULL) {
        if (ssl != NULL) {
            SSL_free(ssl);
            SSL_CTX_free(ssl_ctx);
        }
        close(fd);
        errno = ENOMEM;
        return NULL;
    }

    conn->fd = fd;
    conn->wake_pipe[0] = -1;
    conn->wake_pipe[1] = -1;
    if (use_tls) {
        if (pipe(conn->wake_pipe) != 0) {
            if (ssl != NULL) {
                SSL_free(ssl);
                SSL_CTX_free(ssl_ctx);
            }
            close(fd);
            free(conn);
            if (tls_opts != NULL) {
                snprintf(tls_opts->err_buf, sizeof(tls_opts->err_buf),
                         "pipe allocation failed: %s", strerror(errno));
            }
            return NULL;
        }
        for (int k = 0; k < 2; k++) {
            int wf = fcntl(conn->wake_pipe[k], F_GETFL, 0);
            if (wf >= 0) fcntl(conn->wake_pipe[k], F_SETFL, wf | O_NONBLOCK);
            fcntl(conn->wake_pipe[k], F_SETFD, FD_CLOEXEC);
        }
    }
    conn->is_tcp = is_tcp;
    conn->is_tls = use_tls;
    conn->ssl_ctx = ssl_ctx;
    conn->ssl = ssl;
    snprintf(conn->endpoint, sizeof(conn->endpoint), "%.*s", CFG_PATH_MAX - 1, endpoint);
    if (is_tcp) {
        snprintf(conn->tofu_server_id, sizeof(conn->tofu_server_id), "%.*s:%d",
                 CFG_PATH_MAX - 16, host, port);
    } else {
        conn->tofu_server_id[0] = '\0';
    }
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
        if (conn->wake_pipe[0] >= 0) close(conn->wake_pipe[0]);
        if (conn->wake_pipe[1] >= 0) close(conn->wake_pipe[1]);
        if (ssl != NULL) {
            SSL_free(ssl);
            SSL_CTX_free(ssl_ctx);
        }
        close(fd);
        free(conn);
        return NULL;
    }
    conn->reader_started = 1;
    return conn;
}

DsClientConn *ds_conn_connect_timeout(const char *endpoint, int timeout_ms) {
    struct ds_tls_client_opts opts;
    memset(&opts, 0, sizeof(opts));
    const char *env_ca = getenv("DEEPSPEAK_TLS_CA");
    const char *env_pin = getenv("DEEPSPEAK_TLS_PIN");
    const char *env_trust = getenv("DEEPSPEAK_TLS_TRUST");
    opts.ca_file = (env_ca != NULL && env_ca[0] != '\0') ? env_ca : NULL;
    opts.pin_hex = (env_pin != NULL && env_pin[0] != '\0') ? env_pin : NULL;
    opts.allow_tofu = (opts.ca_file == NULL) ? 1 : 0;
    opts.trust_new = (env_trust != NULL && strcmp(env_trust, "1") == 0) ? 1 : 0;
    return ds_conn_connect_tls(endpoint, timeout_ms, &opts);
}

DsClientConn *ds_conn_connect(const char *endpoint) {
    return ds_conn_connect_timeout(endpoint, 5000);
}

const char *ds_conn_endpoint(const DsClientConn *conn) {
    return (conn != NULL) ? conn->endpoint : "";
}

const char *ds_conn_tofu_server_id(const DsClientConn *conn) {
    if (conn == NULL || !conn->is_tcp || conn->tofu_server_id[0] == '\0') {
        return NULL;
    }
    return conn->tofu_server_id;
}

int ds_conn_is_tcp(const DsClientConn *conn) {
    return (conn != NULL) ? conn->is_tcp : 0;
}

int ds_conn_is_tls(const DsClientConn *conn) {
    return (conn != NULL) ? conn->is_tls : 0;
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
    if (conn->ssl != NULL) {
        SSL_free(conn->ssl);
        conn->ssl = NULL;
    }
    if (conn->ssl_ctx != NULL) {
        SSL_CTX_free(conn->ssl_ctx);
        conn->ssl_ctx = NULL;
    }
    if (conn->fd >= 0) {
        close(conn->fd);
        conn->fd = -1;
    }
    if (conn->wake_pipe[0] >= 0) {
        close(conn->wake_pipe[0]);
        conn->wake_pipe[0] = -1;
    }
    if (conn->wake_pipe[1] >= 0) {
        close(conn->wake_pipe[1]);
        conn->wake_pipe[1] = -1;
    }
    free_tx_list(conn, conn->tx_head);
    conn->tx_head = NULL;
    conn->tx_tail = NULL;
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
    if (conn->is_tls) {
        size_t qchunks = __atomic_load_n(&conn->tx_queued_chunks, __ATOMIC_RELAXED);
        size_t qbytes = __atomic_load_n(&conn->tx_queued_bytes, __ATOMIC_RELAXED);
        if (qchunks >= CLIENT_MAX_TX_CHUNKS || total > CLIENT_MAX_TX_BYTES ||
            qbytes > CLIENT_MAX_TX_BYTES - total) {
            return -1;
        }
        struct client_tx_chunk *ch = malloc(sizeof(*ch) + total);
        if (ch == NULL) {
            return -1;
        }
        size_t enc_len = 0;
        if (ds_wire_encode_into(msg, payload, ch->data, total, &enc_len) != 0) {
            e2e_zero(ch->data, total);
            free(ch);
            return -1;
        }
        ch->len = enc_len;
        ch->sent = 0;
        ch->next = NULL;
        __atomic_fetch_add(&conn->tx_queued_chunks, 1, __ATOMIC_RELAXED);
        __atomic_fetch_add(&conn->tx_queued_bytes, enc_len, __ATOMIC_RELAXED);
        if (conn->tx_tail != NULL) {
            conn->tx_tail->next = ch;
        } else {
            conn->tx_head = ch;
        }
        conn->tx_tail = ch;
        wakeup_io_thread(conn);
        return 0;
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
    if (heap_buf != NULL) {
        e2e_zero(heap_buf, total);
        free(heap_buf);
    }
    e2e_zero(stack_buf, sizeof(stack_buf));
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
    int s_rc = ds_conn_is_closed(conn) ? -1 : send_frame_locked(conn, req, send_payload);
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
        wakeup_io_thread(conn);
        free(rpc->payload);
        free(rpc);
        return -1;
    }

    struct timespec deadline;
    calc_deadline(&deadline, timeout_ms);

    pthread_mutex_lock(&conn->state_mtx);
    while (!rpc->done && !conn->closed) {
        int rc = pthread_cond_timedwait(&conn->wait_cv, &conn->state_mtx, &deadline);
        if (rc == ETIMEDOUT || (rc != 0 && rc != EINTR)) {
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
        if (rc == ETIMEDOUT || (rc != 0 && rc != EINTR)) {
            break;
        }
    }

    if (conn->ev_head != NULL) {
        struct ev_node *node = conn->ev_head;
        conn->ev_head = node->next;
        if (conn->ev_head == NULL) {
            conn->ev_tail = NULL;
        }
        if (conn->ev_count > 0) {
            conn->ev_count--;
        }
        size_t pay_sz = (node->payload != NULL) ? (size_t)node->msg.payload_len : 0U;
        conn->ev_bytes = (conn->ev_bytes >= pay_sz) ? (conn->ev_bytes - pay_sz) : 0U;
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
    if (conn == NULL || sender_id <= 0 || peer == NULL || peer[0] == '\0') {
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
