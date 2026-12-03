#define _DEFAULT_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

#include "server/arbiter.h"
#include "cli/cli_client.h"
#include "common/client_ipc.h"
#include "common/config.h"
#include "common/crypto.h"
#include "common/log_util.h"
#include "common/protocol.h"

static volatile sig_atomic_t running = 1;
static struct server_config g_cfg;

static void on_signal(int sig) {
    (void)sig;
    running = 0;
}

static void write_pid_to_lock(int lock_fd) {
    if (ftruncate(lock_fd, 0) == 0) {
        lseek(lock_fd, 0, SEEK_SET);
        char buf[32];
        int len = snprintf(buf, sizeof(buf), "%ld\n", (long)getpid());
        if (len > 0) {
            ssize_t w = write(lock_fd, buf, (size_t)len);
            (void)w;
        }
    }
}

static long read_pid_from_lock(int fd) {
    char buf[32];
    lseek(fd, 0, SEEK_SET);
    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    if (n <= 0) {
        return -1;
    }
    buf[n] = '\0';
    errno = 0;
    char *endptr = NULL;
    long pid = strtol(buf, &endptr, 10);
    if (errno == ERANGE || endptr == buf ||
        (*endptr != '\0' && *endptr != '\n' && *endptr != '\r' && *endptr != ' ')) {
        return -1;
    }
    return (pid > 1 && pid <= (long)INT_MAX) ? pid : -1;
}

static int bind_unix_socket(void) {
    if (g_cfg.socket_path[0] == '\0') {
        return -1;
    }
    if (strlen(g_cfg.socket_path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        fprintf(stderr, "Socket path too long: %s\n", g_cfg.socket_path);
        return -1;
    }
    if (ds_ensure_parent_dir(g_cfg.socket_path, 0700) < 0) {
        return -1;
    }
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }
    unlink(g_cfg.socket_path);

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, g_cfg.socket_path, strlen(g_cfg.socket_path) + 1);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    chmod(g_cfg.socket_path, (mode_t)g_cfg.ipc_mode);
    if (listen(fd, 64) < 0) {
        close(fd);
        unlink(g_cfg.socket_path);
        return -1;
    }
    return fd;
}

static int bind_tcp_socket(void) {
    if (g_cfg.tcp_bind[0] == '\0') {
        return -1;
    }
    char bind_spec[CFG_PATH_MAX + 16];
    if (g_cfg.tcp_bind[0] == ':' && g_cfg.tcp_bind[1] >= '0' && g_cfg.tcp_bind[1] <= '9') {
        snprintf(bind_spec, sizeof(bind_spec), "0.0.0.0%s", g_cfg.tcp_bind);
    } else {
        snprintf(bind_spec, sizeof(bind_spec), "%s", g_cfg.tcp_bind);
    }
    char host[CFG_PATH_MAX];
    int port = (g_cfg.tcp_port > 0) ? g_cfg.tcp_port : DS_DEFAULT_TCP_PORT;
    int is_tcp = 0;
    if (ds_parse_endpoint(bind_spec, port, host, sizeof(host), &port, &is_tcp) != 0 || !is_tcp) {
        fprintf(stderr, "Invalid tcp_bind specification: %s\n", g_cfg.tcp_bind);
        return -1;
    }
    snprintf(g_cfg.tcp_bind, sizeof(g_cfg.tcp_bind), "%.*s", CFG_PATH_MAX - 1, host);
    g_cfg.tcp_port = port;

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%d", port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE;

    struct addrinfo *res = NULL;
    int gai = getaddrinfo(host, port_str, &hints, &res);
    if (gai != 0) {
        fprintf(stderr, "getaddrinfo(%s:%s): %s\n", host, port_str, gai_strerror(gai));
        return -1;
    }

    int fd = -1;
    int last_err = EADDRINUSE;
    for (struct addrinfo *rp = res; rp != NULL; rp = rp->ai_next) {
        int sfd = socket(rp->ai_family, SOCK_STREAM | SOCK_CLOEXEC, rp->ai_protocol);
        if (sfd < 0) {
            last_err = errno;
            continue;
        }
        int one = 1;
        setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        if (rp->ai_family == AF_INET6 && strcmp(host, "::") == 0) {
            int v6only = 0;
            setsockopt(sfd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
        }
        if (bind(sfd, rp->ai_addr, rp->ai_addrlen) == 0 && listen(sfd, 128) == 0) {
            fd = sfd;
            break;
        }
        last_err = errno;
        close(sfd);
    }
    freeaddrinfo(res);
    if (fd < 0) {
        errno = last_err;
        return -1;
    }
    return fd;
}

static int bind_server_listeners(int *unix_fd_out, int *tcp_fd_out) {
    int ufd = -1;
    int tfd = -1;
    if (g_cfg.socket_path[0] != '\0') {
        ufd = bind_unix_socket();
        if (ufd < 0) {
            return -1;
        }
    }
    if (g_cfg.tcp_bind[0] != '\0') {
        tfd = bind_tcp_socket();
        if (tfd < 0) {
            if (ufd >= 0) {
                close(ufd);
                unlink(g_cfg.socket_path);
            }
            return -1;
        }
    }
    if (ufd < 0 && tfd < 0) {
        errno = EINVAL;
        return -1;
    }
    *unix_fd_out = ufd;
    *tcp_fd_out = tfd;
    return 0;
}

static int cmd_status(void) {
    int fd = open(g_cfg.lock_path, O_RDONLY);
    if (fd < 0) {
        ds_printf("Arbiter is not running.\n");
        return 1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
        flock(fd, LOCK_UN);
        close(fd);
        ds_printf("Arbiter is not running.\n");
        return 1;
    }
    long pid = read_pid_from_lock(fd);
    close(fd);
    if (pid > 0) {
        ds_printf(CLR_GREEN "Arbiter is running (pid=%ld).\n" CLR_RESET, pid);
    } else {
        ds_printf(CLR_GREEN "Arbiter is running.\n" CLR_RESET);
    }
    return 0;
}

static int cmd_stop(void) {
    int fd = open(g_cfg.lock_path, O_RDONLY);
    if (fd < 0) {
        ds_printf("Arbiter is not running.\n");
        return 1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
        flock(fd, LOCK_UN);
        close(fd);
        ds_printf("Arbiter is not running.\n");
        return 1;
    }
    long pid = read_pid_from_lock(fd);
    close(fd);
    if (pid <= 0) {
        fprintf(stderr, CLR_RED "! Cannot read arbiter PID.\n" CLR_RESET);
        return 1;
    }
    if (kill((pid_t)pid, SIGTERM) < 0) {
        perror("kill");
        return 1;
    }
    for (int i = 0; i < 40; i++) {
        if (kill((pid_t)pid, 0) < 0 && errno == ESRCH) {
            ds_printf(CLR_YELLOW "Arbiter stopped (pid=%ld).\n" CLR_RESET, pid);
            return 0;
        }
        usleep(50000);
    }
    fprintf(stderr, CLR_YELLOW "! Sent SIGTERM to pid=%ld, still shutting down.\n" CLR_RESET, pid);
    return 0;
}

static int run_arbiter_lifecycle(int unix_listen_fd, int tcp_listen_fd, int ready_fd) {
    DsArbiter *arb = ds_arbiter_create(unix_listen_fd, tcp_listen_fd, &g_cfg, &running);
    if (arb == NULL) {
        if (ready_fd >= 0) {
            long fail = -1;
            ssize_t w = write(ready_fd, &fail, sizeof(fail));
            (void)w;
            close(ready_fd);
        }
        if (unix_listen_fd >= 0) {
            close(unix_listen_fd);
            if (g_cfg.socket_path[0] != '\0') {
                unlink(g_cfg.socket_path);
            }
        }
        if (tcp_listen_fd >= 0) {
            close(tcp_listen_fd);
        }
        fprintf(stderr, CLR_RED "! Failed to initialize arbiter or database (%s)\n" CLR_RESET, g_cfg.db_path);
        return 1;
    }
    int rc = ds_arbiter_run(arb, ready_fd);
    ds_arbiter_destroy(arb);
    return rc;
}

static int run_cli_lifecycle(DsClientConn *conn) {
    DsCliClient *cli = ds_cli_client_create(conn, &g_cfg, &running);
    if (cli == NULL) {
        return 1;
    }
    int rc = ds_cli_client_run(cli);
    ds_cli_client_destroy(cli);
    return rc;
}

static int daemonize_and_run(void) {
    int pfd[2];
    if (pipe(pfd) < 0) {
        perror("pipe");
        return 1;
    }

    pid_t p1 = fork();
    if (p1 < 0) {
        perror("fork");
        close(pfd[0]);
        close(pfd[1]);
        return 1;
    }

    if (p1 > 0) {
        close(pfd[1]);
        long dpid = -1;
        ssize_t r = read(pfd[0], &dpid, sizeof(dpid));
        close(pfd[0]);
        waitpid(p1, NULL, 0);
        if (r == (ssize_t)sizeof(dpid) && dpid > 0) {
            ds_printf(CLR_GREEN "DeepSpeak daemon started (pid=%ld, log=%s)\n" CLR_RESET,
                      dpid, g_cfg.log_path);
            return 0;
        }
        fprintf(stderr, CLR_RED "! Failed to start daemon (already running or socket error).\n" CLR_RESET);
        return 1;
    }

    close(pfd[0]);
    if (setsid() < 0) {
        long fail = -1;
        ssize_t w = write(pfd[1], &fail, sizeof(fail));
        (void)w;
        close(pfd[1]);
        _exit(1);
    }

    signal(SIGHUP, SIG_IGN);

    pid_t p2 = fork();
    if (p2 < 0) {
        long fail = -1;
        ssize_t w = write(pfd[1], &fail, sizeof(fail));
        (void)w;
        close(pfd[1]);
        _exit(1);
    }
    if (p2 > 0) {
        close(pfd[1]);
        _exit(0);
    }

    umask(0077);

    if (ds_ensure_parent_dir(g_cfg.lock_path, 0700) < 0) {
        long fail = -1;
        ssize_t w = write(pfd[1], &fail, sizeof(fail));
        (void)w;
        close(pfd[1]);
        _exit(1);
    }
    int lock_fd = open(g_cfg.lock_path, O_CREAT | O_RDWR, 0600);
    if (lock_fd < 0 || flock(lock_fd, LOCK_EX | LOCK_NB) < 0) {
        if (lock_fd >= 0) {
            close(lock_fd);
        }
        long fail = -1;
        ssize_t w = write(pfd[1], &fail, sizeof(fail));
        (void)w;
        close(pfd[1]);
        _exit(1);
    }
    write_pid_to_lock(lock_fd);

    int unix_listen_fd = -1;
    int tcp_listen_fd = -1;
    if (bind_server_listeners(&unix_listen_fd, &tcp_listen_fd) < 0) {
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        long fail = -1;
        ssize_t w = write(pfd[1], &fail, sizeof(fail));
        (void)w;
        close(pfd[1]);
        _exit(1);
    }

    int devnull = open("/dev/null", O_RDWR);
    if (devnull >= 0) {
        dup2(devnull, STDIN_FILENO);
    }

    if (g_cfg.log_path[0] != '\0') {
        ds_ensure_parent_dir(g_cfg.log_path, 0700);
    }
    struct stat lst;
    if (g_cfg.log_path[0] != '\0' && stat(g_cfg.log_path, &lst) == 0 &&
        lst.st_size >= (10L * 1024L * 1024L)) {
        char bak[CFG_PATH_MAX + 8];
        snprintf(bak, sizeof(bak), "%.*s.1", CFG_PATH_MAX - 1, g_cfg.log_path);
        rename(g_cfg.log_path, bak);
    }
    int log_fd = (g_cfg.log_path[0] != '\0')
                     ? open(g_cfg.log_path, O_CREAT | O_WRONLY | O_APPEND | O_CLOEXEC, 0640)
                     : -1;
    if (log_fd >= 0) {
        fchmod(log_fd, 0640);
        dup2(log_fd, STDOUT_FILENO);
        dup2(log_fd, STDERR_FILENO);
        if (log_fd > STDERR_FILENO) {
            close(log_fd);
        }
    } else if (devnull >= 0) {
        dup2(devnull, STDOUT_FILENO);
        dup2(devnull, STDERR_FILENO);
    }
    if (devnull > STDERR_FILENO) {
        close(devnull);
    }

    ds_log_set_color(0);

    int rc = run_arbiter_lifecycle(unix_listen_fd, tcp_listen_fd, pfd[1]);

    flock(lock_fd, LOCK_UN);
    close(lock_fd);
    unlink(g_cfg.lock_path);
    _exit(rc);
}

static void print_usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s <arbiter|daemon|stop|status|client> [options]\n"
            "  arbiter|daemon [--listen <host[:port]>] [--tls-cert <path>] [--tls-key <path>] [--no-tls]\n"
            "  client         [--connect <host:port|tls://host:port|tcp://host:port|unix:///path>]\n"
            "                 [--tls-ca <path>] [--tls-pin <sha256>] [--tls-trust]\n",
            prog);
}

int main(int argc, char *argv[]) {
    ds_log_set_color(isatty(STDOUT_FILENO));
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    server_config_load_auto(&g_cfg);

    if (strcasecmp(argv[1], "status") == 0) {
        return (argc == 2) ? cmd_status() : (print_usage(argv[0]), 1);
    }
    if (strcasecmp(argv[1], "stop") == 0) {
        return (argc == 2) ? cmd_stop() : (print_usage(argv[0]), 1);
    }

    int is_arbiter = (strcasecmp(argv[1], "arbiter") == 0);
    int is_daemon = (strcasecmp(argv[1], "daemon") == 0);
    int is_client = (strcasecmp(argv[1], "client") == 0);
    if (!is_arbiter && !is_daemon && !is_client) {
        print_usage(argv[0]);
        return 1;
    }

    const char *connect_override = NULL;
    struct ds_tls_client_opts tls_opts;
    memset(&tls_opts, 0, sizeof(tls_opts));
    tls_opts.allow_tofu = 1;

    for (int i = 2; i < argc; i++) {
        if ((is_arbiter || is_daemon) && strcmp(argv[i], "--listen") == 0 && i + 1 < argc) {
            snprintf(g_cfg.tcp_bind, sizeof(g_cfg.tcp_bind), "%.*s", CFG_PATH_MAX - 1, argv[++i]);
        } else if ((is_arbiter || is_daemon) && strncmp(argv[i], "--listen=", 9) == 0 && argv[i][9] != '\0') {
            snprintf(g_cfg.tcp_bind, sizeof(g_cfg.tcp_bind), "%.*s", CFG_PATH_MAX - 1, argv[i] + 9);
        } else if ((is_arbiter || is_daemon) && strcmp(argv[i], "--tls-cert") == 0 && i + 1 < argc) {
            snprintf(g_cfg.tls_cert, sizeof(g_cfg.tls_cert), "%.*s", CFG_PATH_MAX - 1, argv[++i]);
        } else if ((is_arbiter || is_daemon) && strncmp(argv[i], "--tls-cert=", 11) == 0 && argv[i][11] != '\0') {
            snprintf(g_cfg.tls_cert, sizeof(g_cfg.tls_cert), "%.*s", CFG_PATH_MAX - 1, argv[i] + 11);
        } else if ((is_arbiter || is_daemon) && strcmp(argv[i], "--tls-key") == 0 && i + 1 < argc) {
            snprintf(g_cfg.tls_key, sizeof(g_cfg.tls_key), "%.*s", CFG_PATH_MAX - 1, argv[++i]);
        } else if ((is_arbiter || is_daemon) && strncmp(argv[i], "--tls-key=", 10) == 0 && argv[i][10] != '\0') {
            snprintf(g_cfg.tls_key, sizeof(g_cfg.tls_key), "%.*s", CFG_PATH_MAX - 1, argv[i] + 10);
        } else if ((is_arbiter || is_daemon) && strcmp(argv[i], "--no-tls") == 0) {
            g_cfg.tcp_tls = 0;
        } else if (is_client && strcmp(argv[i], "--connect") == 0 && i + 1 < argc) {
            connect_override = argv[++i];
        } else if (is_client && strncmp(argv[i], "--connect=", 10) == 0 && argv[i][10] != '\0') {
            connect_override = argv[i] + 10;
        } else if (is_client && strcmp(argv[i], "--tls-ca") == 0 && i + 1 < argc) {
            tls_opts.ca_file = argv[++i];
        } else if (is_client && strncmp(argv[i], "--tls-ca=", 9) == 0 && argv[i][9] != '\0') {
            tls_opts.ca_file = argv[i] + 9;
        } else if (is_client && strcmp(argv[i], "--tls-pin") == 0 && i + 1 < argc) {
            tls_opts.pin_hex = argv[++i];
        } else if (is_client && strncmp(argv[i], "--tls-pin=", 10) == 0 && argv[i][10] != '\0') {
            tls_opts.pin_hex = argv[i] + 10;
        } else if (is_client && strcmp(argv[i], "--tls-trust") == 0) {
            tls_opts.trust_new = 1;
        } else if (is_client && argv[i][0] != '-' && connect_override == NULL) {
            connect_override = argv[i];
        } else {
            print_usage(argv[0]);
            return 1;
        }
    }

    if (is_client) {
        if (tls_opts.ca_file == NULL && g_cfg.tls_ca[0] != '\0') {
            tls_opts.ca_file = g_cfg.tls_ca;
        }
        if (tls_opts.pin_hex == NULL && g_cfg.tls_pin[0] != '\0') {
            tls_opts.pin_hex = g_cfg.tls_pin;
        }
        if (tls_opts.ca_file != NULL || tls_opts.pin_hex != NULL) {
            tls_opts.allow_tofu = 0;
        }
    }

    if (e2e_init() != 0) {
        fprintf(stderr, "Failed to initialize libsodium.\n");
        return 1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    if (is_daemon) {
        return daemonize_and_run();
    }

    if (is_arbiter) {
        umask(0077);
        if (ds_ensure_parent_dir(g_cfg.lock_path, 0700) < 0) {
            fprintf(stderr, "prepare lock dir (%s): %s\n", g_cfg.lock_path, strerror(errno));
            return 1;
        }
        int lock_fd = open(g_cfg.lock_path, O_CREAT | O_RDWR, 0600);
        if (lock_fd < 0) {
            fprintf(stderr, "open lock file (%s): %s\n", g_cfg.lock_path, strerror(errno));
            return 1;
        }
        if (flock(lock_fd, LOCK_EX | LOCK_NB) < 0) {
            if (errno == EWOULDBLOCK) {
                fprintf(stderr, CLR_RED "! Arbiter is already running.\n" CLR_RESET);
            } else {
                perror("flock");
            }
            close(lock_fd);
            return 1;
        }
        write_pid_to_lock(lock_fd);

        int unix_listen_fd = -1;
        int tcp_listen_fd = -1;
        if (bind_server_listeners(&unix_listen_fd, &tcp_listen_fd) < 0) {
            fprintf(stderr, "bind arbiter listeners failed (sock='%s', tcp='%s:%d'): %s\n",
                    g_cfg.socket_path, g_cfg.tcp_bind, g_cfg.tcp_port, strerror(errno));
            flock(lock_fd, LOCK_UN);
            close(lock_fd);
            return 1;
        }

        int rc = run_arbiter_lifecycle(unix_listen_fd, tcp_listen_fd, -1);

        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        unlink(g_cfg.lock_path);
        return rc;
    }

    char endpoint[CFG_PATH_MAX];
    ds_resolve_client_endpoint(&g_cfg, connect_override, endpoint, sizeof(endpoint));

    DsClientConn *conn = ds_conn_connect_tls(endpoint, 5000, &tls_opts);
    if (conn == NULL) {
        if (tls_opts.err_buf[0] != '\0') {
            fprintf(stderr, "connect (%s): %s\n", endpoint, tls_opts.err_buf);
        } else if (errno == ENOENT || errno == ECONNREFUSED) {
            fprintf(stderr, "Cannot connect to arbiter (%s). Start '%s arbiter' or '%s daemon' first.\n",
                    endpoint, argv[0], argv[0]);
        } else {
            fprintf(stderr, "connect (%s): %s\n", endpoint, strerror(errno));
        }
        return 1;
    }
    if (ds_conn_is_tls(conn)) {
        ds_printf(CLR_DIM "* TLS 1.3 connected (sha256=%.16s..., %s)\n" CLR_RESET,
                  tls_opts.server_fp[0] ? tls_opts.server_fp : "?",
                  (tls_opts.tofu_status == 2) ? "CA verified" :
                  (tls_opts.tofu_status == 1) ? "new cert pinned (TOFU)" : "cert matched");
    }

    int rc = run_cli_lifecycle(conn);
    ds_conn_destroy(conn);
    return rc;
}
