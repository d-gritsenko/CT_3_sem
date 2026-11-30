#define _DEFAULT_SOURCE

#include <errno.h>
#include <fcntl.h>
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
    long pid = strtol(buf, NULL, 10);
    return (pid > 1) ? pid : -1;
}

static int bind_arbiter_socket(void) {
    if (strlen(g_cfg.socket_path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        fprintf(stderr, "Socket path too long: %s\n", g_cfg.socket_path);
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

static int run_arbiter_lifecycle(int listen_fd, int ready_fd) {
    DsArbiter *arb = ds_arbiter_create(listen_fd, &g_cfg, &running);
    if (arb == NULL) {
        if (ready_fd >= 0) {
            long fail = -1;
            ssize_t w = write(ready_fd, &fail, sizeof(fail));
            (void)w;
            close(ready_fd);
        }
        close(listen_fd);
        unlink(g_cfg.socket_path);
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

    int lock_fd = open(g_cfg.lock_path, O_CREAT | O_RDWR, 0644);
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

    int listen_fd = bind_arbiter_socket();
    if (listen_fd < 0) {
        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        long fail = -1;
        ssize_t w = write(pfd[1], &fail, sizeof(fail));
        (void)w;
        close(pfd[1]);
        _exit(1);
    }

    int devnull = open("/dev/null", O_RDONLY);
    if (devnull >= 0) {
        dup2(devnull, STDIN_FILENO);
        if (devnull > STDERR_FILENO) {
            close(devnull);
        }
    }

    int log_fd = open(g_cfg.log_path, O_CREAT | O_WRONLY | O_APPEND, 0640);
    if (log_fd >= 0) {
        dup2(log_fd, STDOUT_FILENO);
        dup2(log_fd, STDERR_FILENO);
        if (log_fd > STDERR_FILENO) {
            close(log_fd);
        }
    }

    ds_log_set_color(0);

    int rc = run_arbiter_lifecycle(listen_fd, pfd[1]);

    flock(lock_fd, LOCK_UN);
    close(lock_fd);
    unlink(g_cfg.lock_path);
    _exit(rc);
}

int main(int argc, char *argv[]) {
    ds_log_set_color(isatty(STDOUT_FILENO));
    setvbuf(stdout, NULL, _IOLBF, 0);
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <arbiter|daemon|stop|status|client>\n", argv[0]);
        return 1;
    }

    server_config_load_auto(&g_cfg);

    if (strcasecmp(argv[1], "status") == 0) {
        return cmd_status();
    }
    if (strcasecmp(argv[1], "stop") == 0) {
        return cmd_stop();
    }

    if (e2e_init() != 0) {
        fprintf(stderr, "Failed to initialize libsodium.\n");
        return 1;
    }

    int is_arbiter = (strcasecmp(argv[1], "arbiter") == 0);
    int is_daemon = (strcasecmp(argv[1], "daemon") == 0);
    int is_client = (strcasecmp(argv[1], "client") == 0);
    if (!is_arbiter && !is_daemon && !is_client) {
        fprintf(stderr, "Usage: %s <arbiter|daemon|stop|status|client>\n", argv[0]);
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
        int lock_fd = open(g_cfg.lock_path, O_CREAT | O_RDWR, 0644);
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

        int listen_fd = bind_arbiter_socket();
        if (listen_fd < 0) {
            fprintf(stderr, "bind arbiter socket (%s): %s\n", g_cfg.socket_path, strerror(errno));
            flock(lock_fd, LOCK_UN);
            close(lock_fd);
            return 1;
        }

        int rc = run_arbiter_lifecycle(listen_fd, -1);

        flock(lock_fd, LOCK_UN);
        close(lock_fd);
        unlink(g_cfg.lock_path);
        return rc;
    }

    DsClientConn *conn = ds_conn_connect(g_cfg.socket_path);
    if (conn == NULL) {
        if (errno == ENOENT || errno == ECONNREFUSED) {
            fprintf(stderr, "Arbiter is not running (%s). Start '%s arbiter' or '%s daemon' first.\n",
                    g_cfg.socket_path, argv[0], argv[0]);
        } else {
            perror("connect");
        }
        return 1;
    }

    int rc = run_cli_lifecycle(conn);
    ds_conn_destroy(conn);
    return rc;
}
