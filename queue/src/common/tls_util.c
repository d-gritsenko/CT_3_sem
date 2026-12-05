#define _DEFAULT_SOURCE

#include "common/tls_util.h"
#include "common/config.h"
#include "common/crypto.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/bio.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

static pthread_mutex_t g_tls_tofu_mtx = PTHREAD_MUTEX_INITIALIZER;

static void tls_err_str(char *err_buf, size_t err_sz, const char *prefix) {
    unsigned long code = ERR_get_error();
    if (err_buf != NULL && err_sz > 0) {
        if (code != 0) {
            char ossl[160];
            ERR_error_string_n(code, ossl, sizeof(ossl));
            snprintf(err_buf, err_sz, "%s: %s", prefix ? prefix : "tls error", ossl);
        } else {
            snprintf(err_buf, err_sz, "%s", prefix ? prefix : "tls error");
        }
    }
    while (ERR_get_error() != 0) {}
}

int ds_tls_init(void) {
    OPENSSL_init_ssl(0, NULL);
    return 0;
}

int ds_tls_is_ip_literal(const char *host) {
    if (host == NULL || host[0] == '\0') {
        return 0;
    }
    struct in_addr v4;
    struct in6_addr v6;
    return (inet_pton(AF_INET, host, &v4) == 1 || inet_pton(AF_INET6, host, &v6) == 1);
}

static void bytes_to_hex_lower(const unsigned char *in, size_t len, char *out, size_t out_sz) {
    static const char hex[] = "0123456789abcdef";
    if (out == NULL || out_sz == 0) {
        return;
    }
    size_t pos = 0;
    for (size_t i = 0; i < len && pos + 2 < out_sz; i++) {
        out[pos++] = hex[(in[i] >> 4) & 0x0F];
        out[pos++] = hex[in[i] & 0x0F];
    }
    out[pos] = '\0';
}

static int x509_sha256_hex(X509 *cert, char *hex_out, size_t hex_sz) {
    if (cert == NULL || hex_out == NULL || hex_sz < DS_TLS_FP_HEX_SIZE) {
        return -1;
    }
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    if (X509_digest(cert, EVP_sha256(), digest, &dlen) != 1 || dlen != 32) {
        return -1;
    }
    bytes_to_hex_lower(digest, 32, hex_out, hex_sz);
    return 0;
}

static int write_bio_atomic(BIO *bio, const char *dest_path, unsigned int mode) {
    BUF_MEM *bptr = NULL;
    BIO_get_mem_ptr(bio, &bptr);
    if (bptr == NULL || bptr->data == NULL || bptr->length == 0) {
        return -1;
    }
    if (ds_ensure_parent_dir(dest_path, 0700) < 0) {
        return -1;
    }
    char tmpl[1176];
    int tn = snprintf(tmpl, sizeof(tmpl), "%s.tmp.XXXXXX", dest_path);
    if (tn < 0 || (size_t)tn >= sizeof(tmpl)) {
        return -1;
    }

    int fd = mkstemp(tmpl);
    if (fd < 0) {
        return -1;
    }
    fchmod(fd, (mode_t)mode);

    size_t sent = 0;
    int ok = 1;
    while (sent < bptr->length) {
        ssize_t w = write(fd, bptr->data + sent, bptr->length - sent);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            ok = 0;
            break;
        }
        sent += (size_t)w;
    }
    if (close(fd) != 0) {
        ok = 0;
    }
    if (!ok || rename(tmpl, dest_path) != 0) {
        unlink(tmpl);
        return -1;
    }
    return 0;
}

static int add_x509_ext(X509 *cert, int nid, const char *val) {
    X509V3_CTX ctx;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, cert, cert, NULL, NULL, 0);
    X509_EXTENSION *ext = X509V3_EXT_conf_nid(NULL, &ctx, nid, val);
    if (ext == NULL) {
        return -1;
    }
    int rc = X509_add_ext(cert, ext, -1);
    X509_EXTENSION_free(ext);
    return (rc == 1) ? 0 : -1;
}

int ds_tls_ensure_self_signed_cert(const char *cert_path, const char *key_path,
                                   char *err_buf, size_t err_sz) {
    if (err_buf != NULL && err_sz > 0) {
        err_buf[0] = '\0';
    }
    if (cert_path == NULL || cert_path[0] == '\0' || key_path == NULL || key_path[0] == '\0') {
        if (err_buf != NULL && err_sz > 0) {
            snprintf(err_buf, err_sz, "invalid cert or key path");
        }
        return -1;
    }
    if (access(cert_path, R_OK) == 0) {
        int kfd = open(key_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (kfd >= 0) {
            struct stat st;
            if (fstat(kfd, &st) == 0 && S_ISREG(st.st_mode)) {
                fchmod(kfd, 0600);
                close(kfd);
                return 0;
            }
            close(kfd);
            return -1;
        } else if (errno != ENOENT) {
            return -1;
        }
    }

    ds_tls_init();

    EVP_PKEY *pkey = EVP_EC_gen("P-256");
    if (pkey == NULL) {
        tls_err_str(err_buf, err_sz, "EVP_EC_gen");
        return -1;
    }

    X509 *cert = X509_new();
    if (cert == NULL) {
        EVP_PKEY_free(pkey);
        tls_err_str(err_buf, err_sz, "X509_new");
        return -1;
    }

    int ok = 1;
    unsigned char serial_bytes[8];
    if (RAND_bytes(serial_bytes, sizeof(serial_bytes)) != 1) {
        ok = 0;
    }
    uint64_t serial_u = 1;
    if (ok) {
        memcpy(&serial_u, serial_bytes, sizeof(serial_u));
        serial_u &= 0x7FFFFFFFFFFFFFFFULL;
        if (serial_u == 0) serial_u = 1;
    }

    if (ok && X509_set_version(cert, 2L) != 1) ok = 0;
    if (ok && ASN1_INTEGER_set_uint64(X509_get_serialNumber(cert), serial_u) != 1) ok = 0;
    if (ok && X509_gmtime_adj(X509_getm_notBefore(cert), -60L) == NULL) ok = 0;
    if (ok && X509_gmtime_adj(X509_getm_notAfter(cert), 3650L * 24L * 3600L) == NULL) ok = 0;
    if (ok && X509_set_pubkey(cert, pkey) != 1) ok = 0;

    X509_NAME *name = X509_get_subject_name(cert);
    if (ok && (name == NULL ||
               X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                                          (const unsigned char *)"DeepSpeak Arbiter", -1, -1, 0) != 1 ||
               X509_set_issuer_name(cert, name) != 1)) {
        ok = 0;
    }

    if (ok && (add_x509_ext(cert, NID_basic_constraints, "CA:FALSE") != 0 ||
               add_x509_ext(cert, NID_key_usage, "digitalSignature,keyEncipherment") != 0 ||
               add_x509_ext(cert, NID_ext_key_usage, "serverAuth") != 0 ||
               add_x509_ext(cert, NID_subject_alt_name, "DNS:localhost,IP:127.0.0.1,IP:::1") != 0)) {
        ok = 0;
    }

    if (ok && X509_sign(cert, pkey, EVP_sha256()) == 0) {
        ok = 0;
    }

    BIO *kbio = BIO_new(BIO_s_mem());
    BIO *cbio = BIO_new(BIO_s_mem());
    if (kbio == NULL || cbio == NULL) {
        ok = 0;
    }
    if (ok && PEM_write_bio_PrivateKey(kbio, pkey, NULL, NULL, 0, NULL, NULL) != 1) {
        ok = 0;
    }
    if (ok && PEM_write_bio_X509(cbio, cert) != 1) {
        ok = 0;
    }
    if (ok && (write_bio_atomic(kbio, key_path, 0600) != 0 ||
               write_bio_atomic(cbio, cert_path, 0644) != 0)) {
        if (err_buf != NULL && err_sz > 0) {
            snprintf(err_buf, err_sz, "failed to write TLS certificate/key files");
        }
        ok = 0;
    } else if (!ok && err_buf != NULL && err_buf[0] == '\0') {
        tls_err_str(err_buf, err_sz, "X509 generate");
    }

    if (kbio != NULL) {
        BUF_MEM *kbptr = NULL;
        BIO_get_mem_ptr(kbio, &kbptr);
        if (kbptr != NULL && kbptr->data != NULL && kbptr->length > 0) {
            OPENSSL_cleanse(kbptr->data, kbptr->length);
        }
        BIO_set_close(kbio, BIO_CLOSE);
    }
    BIO_free(kbio);
    BIO_free(cbio);
    X509_free(cert);
    EVP_PKEY_free(pkey);
    return ok ? 0 : -1;
}

int ds_tls_cert_file_fingerprint(const char *cert_path, char *hex_out, size_t hex_sz) {
    if (cert_path == NULL || hex_out == NULL || hex_sz < DS_TLS_FP_HEX_SIZE) {
        return -1;
    }
    FILE *fp = fopen(cert_path, "r");
    if (fp == NULL) {
        return -1;
    }
    X509 *cert = PEM_read_X509(fp, NULL, NULL, NULL);
    fclose(fp);
    if (cert == NULL) {
        ERR_clear_error();
        return -1;
    }
    int rc = x509_sha256_hex(cert, hex_out, hex_sz);
    X509_free(cert);
    return rc;
}

SSL_CTX *ds_tls_create_server_ctx(const char *cert_path, const char *key_path,
                                   char *err_buf, size_t err_sz) {
    if (cert_path == NULL || key_path == NULL) {
        snprintf(err_buf, err_sz, "missing TLS certificate or key path");
        return NULL;
    }
    ds_tls_init();

    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL) {
        tls_err_str(err_buf, err_sz, "SSL_CTX_new");
        return NULL;
    }

    if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1) {
        tls_err_str(err_buf, err_sz, "set TLS 1.3 minimum");
        SSL_CTX_free(ctx);
        return NULL;
    }
    SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

    if (SSL_CTX_use_certificate_chain_file(ctx, cert_path) != 1) {
        tls_err_str(err_buf, err_sz, "load TLS certificate");
        SSL_CTX_free(ctx);
        return NULL;
    }
    if (SSL_CTX_use_PrivateKey_file(ctx, key_path, SSL_FILETYPE_PEM) != 1) {
        tls_err_str(err_buf, err_sz, "load TLS private key");
        SSL_CTX_free(ctx);
        return NULL;
    }
    if (SSL_CTX_check_private_key(ctx) != 1) {
        tls_err_str(err_buf, err_sz, "TLS key does not match certificate");
        SSL_CTX_free(ctx);
        return NULL;
    }
    return ctx;
}

SSL_CTX *ds_tls_create_client_ctx(const char *ca_file, char *err_buf, size_t err_sz) {
    ds_tls_init();

    SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
    if (ctx == NULL) {
        tls_err_str(err_buf, err_sz, "SSL_CTX_new");
        return NULL;
    }
    if (SSL_CTX_set_min_proto_version(ctx, TLS1_3_VERSION) != 1) {
        tls_err_str(err_buf, err_sz, "set TLS 1.3 minimum");
        SSL_CTX_free(ctx);
        return NULL;
    }
    SSL_CTX_set_mode(ctx, SSL_MODE_ENABLE_PARTIAL_WRITE | SSL_MODE_ACCEPT_MOVING_WRITE_BUFFER);

    if (ca_file != NULL && ca_file[0] != '\0') {
        if (SSL_CTX_load_verify_locations(ctx, ca_file, NULL) != 1) {
            tls_err_str(err_buf, err_sz, "load TLS CA bundle");
            SSL_CTX_free(ctx);
            return NULL;
        }
    } else {
        SSL_CTX_set_default_verify_paths(ctx);
    }
    /* Verification is evaluated post-handshake (CA OR explicit pin OR cert TOFU). */
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    return ctx;
}

static int normalize_hex_pin(const char *pin_in, char out[DS_TLS_FP_HEX_SIZE]) {
    if (pin_in == NULL) {
        return -1;
    }
    size_t pos = 0;
    for (size_t i = 0; pin_in[i] != '\0'; i++) {
        char c = pin_in[i];
        if (c == ':' || c == ' ' || c == '\t') {
            continue;
        }
        if (!isxdigit((unsigned char)c) || pos >= 64) {
            return -1;
        }
        out[pos++] = (char)tolower((unsigned char)c);
    }
    if (pos != 64) {
        return -1;
    }
    out[64] = '\0';
    return 0;
}

static int cert_tofu_check_and_save(const char *key, const char *fp_hex, int trust_new) {
    char path[1152];
    if (ds_build_user_data_paths("server", "known_certs", 1,
                                 path, sizeof(path), NULL, 0) != 0) {
        return -1;
    }

    char lock_path[1176];
    int ln = snprintf(lock_path, sizeof(lock_path), "%s.lock", path);
    if (ln < 0 || (size_t)ln >= sizeof(lock_path)) {
        return -1;
    }

    pthread_mutex_lock(&g_tls_tofu_mtx);
    int lfd = open(lock_path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (lfd < 0) {
        pthread_mutex_unlock(&g_tls_tofu_mtx);
        return -1;
    }
    fchmod(lfd, 0600);
    while (flock(lfd, LOCK_EX) < 0 && errno == EINTR) {}

    int status = E2E_TOFU_NEW;
    FILE *in = fopen(path, "r");
    if (in != NULL) {
        char line[CFG_PATH_MAX + 128];
        while (fgets(line, sizeof(line), in) != NULL) {
            if (strchr(line, '\n') == NULL && !feof(in)) {
                int ch;
                while ((ch = fgetc(in)) != EOF && ch != '\n') {}
                continue;
            }
            line[strcspn(line, "\r\n")] = '\0';
            char *eq = strchr(line, '=');
            if (eq == NULL) {
                continue;
            }
            *eq = '\0';
            if (strcmp(line, key) == 0) {
                status = (strlen(eq + 1) == 64 && CRYPTO_memcmp(eq + 1, fp_hex, 64) == 0)
                             ? E2E_TOFU_MATCH
                             : E2E_TOFU_MISMATCH;
                break;
            }
        }
        fclose(in);
    }

    if (status == E2E_TOFU_MATCH || (status == E2E_TOFU_MISMATCH && !trust_new)) {
        flock(lfd, LOCK_UN);
        close(lfd);
        pthread_mutex_unlock(&g_tls_tofu_mtx);
        return status;
    }

    char tmpl[1176];
    int tn = snprintf(tmpl, sizeof(tmpl), "%s.tmp.XXXXXX", path);
    int wfd = (tn > 0 && (size_t)tn < sizeof(tmpl)) ? mkstemp(tmpl) : -1;
    if (wfd < 0) {
        flock(lfd, LOCK_UN);
        close(lfd);
        pthread_mutex_unlock(&g_tls_tofu_mtx);
        return -1;
    }
    fchmod(wfd, 0600);
    FILE *out = fdopen(wfd, "w");
    if (out == NULL) {
        close(wfd);
        unlink(tmpl);
        flock(lfd, LOCK_UN);
        close(lfd);
        pthread_mutex_unlock(&g_tls_tofu_mtx);
        return -1;
    }

    int last_had_nl = 1;
    in = fopen(path, "r");
    if (in != NULL) {
        char line[CFG_PATH_MAX + 128];
        while (fgets(line, sizeof(line), in) != NULL) {
            if (strchr(line, '\n') == NULL && !feof(in)) {
                int ch;
                while ((ch = fgetc(in)) != EOF && ch != '\n') {}
                continue;
            }
            char copy[CFG_PATH_MAX + 128];
            snprintf(copy, sizeof(copy), "%s", line);
            char *eq = strchr(copy, '=');
            if (eq != NULL) {
                *eq = '\0';
                if (strcmp(copy, key) == 0) {
                    continue;
                }
            }
            if (!last_had_nl) {
                fputc('\n', out);
            }
            fputs(line, out);
            size_t llen = strlen(line);
            last_had_nl = (llen > 0 && line[llen - 1] == '\n');
        }
        fclose(in);
    }

    if (!last_had_nl) {
        fputc('\n', out);
    }
    fprintf(out, "%s=%s\n", key, fp_hex);
    int ok = !ferror(out);
    if (fclose(out) != 0) {
        ok = 0;
    }
    int ret = E2E_TOFU_NEW;
    if (!ok || rename(tmpl, path) != 0) {
        unlink(tmpl);
        ret = -1;
    }

    flock(lfd, LOCK_UN);
    close(lfd);
    pthread_mutex_unlock(&g_tls_tofu_mtx);
    return ret;
}

int ds_tls_verify_peer_cert(SSL *ssl, const char *host, int port,
                            const char *pin_hex, int allow_tofu, int trust_new,
                            char *fp_out, size_t fp_sz, int *tofu_status_out,
                            char *err_buf, size_t err_sz) {
    if (tofu_status_out != NULL) {
        *tofu_status_out = -1;
    }
    if (ssl == NULL || host == NULL || host[0] == '\0') {
        snprintf(err_buf, err_sz, "invalid TLS verification arguments");
        return -1;
    }

    X509 *peer = SSL_get1_peer_certificate(ssl);
    if (peer == NULL) {
        snprintf(err_buf, err_sz, "server presented no TLS certificate");
        return -1;
    }

    char peer_fp[DS_TLS_FP_HEX_SIZE];
    int fp_rc = x509_sha256_hex(peer, peer_fp, sizeof(peer_fp));
    X509_free(peer);
    if (fp_rc != 0) {
        snprintf(err_buf, err_sz, "failed to compute certificate fingerprint");
        return -1;
    }
    if (fp_out != NULL && fp_sz > 0) {
        snprintf(fp_out, fp_sz, "%.*s", (int)fp_sz - 1, peer_fp);
    }

    if (pin_hex != NULL && pin_hex[0] != '\0') {
        char expected[DS_TLS_FP_HEX_SIZE];
        if (normalize_hex_pin(pin_hex, expected) != 0) {
            snprintf(err_buf, err_sz, "invalid TLS pin hex (expected 64 hex digits)");
            return -1;
        }
        if (CRYPTO_memcmp(expected, peer_fp, 64) != 0) {
            snprintf(err_buf, err_sz, "TLS certificate pin mismatch");
            return -1;
        }
        if (tofu_status_out != NULL) *tofu_status_out = E2E_TOFU_MATCH;
        return 0;
    }

    long vr = SSL_get_verify_result(ssl);
    if (vr == X509_V_OK) {
        if (tofu_status_out != NULL) *tofu_status_out = E2E_TOFU_MATCH;
        return 0;
    }

    if (!allow_tofu) {
        snprintf(err_buf, err_sz, "TLS certificate verify failed: %s",
                 X509_verify_cert_error_string(vr));
        return -1;
    }

    char key[CFG_PATH_MAX + 32];
    int kn = snprintf(key, sizeof(key), "%s:%d", host, port);
    if (kn < 0 || (size_t)kn >= sizeof(key)) {
        snprintf(err_buf, err_sz, "server key too long");
        return -1;
    }

    int st = cert_tofu_check_and_save(key, peer_fp, trust_new);
    if (st < 0) {
        snprintf(err_buf, err_sz, "failed to persist TLS known_certs");
        return -1;
    }
    if (tofu_status_out != NULL) {
        *tofu_status_out = st;
    }
    if (st == E2E_TOFU_MISMATCH) {
        snprintf(err_buf, err_sz,
                 "TLS certificate CHANGED for %s (possible MITM) — pass --tls-trust to accept",
                 key);
        return -1;
    }
    return 0;
}
