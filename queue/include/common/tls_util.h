#ifndef TLS_UTIL_H
#define TLS_UTIL_H

#include <stddef.h>

#include <openssl/ssl.h>

#define DS_TLS_FP_HEX_SIZE 65

int ds_tls_init(void);

int ds_tls_ensure_self_signed_cert(const char *cert_path, const char *key_path,
                                   char *err_buf, size_t err_sz);

int ds_tls_cert_file_fingerprint(const char *cert_path, char *hex_out, size_t hex_sz);

SSL_CTX *ds_tls_create_server_ctx(const char *cert_path, const char *key_path,
                                   char *err_buf, size_t err_sz);

SSL_CTX *ds_tls_create_client_ctx(const char *ca_file, char *err_buf, size_t err_sz);

int ds_tls_is_ip_literal(const char *host);

int ds_tls_verify_peer_cert(SSL *ssl, const char *host, int port,
                            const char *pin_hex, int allow_tofu, int trust_new,
                            char *fp_out, size_t fp_sz, int *tofu_status_out,
                            char *err_buf, size_t err_sz);

#endif
