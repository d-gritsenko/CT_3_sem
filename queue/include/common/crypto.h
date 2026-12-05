#ifndef CRYPTO_H
#define CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#define E2E_PK_BYTES 32
#define E2E_SK_BYTES 32
#define E2E_PK_HEX_SIZE 65
#define E2E_PREFIX "[[E2E2:"
#define E2E_SUFFIX "]]"

#define E2E_FILE_MAGIC "DSF2"
#define E2E_FILE_MAGIC_LEN 4
#define E2E_FILE_NONCE_BYTES 24
#define E2E_FILE_MAC_BYTES 16
#define E2E_FILE_OVERHEAD (E2E_FILE_MAGIC_LEN + E2E_FILE_NONCE_BYTES + E2E_FILE_MAC_BYTES)

#define E2E_TOFU_MATCH 0
#define E2E_TOFU_NEW 1
#define E2E_TOFU_MISMATCH 2

int e2e_init(void);
int e2e_load_or_create_keypair(const char *username,
                               unsigned char pk[E2E_PK_BYTES],
                               unsigned char sk[E2E_SK_BYTES],
                               int *was_created);
void e2e_pk_to_hex(const unsigned char pk[E2E_PK_BYTES],
                   char out_hex[E2E_PK_HEX_SIZE]);
int e2e_hex_to_pk(const char *hex, unsigned char out_pk[E2E_PK_BYTES]);
int e2e_is_encrypted(const char *text);
int e2e_encrypt_dm_ctx(const char *plaintext, const char *ctx,
                       const unsigned char peer_pk[E2E_PK_BYTES],
                       const unsigned char my_sk[E2E_SK_BYTES],
                       char *out_buf, size_t out_size);
int e2e_decrypt_dm_ctx(const char *encoded, const char *ctx, int is_outgoing,
                       const unsigned char peer_pk[E2E_PK_BYTES],
                       const unsigned char my_sk[E2E_SK_BYTES],
                       char *out_plain, size_t out_size);
int e2e_encrypt_dm(const char *plaintext,
                   const unsigned char peer_pk[E2E_PK_BYTES],
                   const unsigned char my_sk[E2E_SK_BYTES],
                   char *out_buf, size_t out_size);
int e2e_decrypt_dm(const char *encoded,
                   const unsigned char peer_pk[E2E_PK_BYTES],
                   const unsigned char my_sk[E2E_SK_BYTES],
                   char *out_plain, size_t out_size);
int e2e_is_encrypted_blob(const uint8_t *data, size_t len);
int e2e_encrypt_blob(const uint8_t *plain, size_t plain_len,
                     const unsigned char peer_pk[E2E_PK_BYTES],
                     const unsigned char my_sk[E2E_SK_BYTES],
                     uint8_t **out_buf, size_t *out_len);
int e2e_decrypt_blob_dir(const uint8_t *enc, size_t enc_len, int is_outgoing,
                         const unsigned char peer_pk[E2E_PK_BYTES],
                         const unsigned char my_sk[E2E_SK_BYTES],
                         uint8_t **out_plain, size_t *out_plain_len);
int e2e_decrypt_blob(const uint8_t *enc, size_t enc_len,
                     const unsigned char peer_pk[E2E_PK_BYTES],
                     const unsigned char my_sk[E2E_SK_BYTES],
                     uint8_t **out_plain, size_t *out_plain_len);
void e2e_fingerprint(const unsigned char pk_a[E2E_PK_BYTES],
                     const unsigned char pk_b[E2E_PK_BYTES],
                     char *out, size_t out_size);

int e2e_tofu_verify_for(const char *server_id,
                        const char *my_user,
                        const char *peer,
                        const unsigned char peer_pk[E2E_PK_BYTES]);

int e2e_tofu_trust_for(const char *server_id,
                       const char *my_user,
                       const char *peer,
                       const unsigned char peer_pk[E2E_PK_BYTES]);

int e2e_tofu_verify(const char *my_user,
                    const char *peer,
                    const unsigned char peer_pk[E2E_PK_BYTES]);

int e2e_tofu_trust(const char *my_user,
                   const char *peer,
                   const unsigned char peer_pk[E2E_PK_BYTES]);

void e2e_zero(void *ptr, size_t len);

#endif