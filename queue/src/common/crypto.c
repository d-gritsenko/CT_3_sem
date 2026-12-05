#define _DEFAULT_SOURCE

#include "common/crypto.h"
#include "common/config.h"

#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

static pthread_mutex_t g_e2e_tofu_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_e2e_key_mtx = PTHREAD_MUTEX_INITIALIZER;

static int read_exact(int fd, unsigned char *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t r = read(fd, buf + got, len - got);
        if (r < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (r == 0) {
            return -1;
        }
        got += (size_t)r;
    }
    return 0;
}

static int write_exact(int fd, const unsigned char *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t w = write(fd, buf + sent, len - sent);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        sent += (size_t)w;
    }
    return 0;
}

int e2e_init(void) {
    return (sodium_init() >= 0) ? 0 : -1;
}

int e2e_load_or_create_keypair(const char *username,
                               unsigned char pk[E2E_PK_BYTES],
                               unsigned char sk[E2E_SK_BYTES],
                               int *was_created) {
    if (pk == NULL || sk == NULL) {
        return -1;
    }
    if (was_created != NULL) {
        *was_created = 0;
    }

    char key_path[1152];
    char tmp_path[1168];
    if (ds_build_user_data_paths(username, "key", 1,
                                 key_path, sizeof(key_path),
                                 tmp_path, sizeof(tmp_path)) != 0) {
        return -1;
    }

    char lock_path[1176];
    int ln = snprintf(lock_path, sizeof(lock_path), "%s.lock", key_path);
    if (ln < 0 || (size_t)ln >= sizeof(lock_path)) {
        return -1;
    }

    pthread_mutex_lock(&g_e2e_key_mtx);
    int lfd = open(lock_path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (lfd < 0) {
        pthread_mutex_unlock(&g_e2e_key_mtx);
        return -1;
    }
    fchmod(lfd, 0600);
    while (flock(lfd, LOCK_EX) < 0 && errno == EINTR) {}

    int fd = open(key_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        if (errno != ENOENT) {
            flock(lfd, LOCK_UN);
            close(lfd);
            pthread_mutex_unlock(&g_e2e_key_mtx);
            return -1;
        }
    } else {
        struct stat st;
        unsigned char raw[E2E_PK_BYTES + E2E_SK_BYTES];
        int ok = 0;
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
            st.st_size == (off_t)(E2E_PK_BYTES + E2E_SK_BYTES) &&
            read_exact(fd, raw, sizeof(raw)) == 0) {
            unsigned char derived[E2E_PK_BYTES];
            if (crypto_scalarmult_base(derived, raw + E2E_PK_BYTES) == 0 &&
                sodium_memcmp(derived, raw, E2E_PK_BYTES) == 0) {
                memcpy(pk, raw, E2E_PK_BYTES);
                memcpy(sk, raw + E2E_PK_BYTES, E2E_SK_BYTES);
                ok = 1;
            }
            sodium_memzero(derived, sizeof(derived));
        }
        sodium_memzero(raw, sizeof(raw));
        if (ok) {
            fchmod(fd, 0600);
        }
        close(fd);
        flock(lfd, LOCK_UN);
        close(lfd);
        pthread_mutex_unlock(&g_e2e_key_mtx);
        return ok ? 0 : -1;
    }

    crypto_box_keypair(pk, sk);

    unsigned char out_raw[E2E_PK_BYTES + E2E_SK_BYTES];
    memcpy(out_raw, pk, E2E_PK_BYTES);
    memcpy(out_raw + E2E_PK_BYTES, sk, E2E_SK_BYTES);

    char tmpl[1176];
    int tn = snprintf(tmpl, sizeof(tmpl), "%s.tmp.XXXXXX", key_path);
    if (tn < 0 || (size_t)tn >= sizeof(tmpl)) {
        sodium_memzero(out_raw, sizeof(out_raw));
        flock(lfd, LOCK_UN);
        close(lfd);
        pthread_mutex_unlock(&g_e2e_key_mtx);
        return -1;
    }
    int wfd = mkstemp(tmpl);
    if (wfd < 0) {
        sodium_memzero(out_raw, sizeof(out_raw));
        flock(lfd, LOCK_UN);
        close(lfd);
        pthread_mutex_unlock(&g_e2e_key_mtx);
        return -1;
    }
    fchmod(wfd, 0600);
    int wr = write_exact(wfd, out_raw, sizeof(out_raw));
    int cr = close(wfd);
    sodium_memzero(out_raw, sizeof(out_raw));

    if (wr != 0 || cr != 0 || rename(tmpl, key_path) != 0) {
        unlink(tmpl);
        flock(lfd, LOCK_UN);
        close(lfd);
        pthread_mutex_unlock(&g_e2e_key_mtx);
        return -1;
    }
    if (was_created != NULL) {
        *was_created = 1;
    }
    flock(lfd, LOCK_UN);
    close(lfd);
    pthread_mutex_unlock(&g_e2e_key_mtx);
    return 0;
}

void e2e_pk_to_hex(const unsigned char pk[E2E_PK_BYTES],
                   char out_hex[E2E_PK_HEX_SIZE]) {
    if (pk == NULL || out_hex == NULL) {
        return;
    }
    sodium_bin2hex(out_hex, E2E_PK_HEX_SIZE, pk, E2E_PK_BYTES);
}

int e2e_hex_to_pk(const char *hex, unsigned char out_pk[E2E_PK_BYTES]) {
    if (hex == NULL || out_pk == NULL) {
        return -1;
    }
    size_t hlen = strlen(hex);
    if (hlen != E2E_PK_BYTES * 2) {
        return -1;
    }
    size_t bin_len = 0;
    const char *hex_end = NULL;
    if (sodium_hex2bin(out_pk, E2E_PK_BYTES, hex, hlen, NULL, &bin_len, &hex_end) != 0) {
        return -1;
    }
    if (bin_len != E2E_PK_BYTES || hex_end != hex + hlen) {
        return -1;
    }
    return 0;
}

int e2e_is_encrypted(const char *text) {
    if (text == NULL) {
        return 0;
    }
    size_t plen = strlen(E2E_PREFIX);
    size_t slen = strlen(E2E_SUFFIX);
    size_t tlen = strlen(text);
    if (tlen <= plen + slen) {
        return 0;
    }
    return strncmp(text, E2E_PREFIX, plen) == 0 &&
           strcmp(text + tlen - slen, E2E_SUFFIX) == 0;
}

static int e2e_derive_aead(const char *tag, int is_outgoing,
                           const unsigned char peer_pk[E2E_PK_BYTES],
                           const unsigned char my_sk[E2E_SK_BYTES],
                           unsigned char subkey_out[crypto_aead_xchacha20poly1305_ietf_KEYBYTES],
                           uint8_t *aad_out, size_t aad_cap, size_t *aad_len_out) {
    if (tag == NULL || peer_pk == NULL || my_sk == NULL ||
        subkey_out == NULL || aad_out == NULL || aad_len_out == NULL) {
        return -1;
    }
    size_t tag_len = strlen(tag);
    if (tag_len == 0 || tag_len > 24 || tag_len + 1 + E2E_PK_BYTES * 2 > aad_cap) {
        return -1;
    }

    unsigned char my_pk[E2E_PK_BYTES];
    if (crypto_scalarmult_base(my_pk, my_sk) != 0) {
        return -1;
    }
    unsigned char shared[crypto_scalarmult_BYTES];
    if (crypto_scalarmult(shared, my_sk, peer_pk) != 0) {
        sodium_memzero(my_pk, sizeof(my_pk));
        return -1;
    }

    const unsigned char *sender_pk = is_outgoing ? my_pk : peer_pk;
    const unsigned char *recip_pk = is_outgoing ? peer_pk : my_pk;

    memcpy(aad_out, tag, tag_len);
    aad_out[tag_len] = ':';
    memcpy(aad_out + tag_len + 1, sender_pk, E2E_PK_BYTES);
    memcpy(aad_out + tag_len + 1 + E2E_PK_BYTES, recip_pk, E2E_PK_BYTES);
    *aad_len_out = tag_len + 1 + E2E_PK_BYTES * 2;

    crypto_generichash_state st;
    crypto_generichash_init(&st, NULL, 0, crypto_aead_xchacha20poly1305_ietf_KEYBYTES);
    crypto_generichash_update(&st, shared, sizeof(shared));
    crypto_generichash_update(&st, aad_out, *aad_len_out);
    crypto_generichash_final(&st, subkey_out, crypto_aead_xchacha20poly1305_ietf_KEYBYTES);

    sodium_memzero(&st, sizeof(st));
    sodium_memzero(shared, sizeof(shared));
    sodium_memzero(my_pk, sizeof(my_pk));
    return 0;
}

int e2e_encrypt_dm_ctx(const char *plaintext, const char *ctx,
                       const unsigned char peer_pk[E2E_PK_BYTES],
                       const unsigned char my_sk[E2E_SK_BYTES],
                       char *out_buf, size_t out_size) {
    if (plaintext == NULL || peer_pk == NULL || my_sk == NULL ||
        out_buf == NULL || out_size == 0) {
        return -1;
    }

    const char *sub = (ctx != NULL && ctx[0] != '\0') ? ctx : "dm";
    char full_tag[28];
    int tn = snprintf(full_tag, sizeof(full_tag), "DS-DM-v2:%s", sub);
    if (tn <= 0 || (size_t)tn >= sizeof(full_tag)) {
        return -1;
    }

    size_t plen = strlen(plaintext);
    size_t cipher_len = plen + crypto_aead_xchacha20poly1305_ietf_ABYTES;
    size_t raw_len = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES + cipher_len;
    size_t b64_max = sodium_base64_encoded_len(raw_len, sodium_base64_VARIANT_ORIGINAL);
    size_t prefix_len = strlen(E2E_PREFIX);
    size_t suffix_len = strlen(E2E_SUFFIX);

    if (prefix_len + (b64_max - 1) + suffix_len + 1 > out_size) {
        return -1;
    }

    unsigned char key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES];
    uint8_t aad[96];
    size_t aad_len = 0;
    if (e2e_derive_aead(full_tag, 1, peer_pk, my_sk, key, aad, sizeof(aad), &aad_len) != 0) {
        return -1;
    }

    unsigned char *raw = malloc(raw_len);
    char *b64 = malloc(b64_max);
    if (raw == NULL || b64 == NULL) {
        sodium_memzero(key, sizeof(key));
        sodium_memzero(aad, sizeof(aad));
        free(raw);
        free(b64);
        return -1;
    }

    randombytes_buf(raw, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
    unsigned long long out_clen = 0;
    int rc = crypto_aead_xchacha20poly1305_ietf_encrypt(
        raw + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES,
        &out_clen,
        (const unsigned char *)plaintext,
        (unsigned long long)plen,
        aad,
        (unsigned long long)aad_len,
        NULL,
        raw,
        key
    );
    if (rc == 0) {
        size_t total_raw = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES + (size_t)out_clen;
        sodium_bin2base64(b64, b64_max, raw, total_raw, sodium_base64_VARIANT_ORIGINAL);
        snprintf(out_buf, out_size, "%s%s%s", E2E_PREFIX, b64, E2E_SUFFIX);
    }

    sodium_memzero(key, sizeof(key));
    sodium_memzero(aad, sizeof(aad));
    sodium_memzero(raw, raw_len);
    sodium_memzero(b64, b64_max);
    free(raw);
    free(b64);
    return (rc == 0) ? 0 : -1;
}

int e2e_decrypt_dm_ctx(const char *encoded, const char *ctx, int is_outgoing,
                       const unsigned char peer_pk[E2E_PK_BYTES],
                       const unsigned char my_sk[E2E_SK_BYTES],
                       char *out_plain, size_t out_size) {
    if (!e2e_is_encrypted(encoded) || peer_pk == NULL || my_sk == NULL ||
        out_plain == NULL || out_size == 0) {
        return -1;
    }

    const char *sub = (ctx != NULL && ctx[0] != '\0') ? ctx : "dm";
    char full_tag[28];
    int tn = snprintf(full_tag, sizeof(full_tag), "DS-DM-v2:%s", sub);
    if (tn <= 0 || (size_t)tn >= sizeof(full_tag)) {
        return -1;
    }

    size_t prefix_len = strlen(E2E_PREFIX);
    size_t suffix_len = strlen(E2E_SUFFIX);
    size_t b64_len = strlen(encoded) - prefix_len - suffix_len;
    if (b64_len == 0) {
        return -1;
    }

    unsigned char *raw = malloc(b64_len);
    if (raw == NULL) {
        return -1;
    }

    size_t raw_len = 0;
    const char *b64_end = NULL;
    int dec = sodium_base642bin(raw, b64_len,
                                encoded + prefix_len, b64_len,
                                NULL, &raw_len, &b64_end,
                                sodium_base64_VARIANT_ORIGINAL);
    if (dec != 0 || b64_end != encoded + prefix_len + b64_len ||
        raw_len < crypto_aead_xchacha20poly1305_ietf_NPUBBYTES + crypto_aead_xchacha20poly1305_ietf_ABYTES) {
        sodium_memzero(raw, b64_len);
        free(raw);
        return -1;
    }

    size_t cipher_len = raw_len - crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    size_t max_plain_len = cipher_len - crypto_aead_xchacha20poly1305_ietf_ABYTES;
    if (max_plain_len + 1 > out_size) {
        sodium_memzero(raw, b64_len);
        free(raw);
        return -1;
    }

    unsigned char key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES];
    uint8_t aad[96];
    size_t aad_len = 0;
    if (e2e_derive_aead(full_tag, is_outgoing, peer_pk, my_sk, key, aad, sizeof(aad), &aad_len) != 0) {
        sodium_memzero(raw, b64_len);
        free(raw);
        return -1;
    }

    unsigned long long plain_len = 0;
    int rc = crypto_aead_xchacha20poly1305_ietf_decrypt(
        (unsigned char *)out_plain,
        &plain_len,
        NULL,
        raw + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES,
        (unsigned long long)cipher_len,
        aad,
        (unsigned long long)aad_len,
        raw,
        key
    );
    if (rc == 0 && (size_t)plain_len < out_size) {
        out_plain[plain_len] = '\0';
    } else {
        out_plain[0] = '\0';
        rc = -1;
    }

    sodium_memzero(key, sizeof(key));
    sodium_memzero(aad, sizeof(aad));
    sodium_memzero(raw, b64_len);
    free(raw);
    return (rc == 0) ? 0 : -1;
}

int e2e_encrypt_dm(const char *plaintext,
                   const unsigned char peer_pk[E2E_PK_BYTES],
                   const unsigned char my_sk[E2E_SK_BYTES],
                   char *out_buf, size_t out_size) {
    return e2e_encrypt_dm_ctx(plaintext, "dm", peer_pk, my_sk, out_buf, out_size);
}

int e2e_decrypt_dm(const char *encoded,
                   const unsigned char peer_pk[E2E_PK_BYTES],
                   const unsigned char my_sk[E2E_SK_BYTES],
                   char *out_plain, size_t out_size) {
    return e2e_decrypt_dm_ctx(encoded, "dm", 0, peer_pk, my_sk, out_plain, out_size);
}

int e2e_is_encrypted_blob(const uint8_t *data, size_t len) {
    if (data == NULL || len < E2E_FILE_OVERHEAD) {
        return 0;
    }
    return memcmp(data, E2E_FILE_MAGIC, E2E_FILE_MAGIC_LEN) == 0;
}

int e2e_encrypt_blob(const uint8_t *plain, size_t plain_len,
                     const unsigned char peer_pk[E2E_PK_BYTES],
                     const unsigned char my_sk[E2E_SK_BYTES],
                     uint8_t **out_buf, size_t *out_len) {
    if (out_buf != NULL) {
        *out_buf = NULL;
    }
    if (out_len != NULL) {
        *out_len = 0;
    }
    if (plain == NULL || plain_len == 0 || peer_pk == NULL || my_sk == NULL ||
        out_buf == NULL || out_len == NULL) {
        return -1;
    }
    if (plain_len > SIZE_MAX - E2E_FILE_OVERHEAD) {
        return -1;
    }

    unsigned char key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES];
    uint8_t aad[96];
    size_t aad_len = 0;
    if (e2e_derive_aead("DS-FILE-v2", 1, peer_pk, my_sk, key, aad, sizeof(aad), &aad_len) != 0) {
        return -1;
    }

    size_t total = plain_len + E2E_FILE_OVERHEAD;
    uint8_t *buf = malloc(total);
    if (buf == NULL) {
        sodium_memzero(key, sizeof(key));
        sodium_memzero(aad, sizeof(aad));
        return -1;
    }

    memcpy(buf, E2E_FILE_MAGIC, E2E_FILE_MAGIC_LEN);
    uint8_t *nonce = buf + E2E_FILE_MAGIC_LEN;
    uint8_t *cipher = nonce + E2E_FILE_NONCE_BYTES;
    randombytes_buf(nonce, E2E_FILE_NONCE_BYTES);

    unsigned long long out_clen = 0;
    int rc = crypto_aead_xchacha20poly1305_ietf_encrypt(
        cipher,
        &out_clen,
        plain,
        (unsigned long long)plain_len,
        aad,
        (unsigned long long)aad_len,
        NULL,
        nonce,
        key
    );
    sodium_memzero(key, sizeof(key));
    sodium_memzero(aad, sizeof(aad));
    if (rc != 0 || (size_t)out_clen + E2E_FILE_MAGIC_LEN + E2E_FILE_NONCE_BYTES != total) {
        sodium_memzero(buf, total);
        free(buf);
        return -1;
    }

    *out_buf = buf;
    *out_len = total;
    return 0;
}

int e2e_decrypt_blob_dir(const uint8_t *enc, size_t enc_len, int is_outgoing,
                         const unsigned char peer_pk[E2E_PK_BYTES],
                         const unsigned char my_sk[E2E_SK_BYTES],
                         uint8_t **out_plain, size_t *out_plain_len) {
    if (out_plain != NULL) {
        *out_plain = NULL;
    }
    if (out_plain_len != NULL) {
        *out_plain_len = 0;
    }
    if (!e2e_is_encrypted_blob(enc, enc_len) || peer_pk == NULL || my_sk == NULL ||
        out_plain == NULL || out_plain_len == NULL) {
        return -1;
    }

    size_t plain_cap = enc_len - E2E_FILE_OVERHEAD;
    if (plain_cap == 0) {
        return -1;
    }

    unsigned char key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES];
    uint8_t aad[96];
    size_t aad_len = 0;
    if (e2e_derive_aead("DS-FILE-v2", is_outgoing, peer_pk, my_sk, key, aad, sizeof(aad), &aad_len) != 0) {
        return -1;
    }

    uint8_t *plain = malloc(plain_cap);
    if (plain == NULL) {
        sodium_memzero(key, sizeof(key));
        sodium_memzero(aad, sizeof(aad));
        return -1;
    }

    const uint8_t *nonce = enc + E2E_FILE_MAGIC_LEN;
    const uint8_t *cipher = nonce + E2E_FILE_NONCE_BYTES;
    size_t cipher_len = enc_len - E2E_FILE_MAGIC_LEN - E2E_FILE_NONCE_BYTES;

    unsigned long long actual_plen = 0;
    int rc = crypto_aead_xchacha20poly1305_ietf_decrypt(
        plain,
        &actual_plen,
        NULL,
        cipher,
        (unsigned long long)cipher_len,
        aad,
        (unsigned long long)aad_len,
        nonce,
        key
    );
    sodium_memzero(key, sizeof(key));
    sodium_memzero(aad, sizeof(aad));
    if (rc != 0 || actual_plen == 0 || (size_t)actual_plen > plain_cap) {
        sodium_memzero(plain, plain_cap);
        free(plain);
        return -1;
    }

    *out_plain = plain;
    *out_plain_len = (size_t)actual_plen;
    return 0;
}

int e2e_decrypt_blob(const uint8_t *enc, size_t enc_len,
                     const unsigned char peer_pk[E2E_PK_BYTES],
                     const unsigned char my_sk[E2E_SK_BYTES],
                     uint8_t **out_plain, size_t *out_plain_len) {
    return e2e_decrypt_blob_dir(enc, enc_len, 0, peer_pk, my_sk, out_plain, out_plain_len);
}

void e2e_fingerprint(const unsigned char pk_a[E2E_PK_BYTES],
                     const unsigned char pk_b[E2E_PK_BYTES],
                     char *out, size_t out_size) {
    if (pk_a == NULL || pk_b == NULL || out == NULL || out_size == 0) {
        return;
    }
    unsigned char combined[E2E_PK_BYTES * 2];
    if (memcmp(pk_a, pk_b, E2E_PK_BYTES) <= 0) {
        memcpy(combined, pk_a, E2E_PK_BYTES);
        memcpy(combined + E2E_PK_BYTES, pk_b, E2E_PK_BYTES);
    } else {
        memcpy(combined, pk_b, E2E_PK_BYTES);
        memcpy(combined + E2E_PK_BYTES, pk_a, E2E_PK_BYTES);
    }
    unsigned char hash[16];
    crypto_generichash(hash, sizeof(hash), combined, sizeof(combined), NULL, 0);
    snprintf(out, out_size, "%02X%02X %02X%02X %02X%02X %02X%02X",
             hash[0], hash[1], hash[2], hash[3],
             hash[4], hash[5], hash[6], hash[7]);
    sodium_memzero(combined, sizeof(combined));
    sodium_memzero(hash, sizeof(hash));
}


static void build_tofu_ext(const char *server_id, char *ext_out, size_t ext_sz) {
    if (server_id == NULL || server_id[0] == '\0') {
        snprintf(ext_out, ext_sz, "known_keys");
        return;
    }
    unsigned char hash[8];
    crypto_generichash(hash, sizeof(hash),
                       (const unsigned char *)server_id, strlen(server_id),
                       NULL, 0);
    snprintf(ext_out, ext_sz,
             "srv_%02x%02x%02x%02x%02x%02x%02x%02x.known_keys",
             hash[0], hash[1], hash[2], hash[3],
             hash[4], hash[5], hash[6], hash[7]);
    sodium_memzero(hash, sizeof(hash));
}

static int e2e_tofu_op(const char *server_id, const char *my_user,
                       const char *peer, const char *hex, int force_replace) {
    char ext[64];
    build_tofu_ext(server_id, ext, sizeof(ext));
    char path[1152];
    if (ds_build_user_data_paths(my_user, ext, 1, path, sizeof(path), NULL, 0) != 0) {
        return -1;
    }

    char lock_path[1176];
    int ln = snprintf(lock_path, sizeof(lock_path), "%s.lock", path);
    if (ln < 0 || (size_t)ln >= sizeof(lock_path)) {
        return -1;
    }

    pthread_mutex_lock(&g_e2e_tofu_mtx);
    int lfd = open(lock_path, O_CREAT | O_RDWR | O_CLOEXEC | O_NOFOLLOW, 0600);
    if (lfd < 0) {
        pthread_mutex_unlock(&g_e2e_tofu_mtx);
        return -1;
    }
    fchmod(lfd, 0600);
    while (flock(lfd, LOCK_EX) < 0 && errno == EINTR) {}

    int status = E2E_TOFU_NEW;
    if (!force_replace) {
        FILE *fp = fopen(path, "r");
        if (fp != NULL) {
            char line[256];
            while (fgets(line, sizeof(line), fp) != NULL) {
                if (strchr(line, '\n') == NULL && !feof(fp)) {
                    int ch;
                    while ((ch = fgetc(fp)) != EOF && ch != '\n') {}
                    continue;
                }
                line[strcspn(line, "\r\n")] = '\0';
                char *eq = strchr(line, '=');
                if (eq == NULL) {
                    continue;
                }
                *eq = '\0';
                if (strcmp(line, peer) == 0) {
                    status = (strcmp(eq + 1, hex) == 0) ? E2E_TOFU_MATCH : E2E_TOFU_MISMATCH;
                    break;
                }
            }
            fclose(fp);
        }
        if (status == E2E_TOFU_MATCH || status == E2E_TOFU_MISMATCH) {
            flock(lfd, LOCK_UN);
            close(lfd);
            pthread_mutex_unlock(&g_e2e_tofu_mtx);
            return status;
        }
    }

    char tmpl[1176];
    int tn = snprintf(tmpl, sizeof(tmpl), "%s.tmp.XXXXXX", path);
    int wfd = (tn > 0 && (size_t)tn < sizeof(tmpl)) ? mkstemp(tmpl) : -1;
    if (wfd < 0) {
        flock(lfd, LOCK_UN);
        close(lfd);
        pthread_mutex_unlock(&g_e2e_tofu_mtx);
        return -1;
    }
    fchmod(wfd, 0600);

    FILE *out = fdopen(wfd, "w");
    if (out == NULL) {
        close(wfd);
        unlink(tmpl);
        flock(lfd, LOCK_UN);
        close(lfd);
        pthread_mutex_unlock(&g_e2e_tofu_mtx);
        return -1;
    }

    int last_had_nl = 1;
    FILE *in = fopen(path, "r");
    if (in != NULL) {
        char line[256];
        while (fgets(line, sizeof(line), in) != NULL) {
            if (strchr(line, '\n') == NULL && !feof(in)) {
                int ch;
                while ((ch = fgetc(in)) != EOF && ch != '\n') {}
                continue;
            }
            char copy[256];
            snprintf(copy, sizeof(copy), "%s", line);
            char *eq = strchr(copy, '=');
            if (eq != NULL) {
                *eq = '\0';
                if (strcmp(copy, peer) == 0) {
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
    fprintf(out, "%s=%s\n", peer, hex);

    int ok = !ferror(out);
    if (fclose(out) != 0) {
        ok = 0;
    }
    if (!ok || rename(tmpl, path) != 0) {
        unlink(tmpl);
        status = -1;
    } else {
        status = force_replace ? 0 : E2E_TOFU_NEW;
    }

    if (lfd >= 0) {
        flock(lfd, LOCK_UN);
        close(lfd);
    }
    pthread_mutex_unlock(&g_e2e_tofu_mtx);
    return status;
}

int e2e_tofu_verify_for(const char *server_id,
                        const char *my_user,
                        const char *peer,
                        const unsigned char peer_pk[E2E_PK_BYTES]) {
    if (!ds_is_safe_user_filename(peer) || peer_pk == NULL) {
        return -1;
    }
    char hex[E2E_PK_HEX_SIZE];
    e2e_pk_to_hex(peer_pk, hex);
    return e2e_tofu_op(server_id, my_user, peer, hex, 0);
}

int e2e_tofu_trust_for(const char *server_id,
                       const char *my_user,
                       const char *peer,
                       const unsigned char peer_pk[E2E_PK_BYTES]) {
    if (!ds_is_safe_user_filename(my_user) || !ds_is_safe_user_filename(peer) || peer_pk == NULL) {
        return -1;
    }
    char hex[E2E_PK_HEX_SIZE];
    e2e_pk_to_hex(peer_pk, hex);
    return e2e_tofu_op(server_id, my_user, peer, hex, 1);
}

int e2e_tofu_verify(const char *my_user,
                    const char *peer,
                    const unsigned char peer_pk[E2E_PK_BYTES]) {
    return e2e_tofu_verify_for(NULL, my_user, peer, peer_pk);
}

int e2e_tofu_trust(const char *my_user,
                   const char *peer,
                   const unsigned char peer_pk[E2E_PK_BYTES]) {
    return e2e_tofu_trust_for(NULL, my_user, peer, peer_pk);
}

void e2e_zero(void *ptr, size_t len) {
    if (ptr != NULL && len > 0) {
        sodium_memzero(ptr, len);
    }
}