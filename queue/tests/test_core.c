#define _DEFAULT_SOURCE

#include "common/config.h"
#include "common/crypto.h"
#include "common/log_util.h"
#include "common/protocol.h"
#include "common/tls_util.h"
#include "common/wire.h"
#include "server/db.h"

#include <dirent.h>
#include <pthread.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int g_tests_run = 0;
static int g_tests_failed = 0;

#define ASSERT_TRUE(cond)                                                        \
    do {                                                                         \
        g_tests_run++;                                                           \
        if (!(cond)) {                                                           \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);      \
            g_tests_failed++;                                                    \
        }                                                                        \
    } while (0)

#define ASSERT_EQ_INT(a, b)                                                      \
    do {                                                                         \
        long _va = (long)(a);                                                    \
        long _vb = (long)(b);                                                    \
        g_tests_run++;                                                           \
        if (_va != _vb) {                                                        \
            fprintf(stderr, "FAIL %s:%d: %s (%ld) != %s (%ld)\n",                \
                    __FILE__, __LINE__, #a, _va, #b, _vb);                       \
            g_tests_failed++;                                                    \
        }                                                                        \
    } while (0)

#define ASSERT_STREQ(a, b)                                                       \
    do {                                                                         \
        const char *_sa = (a);                                                   \
        const char *_sb = (b);                                                   \
        g_tests_run++;                                                           \
        if (_sa == NULL || _sb == NULL || strcmp(_sa, _sb) != 0) {               \
            fprintf(stderr, "FAIL %s:%d: \"%s\" != \"%s\"\n",                    \
                    __FILE__, __LINE__,                                          \
                    _sa ? _sa : "(null)", _sb ? _sb : "(null)");                 \
            g_tests_failed++;                                                    \
        }                                                                        \
    } while (0)

static void rm_tree_tmp(const char *path) {
    char cmd[512];
    if (path != NULL && strncmp(path, "/tmp/ds_test_", 13) == 0) {
        snprintf(cmd, sizeof(cmd), "rm -rf %s", path);
        if (system(cmd) != 0) {
            /* best effort cleanup */
        }
    }
}

static void test_protocol_helpers(void) {
    char buf[16];
    /* UTF-8 safe truncation on multi-byte Russian text ("Приветмир") */
    copy_utf8_safe(buf, 8, "\xd0\x9f\xd1\x80\xd0\xb8\xd0\xb2\xd0\xb5\xd1\x82");
    /* 7 bytes capacity -> at most 3 two-byte chars = 6 bytes + NUL */
    ASSERT_EQ_INT(strlen(buf), 6);

    ASSERT_EQ_INT(is_valid_ident("alice_01", MAX_NAME), 1);
    ASSERT_EQ_INT(is_valid_ident("", MAX_NAME), 0);
    ASSERT_EQ_INT(is_valid_ident("bad#user", MAX_NAME), 0);
    ASSERT_EQ_INT(is_valid_ident("bad,user", MAX_NAME), 0);
    ASSERT_EQ_INT(is_valid_ident("bad user", MAX_NAME), 0);
    ASSERT_EQ_INT(is_valid_ident("bad/user", MAX_NAME), 0);
    ASSERT_EQ_INT(is_valid_ident("bad\\user", MAX_NAME), 0);
    ASSERT_EQ_INT(is_valid_ident("evil\033room", MAX_NAME), 0);
    ASSERT_EQ_INT(is_valid_ident("bad.user", MAX_NAME), 0);
    ASSERT_EQ_INT(is_valid_ident("bad=user", MAX_NAME), 0);

    ASSERT_EQ_INT(is_debug_username("user1"), 1);
    ASSERT_EQ_INT(is_debug_username("User42"), 1);
    ASSERT_EQ_INT(is_debug_username("user"), 1);
    ASSERT_EQ_INT(is_debug_username("alice"), 0);

    ASSERT_EQ_INT(is_safe_stored_name("123_45_photo.png"), 1);
    ASSERT_EQ_INT(is_safe_stored_name("../etc/passwd"), 0);
    ASSERT_EQ_INT(is_safe_stored_name("a..b"), 0);
    ASSERT_EQ_INT(is_safe_stored_name("bad/name"), 0);

    char san[64];
    sanitize_filename("/path/to/my|report[1].pdf", san, sizeof(san));
    ASSERT_STREQ(san, "my_report_1_.pdf");

    char sfx[64];
    make_safe_storage_suffix("my report (1).pdf", sfx, sizeof(sfx));
    ASSERT_STREQ(sfx, "my_report__1_.pdf");
    make_safe_storage_suffix("foo..bar.txt", sfx, sizeof(sfx));
    ASSERT_TRUE(strstr(sfx, "..") == NULL);
    ASSERT_EQ_INT(is_safe_stored_name(sfx), 1);
    make_safe_storage_suffix("..", sfx, sizeof(sfx));
    ASSERT_STREQ(sfx, "file.bin");

    char stored[64];
    char orig[64];
    long fsize = 0;
    int is_e2e_file = -1;
    ASSERT_EQ_INT(parse_file_marker_ex("[[FILE:s1.bin|4096|report.pdf]]",
                                       stored, sizeof(stored), &fsize, orig, sizeof(orig), &is_e2e_file), 1);
    ASSERT_STREQ(stored, "s1.bin");
    ASSERT_EQ_INT(fsize, 4096);
    ASSERT_STREQ(orig, "report.pdf");
    ASSERT_EQ_INT(is_e2e_file, 0);
    ASSERT_EQ_INT(parse_file_marker_ex("[[E2EF:s2.bin|2048|secret.png]]",
                                       stored, sizeof(stored), &fsize, orig, sizeof(orig), &is_e2e_file), 1);
    ASSERT_STREQ(stored, "s2.bin");
    ASSERT_EQ_INT(fsize, 2048);
    ASSERT_STREQ(orig, "secret.png");
    ASSERT_EQ_INT(is_e2e_file, 1);
    ASSERT_EQ_INT(parse_file_marker("hello world", stored, sizeof(stored), &fsize, orig, sizeof(orig)), 0);
    ASSERT_EQ_INT(parse_file_marker_ex("[[FILE:s3.bin|999999999999|bad\033/name.txt]]",
                                       stored, sizeof(stored), &fsize, orig, sizeof(orig), &is_e2e_file), 1);
    ASSERT_EQ_INT(fsize, 0);
    ASSERT_TRUE(strchr(orig, '\033') == NULL && strchr(orig, '/') == NULL);

    copy_utf8_safe(buf, sizeof(buf), "\xff\xfeHello");
    ASSERT_STREQ(buf, "??Hello");

    char esc_snip[64];
    ds_format_reply_snippet("hi\033[31mred\r\n", esc_snip, sizeof(esc_snip));
    ASSERT_TRUE(strchr(esc_snip, '\033') == NULL && strchr(esc_snip, '\r') == NULL);

    char rauthor[MAX_NAME];
    char rsnip[64];
    const char *rest = NULL;
    ASSERT_EQ_INT(parse_reply_prefix("[[REPLY:bob|hi there]]sure!", rauthor, sizeof(rauthor),
                                     rsnip, sizeof(rsnip), &rest), 1);
    ASSERT_STREQ(rauthor, "bob");
    ASSERT_STREQ(rsnip, "hi there");
    ASSERT_STREQ(rest, "sure!");

    char snip[64];
    ds_format_reply_snippet("[[REPLY:bob|old]]hello|world[1]", snip, sizeof(snip));
    ASSERT_STREQ(snip, "hello world 1 ");
    ds_format_reply_snippet("[[E2EF:9_f.png|123|pic.png]]", snip, sizeof(snip));
    ASSERT_STREQ(snip, " File: pic.png ");

    int *dyn = NULL;
    int dyn_cap = 0;
    for (int i = 0; i < 300; i++) {
        int *nb = ds_grow_array(dyn, &dyn_cap, i + 1, 8, sizeof(*dyn));
        ASSERT_TRUE(nb != NULL);
        dyn = nb;
        dyn[i] = i * 3;
    }
    ASSERT_TRUE(dyn_cap >= 300);
    ASSERT_EQ_INT(dyn[299], 299 * 3);
    free(dyn);

    ASSERT_EQ_INT(ds_theme_find_by_name("0"), 0);
    ASSERT_EQ_INT(ds_theme_find_by_name("nord"), 1);
    ASSERT_EQ_INT(ds_theme_find_by_name("Tokyo Night"), 3);
    ASSERT_EQ_INT(ds_theme_find_by_name("nonexistent"), -1);
}

static void test_config_and_crypto(void) {
    char tmp_tmpl[] = "/tmp/ds_test_XXXXXX";
    char *tmp_home = mkdtemp(tmp_tmpl);
    ASSERT_TRUE(tmp_home != NULL);
    setenv("HOME", tmp_home, 1);

    unsetenv("XDG_RUNTIME_DIR");
    struct server_config scfg;
    server_config_defaults(&scfg);
    char exp_sock[512];
    snprintf(exp_sock, sizeof(exp_sock), "%s/.deepspeak/arbiter.sock", tmp_home);
    ASSERT_STREQ(scfg.socket_path, exp_sock);
    ASSERT_EQ_INT(scfg.ipc_mode, 0600);
    ASSERT_TRUE(scfg.heartbeat_interval > 0);

    /* server_config_load & file byte roundtrip */
    char conf_path[256];
    char bin_in[256];
    char bin_out[256];
    snprintf(conf_path, sizeof(conf_path), "%s/srv.conf", tmp_home);
    snprintf(bin_in, sizeof(bin_in), "%s/sample.bin", tmp_home);
    snprintf(bin_out, sizeof(bin_out), "%s/out.bin", tmp_home);

    FILE *cfp = fopen(conf_path, "w");
    ASSERT_TRUE(cfp != NULL);
    fprintf(cfp,
            "socket_path = %s/arb.sock\n"
            "ipc_mode = 0660\n"
            "max_conns = 256\n"
            "max_conns_per_ip = 8\n"
            "unauth_timeout = 10\n"
            "reg_window_sec = 30\n"
            "reg_max_attempts = 5\n",
            tmp_home);
    fclose(cfp);
    ASSERT_EQ_INT(server_config_load(conf_path, &scfg), 0);
    ASSERT_EQ_INT(scfg.ipc_mode, 0660);
    ASSERT_EQ_INT(scfg.max_conns, 256);
    ASSERT_EQ_INT(scfg.max_conns_per_ip, 8);
    ASSERT_EQ_INT(scfg.unauth_timeout, 10);
    ASSERT_EQ_INT(scfg.reg_window_sec, 30);
    ASSERT_EQ_INT(scfg.reg_max_attempts, 5);

    const uint8_t sample_bytes[] = { 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x42 };
    ASSERT_EQ_INT(ds_write_file_bytes(bin_in, sample_bytes, sizeof(sample_bytes), 0600), 0);
    uint8_t *read_buf = NULL;
    long read_sz = 0;
    char ferr[64] = "";
    ASSERT_EQ_INT(ds_read_file_bytes(bin_in, &read_buf, &read_sz, ferr, sizeof(ferr)), 0);
    ASSERT_EQ_INT(read_sz, (long)sizeof(sample_bytes));
    ASSERT_EQ_INT(memcmp(read_buf, sample_bytes, sizeof(sample_bytes)), 0);
    ASSERT_EQ_INT(ds_write_file_bytes(bin_out, read_buf, read_sz, 0600), 0);
    free(read_buf);

    struct client_config ccfg;
    client_config_defaults(&ccfg);
    ccfg.has_geometry = 1;
    ccfg.x_rel = 0.25;
    ccfg.w_rel = 0.50;
    ccfg.manual_font_size = 14;
    ASSERT_EQ_INT(client_config_save("alice", &ccfg), 0);

    struct client_config loaded;
    client_config_defaults(&loaded);
    ASSERT_EQ_INT(client_config_load("alice", &loaded), 0);
    ASSERT_EQ_INT(loaded.has_geometry, 1);
    ASSERT_EQ_INT(loaded.manual_font_size, 14);

    char packed_geom[128] = "";
    ASSERT_EQ_INT(client_config_pack_geom(&loaded, packed_geom, sizeof(packed_geom)), 0);
    struct client_config unpacked;
    client_config_defaults(&unpacked);
    ASSERT_EQ_INT(client_config_unpack_geom(packed_geom, &unpacked), 0);
    ASSERT_EQ_INT(unpacked.has_geometry, 1);
    ASSERT_EQ_INT(unpacked.manual_font_size, 14);
    ASSERT_TRUE(unpacked.x_rel > 0.24 && unpacked.x_rel < 0.26);
    ASSERT_TRUE(unpacked.w_rel > 0.49 && unpacked.w_rel < 0.51);

    ASSERT_EQ_INT(e2e_init(), 0);

    unsigned char pk_a[E2E_PK_BYTES], sk_a[E2E_SK_BYTES];
    unsigned char pk_b[E2E_PK_BYTES], sk_b[E2E_SK_BYTES];
    int created_a = 0, created_b = 0;
    ASSERT_EQ_INT(e2e_load_or_create_keypair("alice", pk_a, sk_a, &created_a), 0);
    ASSERT_EQ_INT(created_a, 1);
    ASSERT_EQ_INT(e2e_load_or_create_keypair("bob", pk_b, sk_b, &created_b), 0);
    ASSERT_EQ_INT(created_b, 1);

    /* Reload should reuse existing keys */
    unsigned char pk_a2[E2E_PK_BYTES], sk_a2[E2E_SK_BYTES];
    int created_a2 = 1;
    ASSERT_EQ_INT(e2e_load_or_create_keypair("alice", pk_a2, sk_a2, &created_a2), 0);
    ASSERT_EQ_INT(created_a2, 0);
    ASSERT_EQ_INT(memcmp(pk_a, pk_a2, E2E_PK_BYTES), 0);

    /* Hex roundtrip */
    char hex[E2E_PK_HEX_SIZE];
    unsigned char pk_dec[E2E_PK_BYTES];
    e2e_pk_to_hex(pk_a, hex);
    ASSERT_EQ_INT(e2e_hex_to_pk(hex, pk_dec), 0);
    ASSERT_EQ_INT(memcmp(pk_a, pk_dec, E2E_PK_BYTES), 0);

    /* Encrypt + decrypt DM roundtrip */
    char wire[MAX_TEXT];
    char plain[MAX_TEXT];
    ASSERT_EQ_INT(e2e_encrypt_dm("Secret hello!", pk_b, sk_a, wire, sizeof(wire)), 0);
    ASSERT_EQ_INT(e2e_is_encrypted(wire), 1);
    ASSERT_EQ_INT(e2e_decrypt_dm(wire, pk_a, sk_b, plain, sizeof(plain)), 0);
    ASSERT_STREQ(plain, "Secret hello!");

    /* Reflection attack must fail: Alice cannot decrypt her own DM as incoming from Bob */
    ASSERT_TRUE(e2e_decrypt_dm(wire, pk_b, sk_a, plain, sizeof(plain)) != 0);
    /* Context confusion must fail: DM ciphertext cannot decrypt in "edit" context */
    ASSERT_TRUE(e2e_decrypt_dm_ctx(wire, "edit", 0, pk_a, sk_b, plain, sizeof(plain)) != 0);
    /* Same-sender outgoing history decryption succeeds */
    ASSERT_EQ_INT(e2e_decrypt_dm_ctx(wire, "dm", 1, pk_b, sk_a, plain, sizeof(plain)), 0);
    ASSERT_STREQ(plain, "Secret hello!");

    /* Tampered ciphertext must fail authentication */
    size_t wlen = strlen(wire);
    wire[wlen - 3] ^= 0x01;
    ASSERT_TRUE(e2e_decrypt_dm(wire, pk_a, sk_b, plain, sizeof(plain)) != 0);

    /* E2EE binary blob encryption & decryption (recipient incoming + sender outgoing) */
    const uint8_t raw_blob[] = { 0x89, 'P', 'N', 'G', 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0xFF, 0x42, 0x19 };
    uint8_t *enc_blob = NULL;
    size_t enc_len = 0;
    ASSERT_EQ_INT(e2e_encrypt_blob(raw_blob, sizeof(raw_blob), pk_b, sk_a, &enc_blob, &enc_len), 0);
    ASSERT_TRUE(enc_blob != NULL);
    ASSERT_EQ_INT((long)enc_len, (long)(sizeof(raw_blob) + E2E_FILE_OVERHEAD));
    ASSERT_EQ_INT(e2e_is_encrypted_blob(enc_blob, enc_len), 1);
    ASSERT_EQ_INT(e2e_is_encrypted_blob(raw_blob, sizeof(raw_blob)), 0);

    uint8_t *dec_bob = NULL;
    size_t dec_bob_len = 0;
    ASSERT_EQ_INT(e2e_decrypt_blob(enc_blob, enc_len, pk_a, sk_b, &dec_bob, &dec_bob_len), 0);
    ASSERT_EQ_INT((long)dec_bob_len, (long)sizeof(raw_blob));
    ASSERT_EQ_INT(memcmp(dec_bob, raw_blob, sizeof(raw_blob)), 0);
    free(dec_bob);

    /* Reflection of Alice's blob as incoming from Bob must fail; outgoing owner read succeeds */
    uint8_t *dec_refl = NULL;
    size_t dec_refl_len = 0;
    ASSERT_TRUE(e2e_decrypt_blob(enc_blob, enc_len, pk_b, sk_a, &dec_refl, &dec_refl_len) != 0);
    ASSERT_TRUE(dec_refl == NULL);

    uint8_t *dec_alice = NULL;
    size_t dec_alice_len = 0;
    ASSERT_EQ_INT(e2e_decrypt_blob_dir(enc_blob, enc_len, 1, pk_b, sk_a, &dec_alice, &dec_alice_len), 0);
    ASSERT_EQ_INT((long)dec_alice_len, (long)sizeof(raw_blob));
    ASSERT_EQ_INT(memcmp(dec_alice, raw_blob, sizeof(raw_blob)), 0);
    free(dec_alice);

    /* DM vs File blob type-confusion must fail even if framing is rewritten */
    if (enc_len > E2E_FILE_MAGIC_LEN) {
        char wrapped_dm[MAX_TEXT];
        char b64_blob[512];
        sodium_bin2base64(b64_blob, sizeof(b64_blob),
                          enc_blob + E2E_FILE_MAGIC_LEN,
                          enc_len - E2E_FILE_MAGIC_LEN,
                          sodium_base64_VARIANT_ORIGINAL);
        snprintf(wrapped_dm, sizeof(wrapped_dm), "%s%s%s", E2E_PREFIX, b64_blob, E2E_SUFFIX);
        ASSERT_TRUE(e2e_decrypt_dm(wrapped_dm, pk_a, sk_b, plain, sizeof(plain)) != 0);
    }

    /* Tampered blob & wrong key must fail authentication */
    enc_blob[enc_len - 1] ^= 0x80;
    uint8_t *dec_bad = NULL;
    size_t dec_bad_len = 0;
    ASSERT_TRUE(e2e_decrypt_blob(enc_blob, enc_len, pk_a, sk_b, &dec_bad, &dec_bad_len) != 0);
    ASSERT_TRUE(dec_bad == NULL);
    enc_blob[enc_len - 1] ^= 0x80;

    unsigned char wrong_sk[E2E_SK_BYTES];
    memset(wrong_sk, 0x33, sizeof(wrong_sk));
    ASSERT_TRUE(e2e_decrypt_blob(enc_blob, enc_len, pk_a, wrong_sk, &dec_bad, &dec_bad_len) != 0);
    ASSERT_TRUE(dec_bad == NULL);
    free(enc_blob);

    /* Symmetric fingerprint */
    char fp1[64], fp2[64];
    e2e_fingerprint(pk_a, pk_b, fp1, sizeof(fp1));
    e2e_fingerprint(pk_b, pk_a, fp2, sizeof(fp2));
    ASSERT_STREQ(fp1, fp2);

    /* TOFU lifecycle & server-scoped isolation */
    ASSERT_EQ_INT(e2e_tofu_verify("alice", "bob", pk_b), E2E_TOFU_NEW);
    ASSERT_EQ_INT(e2e_tofu_verify("alice", "bob", pk_b), E2E_TOFU_MATCH);
    unsigned char fake_pk[E2E_PK_BYTES];
    memset(fake_pk, 0x5A, sizeof(fake_pk));
    ASSERT_EQ_INT(e2e_tofu_verify("alice", "bob", fake_pk), E2E_TOFU_MISMATCH);
    ASSERT_EQ_INT(e2e_tofu_verify_for("127.0.0.1:9443", "alice", "bob", pk_b), E2E_TOFU_NEW);
    ASSERT_EQ_INT(e2e_tofu_verify_for("127.0.0.1:9443", "alice", "bob", pk_b), E2E_TOFU_MATCH);
    ASSERT_EQ_INT(e2e_tofu_verify_for("10.0.0.5:9443", "alice", "bob", fake_pk), E2E_TOFU_NEW);
    ASSERT_EQ_INT(e2e_tofu_trust("alice", "bob", fake_pk), 0);
    ASSERT_EQ_INT(e2e_tofu_verify("alice", "bob", fake_pk), E2E_TOFU_MATCH);
    ASSERT_EQ_INT(e2e_tofu_verify_for("127.0.0.1:9443", "alice", "bob", pk_b), E2E_TOFU_MATCH);

    e2e_zero(sk_a, sizeof(sk_a));
    e2e_zero(sk_a2, sizeof(sk_a2));
    e2e_zero(sk_b, sizeof(sk_b));
    rm_tree_tmp(tmp_home);
}

static void test_database_oop(void) {
    ASSERT_EQ_INT(e2e_init(), 0);
    DsDatabase *db = ds_db_open(":memory:", 0);
    ASSERT_TRUE(db != NULL);

    char err[128] = "";
    ASSERT_EQ_INT(ds_db_register_user(db, "alice", "pass1234", err, sizeof(err)), 0);
    ASSERT_EQ_INT(ds_db_register_user(db, "bob", "pass5678", err, sizeof(err)), 0);
    ASSERT_TRUE(ds_db_register_user(db, "alice", "other", err, sizeof(err)) < 0);

    int theme_id = -1;
    ASSERT_EQ_INT(ds_db_verify_user(db, "alice", "pass1234", &theme_id, err, sizeof(err)), 0);
    ASSERT_EQ_INT(theme_id, 0);
    ASSERT_TRUE(ds_db_verify_user(db, "alice", "wrongpass", &theme_id, err, sizeof(err)) < 0);

    ASSERT_EQ_INT(ds_db_set_theme(db, "alice", 3), 0);
    ASSERT_EQ_INT(ds_db_verify_user(db, "alice", "pass1234", &theme_id, err, sizeof(err)), 0);
    ASSERT_EQ_INT(theme_id, 3);

    int db_has_g = -1, db_fs = -1;
    double db_xr = 0.0, db_yr = 0.0, db_wr = 0.0, db_hr = 0.0;
    ASSERT_EQ_INT(ds_db_get_geometry(db, "alice", &db_has_g, &db_xr, &db_yr, &db_wr, &db_hr, &db_fs), 0);
    ASSERT_EQ_INT(db_has_g, 0);
    ASSERT_EQ_INT(ds_db_set_geometry(db, "alice", 0.625, 0.125, 0.35, 0.75, 12), 0);
    ASSERT_EQ_INT(ds_db_get_geometry(db, "alice", &db_has_g, &db_xr, &db_yr, &db_wr, &db_hr, &db_fs), 0);
    ASSERT_EQ_INT(db_has_g, 1);
    ASSERT_EQ_INT(db_fs, 12);
    ASSERT_TRUE(db_xr > 0.62 && db_xr < 0.63);
    ASSERT_TRUE(db_yr > 0.12 && db_yr < 0.13);
    ASSERT_TRUE(db_wr > 0.34 && db_wr < 0.36);
    ASSERT_TRUE(db_hr > 0.74 && db_hr < 0.76);

    ASSERT_EQ_INT(ds_db_set_pubkey(db, "alice", "0123456789abcdef"), 0);
    char pk_out[E2E_PK_HEX_SIZE];
    ASSERT_EQ_INT(ds_db_get_pubkey(db, "alice", pk_out, sizeof(pk_out)), 0);
    ASSERT_STREQ(pk_out, "0123456789abcdef");

    /* DM save, load, edit, delete, mark read */
    long dm_id = ds_db_save_dm(db, "alice", "bob", "hello bob", 1000);
    ASSERT_TRUE(dm_id > 0);

    struct db_msg_record recs[8];
    int n = ds_db_load_dm_history(db, "alice", "bob", recs, 8);
    ASSERT_EQ_INT(n, 1);
    ASSERT_EQ_INT(recs[0].is_unread, 1);

    n = ds_db_load_dm_history(db, "bob", "alice", recs, 8);
    ASSERT_EQ_INT(n, 1);
    ASSERT_EQ_INT(recs[0].id, dm_id);
    ASSERT_EQ_INT(recs[0].is_unread, 1);
    ASSERT_STREQ(recs[0].text, "hello bob");

    ASSERT_EQ_INT(ds_db_mark_dm_msg_read(db, "bob", "alice", dm_id), 1);
    n = ds_db_load_dm_history(db, "bob", "alice", recs, 8);
    ASSERT_EQ_INT(n, 1);
    ASSERT_EQ_INT(recs[0].is_unread, 0);

    n = ds_db_load_dm_history(db, "alice", "bob", recs, 8);
    ASSERT_EQ_INT(n, 1);
    ASSERT_EQ_INT(recs[0].is_unread, 0);

    ASSERT_EQ_INT(ds_db_edit_message(db, 0, dm_id, "bob", "bob", "hijack"), 0);
    ASSERT_EQ_INT(ds_db_edit_message(db, 0, dm_id, "alice", "charlie", "wrongtarget"), 0);
    ASSERT_EQ_INT(ds_db_edit_message(db, 0, dm_id, "alice", "bob", "edited bob"), 1);
    n = ds_db_load_dm_history(db, "alice", "bob", recs, 8);
    ASSERT_EQ_INT(n, 1);
    ASSERT_EQ_INT(recs[0].is_edited, 1);
    ASSERT_STREQ(recs[0].text, "edited bob");

    ASSERT_EQ_INT(ds_db_delete_message(db, 0, dm_id, "alice", "charlie"), 0);
    ASSERT_EQ_INT(ds_db_delete_message(db, 0, dm_id, "alice", "bob"), 1);
    ASSERT_EQ_INT(ds_db_load_dm_history(db, "alice", "bob", recs, 8), 0);

    /* Rooms & ACL */
    ASSERT_EQ_INT(ds_db_room_add_member(db, "general", "alice"), 0);
    ASSERT_EQ_INT(ds_db_room_ensure_meta(db, "general", "alice"), 0);
    ASSERT_EQ_INT(ds_db_room_set_topic(db, "general", "Welcome!"), 0);
    ASSERT_EQ_INT(ds_db_room_set_pin(db, "general", "Pinned msg"), 0);

    struct db_room_meta meta;
    ASSERT_EQ_INT(ds_db_room_get_meta(db, "general", &meta), 0);
    ASSERT_STREQ(meta.owner, "alice");
    ASSERT_STREQ(meta.topic, "Welcome!");
    ASSERT_STREQ(meta.pinned_text, "Pinned msg");

    ASSERT_EQ_INT(ds_db_register_file(db, "1_2_test.txt", 0, "alice", "bob", 4096, 1000), 0);
    uint64_t u_bytes = 0, t_bytes = 0;
    ASSERT_EQ_INT(ds_db_get_upload_usage(db, "alice", &u_bytes, &t_bytes), 0);
    ASSERT_EQ_INT((long)u_bytes, 4096);
    ASSERT_EQ_INT((long)t_bytes, 4096);
    int f_is_room = -1;
    char f_owner[MAX_NAME], f_target[MAX_NAME];
    ASSERT_EQ_INT(ds_db_get_file_acl(db, "1_2_test.txt", &f_is_room,
                                     f_owner, sizeof(f_owner),
                                     f_target, sizeof(f_target)), 0);
    ASSERT_EQ_INT(f_is_room, 0);
    ASSERT_STREQ(f_owner, "alice");
    ASSERT_STREQ(f_target, "bob");
    ASSERT_EQ_INT(ds_db_delete_file_acl(db, "1_2_test.txt"), 0);
    ASSERT_TRUE(ds_db_get_file_acl(db, "1_2_test.txt", &f_is_room,
                                   f_owner, sizeof(f_owner),
                                   f_target, sizeof(f_target)) < 0);

    /* File purge returned when both DM peers clear conversation */
    ASSERT_TRUE(ds_db_save_dm(db, "alice", "bob", "before wipe", 1100) > 0);
    ASSERT_EQ_INT(ds_db_register_file(db, "1_3_wipe.bin", 0, "alice", "bob", 2048, 1100), 0);
    char (*purged_dm)[96] = NULL;
    int purged_dm_cnt = 0;
    ASSERT_EQ_INT(ds_db_delete_dm_for_user(db, "alice", "bob", &purged_dm, &purged_dm_cnt), 0);
    ASSERT_EQ_INT(purged_dm_cnt, 0);
    free(purged_dm);
    purged_dm = NULL;
    ASSERT_EQ_INT(ds_db_delete_dm_for_user(db, "bob", "alice", &purged_dm, &purged_dm_cnt), 0);
    ASSERT_EQ_INT(purged_dm_cnt, 1);
    ASSERT_STREQ(purged_dm[0], "1_3_wipe.bin");
    free(purged_dm);

    /* Dynamic DB loaders beyond old 16/32/64 static limits */
    for (int i = 0; i < 80; i++) {
        char mtxt[64];
        snprintf(mtxt, sizeof(mtxt), "dyn dm %d", i);
        ASSERT_TRUE(ds_db_save_dm(db, "alice", "bob", mtxt, 2000 + i) > 0);
    }
    struct db_msg_record *dyn_dms = NULL;
    int dyn_dm_cnt = 0;
    ASSERT_EQ_INT(ds_db_load_dm_history_dyn(db, "alice", "bob", 0, &dyn_dms, &dyn_dm_cnt), 0);
    ASSERT_EQ_INT(dyn_dm_cnt, 80);
    ASSERT_STREQ(dyn_dms[79].text, "dyn dm 79");
    free(dyn_dms);

    for (int r = 0; r < 24; r++) {
        char rname[MAX_NAME];
        snprintf(rname, sizeof(rname), "room_%02d", r);
        ASSERT_EQ_INT(ds_db_room_add_member(db, rname, "alice"), 0);
    }
    char (*dyn_rooms)[MAX_NAME] = NULL;
    int dyn_room_cnt = 0;
    ASSERT_EQ_INT(ds_db_load_user_rooms_dyn(db, "alice", &dyn_rooms, &dyn_room_cnt), 0);
    ASSERT_EQ_INT(dyn_room_cnt, 25); /* "general" + 24 rooms */
    free(dyn_rooms);

    for (int i = 0; i < 45; i++) {
        char rtxt[64];
        snprintf(rtxt, sizeof(rtxt), "room msg %d", i);
        ASSERT_TRUE(ds_db_save_room_msg(db, "general", "alice", rtxt, 3000 + i) > 0);
    }
    struct db_msg_record *dyn_rms = NULL;
    int dyn_rm_cnt = 0;
    ASSERT_EQ_INT(ds_db_load_room_history_dyn(db, "general", "alice", 0, &dyn_rms, &dyn_rm_cnt), 0);
    ASSERT_EQ_INT(dyn_rm_cnt, 45);
    ASSERT_STREQ(dyn_rms[44].text, "room msg 44");
    free(dyn_rms);

    /* Same-second room clear must keep messages inserted after clear (ID-based) */
    ASSERT_EQ_INT(ds_db_delete_room_for_user(db, "alice", "general", 1, NULL, NULL), 0);
    ASSERT_EQ_INT(ds_db_room_add_member(db, "general", "alice"), 0);
    ASSERT_TRUE(ds_db_save_room_msg(db, "general", "bob", "post-clear msg", 1) > 0);
    dyn_rms = NULL;
    dyn_rm_cnt = 0;
    ASSERT_EQ_INT(ds_db_load_room_history_dyn(db, "general", "alice", 0, &dyn_rms, &dyn_rm_cnt), 0);
    ASSERT_EQ_INT(dyn_rm_cnt, 1);
    ASSERT_STREQ(dyn_rms[0].text, "post-clear msg");
    free(dyn_rms);

    /* Async-split registration/verify helpers match sync behavior */
    char async_err[128] = "";
    ASSERT_EQ_INT(ds_db_validate_register(db, "charlie", "pass1234", async_err, sizeof(async_err)), 0);
    char async_hash[DB_AUTH_HASH_MAX];
    ASSERT_EQ_INT(crypto_pwhash_str(async_hash, "pass1234", 8,
                                    crypto_pwhash_OPSLIMIT_INTERACTIVE,
                                    crypto_pwhash_MEMLIMIT_INTERACTIVE), 0);
    ASSERT_EQ_INT(ds_db_insert_user_with_hash(db, "charlie", async_hash, async_err, sizeof(async_err)), 0);
    struct db_auth_lookup alookup;
    ASSERT_EQ_INT(ds_db_prepare_verify_user(db, "charlie", &alookup, async_err, sizeof(async_err)), 0);
    int need_upg = 0;
    ASSERT_EQ_INT(ds_db_verify_password_work(&alookup, "pass1234", NULL, 0, &need_upg), 0);
    ASSERT_TRUE(ds_db_verify_password_work(&alookup, "wrongpass", NULL, 0, &need_upg) != 0);

    ds_db_close(db);

    /* Safe user filename & path builder checks */
    ASSERT_EQ_INT(ds_is_safe_user_filename("alice_1"), 1);
    ASSERT_EQ_INT(ds_is_safe_user_filename("../evil"), 0);
    ASSERT_EQ_INT(ds_is_safe_user_filename("a/b"), 0);
    ASSERT_EQ_INT(ds_is_safe_user_filename(""), 0);
    char pbuf[256], tbuf[256], tiny[8];
    ASSERT_EQ_INT(ds_build_user_data_paths("alice_1", "conf", 0, pbuf, sizeof(pbuf), tbuf, sizeof(tbuf)), 0);
    ASSERT_TRUE(strstr(pbuf, ".deepspeak/alice_1.conf") != NULL);
    ASSERT_TRUE(strstr(tbuf, ".deepspeak/alice_1.conf.tmp") != NULL);
    ASSERT_EQ_INT(ds_build_user_data_paths("alice_1", "conf", 0, tiny, sizeof(tiny), NULL, 0), -1);

    /* Log color toggle */
    int old_color = ds_log_get_color();
    ds_log_set_color(0);
    ASSERT_EQ_INT(ds_log_get_color(), 0);
    ds_log_set_color(1);
    ASSERT_EQ_INT(ds_log_get_color(), 1);
    ds_log_set_color(old_color);

    /* Endpoint parser and resolution checks */
    char ehost[CFG_PATH_MAX];
    int eport = -1;
    int eis_tcp = -1;

    ASSERT_EQ_INT(ds_parse_endpoint("/tmp/ds.sock", 9443, ehost, sizeof(ehost), &eport, &eis_tcp), 0);
    ASSERT_EQ_INT(eis_tcp, 0);
    ASSERT_STREQ(ehost, "/tmp/ds.sock");

    ASSERT_EQ_INT(ds_parse_endpoint("unix:///run/ds.sock", 9443, ehost, sizeof(ehost), &eport, &eis_tcp), 0);
    ASSERT_EQ_INT(eis_tcp, 0);
    ASSERT_STREQ(ehost, "/run/ds.sock");

    ASSERT_EQ_INT(ds_parse_endpoint("127.0.0.1:9443", 9443, ehost, sizeof(ehost), &eport, &eis_tcp), 0);
    ASSERT_EQ_INT(eis_tcp, 1);
    ASSERT_STREQ(ehost, "127.0.0.1");
    ASSERT_EQ_INT(eport, 9443);

    ASSERT_EQ_INT(ds_parse_endpoint("tcp://chat.example.org:8443", 9443, ehost, sizeof(ehost), &eport, &eis_tcp), 0);
    ASSERT_EQ_INT(eis_tcp, 1);
    ASSERT_STREQ(ehost, "chat.example.org");
    ASSERT_EQ_INT(eport, 8443);

    ASSERT_EQ_INT(ds_parse_endpoint("[::1]:7777", 9443, ehost, sizeof(ehost), &eport, &eis_tcp), 0);
    ASSERT_EQ_INT(eis_tcp, 1);
    ASSERT_STREQ(ehost, "::1");
    ASSERT_EQ_INT(eport, 7777);

    ASSERT_EQ_INT(ds_parse_endpoint("10.0.0.5", 9443, ehost, sizeof(ehost), &eport, &eis_tcp), 0);
    ASSERT_EQ_INT(eis_tcp, 1);
    ASSERT_STREQ(ehost, "10.0.0.5");
    ASSERT_EQ_INT(eport, 9443);

    ASSERT_EQ_INT(ds_parse_endpoint("", 9443, ehost, sizeof(ehost), &eport, &eis_tcp), -1);
    ASSERT_EQ_INT(ds_parse_endpoint("host:99999", 9443, ehost, sizeof(ehost), &eport, &eis_tcp), -1);
    ASSERT_EQ_INT(ds_parse_endpoint("[::1", 9443, ehost, sizeof(ehost), &eport, &eis_tcp), -1);
    ASSERT_EQ_INT(ds_parse_endpoint("http://example.com", 9443, ehost, sizeof(ehost), &eport, &eis_tcp), -1);

    struct server_config ep_cfg;
    server_config_defaults(&ep_cfg);
    char resolved[CFG_PATH_MAX];
    ds_resolve_client_endpoint(&ep_cfg, "192.168.1.10:9443", resolved, sizeof(resolved));
    ASSERT_STREQ(resolved, "192.168.1.10:9443");
    snprintf(ep_cfg.server_addr, sizeof(ep_cfg.server_addr), "10.0.0.2:9443");
    unsetenv("DEEPSPEAK_CONNECT");
    ds_resolve_client_endpoint(&ep_cfg, NULL, resolved, sizeof(resolved));
    ASSERT_STREQ(resolved, "10.0.0.2:9443");
}

static void test_wire_framing(void) {
    /* Compact heartbeat: 8-byte prefix + 64-byte fixed body = 72 bytes */
    struct qmsg hb;
    memset(&hb, 0, sizeof(hb));
    hb.cmd = CMD_HEARTBEAT;
    hb.sender_id = 42;
    hb.session_token = 0x1122334455667788ULL;
    size_t hb_sz = ds_wire_encoded_size(&hb);
    ASSERT_EQ_INT(hb_sz, 72);

    uint8_t small[128];
    size_t enc_len = 0;
    ASSERT_EQ_INT(ds_wire_encode_into(&hb, NULL, small, sizeof(small), &enc_len), 0);
    ASSERT_EQ_INT(enc_len, 72);
    ASSERT_TRUE(memcmp(small, "DSW1", 4) == 0);

    uint32_t body_len = 0;
    ASSERT_EQ_INT(ds_wire_parse_prefix(small, &body_len), 0);
    ASSERT_EQ_INT(body_len, 64);

    struct qmsg dec_hb;
    uint8_t *dec_pay = (uint8_t *)(uintptr_t)0x1;
    ASSERT_EQ_INT(ds_wire_decode_body(small + DS_WIRE_PREFIX_SIZE, body_len, &dec_hb, &dec_pay), 0);
    ASSERT_TRUE(dec_pay == NULL);
    ASSERT_EQ_INT(dec_hb.cmd, CMD_HEARTBEAT);
    ASSERT_EQ_INT(dec_hb.sender_id, 42);
    ASSERT_TRUE(dec_hb.session_token == 0x1122334455667788ULL);

    /* Negative IDs, UTF-8 strings, and binary payload containing NUL bytes */
    struct qmsg msg;
    memset(&msg, 0, sizeof(msg));
    msg.cmd = CMD_CHAT;
    msg.req_id = 9999999999ULL;
    msg.sender_id = 7;
    msg.session_token = 0xCAFEBABEDEADBEEFULL;
    msg.target_id = -1;
    msg.msg_id = -123456789L;
    msg.timestamp = 1764600000L;
    snprintf(msg.name, sizeof(msg.name), "bob");
    snprintf(msg.sender_name, sizeof(msg.sender_name), "alice");
    snprintf(msg.text, sizeof(msg.text), "\xd0\x9f\xd1\x80\xd0\xb8\xd0\xb2\xd0\xb5\xd1\x82!");
    uint8_t raw_pay[6] = {0x00, 0x01, 'D', 'S', 0xFF, 0x00};
    msg.payload_len = sizeof(raw_pay);

    size_t tot = ds_wire_encoded_size(&msg);
    uint8_t *frame = malloc(tot);
    ASSERT_TRUE(frame != NULL);
    ASSERT_EQ_INT(ds_wire_encode_into(&msg, raw_pay, frame, tot, &enc_len), 0);
    ASSERT_EQ_INT(enc_len, tot);

    ASSERT_EQ_INT(ds_wire_parse_prefix(frame, &body_len), 0);
    struct qmsg out;
    uint8_t *out_pay = NULL;
    ASSERT_EQ_INT(ds_wire_decode_body(frame + DS_WIRE_PREFIX_SIZE, body_len, &out, &out_pay), 0);
    ASSERT_EQ_INT(out.cmd, CMD_CHAT);
    ASSERT_TRUE(out.req_id == 9999999999ULL);
    ASSERT_EQ_INT(out.target_id, -1);
    ASSERT_EQ_INT(out.msg_id, -123456789L);
    ASSERT_EQ_INT(out.timestamp, 1764600000L);
    ASSERT_STREQ(out.name, "bob");
    ASSERT_STREQ(out.sender_name, "alice");
    ASSERT_STREQ(out.text, "\xd0\x9f\xd1\x80\xd0\xb8\xd0\xb2\xd0\xb5\xd1\x82!");
    ASSERT_EQ_INT(out.payload_len, 6);
    ASSERT_TRUE(out_pay != NULL && memcmp(out_pay, raw_pay, 6) == 0 && out_pay[6] == '\0');
    free(out_pay);

    /* Reject corrupt magic, wrong version, truncated body */
    uint8_t bad_prefix[DS_WIRE_PREFIX_SIZE];
    memcpy(bad_prefix, frame, DS_WIRE_PREFIX_SIZE);
    bad_prefix[0] = 'X';
    ASSERT_EQ_INT(ds_wire_parse_prefix(bad_prefix, &body_len), -1);

    frame[DS_WIRE_PREFIX_SIZE + 1] = 2; /* version = 2 */
    ASSERT_EQ_INT(ds_wire_decode_body(frame + DS_WIRE_PREFIX_SIZE, body_len, &out, NULL), -1);
    frame[DS_WIRE_PREFIX_SIZE + 1] = DS_WIRE_VERSION;
    ASSERT_EQ_INT(ds_wire_decode_body(frame + DS_WIRE_PREFIX_SIZE, body_len - 1, &out, NULL), -1);

    /* Reject embedded NUL inside name field */
    frame[DS_WIRE_PREFIX_SIZE + DS_WIRE_MIN_BODY_SIZE + 1] = '\0';
    ASSERT_EQ_INT(ds_wire_decode_body(frame + DS_WIRE_PREFIX_SIZE, body_len, &out, NULL), -1);
    free(frame);
}

static void test_tls_helpers(void) {
    char host[128];
    int port = 0;
    int is_tcp = 0;
    int use_tls = 0;

    ASSERT_EQ_INT(ds_parse_endpoint_ex("tls://127.0.0.1:9444", DS_DEFAULT_TCP_PORT,
                                       host, sizeof(host), &port, &is_tcp, &use_tls), 0);
    ASSERT_STREQ(host, "127.0.0.1");
    ASSERT_EQ_INT(port, 9444);
    ASSERT_EQ_INT(is_tcp, 1);
    ASSERT_EQ_INT(use_tls, 1);

    ASSERT_EQ_INT(ds_parse_endpoint_ex("tcps://chat.example.org", DS_DEFAULT_TCP_PORT,
                                       host, sizeof(host), &port, &is_tcp, &use_tls), 0);
    ASSERT_STREQ(host, "chat.example.org");
    ASSERT_EQ_INT(port, DS_DEFAULT_TCP_PORT);
    ASSERT_EQ_INT(is_tcp, 1);
    ASSERT_EQ_INT(use_tls, 1);

    ASSERT_EQ_INT(ds_parse_endpoint_ex("tcp://127.0.0.1:9444", DS_DEFAULT_TCP_PORT,
                                       host, sizeof(host), &port, &is_tcp, &use_tls), 0);
    ASSERT_EQ_INT(is_tcp, 1);
    ASSERT_EQ_INT(use_tls, 0);

    ASSERT_EQ_INT(ds_parse_endpoint_ex("chat.example.org:9555", DS_DEFAULT_TCP_PORT,
                                       host, sizeof(host), &port, &is_tcp, &use_tls), 0);
    ASSERT_STREQ(host, "chat.example.org");
    ASSERT_EQ_INT(port, 9555);
    ASSERT_EQ_INT(is_tcp, 1);
    ASSERT_EQ_INT(use_tls, 1);

    ASSERT_EQ_INT(ds_parse_endpoint_ex("unix:///tmp/ds.sock", DS_DEFAULT_TCP_PORT,
                                       host, sizeof(host), &port, &is_tcp, &use_tls), 0);
    ASSERT_STREQ(host, "/tmp/ds.sock");
    ASSERT_EQ_INT(is_tcp, 0);
    ASSERT_EQ_INT(use_tls, 0);

    ASSERT_EQ_INT(ds_tls_is_ip_literal("127.0.0.1"), 1);
    ASSERT_EQ_INT(ds_tls_is_ip_literal("::1"), 1);
    ASSERT_EQ_INT(ds_tls_is_ip_literal("localhost"), 0);
    ASSERT_EQ_INT(ds_tls_is_ip_literal("chat.example.com"), 0);

    char dir_tmpl[] = "/tmp/ds_tls_test_XXXXXX";
    char *tmpdir = mkdtemp(dir_tmpl);
    ASSERT_TRUE(tmpdir != NULL);
    if (tmpdir != NULL) {
        char crt[256];
        char key[256];
        char err[160];
        snprintf(crt, sizeof(crt), "%s/server.crt", tmpdir);
        snprintf(key, sizeof(key), "%s/server.key", tmpdir);

        ASSERT_EQ_INT(ds_tls_init(), 0);
        ASSERT_EQ_INT(ds_tls_ensure_self_signed_cert(crt, key, err, sizeof(err)), 0);

        struct stat st;
        ASSERT_EQ_INT(stat(key, &st), 0);
        ASSERT_EQ_INT((st.st_mode & 0777), 0600);
        ASSERT_EQ_INT(stat(crt, &st), 0);

        char fp1[DS_TLS_FP_HEX_SIZE];
        char fp2[DS_TLS_FP_HEX_SIZE];
        ASSERT_EQ_INT(ds_tls_cert_file_fingerprint(crt, fp1, sizeof(fp1)), 0);
        ASSERT_EQ_INT((int)strlen(fp1), 64);

        /* Second call preserves existing cert without regenerating */
        ASSERT_EQ_INT(ds_tls_ensure_self_signed_cert(crt, key, err, sizeof(err)), 0);
        ASSERT_EQ_INT(ds_tls_cert_file_fingerprint(crt, fp2, sizeof(fp2)), 0);
        ASSERT_STREQ(fp1, fp2);

        SSL_CTX *sctx = ds_tls_create_server_ctx(crt, key, err, sizeof(err));
        ASSERT_TRUE(sctx != NULL);
        if (sctx != NULL) {
            SSL_CTX_free(sctx);
        }
        SSL_CTX *cctx = ds_tls_create_client_ctx(NULL, err, sizeof(err));
        ASSERT_TRUE(cctx != NULL);
        if (cctx != NULL) {
            SSL_CTX_free(cctx);
        }

        unlink(crt);
        unlink(key);

        /* ds_ensure_parent_dir must not overwrite permissions of existing dir */
        char subdir[256];
        snprintf(subdir, sizeof(subdir), "%s/keep750", tmpdir);
        ASSERT_EQ_INT(mkdir(subdir, 0750), 0);
        chmod(subdir, 0750);
        char child[300];
        snprintf(child, sizeof(child), "%s/subfile", subdir);
        ASSERT_EQ_INT(ds_ensure_parent_dir(child, 0700), 0);
        struct stat sst;
        ASSERT_EQ_INT(stat(subdir, &sst), 0);
        ASSERT_EQ_INT((sst.st_mode & 0777), 0750);
        rmdir(subdir);

        ASSERT_EQ_INT(ds_is_safe_user_filename("a=b"), 0);
        ASSERT_EQ_INT(ds_parse_endpoint_ex("bad=host:9444", DS_DEFAULT_TCP_PORT,
                                           host, sizeof(host), &port, &is_tcp, &use_tls), -1);

        rmdir(tmpdir);
    }
}

struct tofu_race_arg {
    int tid;
    unsigned char pk[E2E_PK_BYTES];
    int failed;
};

static void *tofu_race_worker(void *arg) {
    struct tofu_race_arg *a = (struct tofu_race_arg *)arg;
    for (int iter = 0; iter < 15; iter++) {
        char peer[32];
        snprintf(peer, sizeof(peer), "rpeer_%d_%d", a->tid, iter % 5);
        int st = e2e_tofu_verify_for("tofu-race.example:9444", "alice", peer, a->pk);
        if (st == E2E_TOFU_MISMATCH) {
            if (e2e_tofu_trust_for("tofu-race.example:9444", "alice", peer, a->pk) != 0) {
                a->failed = 1;
                return NULL;
            }
        } else if (st < 0) {
            a->failed = 1;
            return NULL;
        }
        if (e2e_tofu_trust_for("tofu-race.example:9444", "alice", peer, a->pk) != 0) {
            a->failed = 1;
            return NULL;
        }
        if (e2e_tofu_verify_for("tofu-race.example:9444", "alice", peer, a->pk) != E2E_TOFU_MATCH) {
            a->failed = 1;
            return NULL;
        }
        unsigned char shared_pk[E2E_PK_BYTES];
        for (int b = 0; b < E2E_PK_BYTES; b++) {
            shared_pk[b] = (unsigned char)(0x80 + (b ^ 0x5A));
        }
        if (e2e_tofu_verify_for("tofu-race.example:9444", "alice", "shared_peer", shared_pk) < 0) {
            a->failed = 1;
            return NULL;
        }
    }
    return NULL;
}

struct keygen_race_arg {
    unsigned char pk[E2E_PK_BYTES];
    unsigned char sk[E2E_SK_BYTES];
    int rc;
};

static void *keygen_race_worker(void *arg) {
    struct keygen_race_arg *a = (struct keygen_race_arg *)arg;
    a->rc = e2e_load_or_create_keypair("key_race_user", a->pk, a->sk, NULL);
    return NULL;
}

static void test_concurrent_tofu_and_keyfile_guard(void) {
    ASSERT_EQ_INT(e2e_init(), 0);
    const char *prev_home = getenv("HOME");
    char *saved_home = (prev_home != NULL) ? strdup(prev_home) : NULL;

    char home_tmpl[] = "/tmp/ds_tofu_home_XXXXXX";
    char *tmp_home = mkdtemp(home_tmpl);
    ASSERT_TRUE(tmp_home != NULL);
    if (tmp_home == NULL) {
        free(saved_home);
        return;
    }
    setenv("HOME", tmp_home, 1);

    /* Corrupted existing keyfile must fail without being overwritten */
    char ds_dir[256];
    char key_path[1152];
    snprintf(ds_dir, sizeof(ds_dir), "%s/.deepspeak", tmp_home);
    ASSERT_EQ_INT(ds_build_user_data_paths("corrupt_user", "key", 1,
                                           key_path, sizeof(key_path), NULL, 0), 0);
    FILE *kf = fopen(key_path, "wb");
    ASSERT_TRUE(kf != NULL);
    if (kf != NULL) {
        fputs("corrupt-key-material", kf);
        fclose(kf);
        chmod(key_path, 0600);
    }

    unsigned char pk[E2E_PK_BYTES], sk[E2E_SK_BYTES];
    int created = 1;
    ASSERT_EQ_INT(e2e_load_or_create_keypair("corrupt_user", pk, sk, &created), -1);
    ASSERT_EQ_INT(created, 0);

    char check_buf[64] = "";
    FILE *rf = fopen(key_path, "rb");
    ASSERT_TRUE(rf != NULL);
    if (rf != NULL) {
        size_t nr = fread(check_buf, 1, sizeof(check_buf) - 1, rf);
        check_buf[nr] = '\0';
        fclose(rf);
    }
    ASSERT_STREQ(check_buf, "corrupt-key-material");
    unlink(key_path);

    /* Concurrent keypair creation must yield identical keys across all threads */
    struct keygen_race_arg kargs[4];
    pthread_t kth[4];
    for (int t = 0; t < 4; t++) {
        memset(&kargs[t], 0, sizeof(kargs[t]));
        ASSERT_EQ_INT(pthread_create(&kth[t], NULL, keygen_race_worker, &kargs[t]), 0);
    }
    for (int t = 0; t < 4; t++) {
        pthread_join(kth[t], NULL);
        ASSERT_EQ_INT(kargs[t].rc, 0);
        if (t > 0) {
            ASSERT_EQ_INT(memcmp(kargs[0].pk, kargs[t].pk, E2E_PK_BYTES), 0);
            ASSERT_EQ_INT(memcmp(kargs[0].sk, kargs[t].sk, E2E_SK_BYTES), 0);
        }
    }

    /* ds_write_file_bytes rejects symlinks and enforces 0600 permissions */
    char real_dl[320], link_dl[320];
    snprintf(real_dl, sizeof(real_dl), "%s/atomic.dat", tmp_home);
    snprintf(link_dl, sizeof(link_dl), "%s/link.dat", tmp_home);
    ASSERT_EQ_INT(ds_write_file_bytes(real_dl, "secret", 6, 0600), 0);
    struct stat dst_st;
    ASSERT_EQ_INT(stat(real_dl, &dst_st), 0);
    ASSERT_EQ_INT((dst_st.st_mode & 0777), 0600);
    if (symlink(real_dl, link_dl) == 0) {
        ASSERT_EQ_INT(ds_write_file_bytes(link_dl, "evil", 4, 0600), -1);
        unlink(link_dl);
    }
    unlink(real_dl);

    /* Trailing-no-newline TOFU file must not concatenate new entries */
    char nonl_path[1152];
    ASSERT_EQ_INT(ds_build_user_data_paths("bob_nonl", "known_keys", 1,
                                           nonl_path, sizeof(nonl_path), NULL, 0), 0);
    char khex1[E2E_PK_HEX_SIZE];
    e2e_pk_to_hex(kargs[0].pk, khex1);
    FILE *nf = fopen(nonl_path, "w");
    ASSERT_TRUE(nf != NULL);
    if (nf != NULL) {
        fprintf(nf, "peerone=%s", khex1);
        fclose(nf);
    }
    ASSERT_EQ_INT(e2e_tofu_trust("bob_nonl", "peertwo", kargs[0].pk), 0);
    ASSERT_EQ_INT(e2e_tofu_verify("bob_nonl", "peerone", kargs[0].pk), E2E_TOFU_MATCH);
    ASSERT_EQ_INT(e2e_tofu_verify("bob_nonl", "peertwo", kargs[0].pk), E2E_TOFU_MATCH);

    /* Concurrent TOFU verify/trust calls across 4 threads must stay consistent */
    struct tofu_race_arg args[4];
    pthread_t th[4];
    for (int t = 0; t < 4; t++) {
        memset(&args[t], 0, sizeof(args[t]));
        args[t].tid = t;
        for (int b = 0; b < E2E_PK_BYTES; b++) {
            args[t].pk[b] = (unsigned char)(0x20 + t * 13 + b);
        }
        ASSERT_EQ_INT(pthread_create(&th[t], NULL, tofu_race_worker, &args[t]), 0);
    }
    for (int t = 0; t < 4; t++) {
        pthread_join(th[t], NULL);
        ASSERT_EQ_INT(args[t].failed, 0);
    }
    /* Also race multiple threads on the same shared peer key record */
    unsigned char shared_pk[E2E_PK_BYTES];
    for (int b = 0; b < E2E_PK_BYTES; b++) {
        shared_pk[b] = (unsigned char)(0x80 + (b ^ 0x5A));
    }
    e2e_tofu_trust_for("tofu-race.example:9444", "alice", "shared_peer", shared_pk);
    for (int t = 0; t < 4; t++) {
        for (int p = 0; p < 5; p++) {
            char peer[32];
            snprintf(peer, sizeof(peer), "rpeer_%d_%d", t, p);
            ASSERT_EQ_INT(e2e_tofu_verify_for("tofu-race.example:9444", "alice", peer, args[t].pk),
                          E2E_TOFU_MATCH);
        }
    }
    ASSERT_EQ_INT(e2e_tofu_verify_for("tofu-race.example:9444", "alice", "shared_peer", shared_pk),
                  E2E_TOFU_MATCH);

    DIR *dp = opendir(ds_dir);
    ASSERT_TRUE(dp != NULL);
    if (dp != NULL) {
        struct dirent *de;
        while ((de = readdir(dp)) != NULL) {
            if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) {
                continue;
            }
            char fpath[512];
            snprintf(fpath, sizeof(fpath), "%s/%s", ds_dir, de->d_name);
            ASSERT_EQ_INT(unlink(fpath), 0);
        }
        closedir(dp);
    }
    ASSERT_EQ_INT(rmdir(ds_dir), 0);
    ASSERT_EQ_INT(rmdir(tmp_home), 0);

    if (saved_home != NULL) {
        setenv("HOME", saved_home, 1);
        free(saved_home);
    } else {
        unsetenv("HOME");
    }
}

int main(void) {
    test_protocol_helpers();
    test_config_and_crypto();
    test_database_oop();
    test_wire_framing();
    test_tls_helpers();
    test_concurrent_tofu_and_keyfile_guard();

    printf("DeepSpeak unit tests: %d assertions, %d failed.\n", g_tests_run, g_tests_failed);
    return (g_tests_failed == 0) ? 0 : 1;
}
