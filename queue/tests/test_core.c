#define _DEFAULT_SOURCE

#include "common/config.h"
#include "common/crypto.h"
#include "common/protocol.h"
#include "server/db.h"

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

    char stored[64];
    char orig[64];
    long fsize = 0;
    ASSERT_EQ_INT(parse_file_marker("[[FILE:s1.bin|4096|report.pdf]]",
                                    stored, sizeof(stored), &fsize, orig, sizeof(orig)), 1);
    ASSERT_STREQ(stored, "s1.bin");
    ASSERT_EQ_INT(fsize, 4096);
    ASSERT_STREQ(orig, "report.pdf");
    ASSERT_EQ_INT(parse_file_marker("hello world", stored, sizeof(stored), &fsize, orig, sizeof(orig)), 0);

    char rauthor[MAX_NAME];
    char rsnip[64];
    const char *rest = NULL;
    ASSERT_EQ_INT(parse_reply_prefix("[[REPLY:bob|hi there]]sure!", rauthor, sizeof(rauthor),
                                     rsnip, sizeof(rsnip), &rest), 1);
    ASSERT_STREQ(rauthor, "bob");
    ASSERT_STREQ(rsnip, "hi there");
    ASSERT_STREQ(rest, "sure!");
}

static void test_config_and_crypto(void) {
    char tmp_tmpl[] = "/tmp/ds_test_XXXXXX";
    char *tmp_home = mkdtemp(tmp_tmpl);
    ASSERT_TRUE(tmp_home != NULL);
    setenv("HOME", tmp_home, 1);

    struct server_config scfg;
    server_config_defaults(&scfg);
    ASSERT_EQ_INT(scfg.ipc_mode, 0600);
    ASSERT_TRUE(scfg.heartbeat_interval > 0);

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

    /* Tampered ciphertext must fail authentication */
    size_t wlen = strlen(wire);
    wire[wlen - 3] ^= 0x01;
    ASSERT_TRUE(e2e_decrypt_dm(wire, pk_a, sk_b, plain, sizeof(plain)) != 0);

    /* Symmetric fingerprint */
    char fp1[64], fp2[64];
    e2e_fingerprint(pk_a, pk_b, fp1, sizeof(fp1));
    e2e_fingerprint(pk_b, pk_a, fp2, sizeof(fp2));
    ASSERT_STREQ(fp1, fp2);

    /* TOFU lifecycle */
    ASSERT_EQ_INT(e2e_tofu_verify("alice", "bob", pk_b), E2E_TOFU_NEW);
    ASSERT_EQ_INT(e2e_tofu_verify("alice", "bob", pk_b), E2E_TOFU_MATCH);
    unsigned char fake_pk[E2E_PK_BYTES];
    memset(fake_pk, 0x5A, sizeof(fake_pk));
    ASSERT_EQ_INT(e2e_tofu_verify("alice", "bob", fake_pk), E2E_TOFU_MISMATCH);
    ASSERT_EQ_INT(e2e_tofu_trust("alice", "bob", fake_pk), 0);
    ASSERT_EQ_INT(e2e_tofu_verify("alice", "bob", fake_pk), E2E_TOFU_MATCH);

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

    ASSERT_EQ_INT(ds_db_set_pubkey(db, "alice", "0123456789abcdef"), 0);
    char pk_out[E2E_PK_HEX_SIZE];
    ASSERT_EQ_INT(ds_db_get_pubkey(db, "alice", pk_out, sizeof(pk_out)), 0);
    ASSERT_STREQ(pk_out, "0123456789abcdef");

    /* DM save, load, edit, delete, mark read */
    long dm_id = ds_db_save_dm(db, "alice", "bob", "hello bob", 1000);
    ASSERT_TRUE(dm_id > 0);

    struct db_msg_record recs[8];
    int n = ds_db_load_dm_history(db, "bob", "alice", recs, 8);
    ASSERT_EQ_INT(n, 1);
    ASSERT_EQ_INT(recs[0].id, dm_id);
    ASSERT_EQ_INT(recs[0].is_unread, 1);
    ASSERT_STREQ(recs[0].text, "hello bob");

    ASSERT_EQ_INT(ds_db_mark_dm_read(db, "bob", "alice"), 1);
    n = ds_db_load_dm_history(db, "bob", "alice", recs, 8);
    ASSERT_EQ_INT(n, 1);
    ASSERT_EQ_INT(recs[0].is_unread, 0);

    ASSERT_EQ_INT(ds_db_edit_message(db, 0, dm_id, "bob", "hijack"), 0);
    ASSERT_EQ_INT(ds_db_edit_message(db, 0, dm_id, "alice", "edited bob"), 1);
    n = ds_db_load_dm_history(db, "alice", "bob", recs, 8);
    ASSERT_EQ_INT(n, 1);
    ASSERT_EQ_INT(recs[0].is_edited, 1);
    ASSERT_STREQ(recs[0].text, "edited bob");

    ASSERT_EQ_INT(ds_db_delete_message(db, 0, dm_id, "alice"), 1);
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

    ASSERT_EQ_INT(ds_db_register_file(db, "1_2_test.txt", 0, "alice", "bob", 1000), 0);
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

    ds_db_close(db);
}

int main(void) {
    test_protocol_helpers();
    test_config_and_crypto();
    test_database_oop();

    printf("DeepSpeak unit tests: %d assertions, %d failed.\n", g_tests_run, g_tests_failed);
    return (g_tests_failed == 0) ? 0 : 1;
}
