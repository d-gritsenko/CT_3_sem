#define _DEFAULT_SOURCE

#include "server/db.h"
#include "common/protocol.h"

#include <fcntl.h>
#include <sodium.h>
#include <sqlite3.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

struct DsDatabase {
    sqlite3 *conn;
    char dummy_hash[crypto_pwhash_STRBYTES];
    int has_dummy_hash;
};

static uint64_t rotl64(uint64_t x, int r) {
    return (x << r) | (x >> (64 - r));
}

static uint64_t mix64(uint64_t x) {
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x;
}

static void hash_legacy_password(const char *salt, const char *password, char out_hex[65]) {
    uint64_t s[4] = {
        0x243f6a8885a308d3ULL,
        0x13198a2e03707344ULL,
        0xa4093822299f31d0ULL,
        0x082efa98ec4e6c89ULL
    };

    size_t slen = strlen(salt);
    size_t plen = strlen(password);

    for (size_t i = 0; i < slen; i++) {
        s[i & 3] = mix64(s[i & 3] ^ ((uint64_t)(unsigned char)salt[i] + i * 131ULL));
    }
    for (size_t i = 0; i < plen; i++) {
        s[(i + 1) & 3] = mix64(s[(i + 1) & 3] ^ ((uint64_t)(unsigned char)password[i] + i * 257ULL));
    }

    for (int round = 0; round < 4096; round++) {
        uint64_t r = (uint64_t)round;
        s[0] = mix64(s[0] ^ rotl64(s[1], 17) ^ r);
        s[1] = mix64(s[1] ^ rotl64(s[2], 29) ^ (r * 3ULL));
        s[2] = mix64(s[2] ^ rotl64(s[3], 41) ^ (r * 7ULL));
        s[3] = mix64(s[3] ^ rotl64(s[0], 53) ^ (r * 11ULL));
    }

    snprintf(out_hex, 65, "%016llx%016llx%016llx%016llx",
             (unsigned long long)s[0], (unsigned long long)s[1],
             (unsigned long long)s[2], (unsigned long long)s[3]);
}

static int const_time_eq(const char *a, const char *b) {
    if (a == NULL || b == NULL) {
        return 0;
    }
    unsigned char ha[32];
    unsigned char hb[32];
    crypto_generichash(ha, sizeof(ha), (const unsigned char *)a, strlen(a), NULL, 0);
    crypto_generichash(hb, sizeof(hb), (const unsigned char *)b, strlen(b), NULL, 0);
    int eq = (sodium_memcmp(ha, hb, sizeof(ha)) == 0);
    sodium_memzero(ha, sizeof(ha));
    sodium_memzero(hb, sizeof(hb));
    return eq;
}

int ds_db_check_debug_pass(const char *password) {
    if (password == NULL) {
        return 0;
    }
    const char *expected = getenv("QUEUE_DEBUG_PASS");
    if (expected == NULL || expected[0] == '\0') {
        expected = DEBUG_PASS_DEFAULT;
    }
    return const_time_eq(password, expected);
}

static void seed_default_users_if_empty(DsDatabase *db) {
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, "SELECT COUNT(*) FROM users;", -1, &stmt, NULL) != SQLITE_OK) {
        return;
    }
    int count = -1;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        count = sqlite3_column_int(stmt, 0);
    }
    sqlite3_finalize(stmt);

    if (count == 0) {
        char err[64];
        ds_db_register_user(db, "dmitry", "123456", err, sizeof(err));
        ds_db_register_user(db, "alice", "alice123", err, sizeof(err));
        ds_db_register_user(db, "bob", "bob123", err, sizeof(err));
    }
}

static void chmod_db_aux_files(const char *path) {
    char aux_path[512];
    int nw = snprintf(aux_path, sizeof(aux_path), "%s-wal", path);
    if (nw > 0 && (size_t)nw < sizeof(aux_path)) {
        chmod(aux_path, 0600);
    }
    int ns = snprintf(aux_path, sizeof(aux_path), "%s-shm", path);
    if (ns > 0 && (size_t)ns < sizeof(aux_path)) {
        chmod(aux_path, 0600);
    }
}

DsDatabase *ds_db_open(const char *path, int seed_demo) {
    if (path == NULL || path[0] == '\0') {
        return NULL;
    }
    if (sodium_init() < 0) {
        return NULL;
    }

    DsDatabase *db = calloc(1, sizeof(*db));
    if (db == NULL) {
        return NULL;
    }
    if (crypto_pwhash_str(db->dummy_hash, "dummy-timing-pad", 16,
                          crypto_pwhash_OPSLIMIT_INTERACTIVE,
                          crypto_pwhash_MEMLIMIT_INTERACTIVE) == 0) {
        db->has_dummy_hash = 1;
    }

    if (sqlite3_open(path, &db->conn) != SQLITE_OK) {
        fprintf(stderr, "sqlite3_open(%s) failed: %s\n",
                path, db->conn != NULL ? sqlite3_errmsg(db->conn) : "out of memory");
        if (db->conn != NULL) {
            sqlite3_close(db->conn);
        }
        free(db);
        return NULL;
    }

    int is_mem = (strcmp(path, ":memory:") == 0);
    if (!is_mem) {
        chmod(path, 0600);
    }
    sqlite3_exec(db->conn, "PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;", NULL, NULL, NULL);
    if (!is_mem) {
        chmod_db_aux_files(path);
    }

    const char *sql =
        "CREATE TABLE IF NOT EXISTS users ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  username TEXT UNIQUE NOT NULL,"
        "  salt TEXT NOT NULL,"
        "  pass_hash TEXT NOT NULL,"
        "  theme_id INTEGER NOT NULL DEFAULT 0,"
        "  pubkey TEXT NOT NULL DEFAULT '',"
        "  win_x_rel REAL NOT NULL DEFAULT -1.0,"
        "  win_y_rel REAL NOT NULL DEFAULT -1.0,"
        "  win_w_rel REAL NOT NULL DEFAULT -1.0,"
        "  win_h_rel REAL NOT NULL DEFAULT -1.0,"
        "  win_font_size INTEGER NOT NULL DEFAULT 0,"
        "  created_at INTEGER NOT NULL"
        ");"
        "CREATE TABLE IF NOT EXISTS messages ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  sender TEXT NOT NULL,"
        "  receiver TEXT NOT NULL,"
        "  text TEXT NOT NULL,"
        "  created_at INTEGER NOT NULL,"
        "  deleted_by_sender INTEGER NOT NULL DEFAULT 0,"
        "  deleted_by_receiver INTEGER NOT NULL DEFAULT 0,"
        "  is_read INTEGER NOT NULL DEFAULT 0,"
        "  is_edited INTEGER NOT NULL DEFAULT 0"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_messages_pair ON messages(sender, receiver);"
        "CREATE TABLE IF NOT EXISTS room_messages ("
        "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
        "  room TEXT NOT NULL,"
        "  sender TEXT NOT NULL,"
        "  text TEXT NOT NULL,"
        "  created_at INTEGER NOT NULL,"
        "  is_edited INTEGER NOT NULL DEFAULT 0"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_room_messages_room ON room_messages(room);"
        "CREATE TABLE IF NOT EXISTS room_members ("
        "  room TEXT NOT NULL,"
        "  username TEXT NOT NULL,"
        "  PRIMARY KEY(room, username)"
        ");"
        "CREATE TABLE IF NOT EXISTS room_cleared ("
        "  room TEXT NOT NULL,"
        "  username TEXT NOT NULL,"
        "  cleared_at INTEGER NOT NULL,"
        "  cleared_after_msg_id INTEGER NOT NULL DEFAULT -1,"
        "  PRIMARY KEY(room, username)"
        ");"
        "CREATE TABLE IF NOT EXISTS room_read ("
        "  room TEXT NOT NULL,"
        "  username TEXT NOT NULL,"
        "  last_read_id INTEGER NOT NULL DEFAULT 0,"
        "  PRIMARY KEY(room, username)"
        ");"
        "CREATE TABLE IF NOT EXISTS room_meta ("
        "  room TEXT PRIMARY KEY,"
        "  owner TEXT NOT NULL DEFAULT '',"
        "  topic TEXT NOT NULL DEFAULT '',"
        "  pinned_text TEXT NOT NULL DEFAULT ''"
        ");"
        "CREATE TABLE IF NOT EXISTS files ("
        "  stored_name TEXT PRIMARY KEY,"
        "  is_room INTEGER NOT NULL DEFAULT 0,"
        "  owner TEXT NOT NULL,"
        "  target TEXT NOT NULL,"
        "  file_size INTEGER NOT NULL DEFAULT 0,"
        "  created_at INTEGER NOT NULL"
        ");";

    char *errmsg = NULL;
    if (sqlite3_exec(db->conn, sql, NULL, NULL, &errmsg) != SQLITE_OK) {
        fprintf(stderr, "sqlite3_exec failed: %s\n", errmsg != NULL ? errmsg : "unknown");
        sqlite3_free(errmsg);
        sqlite3_close(db->conn);
        free(db);
        return NULL;
    }

    int schema_ver = 0;
    sqlite3_stmt *vstmt = NULL;
    if (sqlite3_prepare_v2(db->conn, "PRAGMA user_version;", -1, &vstmt, NULL) == SQLITE_OK) {
        if (sqlite3_step(vstmt) == SQLITE_ROW) {
            schema_ver = sqlite3_column_int(vstmt, 0);
        }
        sqlite3_finalize(vstmt);
    }

    if (schema_ver < 1) {
        static const char * const legacy_alters[] = {
            "ALTER TABLE messages ADD COLUMN is_read INTEGER NOT NULL DEFAULT 0;",
            "ALTER TABLE messages ADD COLUMN is_edited INTEGER NOT NULL DEFAULT 0;",
            "ALTER TABLE room_messages ADD COLUMN is_edited INTEGER NOT NULL DEFAULT 0;",
            "ALTER TABLE users ADD COLUMN pubkey TEXT NOT NULL DEFAULT '';",
            "ALTER TABLE users ADD COLUMN win_x_rel REAL NOT NULL DEFAULT -1.0;",
            "ALTER TABLE users ADD COLUMN win_y_rel REAL NOT NULL DEFAULT -1.0;",
            "ALTER TABLE users ADD COLUMN win_w_rel REAL NOT NULL DEFAULT -1.0;",
            "ALTER TABLE users ADD COLUMN win_h_rel REAL NOT NULL DEFAULT -1.0;",
            "ALTER TABLE users ADD COLUMN win_font_size INTEGER NOT NULL DEFAULT 0;"
        };
        for (size_t i = 0; i < sizeof(legacy_alters) / sizeof(legacy_alters[0]); i++) {
            sqlite3_exec(db->conn, legacy_alters[i], NULL, NULL, NULL);
        }
        sqlite3_exec(db->conn, "PRAGMA user_version = 1;", NULL, NULL, NULL);
    }

    if (schema_ver < 2) {
        static const char * const v2_alters[] = {
            "ALTER TABLE room_cleared ADD COLUMN cleared_after_msg_id INTEGER NOT NULL DEFAULT -1;",
            "ALTER TABLE files ADD COLUMN file_size INTEGER NOT NULL DEFAULT 0;"
        };
        for (size_t i = 0; i < sizeof(v2_alters) / sizeof(v2_alters[0]); i++) {
            sqlite3_exec(db->conn, v2_alters[i], NULL, NULL, NULL);
        }
        sqlite3_exec(db->conn, "PRAGMA user_version = 2;", NULL, NULL, NULL);
    }

    if (seed_demo) {
        seed_default_users_if_empty(db);
    }
    if (!is_mem) {
        chmod_db_aux_files(path);
    }
    return db;
}

void ds_db_close(DsDatabase *db) {
    if (db == NULL) {
        return;
    }
    if (db->conn != NULL) {
        sqlite3_close(db->conn);
        db->conn = NULL;
    }
    free(db);
}

int ds_db_validate_register(DsDatabase *db, const char *username, const char *password,
                            char *err_buf, size_t err_size) {
    if (db == NULL || db->conn == NULL) {
        snprintf(err_buf, err_size, "database unavailable");
        return -1;
    }
    if (!is_valid_ident(username, MAX_NAME)) {
        snprintf(err_buf, err_size, "invalid username");
        return -1;
    }
    if (strcasecmp(username, "arbiter") == 0) {
        snprintf(err_buf, err_size, "reserved name");
        return -1;
    }
    if (is_debug_username(username)) {
        snprintf(err_buf, err_size, "prefix 'user' is reserved for debug");
        return -1;
    }
    if (password == NULL || strlen(password) < 4 || strlen(password) >= MAX_PASS) {
        snprintf(err_buf, err_size, "password must be 4..63 chars");
        return -1;
    }
    if (ds_db_user_exists(db, username)) {
        snprintf(err_buf, err_size, "username already registered");
        return -1;
    }
    return 0;
}

int ds_db_insert_user_with_hash(DsDatabase *db, const char *username, const char *argon_hash,
                                char *err_buf, size_t err_size) {
    if (db == NULL || db->conn == NULL || username == NULL || argon_hash == NULL) {
        snprintf(err_buf, err_size, "db error");
        return -1;
    }
    const char *sql =
        "INSERT INTO users (username, salt, pass_hash, theme_id, created_at) "
        "VALUES (?1, '', ?2, 0, ?3);";

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        snprintf(err_buf, err_size, "db error");
        return -1;
    }

    sqlite3_bind_text(stmt, 1, username, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, argon_hash, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 3, (sqlite3_int64)time(NULL));

    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (rc == SQLITE_CONSTRAINT || rc == SQLITE_CONSTRAINT_UNIQUE) {
        snprintf(err_buf, err_size, "username already registered");
        return -1;
    }
    if (rc != SQLITE_DONE) {
        snprintf(err_buf, err_size, "registration failed");
        return -1;
    }
    return 0;
}

int ds_db_register_user(DsDatabase *db, const char *username, const char *password,
                        char *err_buf, size_t err_size) {
    if (ds_db_validate_register(db, username, password, err_buf, err_size) != 0) {
        return -1;
    }

    char argon_hash[crypto_pwhash_STRBYTES];
    if (crypto_pwhash_str(argon_hash, password, strlen(password),
                          crypto_pwhash_OPSLIMIT_INTERACTIVE,
                          crypto_pwhash_MEMLIMIT_INTERACTIVE) != 0) {
        snprintf(err_buf, err_size, "hashing failed");
        return -1;
    }

    int rc = ds_db_insert_user_with_hash(db, username, argon_hash, err_buf, err_size);
    sodium_memzero(argon_hash, sizeof(argon_hash));
    return rc;
}

int ds_db_prepare_verify_user(DsDatabase *db, const char *username,
                              struct db_auth_lookup *out, char *err_buf, size_t err_size) {
    if (out == NULL) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (db == NULL || db->conn == NULL) {
        snprintf(err_buf, err_size, "database unavailable");
        return -1;
    }
    if (username == NULL || username[0] == '\0') {
        snprintf(err_buf, err_size, "enter username and password");
        return -1;
    }

    const char *sql = "SELECT salt, pass_hash, theme_id FROM users WHERE username = ?1;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        snprintf(err_buf, err_size, "db error");
        return -1;
    }

    sqlite3_bind_text(stmt, 1, username, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    if (rc != SQLITE_ROW) {
        sqlite3_finalize(stmt);
        out->found = 0;
        out->has_dummy = db->has_dummy_hash;
        if (db->has_dummy_hash) {
            snprintf(out->stored_hash, sizeof(out->stored_hash), "%s", db->dummy_hash);
        }
        return 0;
    }

    const char *salt = (const char *)sqlite3_column_text(stmt, 0);
    const char *stored_hash = (const char *)sqlite3_column_text(stmt, 1);
    int theme_id = sqlite3_column_int(stmt, 2);

    out->found = 1;
    out->theme_id = theme_id;
    if (salt != NULL) {
        snprintf(out->salt, sizeof(out->salt), "%.*s", (int)sizeof(out->salt) - 1, salt);
    }
    if (stored_hash != NULL) {
        snprintf(out->stored_hash, sizeof(out->stored_hash), "%.*s",
                 (int)sizeof(out->stored_hash) - 1, stored_hash);
        out->is_argon2 = (strncmp(stored_hash, "$argon2id$", 10) == 0) ? 1 : 0;
    }
    sqlite3_finalize(stmt);
    return 0;
}

int ds_db_verify_password_work(const struct db_auth_lookup *lookup, const char *password,
                               char *upgraded_hash_out, size_t upgraded_sz,
                               int *out_need_upgrade) {
    if (out_need_upgrade != NULL) {
        *out_need_upgrade = 0;
    }
    if (upgraded_hash_out != NULL && upgraded_sz > 0) {
        upgraded_hash_out[0] = '\0';
    }
    if (lookup == NULL || password == NULL || password[0] == '\0') {
        return -1;
    }
    if (!lookup->found) {
        if (lookup->has_dummy) {
            volatile int dummy_ok = (crypto_pwhash_str_verify(lookup->stored_hash, password, strlen(password)) == 0);
            (void)dummy_ok;
        }
        return -1;
    }

    int ok = 0;
    int need_upgrade = 0;
    if (lookup->is_argon2) {
        ok = (crypto_pwhash_str_verify(lookup->stored_hash, password, strlen(password)) == 0);
    } else if (lookup->stored_hash[0] != '\0') {
        char calc_hash[65];
        hash_legacy_password(lookup->salt, password, calc_hash);
        ok = const_time_eq(calc_hash, lookup->stored_hash);
        sodium_memzero(calc_hash, sizeof(calc_hash));
        if (ok) {
            need_upgrade = 1;
        }
    }
    if (!ok) {
        return -1;
    }

    if (need_upgrade && upgraded_hash_out != NULL && upgraded_sz >= crypto_pwhash_STRBYTES) {
        if (crypto_pwhash_str(upgraded_hash_out, password, strlen(password),
                              crypto_pwhash_OPSLIMIT_INTERACTIVE,
                              crypto_pwhash_MEMLIMIT_INTERACTIVE) == 0) {
            if (out_need_upgrade != NULL) {
                *out_need_upgrade = 1;
            }
        }
    }
    return 0;
}

int ds_db_finish_legacy_upgrade(DsDatabase *db, const char *username, const char *new_argon_hash) {
    if (db == NULL || db->conn == NULL || username == NULL || new_argon_hash == NULL ||
        new_argon_hash[0] == '\0') {
        return -1;
    }
    sqlite3_stmt *ustmt = NULL;
    if (sqlite3_prepare_v2(db->conn, "UPDATE users SET salt = '', pass_hash = ?1 WHERE username = ?2;",
                           -1, &ustmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(ustmt, 1, new_argon_hash, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(ustmt, 2, username, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(ustmt);
    sqlite3_finalize(ustmt);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

int ds_db_verify_user(DsDatabase *db, const char *username, const char *password,
                      int *out_theme_id, char *err_buf, size_t err_size) {
    if (out_theme_id != NULL) {
        *out_theme_id = 0;
    }
    if (db == NULL || db->conn == NULL) {
        snprintf(err_buf, err_size, "database unavailable");
        return -1;
    }
    if (username == NULL || username[0] == '\0' || password == NULL || password[0] == '\0') {
        snprintf(err_buf, err_size, "enter username and password");
        return -1;
    }

    struct db_auth_lookup lookup;
    if (ds_db_prepare_verify_user(db, username, &lookup, err_buf, err_size) != 0) {
        sodium_memzero(&lookup, sizeof(lookup));
        return -1;
    }

    char upgraded_hash[DB_AUTH_HASH_MAX];
    int need_upgrade = 0;
    int ok = (ds_db_verify_password_work(&lookup, password, upgraded_hash,
                                         sizeof(upgraded_hash), &need_upgrade) == 0);
    int theme_id = lookup.theme_id;
    sodium_memzero(&lookup, sizeof(lookup));

    if (!ok) {
        sodium_memzero(upgraded_hash, sizeof(upgraded_hash));
        snprintf(err_buf, err_size, "invalid username or password");
        return -1;
    }

    if (need_upgrade) {
        ds_db_finish_legacy_upgrade(db, username, upgraded_hash);
    }
    sodium_memzero(upgraded_hash, sizeof(upgraded_hash));

    if (out_theme_id != NULL) {
        *out_theme_id = theme_id;
    }
    return 0;
}

int ds_db_user_exists(DsDatabase *db, const char *username) {
    if (db == NULL || db->conn == NULL || username == NULL || username[0] == '\0' ||
        is_debug_username(username)) {
        return 0;
    }
    const char *sql = "SELECT 1 FROM users WHERE username = ?1 LIMIT 1;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return 0;
    }
    sqlite3_bind_text(stmt, 1, username, -1, SQLITE_TRANSIENT);
    int exists = (sqlite3_step(stmt) == SQLITE_ROW) ? 1 : 0;
    sqlite3_finalize(stmt);
    return exists;
}

int ds_db_set_theme(DsDatabase *db, const char *username, int theme_id) {
    if (db == NULL || db->conn == NULL || username == NULL || is_debug_username(username)) {
        return 0;
    }
    const char *sql = "UPDATE users SET theme_id = ?1 WHERE username = ?2;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_int(stmt, 1, theme_id);
    sqlite3_bind_text(stmt, 2, username, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

int ds_db_set_geometry(DsDatabase *db, const char *username,
                       double x_rel, double y_rel, double w_rel, double h_rel,
                       int font_size) {
    if (db == NULL || db->conn == NULL || username == NULL || is_debug_username(username)) {
        return 0;
    }
    const char *sql =
        "UPDATE users SET win_x_rel = ?1, win_y_rel = ?2, win_w_rel = ?3, "
        "win_h_rel = ?4, win_font_size = ?5 WHERE username = ?6;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_double(stmt, 1, x_rel);
    sqlite3_bind_double(stmt, 2, y_rel);
    sqlite3_bind_double(stmt, 3, w_rel);
    sqlite3_bind_double(stmt, 4, h_rel);
    sqlite3_bind_int(stmt, 5, font_size);
    sqlite3_bind_text(stmt, 6, username, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

int ds_db_get_geometry(DsDatabase *db, const char *username,
                       int *out_has_geom, double *out_x_rel, double *out_y_rel,
                       double *out_w_rel, double *out_h_rel, int *out_font_size) {
    if (out_has_geom != NULL) *out_has_geom = 0;
    if (out_x_rel != NULL) *out_x_rel = 0.0;
    if (out_y_rel != NULL) *out_y_rel = 0.0;
    if (out_w_rel != NULL) *out_w_rel = 0.0;
    if (out_h_rel != NULL) *out_h_rel = 0.0;
    if (out_font_size != NULL) *out_font_size = 0;

    if (db == NULL || db->conn == NULL || username == NULL || is_debug_username(username)) {
        return -1;
    }
    const char *sql =
        "SELECT win_x_rel, win_y_rel, win_w_rel, win_h_rel, win_font_size "
        "FROM users WHERE username = ?1;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, username, -1, SQLITE_TRANSIENT);
    int rc = -1;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        double xr = sqlite3_column_double(stmt, 0);
        double yr = sqlite3_column_double(stmt, 1);
        double wr = sqlite3_column_double(stmt, 2);
        double hr = sqlite3_column_double(stmt, 3);
        int fs = sqlite3_column_int(stmt, 4);
        if (xr >= 0.0 && yr >= 0.0 && wr > 0.0 && hr > 0.0) {
            if (out_has_geom != NULL) *out_has_geom = 1;
            if (out_x_rel != NULL) *out_x_rel = xr;
            if (out_y_rel != NULL) *out_y_rel = yr;
            if (out_w_rel != NULL) *out_w_rel = wr;
            if (out_h_rel != NULL) *out_h_rel = hr;
        }
        if (out_font_size != NULL) {
            *out_font_size = fs;
        }
        rc = 0;
    }
    sqlite3_finalize(stmt);
    return rc;
}

int ds_db_set_pubkey(DsDatabase *db, const char *username, const char *pubkey_hex) {
    if (db == NULL || db->conn == NULL || username == NULL || pubkey_hex == NULL ||
        is_debug_username(username)) {
        return 0;
    }
    const char *sql = "UPDATE users SET pubkey = ?1 WHERE username = ?2;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, pubkey_hex, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, username, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

int ds_db_get_pubkey(DsDatabase *db, const char *username, char *out_hex, size_t out_size) {
    if (out_hex != NULL && out_size > 0) {
        out_hex[0] = '\0';
    }
    if (db == NULL || db->conn == NULL || username == NULL || out_hex == NULL ||
        out_size == 0 || is_debug_username(username)) {
        return -1;
    }
    const char *sql = "SELECT pubkey FROM users WHERE username = ?1;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, username, -1, SQLITE_TRANSIENT);
    int found = 0;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        const char *pk = (const char *)sqlite3_column_text(stmt, 0);
        if (pk != NULL && pk[0] != '\0') {
            snprintf(out_hex, out_size, "%s", pk);
            found = 1;
        }
    }
    sqlite3_finalize(stmt);
    return found ? 0 : -1;
}

long ds_db_save_dm(DsDatabase *db, const char *sender, const char *receiver,
                   const char *text, time_t ts) {
    if (db == NULL || db->conn == NULL || sender == NULL || receiver == NULL || text == NULL) {
        return 0;
    }
    if (is_debug_username(sender) || is_debug_username(receiver)) {
        return 0;
    }
    const char *sql =
        "INSERT INTO messages (sender, receiver, text, created_at) "
        "VALUES (?1, ?2, ?3, ?4);";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, sender, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, receiver, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, text, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 4, (sqlite3_int64)ts);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? (long)sqlite3_last_insert_rowid(db->conn) : -1;
}

static int db_load_dm_history_impl(DsDatabase *db, const char *username, const char *peer_filter,
                                   int max_count, struct db_msg_record *fixed_out,
                                   struct db_msg_record **dyn_out, int *out_count) {
    if (out_count != NULL) *out_count = 0;
    if (dyn_out != NULL) *dyn_out = NULL;
    if (db == NULL || db->conn == NULL || username == NULL || is_debug_username(username)) {
        return 0;
    }
    if (dyn_out == NULL && (fixed_out == NULL || max_count <= 0)) {
        return 0;
    }

    const char *sql_all =
        "SELECT id, sender, receiver, text, created_at, is_read, is_edited FROM ("
        "  SELECT id, sender, receiver, text, created_at, is_read, is_edited FROM messages "
        "  WHERE (sender = ?1 AND deleted_by_sender = 0) "
        "     OR (receiver = ?1 AND deleted_by_receiver = 0) "
        "  ORDER BY id DESC LIMIT ?2"
        ") ORDER BY id ASC;";

    const char *sql_peer =
        "SELECT id, sender, receiver, text, created_at, is_read, is_edited FROM ("
        "  SELECT id, sender, receiver, text, created_at, is_read, is_edited FROM messages "
        "  WHERE (sender = ?1 AND receiver = ?2 AND deleted_by_sender = 0) "
        "     OR (receiver = ?1 AND sender = ?2 AND deleted_by_receiver = 0) "
        "  ORDER BY id DESC LIMIT ?3"
        ") ORDER BY id ASC;";

    int has_peer = (peer_filter != NULL && peer_filter[0] != '\0');
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, has_peer ? sql_peer : sql_all, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }

    int sql_limit = (max_count > 0) ? max_count : -1;
    sqlite3_bind_text(stmt, 1, username, -1, SQLITE_TRANSIENT);
    if (has_peer) {
        sqlite3_bind_text(stmt, 2, peer_filter, -1, SQLITE_TRANSIENT);
        sqlite3_bind_int(stmt, 3, sql_limit);
    } else {
        sqlite3_bind_int(stmt, 2, sql_limit);
    }

    struct db_msg_record *arr = fixed_out;
    int cap = (dyn_out == NULL) ? max_count : 0;
    int count = 0;

    while ((dyn_out != NULL || count < cap) && sqlite3_step(stmt) == SQLITE_ROW) {
        sqlite3_int64 msg_id = sqlite3_column_int64(stmt, 0);
        const char *sender = (const char *)sqlite3_column_text(stmt, 1);
        const char *receiver = (const char *)sqlite3_column_text(stmt, 2);
        const char *text = (const char *)sqlite3_column_text(stmt, 3);
        sqlite3_int64 ts = sqlite3_column_int64(stmt, 4);
        int is_read = sqlite3_column_int(stmt, 5);
        int is_edited = sqlite3_column_int(stmt, 6);

        if (sender == NULL || receiver == NULL || text == NULL) {
            continue;
        }
        if (dyn_out != NULL && count >= cap) {
            struct db_msg_record *nb = ds_grow_array(arr, &cap, count + 1, 32, sizeof(*arr));
            if (nb == NULL) {
                free(arr);
                sqlite3_finalize(stmt);
                return -1;
            }
            arr = nb;
        }
        const char *peer = (strcmp(sender, username) == 0) ? receiver : sender;
        memset(&arr[count], 0, sizeof(arr[count]));
        arr[count].id = (long)msg_id;
        arr[count].is_room = 0;
        arr[count].is_unread = (is_read == 0) ? 1 : 0;
        arr[count].is_edited = (is_edited != 0) ? 1 : 0;
        snprintf(arr[count].peer, sizeof(arr[count].peer), "%.*s", MAX_NAME - 1, peer);
        snprintf(arr[count].sender, sizeof(arr[count].sender), "%.*s", MAX_NAME - 1, sender);
        copy_utf8_safe(arr[count].text, sizeof(arr[count].text), text);
        arr[count].timestamp = (long)ts;
        count++;
    }

    sqlite3_finalize(stmt);
    if (dyn_out != NULL) {
        *dyn_out = arr;
    }
    if (out_count != NULL) {
        *out_count = count;
    }
    return count;
}

int ds_db_load_dm_history(DsDatabase *db, const char *username, const char *peer_filter,
                          struct db_msg_record *out, int max_count) {
    int count = 0;
    if (db_load_dm_history_impl(db, username, peer_filter, max_count, out, NULL, &count) < 0) {
        return 0;
    }
    return count;
}

int ds_db_load_dm_history_dyn(DsDatabase *db, const char *username, const char *peer_filter,
                              int max_count, struct db_msg_record **out, int *out_count) {
    return (db_load_dm_history_impl(db, username, peer_filter, max_count, NULL, out, out_count) < 0) ? -1 : 0;
}

static int db_collect_files_by_query(DsDatabase *db, const char *sql,
                                     const char *p1, const char *p2,
                                     char (**out_arr)[96], int *out_cnt) {
    *out_arr = NULL;
    *out_cnt = 0;
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, p1, -1, SQLITE_TRANSIENT);
    if (p2 != NULL) {
        sqlite3_bind_text(stmt, 2, p2, -1, SQLITE_TRANSIENT);
    }
    char (*arr)[96] = NULL;
    int cap = 0;
    int cnt = 0;
    while (sqlite3_step(stmt) == SQLITE_ROW) {
        const char *name = (const char *)sqlite3_column_text(stmt, 0);
        if (name == NULL || name[0] == '\0') {
            continue;
        }
        if (cnt >= cap) {
            char (*nb)[96] = ds_grow_array(arr, &cap, cnt + 1, 8, sizeof(*arr));
            if (nb == NULL) {
                free(arr);
                sqlite3_finalize(stmt);
                return -1;
            }
            arr = nb;
        }
        snprintf(arr[cnt], sizeof(arr[cnt]), "%.*s", 95, name);
        cnt++;
    }
    sqlite3_finalize(stmt);
    *out_arr = arr;
    *out_cnt = cnt;
    return 0;
}

int ds_db_delete_dm_for_user(DsDatabase *db, const char *username, const char *peer,
                             char (**purged_files_out)[96], int *purged_count_out) {
    if (purged_files_out != NULL) *purged_files_out = NULL;
    if (purged_count_out != NULL) *purged_count_out = 0;
    if (db == NULL || db->conn == NULL || username == NULL || peer == NULL || peer[0] == '\0') {
        return 0;
    }
    if (is_debug_username(username)) {
        return 0;
    }
    if (sqlite3_exec(db->conn, "BEGIN IMMEDIATE;", NULL, NULL, NULL) != SQLITE_OK) {
        return -1;
    }

    int ok = 1;
    sqlite3_stmt *stmt = NULL;
    char (*purged)[96] = NULL;
    int purged_cnt = 0;

    const char *sql1 = "UPDATE messages SET deleted_by_sender = 1 WHERE sender = ?1 AND receiver = ?2;";
    if (sqlite3_prepare_v2(db->conn, sql1, -1, &stmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(stmt, 1, username, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(stmt, 2, peer, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) != SQLITE_DONE) {
            ok = 0;
        }
        sqlite3_finalize(stmt);
    } else {
        ok = 0;
    }

    if (ok) {
        const char *sql2 = "UPDATE messages SET deleted_by_receiver = 1 WHERE receiver = ?1 AND sender = ?2;";
        if (sqlite3_prepare_v2(db->conn, sql2, -1, &stmt, NULL) == SQLITE_OK) {
            sqlite3_bind_text(stmt, 1, username, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 2, peer, -1, SQLITE_TRANSIENT);
            if (sqlite3_step(stmt) != SQLITE_DONE) {
                ok = 0;
            }
            sqlite3_finalize(stmt);
        } else {
            ok = 0;
        }
    }

    if (ok) {
        if (sqlite3_exec(db->conn, "DELETE FROM messages WHERE deleted_by_sender = 1 AND deleted_by_receiver = 1;",
                         NULL, NULL, NULL) != SQLITE_OK) {
            ok = 0;
        }
    }

    if (ok) {
        int remaining = 0;
        const char *sql_cnt =
            "SELECT COUNT(*) FROM messages "
            "WHERE (sender = ?1 AND receiver = ?2) OR (sender = ?2 AND receiver = ?1);";
        if (sqlite3_prepare_v2(db->conn, sql_cnt, -1, &stmt, NULL) == SQLITE_OK) {
            sqlite3_bind_text(stmt, 1, username, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 2, peer, -1, SQLITE_TRANSIENT);
            if (sqlite3_step(stmt) == SQLITE_ROW) {
                remaining = sqlite3_column_int(stmt, 0);
            } else {
                ok = 0;
            }
            sqlite3_finalize(stmt);
        } else {
            ok = 0;
        }

        if (ok && remaining == 0) {
            const char *sql_sel_files =
                "SELECT stored_name FROM files "
                "WHERE is_room = 0 AND ((owner = ?1 AND target = ?2) OR (owner = ?2 AND target = ?1));";
            if (purged_files_out != NULL &&
                db_collect_files_by_query(db, sql_sel_files, username, peer, &purged, &purged_cnt) != 0) {
                ok = 0;
            }
            if (ok) {
                const char *sql_del_files =
                    "DELETE FROM files "
                    "WHERE is_room = 0 AND ((owner = ?1 AND target = ?2) OR (owner = ?2 AND target = ?1));";
                if (sqlite3_prepare_v2(db->conn, sql_del_files, -1, &stmt, NULL) == SQLITE_OK) {
                    sqlite3_bind_text(stmt, 1, username, -1, SQLITE_TRANSIENT);
                    sqlite3_bind_text(stmt, 2, peer, -1, SQLITE_TRANSIENT);
                    if (sqlite3_step(stmt) != SQLITE_DONE) {
                        ok = 0;
                    }
                    sqlite3_finalize(stmt);
                } else {
                    ok = 0;
                }
            }
        }
    }

    if (ok && sqlite3_exec(db->conn, "COMMIT;", NULL, NULL, NULL) == SQLITE_OK) {
        if (purged_files_out != NULL) *purged_files_out = purged;
        else free(purged);
        if (purged_count_out != NULL) *purged_count_out = purged_cnt;
        return 0;
    }
    free(purged);
    sqlite3_exec(db->conn, "ROLLBACK;", NULL, NULL, NULL);
    return -1;
}

int ds_db_mark_dm_read(DsDatabase *db, const char *username, const char *peer) {
    if (db == NULL || db->conn == NULL || username == NULL || peer == NULL ||
        peer[0] == '\0' || is_debug_username(username)) {
        return 0;
    }
    const char *sql = "UPDATE messages SET is_read = 1 WHERE receiver = ?1 AND sender = ?2 AND is_read = 0;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, username, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, peer, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? sqlite3_changes(db->conn) : -1;
}

int ds_db_mark_dm_msg_read(DsDatabase *db, const char *receiver, const char *sender, long msg_id) {
    if (db == NULL || db->conn == NULL || receiver == NULL || sender == NULL ||
        receiver[0] == '\0' || sender[0] == '\0' || msg_id <= 0 ||
        is_debug_username(receiver) || is_debug_username(sender)) {
        return 0;
    }
    const char *sql =
        "UPDATE messages SET is_read = 1 "
        "WHERE id = ?1 AND receiver = ?2 AND sender = ?3 AND is_read = 0;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)msg_id);
    sqlite3_bind_text(stmt, 2, receiver, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, sender, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? sqlite3_changes(db->conn) : -1;
}

int ds_db_room_add_member(DsDatabase *db, const char *room, const char *username) {
    if (db == NULL || db->conn == NULL || room == NULL || username == NULL || is_debug_username(username)) {
        return 0;
    }
    const char *sql = "INSERT OR IGNORE INTO room_members (room, username) VALUES (?1, ?2);";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, room, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, username, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

int ds_db_room_remove_member(DsDatabase *db, const char *room, const char *username) {
    if (db == NULL || db->conn == NULL || room == NULL || username == NULL || is_debug_username(username)) {
        return 0;
    }
    const char *sql = "DELETE FROM room_members WHERE room = ?1 AND username = ?2;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, room, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, username, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

static int db_load_names_impl(DsDatabase *db, const char *sql, const char *key,
                              char fixed_out[][MAX_NAME], int max_items,
                              char (**dyn_out)[MAX_NAME], int *out_count) {
    if (out_count != NULL) *out_count = 0;
    if (dyn_out != NULL) *dyn_out = NULL;
    if (db == NULL || db->conn == NULL || key == NULL || key[0] == '\0') {
        return 0;
    }
    if (dyn_out == NULL && (fixed_out == NULL || max_items <= 0)) {
        return 0;
    }
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, key, -1, SQLITE_TRANSIENT);

    char (*arr)[MAX_NAME] = fixed_out;
    int cap = (dyn_out == NULL) ? max_items : 0;
    int count = 0;
    while ((dyn_out != NULL || count < cap) && sqlite3_step(stmt) == SQLITE_ROW) {
        const char *val = (const char *)sqlite3_column_text(stmt, 0);
        if (val != NULL && val[0] != '\0') {
            if (dyn_out != NULL && count >= cap) {
                char (*nb)[MAX_NAME] = ds_grow_array(arr, &cap, count + 1, 16, sizeof(*arr));
                if (nb == NULL) {
                    free(arr);
                    sqlite3_finalize(stmt);
                    return -1;
                }
                arr = nb;
            }
            snprintf(arr[count], MAX_NAME, "%.*s", MAX_NAME - 1, val);
            count++;
        }
    }
    sqlite3_finalize(stmt);
    if (dyn_out != NULL) {
        *dyn_out = arr;
    }
    if (out_count != NULL) {
        *out_count = count;
    }
    return count;
}

int ds_db_load_user_rooms_dyn(DsDatabase *db, const char *username,
                              char (**rooms_out)[MAX_NAME], int *out_count) {
    if (rooms_out != NULL) *rooms_out = NULL;
    if (out_count != NULL) *out_count = 0;
    if (is_debug_username(username)) {
        return 0;
    }
    return (db_load_names_impl(db, "SELECT room FROM room_members WHERE username = ?1 ORDER BY room ASC;",
                               username, NULL, 0, rooms_out, out_count) < 0) ? -1 : 0;
}

long ds_db_save_room_msg(DsDatabase *db, const char *room, const char *sender,
                         const char *text, time_t ts) {
    if (db == NULL || db->conn == NULL || room == NULL || sender == NULL || text == NULL) {
        return 0;
    }
    if (is_debug_username(sender)) {
        return 0;
    }
    const char *sql =
        "INSERT INTO room_messages (room, sender, text, created_at) "
        "VALUES (?1, ?2, ?3, ?4);";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, room, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, sender, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, text, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 4, (sqlite3_int64)ts);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? (long)sqlite3_last_insert_rowid(db->conn) : -1;
}

static int db_load_room_history_impl(DsDatabase *db, const char *room, const char *username,
                                     int max_count, struct db_msg_record *fixed_out,
                                     struct db_msg_record **dyn_out, int *out_count) {
    if (out_count != NULL) *out_count = 0;
    if (dyn_out != NULL) *dyn_out = NULL;
    if (db == NULL || db->conn == NULL || room == NULL || username == NULL ||
        is_debug_username(username)) {
        return 0;
    }
    if (dyn_out == NULL && (fixed_out == NULL || max_count <= 0)) {
        return 0;
    }

    sqlite3_int64 cleared_at = -1;
    sqlite3_int64 cleared_after_id = -1;
    sqlite3_stmt *cstmt = NULL;
    if (sqlite3_prepare_v2(db->conn,
                           "SELECT cleared_at, cleared_after_msg_id FROM room_cleared WHERE room = ?1 AND username = ?2;",
                           -1, &cstmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(cstmt, 1, room, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(cstmt, 2, username, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(cstmt) == SQLITE_ROW) {
            cleared_at = sqlite3_column_int64(cstmt, 0);
            cleared_after_id = sqlite3_column_int64(cstmt, 1);
        }
        sqlite3_finalize(cstmt);
    }

    sqlite3_int64 last_read_id = 0;
    sqlite3_stmt *rstmt = NULL;
    if (sqlite3_prepare_v2(db->conn, "SELECT last_read_id FROM room_read WHERE room = ?1 AND username = ?2;",
                           -1, &rstmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(rstmt, 1, room, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(rstmt, 2, username, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(rstmt) == SQLITE_ROW) {
            last_read_id = sqlite3_column_int64(rstmt, 0);
        }
        sqlite3_finalize(rstmt);
    }

    const char *sql =
        "SELECT id, sender, text, created_at, is_edited FROM ("
        "  SELECT id, sender, text, created_at, is_edited FROM room_messages "
        "  WHERE room = ?1 AND ((?2 >= 0 AND id > ?2) OR (?2 < 0 AND created_at > ?3)) "
        "  ORDER BY id DESC LIMIT ?4"
        ") ORDER BY id ASC;";

    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, room, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 2, cleared_after_id);
    sqlite3_bind_int64(stmt, 3, cleared_at);
    sqlite3_bind_int(stmt, 4, (max_count > 0) ? max_count : -1);

    struct db_msg_record *arr = fixed_out;
    int cap = (dyn_out == NULL) ? max_count : 0;
    int count = 0;
    while ((dyn_out != NULL || count < cap) && sqlite3_step(stmt) == SQLITE_ROW) {
        sqlite3_int64 msg_id = sqlite3_column_int64(stmt, 0);
        const char *sender = (const char *)sqlite3_column_text(stmt, 1);
        const char *text = (const char *)sqlite3_column_text(stmt, 2);
        sqlite3_int64 ts = sqlite3_column_int64(stmt, 3);
        int is_edited = sqlite3_column_int(stmt, 4);
        if (sender == NULL || text == NULL) {
            continue;
        }
        if (dyn_out != NULL && count >= cap) {
            struct db_msg_record *nb = ds_grow_array(arr, &cap, count + 1, 32, sizeof(*arr));
            if (nb == NULL) {
                free(arr);
                sqlite3_finalize(stmt);
                return -1;
            }
            arr = nb;
        }
        memset(&arr[count], 0, sizeof(arr[count]));
        arr[count].is_room = 1;
        arr[count].id = (long)msg_id;
        arr[count].is_unread = (strcmp(sender, username) != 0 && msg_id > last_read_id) ? 1 : 0;
        arr[count].is_edited = (is_edited != 0) ? 1 : 0;
        snprintf(arr[count].peer, sizeof(arr[count].peer), "%.*s", MAX_NAME - 1, room);
        snprintf(arr[count].sender, sizeof(arr[count].sender), "%.*s", MAX_NAME - 1, sender);
        copy_utf8_safe(arr[count].text, sizeof(arr[count].text), text);
        arr[count].timestamp = (long)ts;
        count++;
    }

    sqlite3_finalize(stmt);
    if (dyn_out != NULL) {
        *dyn_out = arr;
    }
    if (out_count != NULL) {
        *out_count = count;
    }
    return count;
}

int ds_db_load_room_history_dyn(DsDatabase *db, const char *room, const char *username,
                                int max_count, struct db_msg_record **out, int *out_count) {
    return (db_load_room_history_impl(db, room, username, max_count, NULL, out, out_count) < 0) ? -1 : 0;
}

static int db_exec_delete_by_room(DsDatabase *db, const char *sql, const char *room) {
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, room, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

int ds_db_delete_room_for_user(DsDatabase *db, const char *username, const char *room,
                               int remaining_active_members,
                               char (**purged_files_out)[96], int *purged_count_out) {
    if (purged_files_out != NULL) *purged_files_out = NULL;
    if (purged_count_out != NULL) *purged_count_out = 0;
    if (db == NULL || db->conn == NULL || username == NULL || room == NULL || room[0] == '\0') {
        return 0;
    }
    if (is_debug_username(username)) {
        return 0;
    }
    if (sqlite3_exec(db->conn, "BEGIN IMMEDIATE;", NULL, NULL, NULL) != SQLITE_OK) {
        return -1;
    }

    int ok = 1;
    if (ds_db_room_remove_member(db, room, username) != 0) {
        ok = 0;
    }

    sqlite3_stmt *stmt = NULL;
    sqlite3_int64 max_msg_id = 0;
    if (ok) {
        if (sqlite3_prepare_v2(db->conn, "SELECT COALESCE(MAX(id), 0) FROM room_messages WHERE room = ?1;",
                               -1, &stmt, NULL) == SQLITE_OK) {
            sqlite3_bind_text(stmt, 1, room, -1, SQLITE_TRANSIENT);
            if (sqlite3_step(stmt) == SQLITE_ROW) {
                max_msg_id = sqlite3_column_int64(stmt, 0);
            } else {
                ok = 0;
            }
            sqlite3_finalize(stmt);
        } else {
            ok = 0;
        }
    }

    if (ok) {
        const char *sql_clr =
            "INSERT OR REPLACE INTO room_cleared (room, username, cleared_at, cleared_after_msg_id) "
            "VALUES (?1, ?2, ?3, ?4);";
        if (sqlite3_prepare_v2(db->conn, sql_clr, -1, &stmt, NULL) == SQLITE_OK) {
            sqlite3_bind_text(stmt, 1, room, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 2, username, -1, SQLITE_TRANSIENT);
            sqlite3_bind_int64(stmt, 3, (sqlite3_int64)time(NULL));
            sqlite3_bind_int64(stmt, 4, max_msg_id);
            if (sqlite3_step(stmt) != SQLITE_DONE) {
                ok = 0;
            }
            sqlite3_finalize(stmt);
        } else {
            ok = 0;
        }
    }

    int db_members = 0;
    if (ok) {
        if (sqlite3_prepare_v2(db->conn, "SELECT COUNT(*) FROM room_members WHERE room = ?1;",
                               -1, &stmt, NULL) == SQLITE_OK) {
            sqlite3_bind_text(stmt, 1, room, -1, SQLITE_TRANSIENT);
            if (sqlite3_step(stmt) == SQLITE_ROW) {
                db_members = sqlite3_column_int(stmt, 0);
            } else {
                ok = 0;
            }
            sqlite3_finalize(stmt);
        } else {
            ok = 0;
        }
    }

    char (*purged)[96] = NULL;
    int purged_cnt = 0;
    if (ok && db_members == 0 && remaining_active_members <= 0) {
        if (purged_files_out != NULL &&
            db_collect_files_by_query(db, "SELECT stored_name FROM files WHERE is_room = 1 AND target = ?1;",
                                      room, NULL, &purged, &purged_cnt) != 0) {
            ok = 0;
        }
        if (ok &&
            (db_exec_delete_by_room(db, "DELETE FROM room_messages WHERE room = ?1;", room) != 0 ||
             db_exec_delete_by_room(db, "DELETE FROM room_cleared WHERE room = ?1;", room) != 0 ||
             db_exec_delete_by_room(db, "DELETE FROM room_read WHERE room = ?1;", room) != 0 ||
             db_exec_delete_by_room(db, "DELETE FROM room_meta WHERE room = ?1;", room) != 0 ||
             db_exec_delete_by_room(db, "DELETE FROM files WHERE is_room = 1 AND target = ?1;", room) != 0)) {
            ok = 0;
        }
    }

    if (ok && sqlite3_exec(db->conn, "COMMIT;", NULL, NULL, NULL) == SQLITE_OK) {
        if (purged_files_out != NULL) *purged_files_out = purged;
        else free(purged);
        if (purged_count_out != NULL) *purged_count_out = purged_cnt;
        return 0;
    }
    free(purged);
    sqlite3_exec(db->conn, "ROLLBACK;", NULL, NULL, NULL);
    return -1;
}

int ds_db_mark_room_read(DsDatabase *db, const char *username, const char *room) {
    if (db == NULL || db->conn == NULL || username == NULL || room == NULL ||
        room[0] == '\0' || is_debug_username(username)) {
        return 0;
    }
    sqlite3_int64 max_id = 0;
    sqlite3_stmt *mstmt = NULL;
    if (sqlite3_prepare_v2(db->conn, "SELECT COALESCE(MAX(id), 0) FROM room_messages WHERE room = ?1;",
                           -1, &mstmt, NULL) == SQLITE_OK) {
        sqlite3_bind_text(mstmt, 1, room, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(mstmt) == SQLITE_ROW) {
            max_id = sqlite3_column_int64(mstmt, 0);
        }
        sqlite3_finalize(mstmt);
    }
    const char *sql =
        "INSERT OR REPLACE INTO room_read (room, username, last_read_id) VALUES (?1, ?2, ?3);";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, room, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, username, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 3, max_id);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

int ds_db_edit_message(DsDatabase *db, int is_room, long msg_id,
                       const char *sender, const char *target, const char *new_text) {
    if (db == NULL || db->conn == NULL || msg_id <= 0 || sender == NULL ||
        target == NULL || target[0] == '\0' || new_text == NULL || new_text[0] == '\0') {
        return 0;
    }
    if (is_debug_username(sender)) {
        return 0;
    }
    const char *sql = is_room
        ? "UPDATE room_messages SET text = ?1, is_edited = 1 WHERE id = ?2 AND sender = ?3 AND room = ?4;"
        : "UPDATE messages SET text = ?1, is_edited = 1 WHERE id = ?2 AND sender = ?3 AND receiver = ?4;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, new_text, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 2, (sqlite3_int64)msg_id);
    sqlite3_bind_text(stmt, 3, sender, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, target, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? sqlite3_changes(db->conn) : -1;
}

int ds_db_get_message_text(DsDatabase *db, int is_room, long msg_id,
                           const char *sender, const char *target,
                           char *out_text, size_t out_size) {
    if (out_text != NULL && out_size > 0) {
        out_text[0] = '\0';
    }
    if (db == NULL || db->conn == NULL || msg_id <= 0 || sender == NULL ||
        target == NULL || target[0] == '\0' || out_text == NULL || out_size == 0) {
        return -1;
    }
    if (is_debug_username(sender)) {
        return -1;
    }
    const char *sql = is_room
        ? "SELECT text FROM room_messages WHERE id = ?1 AND sender = ?2 AND room = ?3;"
        : "SELECT text FROM messages WHERE id = ?1 AND sender = ?2 AND receiver = ?3;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)msg_id);
    sqlite3_bind_text(stmt, 2, sender, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, target, -1, SQLITE_TRANSIENT);
    int found = 0;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        const char *txt = (const char *)sqlite3_column_text(stmt, 0);
        if (txt != NULL) {
            copy_utf8_safe(out_text, out_size, txt);
            found = 1;
        }
    }
    sqlite3_finalize(stmt);
    return found ? 0 : -1;
}

int ds_db_delete_message(DsDatabase *db, int is_room, long msg_id,
                         const char *sender, const char *target) {
    if (db == NULL || db->conn == NULL || msg_id <= 0 || sender == NULL ||
        target == NULL || target[0] == '\0') {
        return 0;
    }
    if (is_debug_username(sender)) {
        return 0;
    }
    const char *sql = is_room
        ? "DELETE FROM room_messages WHERE id = ?1 AND sender = ?2 AND room = ?3;"
        : "DELETE FROM messages WHERE id = ?1 AND sender = ?2 AND receiver = ?3;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_int64(stmt, 1, (sqlite3_int64)msg_id);
    sqlite3_bind_text(stmt, 2, sender, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 3, target, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? sqlite3_changes(db->conn) : -1;
}

int ds_db_room_ensure_meta(DsDatabase *db, const char *room, const char *default_owner) {
    if (db == NULL || db->conn == NULL || room == NULL || room[0] == '\0') {
        return 0;
    }
    const char *owner = (default_owner != NULL) ? default_owner : "";
    sqlite3_stmt *stmt = NULL;
    const char *sql_ins =
        "INSERT OR IGNORE INTO room_meta (room, owner, topic, pinned_text) "
        "VALUES (?1, ?2, '', '');";
    if (sqlite3_prepare_v2(db->conn, sql_ins, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, room, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, owner, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (owner[0] != '\0') {
        const char *sql_upd =
            "UPDATE room_meta SET owner = ?1 WHERE room = ?2 AND owner = '';";
        if (sqlite3_prepare_v2(db->conn, sql_upd, -1, &stmt, NULL) == SQLITE_OK) {
            sqlite3_bind_text(stmt, 1, owner, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(stmt, 2, room, -1, SQLITE_TRANSIENT);
            sqlite3_step(stmt);
            sqlite3_finalize(stmt);
        }
    }
    return (rc == SQLITE_DONE) ? 0 : -1;
}

int ds_db_room_get_meta(DsDatabase *db, const char *room, struct db_room_meta *out) {
    if (out != NULL) {
        memset(out, 0, sizeof(*out));
    }
    if (db == NULL || db->conn == NULL || room == NULL || room[0] == '\0' || out == NULL) {
        return -1;
    }
    const char *sql = "SELECT owner, topic, pinned_text FROM room_meta WHERE room = ?1;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, room, -1, SQLITE_TRANSIENT);
    int found = 0;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        const char *o = (const char *)sqlite3_column_text(stmt, 0);
        const char *t = (const char *)sqlite3_column_text(stmt, 1);
        const char *p = (const char *)sqlite3_column_text(stmt, 2);
        if (o != NULL) {
            snprintf(out->owner, sizeof(out->owner), "%.*s", MAX_NAME - 1, o);
        }
        if (t != NULL) {
            copy_utf8_safe(out->topic, sizeof(out->topic), t);
        }
        if (p != NULL) {
            copy_utf8_safe(out->pinned_text, sizeof(out->pinned_text), p);
        }
        found = 1;
    }
    sqlite3_finalize(stmt);
    return found ? 0 : -1;
}

int ds_db_room_set_owner(DsDatabase *db, const char *room, const char *new_owner) {
    if (db == NULL || db->conn == NULL || room == NULL || room[0] == '\0' || new_owner == NULL) {
        return -1;
    }
    ds_db_room_ensure_meta(db, room, new_owner);
    const char *sql = "UPDATE room_meta SET owner = ?1 WHERE room = ?2;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, new_owner, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, room, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

int ds_db_room_set_topic(DsDatabase *db, const char *room, const char *topic) {
    if (db == NULL || db->conn == NULL || room == NULL || room[0] == '\0') {
        return -1;
    }
    ds_db_room_ensure_meta(db, room, "");
    const char *sql = "UPDATE room_meta SET topic = ?1 WHERE room = ?2;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, topic != NULL ? topic : "", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, room, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

int ds_db_room_set_pin(DsDatabase *db, const char *room, const char *pinned_text) {
    if (db == NULL || db->conn == NULL || room == NULL || room[0] == '\0') {
        return -1;
    }
    ds_db_room_ensure_meta(db, room, "");
    const char *sql = "UPDATE room_meta SET pinned_text = ?1 WHERE room = ?2;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, pinned_text != NULL ? pinned_text : "", -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 2, room, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

int ds_db_room_load_members_dyn(DsDatabase *db, const char *room,
                                char (**members_out)[MAX_NAME], int *out_count) {
    return (db_load_names_impl(db, "SELECT username FROM room_members WHERE room = ?1 ORDER BY username ASC;",
                               room, NULL, 0, members_out, out_count) < 0) ? -1 : 0;
}

int ds_db_register_file(DsDatabase *db, const char *stored_name, int is_room,
                        const char *owner, const char *target,
                        size_t file_size, time_t ts) {
    if (db == NULL || db->conn == NULL || stored_name == NULL || stored_name[0] == '\0' ||
        owner == NULL || owner[0] == '\0' || target == NULL || target[0] == '\0') {
        return -1;
    }
    const char *sql =
        "INSERT OR REPLACE INTO files (stored_name, is_room, owner, target, file_size, created_at) "
        "VALUES (?1, ?2, ?3, ?4, ?5, ?6);";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, stored_name, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int(stmt, 2, is_room ? 1 : 0);
    sqlite3_bind_text(stmt, 3, owner, -1, SQLITE_TRANSIENT);
    sqlite3_bind_text(stmt, 4, target, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 5, (sqlite3_int64)file_size);
    sqlite3_bind_int64(stmt, 6, (sqlite3_int64)ts);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

int ds_db_get_upload_usage(DsDatabase *db, const char *owner,
                           uint64_t *user_bytes_out, uint64_t *total_bytes_out) {
    if (user_bytes_out != NULL) *user_bytes_out = 0;
    if (total_bytes_out != NULL) *total_bytes_out = 0;
    if (db == NULL || db->conn == NULL) {
        return -1;
    }
    sqlite3_stmt *stmt = NULL;
    if (total_bytes_out != NULL) {
        if (sqlite3_prepare_v2(db->conn, "SELECT COALESCE(SUM(file_size), 0) FROM files;",
                               -1, &stmt, NULL) != SQLITE_OK) {
            return -1;
        }
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            sqlite3_int64 v = sqlite3_column_int64(stmt, 0);
            *total_bytes_out = (v > 0) ? (uint64_t)v : 0;
        }
        sqlite3_finalize(stmt);
    }
    if (user_bytes_out != NULL && owner != NULL && owner[0] != '\0') {
        if (sqlite3_prepare_v2(db->conn, "SELECT COALESCE(SUM(file_size), 0) FROM files WHERE owner = ?1;",
                               -1, &stmt, NULL) != SQLITE_OK) {
            return -1;
        }
        sqlite3_bind_text(stmt, 1, owner, -1, SQLITE_TRANSIENT);
        if (sqlite3_step(stmt) == SQLITE_ROW) {
            sqlite3_int64 v = sqlite3_column_int64(stmt, 0);
            *user_bytes_out = (v > 0) ? (uint64_t)v : 0;
        }
        sqlite3_finalize(stmt);
    }
    return 0;
}

int ds_db_delete_file_acl(DsDatabase *db, const char *stored_name) {
    if (db == NULL || db->conn == NULL || stored_name == NULL || stored_name[0] == '\0') {
        return -1;
    }
    const char *sql = "DELETE FROM files WHERE stored_name = ?1;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, stored_name, -1, SQLITE_TRANSIENT);
    int rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    return (rc == SQLITE_DONE) ? 0 : -1;
}

int ds_db_get_file_acl(DsDatabase *db, const char *stored_name, int *is_room_out,
                       char *owner_out, size_t owner_sz,
                       char *target_out, size_t target_sz) {
    if (is_room_out != NULL) {
        *is_room_out = 0;
    }
    if (owner_out != NULL && owner_sz > 0) {
        owner_out[0] = '\0';
    }
    if (target_out != NULL && target_sz > 0) {
        target_out[0] = '\0';
    }
    if (db == NULL || db->conn == NULL || stored_name == NULL || stored_name[0] == '\0') {
        return -1;
    }
    const char *sql = "SELECT is_room, owner, target FROM files WHERE stored_name = ?1;";
    sqlite3_stmt *stmt = NULL;
    if (sqlite3_prepare_v2(db->conn, sql, -1, &stmt, NULL) != SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_text(stmt, 1, stored_name, -1, SQLITE_TRANSIENT);
    int found = 0;
    if (sqlite3_step(stmt) == SQLITE_ROW) {
        int is_room = sqlite3_column_int(stmt, 0);
        const char *o = (const char *)sqlite3_column_text(stmt, 1);
        const char *t = (const char *)sqlite3_column_text(stmt, 2);
        if (o != NULL && t != NULL) {
            if (is_room_out != NULL) {
                *is_room_out = (is_room != 0) ? 1 : 0;
            }
            if (owner_out != NULL && owner_sz > 0) {
                snprintf(owner_out, owner_sz, "%.*s", (int)owner_sz - 1, o);
            }
            if (target_out != NULL && target_sz > 0) {
                snprintf(target_out, target_sz, "%.*s", (int)target_sz - 1, t);
            }
            found = 1;
        }
    }
    sqlite3_finalize(stmt);
    return found ? 0 : -1;
}
