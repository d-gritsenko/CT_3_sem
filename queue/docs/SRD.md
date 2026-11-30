# System Requirements Document (SRD) — DeepSpeak

**Версия:** 1.0  
**Дата:** 30.11.2026  
**Платформа:** Linux (Ubuntu, x86_64 / ARM64), C11/POSIX

---

## 1. Системная архитектура

DeepSpeak построен по клиент-серверной архитектуре с центральным процессом-арбитром и локальными клиентами, взаимодействующими через механизмы System V IPC.

```text
+-----------------------+       System V Message Queue (0660)      +------------------------+
|  GTK 3 Client         | <--------------------------------------> |                        |
|  (/usr/local/bin/     |       System V Shared Memory (0660)      |   DeepSpeak Arbiter    |
|   gui_client)         | <======================================> |   (/usr/local/bin/     |
+-----------------------+                                          |    extraq arbiter)     |
   | ~/.deepspeak/*.key (0600)                                     |   User: deepspeak      |
   | ~/.deepspeak/*.known_keys (0600)                              +-----------+------------+
   | ~/.deepspeak/*.conf (0600)                                                |
                                                                               v
+-----------------------+       System V Message Queue (0660)      +------------------------+
|  CLI Client           | <--------------------------------------> |  SQLite3 (WAL, 0600)   |
|  (extraq client)      |       System V Shared Memory (0660)      |  /var/lib/deepspeak/   |
+-----------------------+ <======================================> |   users.db, uploads/   |
                                                                   +------------------------+
```

### Основные модули

| Модуль | Назначение |
| :--- | :--- |
| `protocol.h` | Бинарный протокол (`struct qmsg`), перечень команд `CMD_*`, лимиты, безопасная работа со строками UTF-8 (`copy_utf8_safe`), хелперы `shm` (`shm_alloc_from_file`, `shm_save_to_file`), парсеры маркеров `[[FILE:...]]` и `[[REPLY:...]]`. |
| `config.h` / `config.c` | Загрузка конфигурации сервера (`DEEPSPEAK_CONF` → `./deepspeak.conf` → `/etc/deepspeak/deepspeak.conf`) и сохранение пользовательских настроек GUI (`~/.deepspeak/<user>.conf`). |
| `db.h` / `db.c` | Слой персистентности на SQLite3: схема БД, Argon2id-аутентификация, хранение сообщений, метаданных комнат, публичных ключей и ACL вложений. |
| `crypto.h` / `crypto.c` | Сквозное шифрование (libsodium), локальное хранилище ключей, пиннинг TOFU (`e2e_tofu_verify`, `e2e_tofu_trust`), расчёт отпечатков (`e2e_fingerprint`). |
| `extraq.c` | Процесс-арбитр (foreground / daemon), управление сессиями, маршрутизация сообщений, антифлуд, блокировка брутфорса, а также многопоточный CLI-клиент (`pthread`). |
| `gui_client.c` | Десктопный клиент на GTK 3 с фоновыми потоками приёма (`recv_worker`) и heartbeat/опроса (`heartbeat_worker`). |

---

## 2. Транспорт и бинарный протокол (`protocol.h`)

### 2.1. Параметры и ограничения

| Константа | Значение | Описание |
| :--- | :--- | :--- |
| `MAX_NAME` | `32` | Максимальная длина имени пользователя/комнаты (с `\0`) |
| `MAX_PASS` | `64` | Максимальная длина пароля (с `\0`) |
| `MAX_CLIENTS` | `64` | Максимум одновременно отслеживаемых слотов клиентов |
| `MAX_ROOMS` | `16` | Максимум активных комнат в памяти арбитра |
| `MAX_PENDING` | `128` | Размер офлайн-буфера (`chat_backlog.dat`) для debug-сессий |
| `MAX_TEXT` | `1024` | Размер текстового поля пакета `qmsg` (для E2EE DM полезная нагрузка ≤ ~719 байт) |
| `MAX_FILE_SIZE` | `8 МБ` | Максимальный размер одного вложения |
| `ARBITER_TYPE` | `1L` | Тип сообщения (`mtype`) для входящих запросов к арбитру |
| `REPLY_BASE` | `100000L` | Базовое смещение `mtype` для синхронных ответов клиентам (`REPLY_BASE + pid * 2`) |

### 2.2. Структура пакета `struct qmsg`

```c
struct qmsg {
    long mtype;
    int cmd;
    long sender_id;
    uint64_t session_token;
    long reply_type;
    long target_id;
    long msg_id;
    long timestamp;
    char name[MAX_NAME];
    char sender_name[MAX_NAME];
    char text[MAX_TEXT];
};
```

- **Control Plane:** передача команд, ответов, истории и текстовых сообщений через System V Message Queue (`msgsnd` / `msgrcv`).
- **Data Plane (вложения):** передача бинарного содержимого файлов через временный сегмент System V Shared Memory (`IPC_PRIVATE`), идентификатор `shmid` и размер файла передаются в `CMD_FILE_SEND` / `CMD_FILE_GET`. При чтении выполняется проверка `shmctl(shmid, IPC_STAT, &ds)` (`fsize <= ds.shm_segsz`), после чтения сегмент удаляется (`IPC_RMID`).

### 2.3. Команды протокола (`enum msg_cmd`)

- **Сессии и аутентификация:** `CMD_REGISTER`, `CMD_LOGIN`, `CMD_RECONNECT`, `CMD_LOGOUT`, `CMD_HEARTBEAT`, `CMD_REPLY`.
- **Личные сообщения и статусы:** `CMD_CHAT`, `CMD_STORE`, `CMD_ACK`, `CMD_TYPING`, `CMD_MARK_READ`, `CMD_MSG_EDIT`, `CMD_MSG_DELETE`, `CMD_DELETE_CHAT`.
- **История и каталог:** `CMD_HISTORY`, `CMD_HISTORY_ITEM`, `CMD_WHO`, `CMD_LOOKUP`, `CMD_SET_THEME`.
- **Комнаты:** `CMD_ROOM_JOIN`, `CMD_ROOM_LEAVE`, `CMD_ROOM_MSG`, `CMD_ROOM_LIST`, `CMD_ROOM_INFO`, `CMD_ROOM_KICK`, `CMD_ROOM_PIN`, `CMD_ROOM_TOPIC`, `CMD_DELETE_ROOM`.
- **Файлы и ключи E2EE:** `CMD_FILE_SEND`, `CMD_FILE_GET`, `CMD_PUBKEY_SET`, `CMD_PUBKEY_GET`.

---

## 3. Схема хранения данных (SQLite3)

База данных открывается в режиме `PRAGMA journal_mode=WAL` с `PRAGMA busy_timeout=5000` и правами `0600`. Все запросы параметризованы (`sqlite3_bind_*`).

| Таблица | Ключевые поля | Назначение |
| :--- | :--- | :--- |
| `users` | `id`, `username (UNIQUE)`, `salt`, `pass_hash`, `theme_id`, `pubkey`, `created_at` | Учётные записи, Argon2id-хеши, выбранная тема GUI, публичные ключи X25519 (hex). |
| `messages` | `id`, `sender`, `receiver`, `text`, `created_at`, `deleted_by_sender`, `deleted_by_receiver`, `is_read`, `is_edited` | История личных сообщений (текст хранится в виде `[[E2E:...]]` или файлового маркера). Индекс `idx_messages_pair(sender, receiver)`. |
| `room_messages` | `id`, `room`, `sender`, `text`, `created_at`, `is_edited` | История сообщений комнат. Индекс `idx_room_messages_room(room)`. |
| `room_members` | `room`, `username` (`PK`) | Постоянный состав участников комнат. |
| `room_meta` | `room (PK)`, `owner`, `topic`, `pinned_text` | Метаданные комнаты: владелец, топик, закреплённое сообщение. |
| `room_cleared` | `room`, `username`, `cleared_at` (`PK`) | Отметка времени локальной очистки истории комнаты пользователем. |
| `room_read` | `room`, `username`, `last_read_id` (`PK`) | Последнее прочитанное сообщение пользователя в комнате. |
| `files` | `stored_name (PK)`, `is_room`, `owner`, `target`, `created_at` | Таблица контроля доступа (ACL) к загруженным вложениям. |

Составные операции удаления (`db_delete_dm_for_user`, `db_delete_room_for_user`) выполняются атомарно внутри транзакций `BEGIN IMMEDIATE` / `COMMIT` с откатом `ROLLBACK` при сбое.

---

## 4. Требования безопасности и криптография

### 4.1. Аутентификация и защита сессий
- **Хеширование паролей:** `Argon2id` (`crypto_pwhash_str` с `OPSLIMIT_INTERACTIVE` и `MEMLIMIT_INTERACTIVE`). При входе со старым форматом хеша выполняется прозрачное обновление записи в БД до Argon2id.
- **Защита от брутфорса:** блокировка учётной записи на `auth_lock_sec` (по умолчанию 30 с) после `auth_max_fails` (5) неудачных попыток. Буферы паролей затираются через `secure_zero` / `sodium_memzero`.
- **Сессионные токены:** при входе генерируется 64-битный криптостойкий токен из `/dev/urandom`, проверяемый арбитром в `find_authed_client` на каждую команду.
- **Антифлуд:** ограничение `flood_max_msgs` (8) сообщений/файлов за `flood_window_sec` (5 с); при превышении — временный мут на `flood_mute_sec` (10 с).

### 4.2. Сквозное шифрование (E2EE) и TOFU
- **Алгоритм:** `X25519` + `XSalsa20-Poly1305` (`crypto_box_easy` из `libsodium`), случайный nonce на каждое сообщение, проверка аутентичности (MAC).
- **Хранение ключей:** локальная пара ключей в `~/.deepspeak/<user>.key` (права `0600`, директория `0700`, атомарная запись через `.tmp` + `rename`, проверка соответствия открытого и закрытого ключа через `crypto_scalarmult_base`).
- **TOFU (Trust On First Use):** при первом получении ключа собеседника он сохраняется в `~/.deepspeak/<user>.known_keys` (`0600`). При несовпадении ключа с сохранённым отправка и редактирование блокируются до явного подтверждения пользователем (`Trust New Key` в GUI или `/trust <user>` в CLI).
- **Запрет тихого отката:** для обычных аккаунтов отправка и редактирование DM в открытом виде запрещены; любая ошибка шифрования или отсутствие ключа собеседника прерывают операцию с явным сообщением об ошибке.

### 4.3. Контроль доступа к вложениям (ACL)
- Имена сохраняемых файлов санитизируются (`sanitize_filename`, `make_safe_storage_suffix`), при скачивании валидируется `is_safe_stored_name` (защита от path traversal).
- В `CMD_FILE_GET` арбитр запрашивает запись в таблице `files`:
  - для личного чата доступ разрешён только `owner` и `target`;
  - для комнаты доступ разрешён только `owner` или действующему участнику комнаты (`find_room_member_pos >= 0`).
- При отказе возвращается `access denied`.

### 4.4. Изоляция ОС и права доступа (`systemd` / FHS)
- **Раскладка FHS:**
  - бинарники: `/usr/local/bin/extraq`, `/usr/local/bin/gui_client` (`0755`);
  - конфигурация: `/etc/deepspeak/` (`0750 root:deepspeak`), `/etc/deepspeak/deepspeak.conf` (`0640 root:deepspeak`);
  - состояние: `/var/lib/deepspeak/` (`0700 deepspeak:deepspeak`), `users.db` (`0600`), `uploads/` (`0700`);
  - runtime: `/run/deepspeak/` (`0750 deepspeak:deepspeak`), `arbiter.lock`.
- **IPC-права:** в режиме `systemd` используется `ipc_mode = 0660` и группа `deepspeak` (как для очереди сообщений, так и для временных `shm`-сегментов).
- **Песочница `deepspeak.service`:** запуск от системного пользователя `deepspeak` (`/usr/sbin/nologin`), `UMask=0077`, `NoNewPrivileges=true`, `PrivateTmp=true`, `ProtectSystem=strict`, `ProtectHome=true`, `ReadWritePaths=/var/lib/deepspeak /run/deepspeak`.

---

## 5. Нефункциональные требования

- **Надёжность запуска:** защита от повторного запуска арбитра через `flock`; в daemon-режиме сигнал готовности родителю отправляется через `pipe` только после успешного `db_init()` и загрузки backlog; при сбое `db_init()` созданная IPC-очередь удаляется.
- **Восстановление:** автоматический перезапуск сервиса через `systemd` (`Restart=on-failure`, `RestartSec=3`), корректное завершение по `SIGTERM`/`SIGINT` (`db_close()`, `save_backlog()`, `IPC_RMID`, удаление lock-файла).
- **Наблюдаемость:** построчная буферизация `stdout` (`_IOLBF`) и автоматическое удаление ANSI escape-кодов при `!isatty(STDOUT_FILENO)` для чистых логов в `journald`.
- **Отзывчивость и контроль живости:** heartbeat каждые 4 с, таймаут неактивного клиента 10 с с автоматическим освобождением слота и выходом из комнат.

---

## 6. Известные ограничения и план развития

1. **Ограничение буфера System V очереди (`MSGMNB`):** стандартный лимит Linux в 16 КиБ вмещает ~14 пакетов `struct qmsg` (~1144 байта). При большом объёме истории возможна неполная выгрузка без курсорной пагинации. *План:* перевод передачи истории и вложений на `AF_UNIX` сокеты (`Data Plane`).
2. **Синхронное ожидание ответов в GTK:** вызовы `wait_reply()` в `gui_client.c` выполняются на главном потоке UI (таймаут до 2 с) и используют общий `g_reply_type` без сквозного `request_id`. *План:* вынести транспортный слой в отдельный поток с сопоставлением `request_id`.
3. **Приватность вложений и комнат:** вложения на диске (`uploads/`) и сообщения групповых комнат хранятся без клиентского E2EE (защищены правами ФС `0700 deepspeak:deepspeak` и серверным ACL). *План:* шифрование вложений перед отправкой и поддержка групповых ключей.