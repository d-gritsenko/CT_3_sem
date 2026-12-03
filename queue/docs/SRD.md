# System Requirements Document (SRD) — DeepSpeak

**Версия:** 2.1  
**Дата:** 03.12.2026  
**Платформа:** Linux (Ubuntu, x86_64 / ARM64), C11 / POSIX

---

## 1. Системная архитектура

DeepSpeak построен по клиент-серверной архитектуре в объектно-ориентированном стиле на C (`DsDatabase`, `DsArbiter`, `DsClientConn`, `DsCliClient`, `DsGuiApp`) с центральным неблокирующим процессом-арбитром на `epoll` и клиентами, подключающимися либо локально через `AF_UNIX`, либо по сети через **TCP + TLS 1.3** (фрейминг `DSW1`).

```text
+-----------------------+   AF_UNIX (0660/0600) или TLS 1.3 TCP     +------------------------+
|  GTK 3 Client         | <---------------------------------------> |                        |
|  (/usr/local/bin/     |   DSW1 (qmsg + payload до 8 МБ),          |   DeepSpeak Arbiter    |
|   gui_client)         |   DsClientConn reader + req_id + img      |   (/usr/local/bin/     |
+-----------------------+                                           |    extraq arbiter)     |
   | ~/.deepspeak/*.key, *.known_keys (0600)                        |   epoll + OpenSSL 3    |
   | ~/.deepspeak/*.conf, server.known_certs (0600)                 +-----------+------------+
                                                                                |
+-----------------------+   AF_UNIX (0660/0600) или TLS 1.3 TCP                 v
|  CLI Client           | <---------------------------------------> +------------------------+
|  (extraq client)      |   DSW1 (qmsg + payload до 8 МБ)           |  SQLite3 (WAL, 0600)   |
+-----------------------+                                           |  uploads/ (0700)       |
                                                                    +------------------------+
```

### Основные модули (`include/` и `src/`)

| Модуль | Назначение |
| :--- | :--- |
| `common/protocol.h` | Логическая структура сообщения `struct qmsg`, коды команд `CMD_*`, безопасная работа со строками UTF-8 (`copy_utf8_safe`), парсеры/форматтеры маркеров `[[FILE:...]]`, `[[E2EF:...]]`, `[[REPLY:...]]`, `ds_format_reply_snippet`, файловый I/O, `ds_grow_array`. |
| `common/wire.h` / `wire.c` | Портативный бинарный протокол **`DSW1`** с явной кодировкой целых полей (big-endian), контролем длины заголовка/тела и нуль-терминаторов строк. |
| `common/tls_util.h` / `tls_util.c` | TLS 1.3 (`TLS1_3_VERSION`) на OpenSSL: генерация ECDSA P-256 `server.crt`/`server.key` (`0600`), контексты сервера/клиента, CA-верификация, `--tls-pin` и TOFU в `~/.deepspeak/server.known_certs` (`0600`). |
| `common/config.h` / `config.c` | Загрузка конфигурации сервера (`DEEPSPEAK_CONF` → `./deepspeak.conf` → `/etc/deepspeak/deepspeak.conf`), сетевые адреса (`tls://`, `tcps://`, `tcp://`, `unix://`), настройки GUI (`~/.deepspeak/<user>.conf`, `0600`). |
| `common/crypto.h` / `crypto.c` | Сквозное шифрование (`libsodium`, X25519 + XSalsa20-Poly1305): ключи, сервер-зависимый TOFU (`~/.deepspeak/<user>@<server>.known_keys`), E2EE текстовых DM (`[[E2E:...]]`) и бинарных вложений (`DSF1`), `e2e_zero`. |
| `common/client_ipc.h` / `client_ipc.c` | Класс `DsClientConn`: потокобезопасный транспорт (`AF_UNIX` и неблокирующий `TCP + TLS 1.3`), reader-поток (`poll`), RPC по `req_id` и очередь событий. |
| `common/log_util.h` / `log_util.c` | Потокобезопасное логирование (`ds_printf`) с автоматическим отключением ANSI-цветов при `!isatty(STDOUT_FILENO)`. |
| `server/db.h` / `db.c` | Класс `DsDatabase` (SQLite3 WAL): схема БД, Argon2id-аутентификация, динамические выборки истории/комнат/участников, статусы прочтения, метаданные комнат и ACL вложений. |
| `server/arbiter.h` / `arbiter.c` | Класс `DsArbiter`: неблокирующий `epoll`-сервер (`AF_UNIX` + `TLS 1.3 TCP`), лимиты соединений (`max_conns`, `max_conns_per_ip`, `unauth_timeout`), IP-лимиты авторизации/регистрации, антифлуд, ротация `arbiter.log` (по 10 МБ). |
| `server/main_extraq.c` | Точка входа `bin/extraq` (`arbiter` / `daemon` / `stop` / `status` / `client`). |
| `cli/cli_client.h` / `cli_client.c` | Класс `DsCliClient`: многопоточный консольный клиент. |
| `gui/gui_app.h`, `src/gui/*.c` | Класс `DsGuiApp`: GTK 3 клиент с фоновым потоком загрузки фото-превью (`ds_gui_img_worker`), `-d`/`--detach` и проверкой TLS-ошибок. |
| `tests/test_core.c`, `tests/test_e2e.c` | Модульные (`make test`, `make sanitize`) и интеграционные E2E-тесты (`make test-e2e`). |

---

## 2. Транспорт и бинарный протокол (`include/common/protocol.h`)

### 2.1. Параметры и снятие статических лимитов

| Константа | Значение | Описание |
| :--- | :--- | :--- |
| `MAX_NAME` | `32` | Максимальная длина имени пользователя/комнаты (с `\0`) |
| `MAX_PASS` | `64` | Максимальная длина пароля (с `\0`) |
| `MAX_TEXT` | `1024` | Размер встроенного текстового поля пакета `qmsg` (для E2EE DM полезная нагрузка ≤ ~719 байт) |
| `MAX_FILE_SIZE` | `8 МБ` | Максимальный размер исходного вложения |
| `MAX_WIRE_PAYLOAD` | `8 МБ + 64 Б` | Максимальный размер `payload` с учётом накладных расходов шифрования `E2E_FILE_OVERHEAD` |
| `HEARTBEAT_INTERVAL` / `TIMEOUT` | `4 с` / `10 с` | Интервал heartbeat и таймаут неактивности клиента |
| `OFFLINE_TTL` | `60 с` | Время жизни офлайн-сообщений debug-сессий в `chat_backlog.dat` |

Фиксированные лимиты на количество активных клиентов (`MAX_CLIENTS`), комнат (`MAX_ROOMS`), участников комнаты, офлайн-буфера (`MAX_PENDING`), диалогов (`MAX_DIALOGS`), отслеживаемых сообщений в чате (`MAX_TRACKED_MSGS`), pending ACK и параллельных RPC (`MAX_PENDING_RPCS`) **сняты**: сервер и клиенты используют динамически расширяемые буферы (`ds_grow_array`) и связные списки. Ответы `CMD_WHO`, `CMD_ROOM_LIST` и `CMD_ROOM_INFO` при превышении `MAX_TEXT` автоматически передаются через `payload` произвольной длины (до `MAX_WIRE_PAYLOAD`).

### 2.2. Структура пакета `struct qmsg`

```c
struct qmsg {
    int32_t cmd;
    uint32_t payload_len;
    uint64_t req_id;
    long sender_id;
    uint64_t session_token;
    long target_id;
    long msg_id;
    long timestamp;
    char name[MAX_NAME];
    char sender_name[MAX_NAME];
    char text[MAX_TEXT];
};
```

- **Фрейминг `DSW1`:** пакет передаётся по `AF_UNIX` или `TCP + TLS 1.3` с 12-байтовым префиксом (`"DSW1"`, версия, длина тела) и детерминированным big-endian заголовком, за которым при `payload_len > 0` следует `payload_len` байт полезной нагрузки.
- **Мультиплексирование в `DsClientConn`:** `req_id > 0` сопоставляет синхронные RPC-запросы с ответами `CMD_REPLY` во внутреннем reader-потоке; `req_id == 0` обозначает односторонние уведомления и асинхронные серверные события, попадающие в потокобезопасную очередь событий клиента.
- **Устойчивость к обрыву записи:** на стороне `DsArbiter` исходящие данные каждого соединения буферизуются в неблокирующей очереди `tx_chunk` (`EPOLLOUT`, лимит очереди `MAX_TX_QUEUE_BYTES = 32 МБ`).

### 2.3. Команды протокола (`enum msg_cmd`)

- **Сессии и аутентификация:** `CMD_REGISTER`, `CMD_LOGIN`, `CMD_RECONNECT`, `CMD_LOGOUT`, `CMD_HEARTBEAT`, `CMD_REPLY`.
- **Личные сообщения и статусы:** `CMD_CHAT`, `CMD_STORE`, `CMD_ACK`, `CMD_TYPING`, `CMD_MARK_READ`, `CMD_MSG_EDIT`, `CMD_MSG_DELETE`, `CMD_DELETE_CHAT`.
- **История, каталог и настройки:** `CMD_HISTORY`, `CMD_HISTORY_ITEM`, `CMD_WHO`, `CMD_LOOKUP`, `CMD_SET_THEME`, `CMD_SET_GEOM`, `CMD_GET_GEOM`.
- **Комнаты:** `CMD_ROOM_JOIN`, `CMD_ROOM_LEAVE`, `CMD_ROOM_MSG`, `CMD_ROOM_LIST`, `CMD_ROOM_INFO`, `CMD_ROOM_KICK`, `CMD_ROOM_PIN`, `CMD_ROOM_TOPIC`, `CMD_DELETE_ROOM`.
- **Файлы и ключи E2EE:** `CMD_FILE_SEND`, `CMD_FILE_GET`, `CMD_PUBKEY_SET`, `CMD_PUBKEY_GET`.

---

## 3. Схема хранения данных (SQLite3)

База данных открывается в режиме `PRAGMA journal_mode=WAL` с `PRAGMA busy_timeout=5000` и правами `0600` (включая `-wal` и `-shm`). Все запросы параметризованы (`sqlite3_bind_*`).

| Таблица | Ключевые поля | Назначение |
| :--- | :--- | :--- |
| `users` | `id`, `username (UNIQUE)`, `salt`, `pass_hash`, `theme_id`, `pubkey`, `win_x_rel`, `win_y_rel`, `win_w_rel`, `win_h_rel`, `win_font_size`, `created_at` | Учётные записи, Argon2id-хеши, тема GUI, публичный ключ X25519 (hex), относительные координаты/размер окна (`0..1`) и масштаб шрифта. |
| `messages` | `id`, `sender`, `receiver`, `text`, `created_at`, `deleted_by_sender`, `deleted_by_receiver`, `is_read`, `is_edited` | История личных сообщений (`[[E2E:...]]`, внутри — текст или маркер `[[E2EF:...]]`). Статус `is_read` сохраняется между сессиями и отображается отправителю как `✓`/`✓✓` при повторном входе. Индекс `idx_messages_pair(sender, receiver)`. |
| `room_messages` | `id`, `room`, `sender`, `text`, `created_at`, `is_edited` | История сообщений комнат. Индекс `idx_room_messages_room(room)`. |
| `room_members` | `room`, `username` (`PK`) | Постоянный состав участников комнат. |
| `room_meta` | `room (PK)`, `owner`, `topic`, `pinned_text` | Метаданные комнаты: владелец, топик, закреплённое сообщение. |
| `room_cleared` | `room`, `username`, `cleared_at` (`PK`) | Отметка времени локальной очистки истории комнаты пользователем. |
| `room_read` | `room`, `username`, `last_read_id` (`PK`) | Последнее прочитанное сообщение пользователя в комнате. |
| `files` | `stored_name (PK)`, `is_room`, `owner`, `target`, `created_at` | Таблица контроля доступа (ACL) к загруженным вложениям. |

Составные операции удаления (`ds_db_delete_dm_for_user`, `ds_db_delete_room_for_user`) выполняются атомарно внутри транзакций `BEGIN IMMEDIATE` / `COMMIT` с откатом `ROLLBACK` при сбое.

---

## 4. Требования безопасности и криптография

### 4.1. Аутентификация, сокет и защита сессий
- **Идентификация на сокете:** при `accept4` арбитр фиксирует `SO_PEERCRED` (`uid`, `pid`) подключающегося процесса.
- **Хеширование паролей:** `Argon2id` (`crypto_pwhash_str` с `OPSLIMIT_INTERACTIVE` и `MEMLIMIT_INTERACTIVE`). При входе со старым форматом хеша выполняется прозрачное обновление записи в БД до Argon2id.
- **Защита от брутфорса:** динамическая таблица попыток с блокировкой учётной записи на `auth_lock_sec` (по умолчанию 30 с) после `auth_max_fails` (5) неудачных попыток. Буферы паролей затираются через `e2e_zero` (`sodium_memzero`).
- **Сессионные токены:** при входе генерируется 64-битный криптостойкий токен из `/dev/urandom`, привязанный к конкретному `peer_conn` и проверяемый в `find_authed_client` на каждую команду.
- **Антифлуд:** ограничение `flood_max_msgs` (8) сообщений/файлов за `flood_window_sec` (5 с); при превышении — временный мут на `flood_mute_sec` (10 с).

### 4.2. Сквозное шифрование (E2EE) сообщений и вложений + TOFU
- **Алгоритм:** `X25519` + `XSalsa20-Poly1305` (`crypto_box_easy` из `libsodium`), случайный 24-байтный nonce и аутентификация (Poly1305 MAC).
- **Хранение ключей:** локальная пара ключей в `~/.deepspeak/<user>.key` (права `0600`, директория `0700`, атомарная запись через `.tmp` + `rename`, проверка соответствия открытого и закрытого ключа через `crypto_scalarmult_base`).
- **TOFU (Trust On First Use):** при первом получении ключа собеседника он сохраняется в `~/.deepspeak/<user>.known_keys` (`0600`). При несовпадении ключа отправка текста и файлов, а также редактирование блокируются до явного подтверждения пользователем (`Encryption Info → Trust New Key` в GUI или `/trust <user>` в CLI).
- **Запрет тихого отката:** для обычных аккаунтов отправка и редактирование DM/вложений в открытом виде запрещены; ошибка шифрования или отсутствие ключа собеседника прерывают операцию с ошибкой.
- **E2EE для вложений в личных чатах (`DSF1` + `[[E2EF:...]]`):**
  - Перед отправкой в DM клиент шифрует байты файла через `e2e_encrypt_blob()` в бинарный контейнер `DSF1`: `[4 B magic "DSF1"][24 B nonce][ciphertext + 16 B MAC]` (`E2E_FILE_OVERHEAD = 44` байта).
  - Клиент загружает зашифрованный блоб на сервер в режиме `blob_only` (`CMD_FILE_SEND` с `target_id = 1` и обезличенным именем `encrypted.bin`, без сохранения оригинального имени файла на сервере), получает `stored_name`, формирует маркер `[[E2EF:<stored>|<size>|<orig>]]` и отправляет его через зашифрованный `CMD_CHAT` (`[[E2E:...]]`).
  - Получатель расшифровывает маркер, скачивает блоб по `CMD_FILE_GET` (с проверкой ACL на сервере) и расшифровывает его на лету (в том числе для встроенного предпросмотра изображений в `gui_client`), затирая буферы через `e2e_zero`.

### 4.3. Контроль доступа к вложениям (ACL)
- Имена сохраняемых файлов санитизируются (`sanitize_filename`, `make_safe_storage_suffix`), при скачивании и удалении валидируется `is_safe_stored_name` (защита от path traversal).
- В `CMD_FILE_GET` арбитр проверяет запись в таблице `files`: для личного чата доступ разрешён только `owner` и `target`; для комнаты — `owner` или действующему участнику (`find_room_member_pos >= 0`). При отказе возвращается `access denied`.
- При удалении сообщения с вложением (`CMD_MSG_DELETE`) файл удаляется из `uploads/` и из таблицы `files` (для E2EE DM идентификатор файла передаётся клиентом и дополнительно сверяется по ACL владельца и получателя).

### 4.4. Изоляция ОС и права доступа (`systemd` / FHS)
- **Раскладка FHS:**
  - бинарники: `/usr/local/bin/extraq`, `/usr/local/bin/gui_client` (`0755`);
  - конфигурация: `/etc/deepspeak/` (`0750 root:deepspeak`), `/etc/deepspeak/deepspeak.conf` (`0640 root:deepspeak`);
  - состояние: `/var/lib/deepspeak/` (`0700 deepspeak:deepspeak`), `users.db` (`0600`), `uploads/` (`0700`);
  - runtime: `/run/deepspeak/` (`0750 deepspeak:deepspeak`), `arbiter.sock` (`0660`), `arbiter.lock` (`0600`); локально без `systemd` — `$XDG_RUNTIME_DIR/deepspeak/` или `~/.deepspeak/`.
- **Песочница `deepspeak.service`:** запуск от системного пользователя `deepspeak` (`/usr/sbin/nologin`), `UMask=0077`, `NoNewPrivileges=true`, `PrivateTmp=true`, `ProtectSystem=strict`, `ProtectHome=true`, `ProtectKernelTunables=true`, `ProtectKernelModules=true`, `ProtectControlGroups=true`, `LockPersonality=true`, `MemoryDenyWriteExecute=true`, `CapabilityBoundingSet=`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `ReadWritePaths=/var/lib/deepspeak /run/deepspeak`.

---

## 5. Нефункциональные требования

- **Надёжность запуска:** защита от повторного запуска арбитра через `flock`; в daemon-режиме сигнал готовности родителю отправляется через `pipe` только после `bind()`, инициализации TLS, открытия `DsDatabase` и загрузки backlog.
- **Восстановление:** автоматический перезапуск сервиса через `systemd` (`Restart=on-failure`, `RestartSec=3`), ротация `arbiter.log` при достижении 10 МБ (`arbiter.log.1`), корректное завершение по `SIGTERM`/`SIGINT`.
- **Наблюдаемость и тестируемость:** построчная буферизация `stdout` (`_IOLBF`), отключение ANSI-кодов в неинтерактивном выводе (`journald`), модульные тесты (`make test`), санитайзеры (`make sanitize`) и интеграционные E2E-тесты (`make test-e2e`).
- **Паритет клиентов и UX:** одинаковая поддержка E2EE, вложений, `Reply`/`Edit`/`Delete`, модерации комнат, проверок TOFU, тем оформления и настроек геометрии/масштаба в `gui_client` и `extraq client`; асинхронная загрузка фото-превью в GUI.

---

## 6. Текущие границы и направления дальнейшего развития

1. **Групповое E2EE для комнат:** личные переписки и вложения защищены сквозным шифрованием, а в групповых комнатах трафик защищён **TLS 1.3** на уровне транспорта, но на сервере история комнат хранится без клиентского E2EE. *План:* генерация и ротация общих ключей комнаты.
2. **Курсорная пагинация и потоковые файлы/Argon2id:** история загружается целиком за один запрос, а Argon2id и чтение файлов выполняются в основном потоке сервера. *План:* постраничная догрузка истории, worker-пул для Argon2id и чанковая передача вложений.
3. **Федерация и NAT traversal:** текущая конфигурация рассчитана на один центральный сервер, доступный клиентам по IP/домену. *План:* полноценный деплой с Let's Encrypt, авто-реконнект клиента и при необходимости relay/федерация.
