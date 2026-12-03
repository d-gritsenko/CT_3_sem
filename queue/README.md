# DeepSpeak (AF_UNIX, TLS 1.3 TCP, epoll & systemd)

Многопользовательский мессенджер на C для Linux поверх `epoll`, SQLite3, libsodium и OpenSSL (TLS 1.3). Работает локально через `AF_UNIX` или по сети через **TCP + TLS 1.3** как изолированный системный сервис `systemd` (или в локальном режиме) и поддерживает два совместимых клиента: терминальный CLI и десктопный GUI на GTK 3.

## Архитектура и структура проекта

Проект разделён на независимые модули в объектно-ориентированном стиле на C (`DsDatabase`, `DsArbiter`, `DsClientConn`, `DsCliClient`, `DsGuiApp`) без изменяемого глобального состояния:

- `include/common/` и `src/common/` — базовый переиспользуемый слой:
  - `protocol.h` — структуры команд (`struct qmsg`), коды `CMD_*`, парсеры/форматтеры маркеров вложений/цитат, хелпер динамических массивов (`ds_grow_array`) и безопасная UTF-8 обрезка (`copy_utf8_safe`);
  - `wire.h` / `wire.c` — переносимый бинарный сетевой протокол **`DSW1`** (явная сериализация с сетевым порядком байтов без зависимости от выравнивания структур в памяти, payload до 8 МБ);
  - `tls_util.h` / `tls_util.c` — транспортное шифрование **TLS 1.3** на OpenSSL: автогенерация self-signed сертификата ECDSA P-256 (`server.crt` / `server.key` `0600`), загрузка пользовательских сертификатов, проверка CA + hostname/IP, `--tls-pin` и серверный TOFU-пиннинг в `~/.deepspeak/server.known_certs` (`0600`);
  - `config.h` / `config.c` — загрузка конфигурации сервера с приоритетом `DEEPSPEAK_CONF` → `./deepspeak.conf` → `/etc/deepspeak/deepspeak.conf` (`socket_path`, `tcp_bind`, `tcp_port`, `tcp_tls`, `tls_cert`/`tls_key`/`tls_ca`/`tls_pin`, `server_addr`, лимиты соединений и авторизации), разбор endpoint'ов (`tls://`, `tcps://`, `tcp://`, `unix://`) и хранение настроек в `~/.deepspeak/<user>.conf` (`0600`);
  - `crypto.h` / `crypto.c` — сквозное шифрование (E2EE) на базе libsodium (X25519 + XSalsa20-Poly1305): генерация и атомарное сохранение ключей (`0600`), сервер-зависимый TOFU-пиннинг (`~/.deepspeak/<user>@<server>.known_keys` / `.known_keys`), строгое шифрование текстовых DM (`[[E2E:...]]`) и бинарных вложений DM (`DSF1` + `[[E2EF:...]]`), затирание чувствительных буферов (`e2e_zero`);
  - `client_ipc.h` / `client_ipc.c` (`DsClientConn`) — потокобезопасный клиентский транспорт поверх `AF_UNIX` и неблокирующего `TCP + TLS 1.3`: reader-поток (`poll`), RPC-сопоставление по `req_id` через `pthread_cond_timedwait` и очередь входящих событий;
  - `log_util.h` / `log_util.c` — потокобезопасное логирование (`ds_printf`) с автоматическим отключением ANSI-цветов при `!isatty(STDOUT_FILENO)`.
- `include/server/` и `src/server/` — серверная часть:
  - `db.h` / `db.c` (`DsDatabase`) — слой хранения на SQLite3 (`users.db`, права `0600`, WAL): пароли **Argon2id**, история DM и комнат, статусы прочтения, флаги редактирования, транзакционное удаление (`BEGIN IMMEDIATE`), метаданные комнат и ACL вложений;
  - `arbiter.h` / `arbiter.c` (`DsArbiter`) — неблокирующий сервер-арбитр на `epoll` (`EPOLLIN`/`EPOLLOUT`) с одновременной поддержкой `AF_UNIX` (`SO_PEERCRED`) и `TCP + TLS 1.3`, лимитами соединений (`max_conns`, `max_conns_per_ip`, `unauth_timeout`), IP-ограничениями на регистрацию и вход, защитой от повторного запуска (`flock`), антифлудом (включая `CMD_FILE_GET`), проверкой ACL на скачивание и удаление вложений и ротацией `arbiter.log` (по 10 МБ);
  - `main_extraq.c` — точка входа `bin/extraq` (`arbiter` / `daemon` / `stop` / `status` / `client`) с поддержкой `--listen`, `--tls-cert`, `--tls-key`, `--no-tls`, `--connect`, `--tls-ca`, `--tls-pin`, `--tls-trust`.
- `include/cli/` и `src/cli/` — терминальный клиент (`DsCliClient`).
- `include/gui/` и `src/gui/` — десктопный клиент на GTK 3 (`DsGuiApp`) с асинхронной фоновой загрузкой фото-превью (`ds_gui_img_worker`), флагом `-d`/`--detach`, диалогом переподключения и проверкой отпечатка TLS.
- `deploy/` — `deepspeak.service` (усиленный `systemd`-юнит: `ProtectSystem=strict`, `ProtectHome=true`, `NoNewPrivileges=true`, `CapabilityBoundingSet=`, `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`, `LockPersonality=true`, `MemoryDenyWriteExecute=true`) и `deepspeak.conf.example`.
- `tests/` — модульные тесты (`test_core.c`) и интеграционные E2E-тесты (`test_e2e.c`: реальный сервер, TLS 1.3, E2EE, ACL, защита от подделки маркеров и удаления чужих файлов).
- `docs/` — требования к проекту (`BRD.md`, `SRD.md`).

## Зависимости

```bash
sudo apt update
sudo apt install libsqlite3-dev libsodium-dev libssl-dev libgtk-3-dev pkg-config
```

## Сборка, тесты и системная установка (`systemd`)

```bash
make                # собрать bin/extraq и bin/gui_client (hardening: PIE, RELRO, stack-protector)
make extraq         # собрать только арбитр и CLI-клиент (без GTK)
make gui            # собрать только графический клиент
make test           # собрать и запустить модульные тесты (build/test_core)
make test-e2e       # запустить интеграционные E2E-тесты сервер <-> клиент (TLS 1.3, E2EE, ACL)
make sanitize       # прогнать test_core под ASan + UBSan
make clean          # удалить build/ и bin/
sudo make install   # установить бинарники, конфиг, каталоги FHS и deepspeak.service
sudo make uninstall # удалить сервис и бинарники (конфиг и БД сохраняются)
```

### Настройка и запуск сервиса (рекомендуемый режим)

1. Установите проект и добавьте своего пользователя Linux в группу `deepspeak`:

```bash
sudo make install
sudo usermod -aG deepspeak "$USER"
sudo systemctl enable --now deepspeak
```

2. Перезайдите в сессию Ubuntu (Log Out / Log In), чтобы группа `deepspeak` применилась ко всем терминалам и графическим приложениям. Проверить состояние сервиса и логи:

```bash
systemctl status deepspeak --no-pager
journalctl -u deepspeak -n 20 --no-pager
ls -l /run/deepspeak/arbiter.sock
```

### Раскладка файлов (FHS)

- `/usr/local/bin/extraq`, `/usr/local/bin/gui_client` — установленные бинарники (`0755`);
- `/etc/deepspeak/deepspeak.conf` — системный конфиг (`0640 root:deepspeak`, каталог `0750`);
- `/var/lib/deepspeak/` — база `users.db` (`0600`), авто-сертификат `server.crt` / `server.key` (`0600`) и папка `uploads/` (`0700`, владелец `deepspeak:deepspeak`);
- `/run/deepspeak/` — runtime-каталог (`0750 deepspeak:deepspeak`), сокет `arbiter.sock` (`0660 deepspeak:deepspeak`) и lock-файл `arbiter.lock` (`0600`);
- `~/.deepspeak/` (`0700`) — клиентские файлы (`<user>.key`, `<user>@<server>.known_keys` / `.known_keys`, `<user>.conf`, `server.known_certs` с правами `0600`; в локальном режиме здесь же или в `$XDG_RUNTIME_DIR/deepspeak/` по умолчанию создаются `arbiter.sock` и `arbiter.lock`).

### Локальный запуск и сетевое подключение (без `systemd`)

```bash
# Сервер локально (только UNIX-сокет):
./bin/extraq daemon

# Сервер с сетью (TLS 1.3 по умолчанию на указанном адресе/порту):
./bin/extraq daemon --listen 0.0.0.0:9444
./bin/extraq status   # проверить статус и PID
./bin/extraq stop     # корректно остановить по SIGTERM
./bin/extraq arbiter  # запуск в текущем терминале (логи в stdout)
```

## Использование клиентов

### Графический клиент (GTK 3)

```bash
./bin/gui_client -d                         # локально (в фоне, не занимая терминал)
./bin/gui_client -d --connect tls://IP:9444 # подключение к удалённому серверу по TLS 1.3
```
Поддерживаемые TLS-опции: `--tls-ca <path>`, `--tls-pin <sha256>`, `--tls-trust` (подтверждение смены сертификата).

Основные возможности:

- **Авторизация** — вход (`Log In`) и регистрация (`Register`), обратный отсчёт при блокировке по лимиту попыток. Подсказка про debug-аккаунты (`user*`) отображается только при `allow_debug_users = 1`.
- **Меню `☰`** — профиль и ID, масштаб интерфейса (`Auto` или `10pt`–`18pt`), 5 тёмных тем (`Catppuccin Mocha`, `Nord Dark`, `Gruvbox Dark`, `Tokyo Night`, `Cyber Dark`) с сохранением в БД, `Logout`. Положение, размер окна и масштаб сохраняются в `~/.deepspeak/<user>.conf`.
- **Диалоги и боковая панель** — вкладки `Users` и `Rooms` со счётчиками непрочитанных, статусами (`●` / `○`), системной лентой `★ System` и кнопкой `+` для открытия нового чата (с проверкой существования пользователя) или комнаты.
- **E2EE и TOFU** — двухколоночная лента, индикатор `🔒` в зашифрованном чате и `⚠ [KEY CHANGED]` при смене ключа собеседника (отправка блокируется до подтверждения в `⋮ → 🔒 Encryption Info → Trust New Key`).
- **Сообщения и комнаты** — история из SQLite3, статусы `✓` / `✓✓`, индикатор `typing...`, поиск (`⋮ → Search`), контекстное меню по ПКМ (`Reply`, `Edit`, `Delete`, `Pin`), окно `Members & Info` (топик и `Kick` для владельца комнаты).
- **Файлы и фото** — отправка через `📎` (`Photo` / `File`), встроенный предпросмотр изображений (PNG, JPG, GIF, WebP, BMP) и сохранение по клику с серверной проверкой ACL.

### Консольный клиент (терминал)

```bash
./bin/extraq client   # или extraq client после sudo make install
```

Команды:

- `#<name> <pass>` — регистрация нового пользователя;
- `@<name> <pass>` — вход;
- `<name>#<text>` — отправка личного сообщения (строгое E2EE + TOFU);
- `/reply <user|#room> <msg_id> <text>` — ответ с цитатой на сообщение `#id`;
- `/edit <user|#room> <msg_id> <new_text>` — редактирование своего сообщения `#id`;
- `/del <user|#room> <msg_id>` — удаление своего сообщения `#id` (и вложения на сервере);
- `/join <room>` / `/leave <room>` / `/rooms` — управление комнатами;
- `/r <#room|room> <text>` — отправить сообщение в комнату;
- `/roominfo <#room|room>` — владелец, топик, закреп и участники комнаты;
- `/topic <#room|room> [text|--clear]` — просмотр или изменение топика (владелец);
- `/pin <#room|room> <#msg_id|text>` / `/unpin <#room|room>` — закрепить/открепить сообщение (владелец);
- `/kick <#room|room> <user>` — исключить участника из комнаты (владелец);
- `/history [user|#room]` / `/read <user|#room>` — загрузить историю (с авто-отметкой прочтения) или явно отметить прочитанным;
- `/delchat <user|#room>` — удалить историю чата или комнаты для себя;
- `/sendfile <user|#room> <path>` — отправить файл (E2EE в DM);
- `/getfile <file_id> [dest_path]` — скачать и расшифровать файл (по умолчанию в `downloads/`, с проверкой ACL);
- `/enc <user>` / `/trust <user>` — просмотр отпечатка E2EE и подтверждение нового ключа при срабатывании TOFU;
- `/theme [0..4|name]` — просмотр или смена темы оформления;
- `/settings [subcmd]` — просмотр и изменение настроек (`theme`, `scale <auto|10..18>`, `geom <x> <y> <w> <h>`, `reset-geom`, `color <on|off>`);
- `/help` — полная справка по командам;
- `?` или `/who` — список пользователей онлайн;
- `##` — выход из аккаунта;
- `Ctrl+D` — завершение работы клиента.
