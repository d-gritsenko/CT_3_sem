# DeepSpeak (AF_UNIX, epoll & systemd)

Локальный многопользовательский мессенджер на C для Linux поверх потоковых локальных сокетов (`AF_UNIX`), мультиплексора `epoll`, SQLite3 и libsodium. Работает как изолированный системный сервис `systemd` (или в локальном режиме) и поддерживает два совместимых клиента: терминальный CLI и десктопный GUI на GTK 3.

## Архитектура и структура проекта

Проект разделён на независимые модули в объектно-ориентированном стиле на C (`DsDatabase`, `DsArbiter`, `DsClientConn`, `DsCliClient`, `DsGuiApp`) без изменяемого глобального состояния:

- `include/common/` и `src/common/` — базовый переиспользуемый слой:
  - `protocol.h` — фреймовый бинарный протокол (`struct qmsg` с `req_id` и `payload_len` для потоковой передачи файлов и длинных списков до 8 МБ), коды команд (`CMD_*`), парсеры/форматтеры маркеров вложений/цитат, хелпер динамических массивов (`ds_grow_array`) и безопасная UTF-8 обрезка (`copy_utf8_safe`);
  - `config.h` / `config.c` — загрузка конфигурации сервера с приоритетом `DEEPSPEAK_CONF` → `./deepspeak.conf` → `/etc/deepspeak/deepspeak.conf` (`socket_path`, права `ipc_mode`, лимиты), общая таблица тем (`ds_theme_names`) и хранение пользовательских настроек геометрии/масштаба в `~/.deepspeak/<user>.conf` (`0600`);
  - `crypto.h` / `crypto.c` — сквозное шифрование (E2EE) на базе libsodium (X25519 + XSalsa20-Poly1305): генерация и атомарное сохранение ключей (`0600`), TOFU-пиннинг (`~/.deepspeak/<user>.known_keys`), строгое шифрование текстовых DM (`[[E2E:...]]`) и бинарных вложений DM (`DSF1` + `[[E2EF:...]]`), затирание чувствительных буферов (`e2e_zero`) и отпечатки ключей;
  - `client_ipc.h` / `client_ipc.c` (`DsClientConn`) — потокобезопасный клиентский транспорт поверх `AF_UNIX`: внутренний reader-поток (`poll`), динамический связный список RPC по `req_id` через `pthread_cond_timedwait` и очередь входящих событий;
  - `log_util.h` / `log_util.c` — потокобезопасное логирование (`ds_printf`) с автоматическим отключением ANSI-цветов при `!isatty(STDOUT_FILENO)`.
- `include/server/` и `src/server/` — серверная часть:
  - `db.h` / `db.c` (`DsDatabase`) — слой хранения на SQLite3 (`users.db`, права `0600`, WAL): пароли **Argon2id** с авто-миграцией, история DM и комнат, статусы прочтения, флаги редактирования, транзакционное локальное удаление (`BEGIN IMMEDIATE`), метаданные комнат и ACL вложений;
  - `arbiter.h` / `arbiter.c` (`DsArbiter`) — неблокирующий сервер-арбитр на `epoll` (`EPOLLIN`/`EPOLLOUT`), аутентификация `SO_PEERCRED` и привязка сессий к сокету, защита от повторного запуска (`flock`), синхронизация готовности демона через `pipe`, 64-битные токены сессий, проверка существования получателей и ACL, антифлуд и защита от брутфорса;
  - `main_extraq.c` — точка входа `bin/extraq` (`arbiter` / `daemon` / `stop` / `status` / `client`).
- `include/cli/` и `src/cli/` — терминальный клиент:
  - `cli_client.h` / `cli_client.c` (`DsCliClient`) — многопоточный консольный клиент поверх IPC.
- `include/gui/` и `src/gui/` — десктопный клиент на GTK 3:
  - `gui_app.h`, `gui_main.c`, `gui_theme.c`, `gui_workers.c`, `gui_sidebar.c`, `gui_chat.c` (`DsGuiApp`) — графический интерфейс с фоновыми потоками приёма и heartbeat.
- `deploy/` — `deepspeak.service` (unit-файл `systemd` с изоляцией `ProtectSystem=strict`, `ProtectHome=true`, `NoNewPrivileges=true`, `PrivateTmp=true`) и `deepspeak.conf.example`.
- `tests/` — модульные тесты ядра (`test_core.c`: протокол, конфиги, E2EE/TOFU, SQLite `:memory:` БД).
- `docs/` — требования к проекту (`BRD.md`, `SRD.md`).

## Зависимости

```bash
sudo apt update
sudo apt install libsqlite3-dev libsodium-dev libgtk-3-dev pkg-config
```

## Сборка, тесты и системная установка (`systemd`)

```bash
make                # собрать bin/extraq и bin/gui_client
make extraq         # собрать только арбитр и CLI-клиент (без GTK)
make gui            # собрать только графический клиент
make test           # собрать и запустить модульные тесты (build/test_core)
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
- `/var/lib/deepspeak/` — база `users.db` (`0600`) и папка `uploads/` (`0700`, владелец `deepspeak:deepspeak`);
- `/run/deepspeak/` — runtime-каталог, сокет `arbiter.sock` (`0660 deepspeak:deepspeak`) и lock-файл арбитра (`0750 deepspeak:deepspeak`);
- `~/.deepspeak/` (`0700`) — клиентские файлы (`<user>.key`, `<user>.known_keys`, `<user>.conf` с правами `0600`).

### Локальный запуск (для отладки без `systemd`)

```bash
./bin/extraq daemon   # запуск в фоне (логи в arbiter.log)
./bin/extraq status   # проверить статус и PID
./bin/extraq stop     # корректно остановить по SIGTERM
./bin/extraq arbiter  # запуск в текущем терминале
```

## Использование клиентов

### Графический клиент (GTK 3)

```bash
./bin/gui_client &    # или gui_client & после sudo make install
```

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
