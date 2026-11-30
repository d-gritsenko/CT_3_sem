# DeepSpeak (System V IPC & systemd)

Локальный многопользовательский мессенджер на C для Linux поверх очереди сообщений System V (`sys/msg.h`), разделяемой памяти (`sys/shm.h`), SQLite3 и libsodium. Работает как изолированный системный сервис `systemd` (или в локальном режиме) и поддерживает два совместимых клиента: терминальный CLI и десктопный GUI на GTK 3.

## Состав

- `protocol.h` — общий бинарный протокол: `struct qmsg` (включая `session_token`), коды команд (`CMD_*`), лимиты (`MAX_CLIENTS 64`, `MAX_ROOMS 16`, `MAX_TEXT 1024`), хелперы `shm` (с проверкой размера через `IPC_STAT` и поддержкой групповых прав `0660` для группы `deepspeak`), парсеры маркеров вложений/цитат и безопасная UTF-8 обрезка (`copy_utf8_safe`).
- `config.h` / `config.c` — загрузка конфигурации сервера с приоритетом `DEEPSPEAK_CONF` → `./deepspeak.conf` → `/etc/deepspeak/deepspeak.conf` и хранение пользовательских настроек GUI в `~/.deepspeak/<user>.conf` (`0600`): относительная геометрия окна и масштаб шрифта.
- `db.h` / `db.c` — слой хранения на SQLite3 (`users.db`, права `0600`, режим WAL):
  - учётные записи с хешированием паролей через **Argon2id** (`libsodium`) и прозрачной авто-миграцией старых хешей при входе;
  - проверка существования пользователей (`db_user_exists`);
  - история личных сообщений (DM) и комнат, статусы прочтения, флаги редактирования и транзакционное локальное удаление (`BEGIN IMMEDIATE` / `COMMIT` / `ROLLBACK`);
  - хранение публичных ключей (`pubkey`), состава комнат, метаданных (владелец, топик, закреплённое сообщение), выбранной темы и таблицы прав доступа к вложениям (`files`).
- `crypto.h` / `crypto.c` — модуль сквозного шифрования (E2EE) на базе libsodium (X25519 + XSalsa20-Poly1305):
  - генерация, проверка целостности и атомарная запись пары ключей в `~/.deepspeak/<user>.key` (`0600`);
  - пиннинг ключей собеседников по модели **TOFU** в `~/.deepspeak/<user>.known_keys` (`0600`, функции `e2e_tofu_verify` и `e2e_tofu_trust`);
  - строгое шифрование DM (`[[E2E:<base64>]]`) без молчаливого отката в открытый текст и с затиранием чувствительных буферов через `sodium_memzero()`;
  - расчёт симметричного отпечатка ключей (`e2e_fingerprint`).
- `extraq.c` — «слепой» процесс-арбитр (`arbiter` / `daemon` / `stop` / `status`) и многопоточный консольный клиент (`client`):
  - защита от повторного запуска через `flock`, синхронизация готовности демона через `pipe` после инициализации БД, автоматическое отключение ANSI-цветов при `!isatty(STDOUT_FILENO)` и построчная буферизация `stdout` для `journald`;
  - изоляция IPC-очереди (`0660` для группы `deepspeak` в системном режиме или `0600` локально) и 64-битные сессионные токены из `/dev/urandom`;
  - проверка существования получателя (`user not found`), ACL на скачивание вложений (`access denied`), антифлуд и защита от брутфорса логина.
- `gui_client.c` — десктопный клиент на GTK 3.
- `deepspeak.service` и `deepspeak.conf.example` — unit-файл `systemd` с изоляцией (`ProtectSystem=strict`, `ProtectHome=true`, `NoNewPrivileges=true`, `PrivateTmp=true`) и шаблон системного конфига по FHS.
- `docs/BRD.md` и `docs/SRD.md` — бизнес- и системные требования к проекту.

## Зависимости

```bash
sudo apt update
sudo apt install libsqlite3-dev libsodium-dev libgtk-3-dev pkg-config
```

## Сборка и системная установка (`systemd`)

```bash
make                # собрать extraq и gui_client
make extraq         # собрать только арбитр и CLI-клиент (без GTK)
make gui            # собрать только графический клиент
make clean          # удалить локальные бинарники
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
ipcs -q
```

### Раскладка файлов (FHS)

- `/usr/local/bin/extraq`, `/usr/local/bin/gui_client` — установленные бинарники (`0755`);
- `/etc/deepspeak/deepspeak.conf` — системный конфиг (`0640 root:deepspeak`, каталог `0750`);
- `/var/lib/deepspeak/` — база `users.db` (`0600`) и папка `uploads/` (`0700`, владелец `deepspeak:deepspeak`);
- `/run/deepspeak/` — runtime-каталог и lock-файл арбитра (`0750 deepspeak:deepspeak`);
- `~/.deepspeak/` (`0700`) — клиентские файлы (`<user>.key`, `<user>.known_keys`, `<user>.conf` с правами `0600`).

### Локальный запуск (для отладки без `systemd`)

```bash
./extraq daemon   # запуск в фоне (логи в arbiter.log)
./extraq status   # проверить статус и PID
./extraq stop     # корректно остановить по SIGTERM
./extraq arbiter  # запуск в текущем терминале
```

## Использование клиентов

### Графический клиент (GTK 3)

```bash
gui_client &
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
extraq client
```

Команды:

- `#<name> <pass>` — регистрация нового пользователя;
- `@<name> <pass>` — вход;
- `<name>#<text>` — отправка личного сообщения (строгое E2EE + TOFU);
- `/trust <user>` — подтвердить новый публичный ключ собеседника при срабатывании TOFU;
- `/join <room>` / `/leave <room>` / `/rooms` — управление комнатами;
- `/r <room> <text>` — отправить сообщение в комнату;
- `/history [user|#room]` — загрузить историю переписки;
- `/delchat <user|#room>` — удалить историю чата или комнаты для себя;
- `/sendfile <user|#room> <path>` — отправить файл;
- `/getfile <file_id> [dest_path]` — скачать файл (по умолчанию в `downloads/`, с проверкой ACL);
- `?` или `/who` — список пользователей онлайн;
- `##` — выход из аккаунта;
- `Ctrl+D` — завершение работы клиента.
