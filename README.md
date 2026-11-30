# CT_3_sem — Системное программирование в Linux (3 семестр)

Сборник работ по курсу компьютерных технологий (C, POSIX, System V IPC, сокеты, SQLite3, libsodium, GTK 3, systemd).

## Структура репозитория

- [`queue/`](./queue) — мессенджер **DeepSpeak** поверх очередей сообщений System V (`sys/msg.h`) и разделяемой памяти (`sys/shm.h`): системный сервис `systemd` с FHS-раскладкой и групповыми правами `0660`, SQLite3 (WAL, Argon2id, транзакции, ACL на файлы), строгое E2EE (X25519 + XSalsa20-Poly1305) с проверкой ключей TOFU, консольный клиент, десктопный GUI на GTK 3 и техническая документация (`docs/BRD.md`, `docs/SRD.md`).
- [`chat/`](./chat) — многопользовательский консольный чат на разделяемой памяти и семафорах.
- [`runsim/`](./runsim) — задачи по управлению процессами, PID namespaces, IPC (`dishes`), TCP-клиенту без libc (`nolibc_tcp`), сборке ядра Linux и отладчику (`debugger`).
- [`socket_lab/`](./socket_lab) — клиент-серверные приложения на базе сокетов.

## Зависимости

Для сборки большинства задач достаточно `gcc` и `make`. Для сборки `queue/` (DeepSpeak) в Ubuntu дополнительно требуются:

```bash
sudo apt update
sudo apt install libsqlite3-dev libsodium-dev libgtk-3-dev pkg-config
```

## Сборка

Для сборки любого проекта перейдите в нужную директорию и используйте её `Makefile`:

```bash
cd queue && make
```
