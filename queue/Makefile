CC = gcc
CFLAGS = -Wall -Wextra -pthread
GTK_CFLAGS = $(shell pkg-config --cflags gtk+-3.0)
GTK_LIBS = $(shell pkg-config --libs gtk+-3.0)

PREFIX ?= /usr/local
BINDIR = $(PREFIX)/bin
SYSCONFDIR = /etc/deepspeak
STATEDIR = /var/lib/deepspeak
UNITDIR = /etc/systemd/system

.PHONY: all extraq gui clean install uninstall

all: extraq gui_client

extraq: extraq.c db.c crypto.c config.c db.h crypto.h config.h protocol.h
	$(CC) $(CFLAGS) extraq.c db.c crypto.c config.c -o extraq -lsqlite3 -lsodium

gui: gui_client

gui_client: gui_client.c crypto.c config.c crypto.h config.h protocol.h
	$(CC) $(CFLAGS) $(GTK_CFLAGS) gui_client.c crypto.c config.c -o gui_client $(GTK_LIBS) -lsodium

install: all
	getent group deepspeak >/dev/null || groupadd --system deepspeak
	id -u deepspeak >/dev/null 2>&1 || useradd --system --gid deepspeak --home-dir $(STATEDIR) --shell /usr/sbin/nologin --no-create-home deepspeak
	install -Dm755 extraq $(BINDIR)/extraq
	install -Dm755 gui_client $(BINDIR)/gui_client
	install -d -m 0750 -o root -g deepspeak $(SYSCONFDIR)
	install -d -m 0700 -o deepspeak -g deepspeak $(STATEDIR)
	install -d -m 0700 -o deepspeak -g deepspeak $(STATEDIR)/uploads
	if [ ! -f $(SYSCONFDIR)/deepspeak.conf ]; then \
		install -m 0640 -o root -g deepspeak deepspeak.conf.example $(SYSCONFDIR)/deepspeak.conf; \
	fi
	install -Dm644 deepspeak.service $(UNITDIR)/deepspeak.service
	systemctl daemon-reload
	@echo "Installed DeepSpeak. Next steps:"
	@echo "  sudo usermod -aG deepspeak <your_user>"
	@echo "  sudo systemctl enable --now deepspeak"

uninstall:
	-systemctl disable --now deepspeak 2>/dev/null
	rm -f $(UNITDIR)/deepspeak.service
	-systemctl daemon-reload
	rm -f $(BINDIR)/extraq $(BINDIR)/gui_client
	@echo "Uninstalled binaries and service. Config ($(SYSCONFDIR)) and data ($(STATEDIR)) were kept."

clean:
	rm -f extraq gui_client