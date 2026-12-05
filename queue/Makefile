CC = gcc
CFLAGS ?= -O2
override CFLAGS += -Wall -Wextra -std=c11 -pthread -Iinclude -MMD -MP -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE
LDFLAGS ?=
override LDFLAGS += -pie -Wl,-z,relro,-z,now
GTK_CFLAGS = $(shell pkg-config --cflags gtk+-3.0)
GTK_LIBS = $(shell pkg-config --libs gtk+-3.0)

BUILD_DIR = build
BIN_DIR = bin

EXTRAQ_BIN = $(BIN_DIR)/extraq
GUI_BIN = $(BIN_DIR)/gui_client
TEST_BIN = $(BUILD_DIR)/test_core
TEST_E2E_BIN = $(BUILD_DIR)/test_e2e

COMMON_SRCS = \
	src/common/config.c \
	src/common/crypto.c \
	src/common/client_ipc.c \
	src/common/log_util.c \
	src/common/tls_util.c \
	src/common/wire.c

SERVER_SRCS = \
	src/server/db.c \
	src/server/arbiter.c \
	src/server/main_extraq.c

CLI_SRCS = \
	src/cli/cli_client.c

GUI_SRCS = \
	src/gui/gui_main.c \
	src/gui/gui_theme.c \
	src/gui/gui_workers.c \
	src/gui/gui_sidebar.c \
	src/gui/gui_chat.c

EXTRAQ_SRCS = $(COMMON_SRCS) $(SERVER_SRCS) $(CLI_SRCS)
GUI_ALL_SRCS = $(COMMON_SRCS) $(GUI_SRCS)
TEST_SRCS = \
	src/common/config.c \
	src/common/crypto.c \
	src/common/log_util.c \
	src/common/tls_util.c \
	src/common/wire.c \
	src/server/db.c \
	tests/test_core.c

TEST_E2E_SRCS = \
	src/common/config.c \
	src/common/crypto.c \
	src/common/client_ipc.c \
	src/common/log_util.c \
	src/common/tls_util.c \
	src/common/wire.c \
	tests/test_e2e.c

EXTRAQ_OBJS = $(patsubst src/%.c,$(BUILD_DIR)/extraq/%.o,$(EXTRAQ_SRCS))
GUI_OBJS = $(patsubst src/%.c,$(BUILD_DIR)/gui/%.o,$(GUI_ALL_SRCS))
TEST_OBJS = \
	$(patsubst src/%.c,$(BUILD_DIR)/test/%.o,$(filter src/%,$(TEST_SRCS))) \
	$(patsubst tests/%.c,$(BUILD_DIR)/test/%.o,$(filter tests/%,$(TEST_SRCS)))
TEST_E2E_OBJS = \
	$(patsubst src/%.c,$(BUILD_DIR)/e2e/%.o,$(filter src/%,$(TEST_E2E_SRCS))) \
	$(patsubst tests/%.c,$(BUILD_DIR)/e2e/%.o,$(filter tests/%,$(TEST_E2E_SRCS)))
DEPS = $(EXTRAQ_OBJS:.o=.d) $(GUI_OBJS:.o=.d) $(TEST_OBJS:.o=.d) $(TEST_E2E_OBJS:.o=.d)

PREFIX ?= /usr/local
BINDIR = $(PREFIX)/bin
SYSCONFDIR = /etc/deepspeak
STATEDIR = /var/lib/deepspeak
UNITDIR = /etc/systemd/system

.PHONY: all extraq gui test test-e2e sanitize clean install uninstall

all: $(EXTRAQ_BIN) $(GUI_BIN)

extraq: $(EXTRAQ_BIN)

gui: $(GUI_BIN)

test: $(TEST_BIN)
	./$(TEST_BIN)

test-e2e: $(EXTRAQ_BIN) $(TEST_E2E_BIN)
	./$(TEST_E2E_BIN)

sanitize:
	$(CC) -O1 -g -Wall -Wextra -std=c11 -pthread -Iinclude -fsanitize=address,undefined $(TEST_SRCS) -o $(BUILD_DIR)/test_asan -lsqlite3 -lsodium -lssl -lcrypto
	$(CC) -O1 -g -Wall -Wextra -std=c11 -pthread -Iinclude -fsanitize=address,undefined $(EXTRAQ_SRCS) -o $(BUILD_DIR)/extraq_asan -lsqlite3 -lsodium -lssl -lcrypto
	./$(BUILD_DIR)/test_asan

$(EXTRAQ_BIN): $(EXTRAQ_OBJS)
	@mkdir -p $(dir $@)
	@chmod 0755 $(BUILD_DIR) $(BIN_DIR)
	$(CC) $(CFLAGS) $(LDFLAGS) $(EXTRAQ_OBJS) -o $@ -lsqlite3 -lsodium -lssl -lcrypto
	@chmod 0755 $@

$(GUI_BIN): $(GUI_OBJS)
	@mkdir -p $(dir $@)
	@chmod 0755 $(BUILD_DIR) $(BIN_DIR)
	$(CC) $(CFLAGS) $(LDFLAGS) $(GUI_OBJS) -o $@ $(GTK_LIBS) -lsodium -lssl -lcrypto
	@chmod 0755 $@

$(TEST_BIN): $(TEST_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(LDFLAGS) $(TEST_OBJS) -o $@ -lsqlite3 -lsodium -lssl -lcrypto

$(TEST_E2E_BIN): $(TEST_E2E_OBJS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(LDFLAGS) $(TEST_E2E_OBJS) -o $@ -lsodium -lssl -lcrypto

$(BUILD_DIR)/extraq/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/gui/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(GTK_CFLAGS) -c $< -o $@

$(BUILD_DIR)/test/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/test/%.o: tests/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/e2e/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/e2e/%.o: tests/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

install: all
	getent group deepspeak >/dev/null || groupadd --system deepspeak
	id -u deepspeak >/dev/null 2>&1 || useradd --system --gid deepspeak --home-dir $(STATEDIR) --shell /usr/sbin/nologin --no-create-home deepspeak
	install -Dm755 $(EXTRAQ_BIN) $(BINDIR)/extraq
	install -Dm755 $(GUI_BIN) $(BINDIR)/gui_client
	install -d -m 0750 -o root -g deepspeak $(SYSCONFDIR)
	install -d -m 0700 -o deepspeak -g deepspeak $(STATEDIR)
	install -d -m 0700 -o deepspeak -g deepspeak $(STATEDIR)/uploads
	if [ ! -f $(SYSCONFDIR)/deepspeak.conf ]; then \
		install -m 0640 -o root -g deepspeak deploy/deepspeak.conf.example $(SYSCONFDIR)/deepspeak.conf; \
	fi
	sed "s|/usr/local/bin/extraq|$(BINDIR)/extraq|g" deploy/deepspeak.service > $(BUILD_DIR)/deepspeak.service
	install -Dm644 $(BUILD_DIR)/deepspeak.service $(UNITDIR)/deepspeak.service
	-systemctl daemon-reload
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
	rm -rf $(BUILD_DIR) $(BIN_DIR) extraq gui_client

-include $(DEPS)
