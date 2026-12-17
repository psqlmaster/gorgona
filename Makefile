# ==============================================================================
# GORGONA PROJECT NATIVE MAKEFILE
# Versioning: Independent versions for Client and Server via Git tags
#   - Client Tags Requirement: gorgona-vX.Y.Z (e.g., gorgona-v1.0.0)
#   - Server Tags Requirement: gorgonad-vX.Y.Z (e.g., gorgonad-v2.1.5)
# ==============================================================================
# --- Version Extraction Logic ---
# Extracts numeric version from tags. Defaults to 0.0.0 if no tags match.
# ==============================================================================
CLIENT_VER := $(or $(shell git describe --tags --match "gorgona-v*" --abbrev=0 2>/dev/null | sed 's/gorgona-v//'),0.0.0)
SERVER_VER := $(or $(shell git describe --tags --match "gorgonad-v*" --abbrev=0 2>/dev/null | sed 's/gorgonad-v//'),0.0.0)
CC      := gcc
#
# --- Toolchain & Flags ---
# --- Release Mode (Standard) ---
OPT_FLAGS := -O1
DEBUG_LDFLAGS :=
# --- Debug Mode (Uncomment the lines below to enable debugging and Address Sanitizer) ---
#OPT_FLAGS := -g -O0 -fsanitize=address
#DEBUG_LDFLAGS := -fsanitize=address
CFLAGS  := $(OPT_FLAGS) -std=gnu11 -Wall -Wextra -pthread -Icommon -Iclient -D_XOPEN_SOURCE=700 -D_POSIX_C_SOURCE=200809L
# -pthread is required here: with glibc < 2.34 (Astra Linux 1.7) pthread_* lives
# in a separate libpthread.so that the linker does not pull in from CFLAGS.
LDFLAGS := $(DEBUG_LDFLAGS) -pthread -lssl -lcrypto -lm
#
# Test Environment Flags
# Test stubs must match libc signatures, so their unused arguments are by design.
TEST_CFLAGS  := $(CFLAGS) -Wno-unused-parameter $(shell pkg-config --cflags check 2>/dev/null || echo "")
TEST_LDFLAGS := $(LDFLAGS) $(shell pkg-config --libs check 2>/dev/null || echo "-lcheck -lrt -lsubunit")
#
# --- Source File Definitions ---
COMMON_SRC  := common/encrypt.c common/common.c common/admin_mesh.c common/lz4.c

CLIENT_SRC  := client/gorgona.c client/globals.c client/alert_send.c \
               client/alert_listen.c client/config.c client/client_history.c \
               client/peer_manager.c client/file_sync.c client/client_session.c $(COMMON_SRC)

SERVER_SRC  := server/gorgonad.c server/config.c server/gorgona_utils.c \
               server/server_handler.c server/snowflake.c server/alert_db.c \
               server/commands.c server/metrics.c server/alert_chaining.c \
               server/events.c \
               $(COMMON_SRC)

# --- Object File Logic ---
CLIENT_OBJ  := $(CLIENT_SRC:.c=.client.o)
SERVER_OBJ  := $(SERVER_SRC:.c=.server.o)

# TEST AUTOMATION:
# We exclude gorgona.client.o (main), but keep globals.client.o (logging logic and variables) 
CLIENT_CORE_OBJ := $(filter-out client/gorgona.client.o, $(CLIENT_OBJ))

TEST_CONFIG_OBJ       := test/test_config.o $(CLIENT_CORE_OBJ)
TEST_ALERT_LISTEN_OBJ := test/test_alert_listen.o $(CLIENT_CORE_OBJ)
TEST_GORGONA_OBJ      := test/test_gorgona.o $(CLIENT_CORE_OBJ)
BENCH_OBJ             := test/bench_send.o $(CLIENT_CORE_OBJ)

TEST_EXEC := test/test_config test/test_alert_listen test/test_gorgona

# --- Build Rules ---

.PHONY: all client server clean rebuild test bench deb-changelog build-packages compile-commands

all: gorgona gorgonad

# Build one binary only
client: gorgona
server: gorgonad

# Client Build 
gorgona: $(CLIENT_OBJ)
	$(CC) $(CLIENT_OBJ) -o gorgona $(LDFLAGS)
	@echo ">> Gorgona Client $(CLIENT_VER) built successfully"

# Server Setup 
gorgonad: $(SERVER_OBJ)
	$(CC) $(SERVER_OBJ) -o gorgonad $(LDFLAGS)
	@echo ">> Gorgonad Server $(SERVER_VER) built successfully"

# Client object files
%.client.o: %.c
	$(CC) $(CFLAGS) -DVERSION=\"$(CLIENT_VER)\" -DGORGONA_CLIENT -c $< -o $@

# Server object files
%.server.o: %.c
	$(CC) $(CFLAGS) -DVERSION=\"$(SERVER_VER)\" -DGORGONA_SERVER -c $< -o $@

# Test objects
test/%.o: test/%.c
	$(CC) $(TEST_CFLAGS) -c $< -o $@

# --- Tests ---
test: $(TEST_EXEC)
	@echo "Running automated test suite..."
	@for test in $(TEST_EXEC); do \
		echo "Executing $$test..."; \
		./$$test || exit 1; \
	done
	@echo "All tests passed successfully."

test/test_config: $(TEST_CONFIG_OBJ)
	$(CC) $(TEST_CONFIG_OBJ) -o $@ $(TEST_LDFLAGS)

test/test_alert_listen: $(TEST_ALERT_LISTEN_OBJ)
	$(CC) $(TEST_ALERT_LISTEN_OBJ) -o $@ $(TEST_LDFLAGS)

test/test_gorgona: $(TEST_GORGONA_OBJ)
	$(CC) $(TEST_GORGONA_OBJ) -o $@ $(TEST_LDFLAGS)

# Load generator / permutation replay tool (manual runs, not in `make test`)
bench: test/bench_send
test/bench_send: $(BENCH_OBJ)
	$(CC) $(BENCH_OBJ) -o $@ $(TEST_LDFLAGS) -pthread

# --- Packaging and changelogs ---
deb-changelog:
	@echo "Updating debian/changelog..."
	@printf "gorgona-project (Server: %s, Client: %s) stable; urgency=medium\n\n" \
		"$(SERVER_VER)" "$(CLIENT_VER)" > debian/changelog.new
	@echo "  * Automated version synchronization from Git tags" >> debian/changelog.new
	@echo "  * Built at $$(date -R)" >> debian/changelog.new
	@echo "" >> debian/changelog.new
	@if [ -f debian/changelog ]; then cat debian/changelog >> debian/changelog.new; fi
	@mv debian/changelog.new debian/changelog

build-packages:
	@echo "Starting separate builds for Client ($(CLIENT_VER)) and Server ($(SERVER_VER))"
	@chmod +x build_packages.sh
	@./build_packages.sh "$(CLIENT_VER)" "$(SERVER_VER)"

# --- IDE / clangd support ---
# A committed compile_commands.json rotted twice (stale -std, missing files),
# so it is generated from the real build flags. Run after adding a source file.
compile-commands:
	@python3 tools/gen_compile_commands.py

# --- Cleaning ---
clean:
	@echo "Removing build artifacts..."
	rm -f $(CLIENT_OBJ) $(SERVER_OBJ) test/*.o
	rm -f gorgona gorgonad $(TEST_EXEC)
	find . -name "*.o" -type f -delete

rebuild: clean all

