# Makefile for the Carbon HTTP server (Linux, GCC or Clang)

# Colors for output
GREEN := \033[1;32m
YELLOW := \033[1;33m
RED := \033[1;31m
BLUE := \033[1;34m
NC := \033[0m

CC = gcc
# CPU target: override for portable binaries, e.g. make release MARCH=x86-64-v2 MTUNE=generic
MARCH ?= native
MTUNE ?= native

# Returns the flags from $(1) that the compiler accepts, so older toolchains still build
cc-option = $(shell for f in $(1); do \
	$(CC) -Werror $$f -x c -c /dev/null -o /dev/null 2>/dev/null && printf '%s ' "$$f"; done)

WARNINGS = -Wall -Wextra -Werror -Wformat -Wformat-security -Werror=format-security

# Speed. Nothing here changes language semantics: no -ffast-math, no -fno-stack-protector.
# LTO inlines across the source files, so splitting code into modules costs nothing.
OPT = -O3 -march=$(MARCH) -mtune=$(MTUNE) -flto -fvisibility=hidden
OPT += $(call cc-option,-flto=auto -fno-semantic-interposition -fno-plt -fipa-pta \
	-ffunction-sections -fdata-sections)

# Hardening. Each flag closes a class of memory-safety bug at run time:
#   stack protector / stack clash   stack buffer overflows, stack-heap collisions (CWE-121)
#   _FORTIFY_SOURCE=3               checked memcpy/snprintf/read into known-size buffers (CWE-120)
#   trivial-auto-var-init           uninitialised stack data never reaches a client (CWE-457, CWE-908)
#   PIE + RELRO + BIND_NOW          full ASLR and a read-only GOT
#   cf-protection / branch-prot.    control-flow integrity against ROP/JOP (x86 CET, arm64 BTI+PAC)
#   no-strict-overflow/-aliasing,   the optimiser may not delete overflow or NULL checks,
#   no-delete-null-pointer-checks   or assume type-punned pointers never alias
HARDEN = -fPIE -fstack-protector-strong -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3
HARDEN += -fno-strict-overflow -fno-strict-aliasing -fno-delete-null-pointer-checks
HARDEN += $(call cc-option,-fstack-clash-protection -ftrivial-auto-var-init=zero \
	-fcf-protection=full -mbranch-protection=standard)

CFLAGS = $(WARNINGS) $(OPT) $(HARDEN) -D_GNU_SOURCE
LDFLAGS = -pthread -pie -Wl,-z,relro,-z,now,-z,noexecstack,-z,separate-code
LDFLAGS += -Wl,-O1,--as-needed,--gc-sections
LIBS = -lssl -lcrypto -lmagic -lnghttp2 -lz

# Profile-guided optimisation (see the pgo target). Profiles live outside src/bin/
# so that "make clean" keeps them between the two passes.
PGO_DIR := $(CURDIR)/pgo-data
ifeq ($(PGO),generate)
  CFLAGS += -fprofile-generate=$(PGO_DIR) -fprofile-update=atomic
endif
ifeq ($(PGO),use)
  CFLAGS += -fprofile-use=$(PGO_DIR) -fprofile-correction -fprofile-partial-training
  CFLAGS += -Wno-missing-profile -Wno-error=coverage-mismatch
endif

# Use pkg-config for dependencies if available
PKG_CONFIG := $(shell command -v pkg-config 2>/dev/null)
ifdef PKG_CONFIG
  PKG_CFLAGS := $(shell pkg-config --cflags-only-I libssl libnghttp2 2>/dev/null)
  PKG_LIBS := $(shell pkg-config --libs openssl libnghttp2 2>/dev/null)
  ifneq ($(PKG_LIBS),)
    LIBS = $(PKG_LIBS) -lmagic -lz
  endif
endif

# Source files and object files
SRCS = src/server.c src/conn.c src/tls.c src/http1.c src/http2.c src/http_common.c src/idle.c \
       src/rate_limit.c src/websocket.c src/performance.c src/logging.c \
       src/config_parser.c src/server_config.c src/proxy.c
DEST = src/bin/
OBJS = $(patsubst src/%.c,$(DEST)%.o,$(SRCS))
DEPS = $(OBJS:.o=.d)
TARGET = server

# Include directories - add common paths where libmagic headers might be
INCLUDES = $(PKG_CFLAGS) -I/usr/include -I/usr/local/include

# Default target: optimised and hardened for the build machine's CPU
all: $(TARGET)
	@echo "$(GREEN)Build complete! ✓$(NC)"

# Create bin directory
$(DEST):
	@mkdir -p $(DEST)

# Linking. CFLAGS are passed again because with LTO the code is generated here.
$(TARGET): $(OBJS)
	@echo "$(BLUE)Linking...$(NC)"
	@$(CC) $(CFLAGS) $(OBJS) -o $(TARGET) $(LDFLAGS) $(LIBS) \
		|| (echo "$(RED)Linking failed ✗$(NC)" && exit 1)
	@echo "$(GREEN)Linking successful ✓$(NC)"

# Compilation; -MMD tracks header dependencies
$(DEST)%.o: src/%.c | $(DEST)
	@echo "$(YELLOW)Building $<$(NC)"
	@$(CC) $(CFLAGS) $(INCLUDES) -MMD -MP -c $< -o $@ \
		|| (echo "$(RED)Compilation failed for $< ✗$(NC)" && exit 1)

-include $(DEPS)

# Clean build files (PGO profiles are kept; see pgo-clean)
clean:
	@echo "$(BLUE)Cleaning build files...$(NC)"
	@rm -f $(TARGET)
	@rm -rf $(DEST)
	@echo "$(GREEN)Clean complete ✓$(NC)"

# Install dependencies (for Debian/Ubuntu/Raspberry Pi OS)
install-deps:
	@echo "$(BLUE)Installing dependencies...$(NC)"
	@sudo apt-get update
	@sudo apt-get install -y \
		build-essential \
		pkg-config \
		libssl-dev \
		libmagic-dev \
		libnghttp2-dev \
		zlib1g-dev
	@echo "$(GREEN)Dependencies installed ✓$(NC)"

# Debug build
debug: CFLAGS = -Wall -Wextra -g -DDEBUG -D_GNU_SOURCE -fstack-protector-strong -O0
debug: LDFLAGS = -pthread
debug: clean all

# Release build: the default flags from a clean tree, stripped
release: LDFLAGS += -s
release: clean all

# Profile-guided optimisation in one step: build instrumented, run both test
# suites as the training workload, then rebuild with the collected profile.
pgo:
	@$(MAKE) --no-print-directory clean pgo-clean
	@$(MAKE) --no-print-directory all PGO=generate
	@echo "$(BLUE)Collecting profile...$(NC)"
	@tests/run_tests.sh
	@tests/tls_test.sh
	@$(MAKE) --no-print-directory clean
	@$(MAKE) --no-print-directory all PGO=use

# The two passes separately, for training with your own workload in between
pgo-generate:
	@$(MAKE) --no-print-directory clean pgo-clean
	@$(MAKE) --no-print-directory all PGO=generate

pgo-use:
	@$(MAKE) --no-print-directory clean
	@$(MAKE) --no-print-directory all PGO=use

pgo-clean:
	@rm -rf $(PGO_DIR)

# Black-box smoke tests against a server started on a scratch port
test: all
	@tests/run_tests.sh

# HTTPS / HTTP/2 / WSS tests (needs openssl and curl with HTTP/2 support)
test-tls: all
	@tests/tls_test.sh

# Load test: mixed clients for 20 s, then file descriptor and memory checks
stress: all
	@tests/run_tests.sh stress

# Sanitizer build: catches memory errors and UB while running the tests
asan: CFLAGS = -Wall -Wextra -Werror -g -O1 -D_GNU_SOURCE -fsanitize=address,undefined -fno-omit-frame-pointer
asan: LDFLAGS = -pthread
asan: clean all

# ThreadSanitizer build: reports data races while running the tests
tsan: CFLAGS = -Wall -Wextra -Werror -g -O1 -D_GNU_SOURCE -fsanitize=thread -fno-omit-frame-pointer
tsan: LDFLAGS = -pthread
tsan: clean all

.PHONY: all clean install-deps debug release pgo pgo-generate pgo-use pgo-clean test test-tls stress asan tsan
