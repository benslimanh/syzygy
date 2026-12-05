############################################################################
#                                                                          #
#   ____ ___  _ ____ ___  _ ________  _                                    #
#  / ___\\  \///_   \\  \///  __/\  \//                                    #
#  |    \ \  /  /   / \  / | |  _ \  /                                     #
#  \___ | / /  /   /_ / /  | |_// / /                                      #
#  \____//_/   \____//_/   \____\/_/                                       #
#                                                                          #
#  Syzygy                                                                  #
#                                                                          #
#  Created by Hamza Bensliman <benslimanh> for 2026                        #
#                                                                          #
#  This software is licensed under the terms of the MIT license.           #
#  You may use, copy, modify, merge, publish, distribute and/or sell       #
#  copies of the Software, and permit persons to whom the Software is      #
#  furnished to do so, under the terms of the MIT license.                 #
#                                                                          #
#  This software is distributed on an "AS IS" basis, WITHOUT WARRANTY OF   #
#  ANY KIND, either express or implied.                                    #
#                                                                          #
############################################################################

# syzygy Makefile - hardened build with reproducibility, fuzzing, TSAN, static, sbom targets.
#
# Prerequisites (Debian/Ubuntu):
#   sudo apt-get install -y build-essential zlib1g-dev libnghttp2-dev libssl-dev
# Vendor mbedTLS in-tree (recommended for fully static / pinned TLS):
#   git clone --depth 1 --recurse-submodules --shallow-submodules -b v3.6.7 \
#       https://github.com/Mbed-TLS/mbedtls.git mbedtls
#   make -C mbedtls CFLAGS="-O2 -fPIC" lib
#
CC       ?= gcc
TSAN_CC  ?= clang
CSTD     ?= -std=c11
GCC_WARN := $(shell $(CC) --version 2>/dev/null | grep -qi clang || echo "-Wformat-truncation=2 -Wformat-overflow=2")
WARN     := -Wall -Wextra -Wshadow -Wpointer-arith -Wcast-align \
            -Wstrict-prototypes -Wwrite-strings -Wredundant-decls \
            -Wmissing-declarations -Wformat=2 $(GCC_WARN) \
            -Wnull-dereference -Wimplicit-fallthrough \
            -Wno-unused-parameter -Wno-unused-function
OPT      ?= -O2 -fno-plt -fstack-protector-strong
REPRO_FLAGS := -ffile-prefix-map=$(CURDIR)=/src
OPT      += $(REPRO_FLAGS)
HARDEN   := -D_FORTIFY_SOURCE=3 -fstack-clash-protection -fcf-protection=full
ARCH_HARDEN := $(shell echo "int main(){}" | $(CC) -x c -mcet -mshstk - -o /dev/null 2>/dev/null && echo "-mcet -mshstk" || true)
HARDEN   += $(ARCH_HARDEN)
PIE      := -fPIE -pie
RELRO    := -Wl,-z,relro,-z,now -Wl,-z,noexecstack -Wl,-z,separate-code
LDFLAGS  ?= $(RELRO) -rdynamic
INC      := -Iinclude -isystem ./mbedtls/include
CFLAGS   ?= $(CSTD) $(WARN) $(OPT) $(HARDEN) $(PIE) $(INC) -D_GNU_SOURCE
LDLIBS   := -lnghttp2 -lssl -lmbedtls -lmbedx509 -lmbedcrypto -lz -ldl -lpthread

# When using vendored mbedTLS, pick up its build tree
ifneq ($(wildcard mbedtls/library/libmbedtls.a),)
    MBEDTLS_DIR := $(CURDIR)/mbedtls
    MBED_LIBDIR := $(CURDIR)/mbedtls/library
    LDFLAGS += -L$(MBED_LIBDIR)
    CFLAGS  += -isystem $(CURDIR)/mbedtls/include
    LDLIBS := $(MBED_LIBDIR)/libmbedtls.a $(MBED_LIBDIR)/libmbedx509.a \
              $(MBED_LIBDIR)/libmbedcrypto.a -lnghttp2 -lssl -lcrypto -lz -ldl -lpthread
endif

SRCS := src/util.c src/config.c src/path.c src/arena.c src/ringbuf.c src/log.c \
        src/metrics.c src/cache.c src/gzip_etag.c src/parser.c \
        src/response.c src/tls.c src/h2.c src/proxy.c src/module.c \
        src/modapi.c src/subrequester.c src/conn.c src/worker.c src/server.c \
        src/admin.c
OBJS := $(SRCS:.c=.o)
DEPS := $(SRCS:.c=.d)

BIN        := syzygy
TEST_BIN   := tests/parser_test
TSAN_BIN   := syzygy-tsan
TSAN_TEST  := tests/tsan_test
FUZZ_BINS  := fuzz/parser_fuzz fuzz/http_fuzz
MODULE_SO  := modules/hello.so modules/ratelimit.so modules/modsec_real.so modules/jwt_auth.so

.PHONY: all test tsan fuzz repro static sbom mod hardening-check clean install uninstall run-demo certs bench
all: $(BIN) modules/ratelimit.so modules/hello.so

$(BIN): $(OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

%.o: %.c
	$(CC) $(CFLAGS) -MMD -MP -c -o $@ $<

-include $(DEPS)

# ---------- Unit Test ----------
test: $(TEST_BIN)
	./$(TEST_BIN)

$(TEST_BIN): tests/parser_test.o src/parser.o src/config.o src/util.o src/path.o src/gzip_etag.o src/metrics.o src/log.o src/ringbuf.o src/arena.o src/cache.o src/proxy.o
	$(CC) $(CSTD) $(WARN) -O0 -g $(INC) -D_GNU_SOURCE -o $@ $^ -lz -lpthread -ldl $(MBED_LIBDIR)/libmbedtls.a $(MBED_LIBDIR)/libmbedx509.a $(MBED_LIBDIR)/libmbedcrypto.a -lssl -lcrypto 2>/dev/null || \
	$(CC) $(CSTD) $(WARN) -O0 -g $(INC) -D_GNU_SOURCE -o $@ $^ -lz -lpthread -ldl -L$(MBEDTLS_DIR)/library -lmbedtls -lmbedx509 -lmbedcrypto -lssl -lcrypto

# ---------- ThreadSanitizer (TSAN) ----------
TSAN_WARN  := $(filter-out -Wformat-truncation=2 -Wformat-overflow=2,$(WARN))
TSAN_FLAGS := -fsanitize=thread -fno-sanitize-recover=all -O1 -g -fno-omit-frame-pointer

$(TSAN_BIN): $(SRCS)
	$(TSAN_CC) $(CSTD) $(TSAN_WARN) $(TSAN_FLAGS) $(INC) -D_GNU_SOURCE -rdynamic \
	      -o $@ $(SRCS) $(LDLIBS)

modules/ratelimit-tsan.so: modules/ratelimit.c
	$(TSAN_CC) $(CSTD) $(TSAN_WARN) $(TSAN_FLAGS) -fPIC -shared $(INC) \
	      -o $@ $< -ldl -lpthread

$(TSAN_TEST): tests/tsan_test.c src/util.c src/config.c src/arena.c src/ringbuf.c \
              src/log.c src/metrics.c src/cache.c src/proxy.c src/subrequester.c \
              modules/ratelimit-tsan.so
	$(TSAN_CC) $(CSTD) $(TSAN_WARN) $(TSAN_FLAGS) $(INC) -D_GNU_SOURCE -rdynamic \
	      -o $@ tests/tsan_test.c src/util.c src/config.c src/arena.c src/ringbuf.c \
	      src/log.c src/metrics.c src/cache.c src/proxy.c src/subrequester.c \
	      $(LDLIBS)

tsan: $(TSAN_BIN) $(TSAN_TEST) modules/ratelimit-tsan.so
	TSAN_OPTIONS="halt_on_error=1:second_deadlock_stack=1" ./$(TSAN_TEST)
	bash scripts/ci/tsan_smoke.sh ./$(TSAN_BIN) ./modules/ratelimit-tsan.so

# ---------- Fuzz (both libFuzzer harnesses) ----------
fuzz: CC=clang
fuzz: $(FUZZ_BINS)

fuzz/parser_fuzz: fuzz/parser_fuzz.c src/parser.c src/util.c
	clang $(CSTD) -O1 -g $(INC) -D_GNU_SOURCE -fsanitize=address,fuzzer,undefined \
	      -fno-sanitize-recover=all -o $@ $^ -lz

fuzz/http_fuzz: fuzz/http_fuzz.c src/parser.c src/path.c src/util.c
	clang $(CSTD) -O1 -g $(INC) -D_GNU_SOURCE -fsanitize=address,fuzzer,undefined \
	      -fno-sanitize-recover=all -o $@ $^ -lz

# ---------- Modules ----------
mod: $(MODULE_SO) modules/modsec_stub.so modules/extauthz_opa.so modules/proxy_wasm.so

modules/hello.so: modules/hello.c
	$(CC) $(CSTD) $(OPT) -fPIC -shared $(INC) -D_GNU_SOURCE -o $@ $< -ldl

modules/ratelimit.so: modules/ratelimit.c
	$(CC) $(CSTD) $(WARN) $(OPT) -fPIC -shared $(INC) -D_GNU_SOURCE -o $@ $< -ldl -lpthread

modules/extauthz_opa.so: modules/extauthz_opa.c
	$(CC) $(CSTD) $(OPT) -fPIC -shared $(INC) -o $@ $< -ldl

modules/modsec_stub.so: modules/modsec_stub.c
	$(CC) $(CSTD) $(OPT) -fPIC -shared $(INC) -o $@ $< -ldl

# Real ModSecurity WAF: C++ linkage against libmodsecurity
CXX      ?= g++
CXXSTD   ?= -std=c++17
CXXFLAGS_MOD := $(OPT) -fPIC -shared -fno-plt -fstack-protector-strong \
                -D_FORTIFY_SOURCE=3 -fstack-clash-protection \
                -Iinclude -isystem ./mbedtls/include
MODSEC_LDLIBS := $(shell pkg-config --libs modsecurity 2>/dev/null || echo "-lmodsecurity") -lstdc++
modules/modsec_real.so: modules/modsec_real.cpp
	$(CXX) $(CXXSTD) $(CXXFLAGS_MOD) -o $@ $< $(MODSEC_LDLIBS)

modules/jwt_auth.so: modules/jwt_auth.c
	$(CC) $(CSTD) $(OPT) -fPIC -shared $(INC) -o $@ $< $(MBED_LIBDIR)/libmbedtls.a $(MBED_LIBDIR)/libmbedx509.a $(MBED_LIBDIR)/libmbedcrypto.a -ldl

# proxy-wasm module: needs WAMR. If WASMRT is set, builds with full support;
# otherwise builds a stub that fails at load time with a helpful message.
ifneq ($(WASMRT),)
  WASM_CFLAGS  := -DHAS_WAMR=1 -I$(WASMRT)/core/iwasm/include -I$(WASMRT)/core/shared/utils
  WASM_LDFLAGS := -L$(WASMRT)/build -lvmlib -luv -lpthread -lm
endif
modules/proxy_wasm.so: modules/proxy_wasm.c
	$(CC) $(CSTD) $(OPT) -fPIC -shared $(INC) $(WASM_CFLAGS) -o $@ $< -ldl $(WASM_LDFLAGS)

# ---------- Automated Benchmarks ----------
bench: all mod certs
	python3 bench/run_bench.py --reps 3 --secs 6
	python3 bench/run_suite.py

# ---------- Static / distroless binary ----------
static: CFLAGS  += -static
static: LDFLAGS := -Wl,-z,relro,-z,now -Wl,-z,noexecstack
static: LDLIBS   := -Wl,-Bstatic $(MBED_LIBDIR)/libmbedtls.a $(MBED_LIBDIR)/libmbedx509.a \
                    $(MBED_LIBDIR)/libmbedcrypto.a -lnghttp2 -lz -ldl -lpthread -l:libssl.a -l:libcrypto.a -Wl,-Bdynamic
static: clean $(BIN)

# ---------- Reproducibility ----------
repro:
	bash scripts/ci/repro.sh

# ---------- SBOM: a real Syft inventory, never a success-shaped stub ----------
sbom: $(BIN)
	bash scripts/generate_sbom.sh > syzygy.spdx.json

# ---------- Fail-closed ELF hardening verification ----------
hardening-check: $(BIN)
	bash scripts/ci/hardening.sh $(BIN)

# ---------- Demo cert ----------
certs/cert.pem certs/key.pem: certs
	openssl req -x509 -newkey rsa:2048 -sha256 -days 365 -nodes \
		-keyout certs/key.pem -out certs/cert.pem \
		-subj "/C=MA/ST=TTA/L=Tangier/O=syzygy/CN=localhost" \
		-addext "subjectAltName=DNS:localhost,IP:127.0.0.1"

certs:
	@mkdir -p certs
	@if [ ! -f certs/cert.pem ] || [ ! -f certs/key.pem ]; then \
		openssl req -x509 -newkey rsa:2048 -sha256 -days 365 -nodes \
			-keyout certs/key.pem -out certs/cert.pem \
			-subj "/C=MA/ST=TTA/L=Tangier/O=syzygy/CN=localhost" \
			-addext "subjectAltName=DNS:localhost,IP:127.0.0.1"; \
	fi

run-demo: certs/cert.pem all
	./$(BIN) -p 8080 -T 8443 -C certs/cert.pem -K certs/key.pem -r ./www -w 0

clean:
	rm -f $(OBJS) $(DEPS) $(BIN) $(TEST_BIN) $(TSAN_BIN) $(TSAN_TEST) $(FUZZ_BINS) \
	      $(MODULE_SO) modules/ratelimit-tsan.so modules/modsec_stub.so \
	      modules/extauthz_opa.so modules/proxy_wasm.so \
	      tests/parser_test.o tests/parser_test.d

PREFIX  ?= /usr/local
BINDIR  ?= $(PREFIX)/bin
DESTDIR ?=

install: $(BIN)
	install -d $(DESTDIR)$(BINDIR)
	install -m 0755 $(BIN) $(DESTDIR)$(BINDIR)/$(BIN)

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/$(BIN)
