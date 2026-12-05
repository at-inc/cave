# Shipside C++ verifier: library, CLI and tests. No cmake needed.
#
#   make            library, CLI and test binary (out/)
#   make test       run unit tests and every vector under ../vectors/v1
#   make asan       the same under AddressSanitizer + UBSan (out/asan/)
#   make clean
#
# OpenSSL 3 is found with Homebrew by default; override OPENSSL_PREFIX (or
# OPENSSL_CFLAGS / OPENSSL_LIBS) elsewhere. In Chromium use BUILD.gn instead.

CXX ?= c++
OUT ?= out
VECTORS ?= ../vectors/v1

OPENSSL_PREFIX ?= $(shell brew --prefix openssl@3 2>/dev/null)
ifneq ($(OPENSSL_PREFIX),)
OPENSSL_CFLAGS ?= -I$(OPENSSL_PREFIX)/include
OPENSSL_LIBS ?= -L$(OPENSSL_PREFIX)/lib -lcrypto
else
OPENSSL_CFLAGS ?=
OPENSSL_LIBS ?= -lcrypto
endif

IS_CLANG := $(shell $(CXX) --version 2>/dev/null | grep -q clang && echo 1)
WARNINGS := -Wall -Wextra -Wshadow -Wimplicit-fallthrough -Werror
ifeq ($(IS_CLANG),1)
WARNINGS += -Wshorten-64-to-32 -Wglobal-constructors -Wexit-time-destructors
endif

# Chromium style: no exceptions, no RTTI.
CXXFLAGS ?= -O2 -g
ALL_CXXFLAGS := -std=c++17 -fno-exceptions -fno-rtti $(WARNINGS) \
  -Iinclude -Isrc $(OPENSSL_CFLAGS) $(CXXFLAGS) $(EXTRA_CXXFLAGS)
LDFLAGS += $(EXTRA_LDFLAGS)

LIB_SRCS := src/json.cc src/encoding.cc src/crypto.cc src/rekor.cc \
  src/verify.cc
TEST_SRCS := tests/test_main.cc tests/unit_tests.cc tests/bundle_tests.cc \
  tests/vector_tests.cc tests/test_keys.cc
CLI_SRCS := tools/shipside_verify_main.cc

LIB_OBJS := $(LIB_SRCS:%.cc=$(OUT)/%.o)
TEST_OBJS := $(TEST_SRCS:%.cc=$(OUT)/%.o)
CLI_OBJS := $(CLI_SRCS:%.cc=$(OUT)/%.o)
LIB := $(OUT)/libshipside_verify.a

.PHONY: all test asan clean
all: $(LIB) $(OUT)/shipside-verify $(OUT)/shipside_tests

$(OUT)/%.o: %.cc $(wildcard include/shipside/*.h src/*.h tests/*.h)
	@mkdir -p $(dir $@)
	$(CXX) $(ALL_CXXFLAGS) -c $< -o $@

$(LIB): $(LIB_OBJS)
	@rm -f $@
	ar rcs $@ $^

$(OUT)/shipside-verify: $(CLI_OBJS) $(LIB)
	$(CXX) $(ALL_CXXFLAGS) $^ $(OPENSSL_LIBS) $(LDFLAGS) -o $@

$(OUT)/shipside_tests: $(TEST_OBJS) $(LIB)
	$(CXX) $(ALL_CXXFLAGS) $^ $(OPENSSL_LIBS) $(LDFLAGS) -o $@

test: $(OUT)/shipside_tests
	$(OUT)/shipside_tests $(VECTORS)

SAN := -fsanitize=address,undefined -fno-sanitize-recover=all \
  -fno-omit-frame-pointer
asan:
	$(MAKE) OUT=$(OUT)/asan CXXFLAGS="-O1 -g" EXTRA_CXXFLAGS="$(SAN)" \
	  EXTRA_LDFLAGS="$(SAN)" test

clean:
	rm -rf $(OUT)
