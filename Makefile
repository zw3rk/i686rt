# Self-documenting Makefile for i686rt — 32-bit x86 -> AArch64 user-mode translator
#
# Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
# SPDX-License-Identifier: Apache-2.0

.DEFAULT_GOAL := help
.PHONY: help all build test check test-p0-lima clean

BUILD_DIR := _build

# CC defaults to the shell's clang; inside the cross shell
#   nix develop nixpkgs#pkgsCross.aarch64-multiplatform-musl.stdenv
# that is the aarch64-unknown-linux-musl cross clang.  An explicit
# CC from the environment or command line always wins.
ifeq ($(origin CC),default)
  CC := clang
endif
# src/main.c calls setenv(3), which musl hides under strict -std=c11 unless a
# POSIX feature-test macro is visible; expose exactly that (keeps -pedantic
# and every prescribed warning intact).
CFLAGS ?= -Os
REQUIRED_CFLAGS := -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -Werror=vla -pedantic -fPIE -Iinclude -Isrc -Isrc/rt32
LDFLAGS ?= -static-pie
HOST_CC ?= cc
# Host-toolchain builds (build-darwin, test-u3) widen strict POSIX to the
# full host API set (MAP_ANONYMOUS, kqueue, MAP_JIT...). Never used for
# cross targets.
ifeq ($(shell uname),Darwin)
HOST_DEFS := -D_DARWIN_C_SOURCE
else
HOST_DEFS :=
endif

# src/main.c plus every vendored rt32 core file present; src/rt32/ arrives
# with lane L0a, so pre-merge this globs to nothing and main.c builds alone.
# Wave U3 (lane u3-i686): src/vm/ (two-regime vm32 + Provider A) and
# src/dbt/aot/ (relative site-table serializer) join the build.
# Exactly one host backend group joins the build (all define the same
# backend symbols). Selected from the compiler target triple so
# cross-builds get the Linux group even when the build host is Darwin.
U3_PROBE_CC := $(or $(CC),cc)
ifeq ($(findstring darwin,$(shell $(U3_PROBE_CC) -dumpmachine 2>/dev/null)),darwin)
U3_BACKEND_SRCS := src/os/backend_darwin.c src/os/backend_darwin_io.c \
        src/os/backend_darwin_net.c
else
U3_BACKEND_SRCS := src/os/backend_linux.c src/os/backend_linux_sys.c
endif
U3_OS_SRCS := $(filter-out src/os/backend_linux.c src/os/backend_linux_sys.c src/os/backend_darwin.c src/os/backend_darwin_io.c src/os/backend_darwin_net.c,$(wildcard src/os/*.c)) $(U3_BACKEND_SRCS)
SRCS := src/main.c $(wildcard src/rt32/*.c) $(wildcard src/x86/*.c) \
        $(wildcard src/interp/*.c) $(U3_OS_SRCS) \
        $(wildcard src/vm/*.c) \
        $(wildcard src/dbt/*.c) $(wildcard src/dbt/aot/*.c) src/trampoline.S
HDRS := src/i686rt.h include/a32host.h $(wildcard src/rt32/*.h) \
         $(wildcard src/x86/*.h) $(wildcard src/interp/*.h) $(wildcard src/os/*.h) \
         $(wildcard src/vm/*.h) $(wildcard src/dbt/*.h) $(wildcard src/dbt/aot/*.h)

OBJ_DIR    := $(BUILD_DIR)/obj
OBJS       := $(patsubst src/%.c,$(OBJ_DIR)/%.o,$(SRCS))
I686RT_BIN := $(BUILD_DIR)/i686rt

help: ## Show available build and verification targets
	@awk 'BEGIN {FS = ":.*##"; printf "\nUsage:\n  make \033[36m<target>\033[0m\n\nTargets:\n"} \
		/^[a-zA-Z0-9_-]+:.*?##/ { printf "  \033[36m%-16s\033[0m %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

SRCS_X64 := src/main.c $(wildcard src/rt32/*.c) $(wildcard src/x86/*.c) \
        $(wildcard src/interp/*.c) $(U3_OS_SRCS) \
        $(wildcard src/vm/*.c) $(wildcard src/dbt/aot/*.c)
SRCS_X64 := $(filter-out src/rt32/rt32_a64_emit.c src/rt32/rt32_a64_emit_exit.c,$(SRCS_X64))
OBJS_X64  := $(patsubst src/%.c,$(OBJ_DIR)-x64/%.o,$(SRCS_X64))
I686RT_X64 := $(BUILD_DIR)/i686rt-x86_64

build-x86_64: $(I686RT_X64) ## Interpreter-only x86_64-host build (D3 tier 2, H4)
$(I686RT_X64): $(OBJS_X64)
	$(CC) $(CFLAGS) $(REQUIRED_CFLAGS) -DI686RT_NO_DBT $(OBJS_X64) $(LDFLAGS) -pthread -lm -o $@
$(OBJ_DIR)-x64/%.o: src/%.c $(HDRS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(REQUIRED_CFLAGS) -DI686RT_NO_DBT -c $< -o $@

all: build ## Build everything (currently just the i686rt binary)

build: $(I686RT_BIN) ## Build static-PIE aarch64-linux i686rt binary

$(I686RT_BIN): $(OBJS)
	@printf "\033[32m▸ Linking\033[0m $@\n"
	$(CC) $(CFLAGS) $(REQUIRED_CFLAGS) $(OBJS) $(LDFLAGS) -pthread -lm -o $@
	@ln -sf i686rt $(BUILD_DIR)/i686rt-binfmt-p

$(OBJ_DIR)/%.o: src/%.c $(HDRS)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(REQUIRED_CFLAGS) -c $< -o $@

test: check ## Run the host test suite (line limits + Wave U3 host checks)

check: check-line-limits test-u3 test-dbt-active test-r2-fp test-r7 test-l2d test-r8 ## Run line limits and host unit tests

test-p0-lima: build ## Verify Linux arm64 static PIE and startup on Lima (requires readelf)
	@test "$$(uname -sm)" = "Linux aarch64"
	@readelf -h $(I686RT_BIN) | grep -Eq 'Type:.*DYN'
	@readelf -h $(I686RT_BIN) | grep -Eq 'Machine:.*AArch64'
	@readelf -l $(I686RT_BIN) >$(BUILD_DIR)/program-headers.txt
	@! grep -q INTERP $(BUILD_DIR)/program-headers.txt
	@I686RT_HOST=none timeout --kill-after=5s 10s $(I686RT_BIN) --version
	@echo "P0-I686 OK"

clean: ## Remove build artifacts
	rm -rf $(BUILD_DIR)

## ------------------------------------------------------------------ ##
##  Phase 1 — i386 fixtures and checks (docker linux/386 oracle, E06)  ##
## ------------------------------------------------------------------ ##

fixtures: $(BUILD_DIR)/hello $(BUILD_DIR)/test_p1_isa ## Build static i386 fixtures (Docker linux/386)

$(BUILD_DIR)/hello: tests/hello.c tools/build_fixture.sh
	tools/build_fixture.sh $< $@

$(BUILD_DIR)/test_p1_isa: tests/test_p1_isa.c tests/test_p1_isa_cases.c tests/test_p1_isa_internal.h tools/build_fixture.sh
	tools/build_fixture.sh $< $@

test-p1-fixture: fixtures ## Run test_p1_isa under the native i386 docker oracle (must print PASS)
	@set -eu; out=$$(tools/run_i386.sh alpine:3.20 "$(BUILD_DIR)/test_p1_isa"); \
	printf '%s\n' "$$out"; printf '%s\n' "$$out" | grep -Fxq PASS

# Capture stdout separately so a successful grep cannot hide a guest failure.
define run-pass
	@set -eu; out=$$(timeout -k 5s 120s $(1)); printf '%s\n' "$$out"; \
	printf '%s\n' "$$out" | grep -Fxq PASS
endef

test-p1-lima: $(BUILD_DIR)/test_p1_isa ## Run the ISA fixture on Lima and require PASS
	$(call run-pass,env I686RT_ENGINE=interp "$(I686RT_BIN)" -- "$<")

.PHONY: fixtures test-p1-fixture test-p1-lima

## ------------------------------------------------------------------ ##
##  Phase 2 — L2h: i686 busybox fixture + RC2 targets                   ##
## ------------------------------------------------------------------ ##

busybox: ## Fetch the Alpine i686 static busybox into _build (tools/fetch_busybox.sh)
	@mkdir -p $(BUILD_DIR)
	tools/fetch_busybox.sh "$(BUILD_DIR)"

test-p2-lima: busybox ## RC2 (coordinator, aarch64 docker VM): busybox sh under i686rt interp (must print ok)
	@set -eu; out=$$(timeout -k 5s 120s env I686RT_ENGINE=interp "$(I686RT_BIN)" -- "$(BUSYBOX_I686)" sh -c 'ls / && echo ok'); \
	printf '%s\n' "$$out"; printf '%s\n' "$$out" | grep -Fxq ok

test-p2-busybox-oracle: busybox ## Oracle self-check: run the fetched i686 busybox under docker linux/386 (must print ok)
	@set -eu; out=$$(tools/run_i386.sh alpine:3.20 "$(BUSYBOX_I686)" sh -c 'echo ok'); \
	printf '%s\n' "$$out"; printf '%s\n' "$$out" | grep -Fxq ok

.PHONY: busybox test-p2-lima test-p2-busybox-oracle

## ------------------------------------------------------------------ ##
##  Phase 3 — L3d: differential trace harness (interp vs dbt)          ##
## ------------------------------------------------------------------ ##

difftest: build fixtures ## Differential-trace test_p1_isa under interp vs dbt (tools/difftest.sh; DIFFTEST: EQUAL)
	timeout -k 5s 120s env I686RT_BIN="$(I686RT_BIN)" tools/difftest.sh $(BUILD_DIR)/test_p1_isa

test-p3-lima: fixtures busybox ## RC3 differential: test_p1_isa + busybox echo smoke, interp vs dbt (single PASS)
	@set -e; \
	mkdir -p $(BUILD_DIR)/bb; \
	for a in sh ls echo cat; do ln -sf ../busybox-i686 $(BUILD_DIR)/bb/$$a; done; \
	timeout -k 5s 120s env I686RT_BIN="$(I686RT_BIN)" tools/difftest.sh $(BUILD_DIR)/test_p1_isa >$(BUILD_DIR)/difftest-p1.log || { \
	  cat $(BUILD_DIR)/difftest-p1.log; echo "FAIL: test_p1_isa difftest not EQUAL"; exit 1; }; \
	grep -Fxq PASS $(BUILD_DIR)/difftest-p1.log || { echo "FAIL: ISA missing PASS"; exit 1; }; \
	out=$$(PATH="$(CURDIR)/$(BUILD_DIR)/bb:$$PATH" \
	  timeout -k 5s 120s env I686RT_BIN="$(I686RT_BIN)" tools/difftest.sh $(BUILD_DIR)/busybox-i686 sh -c 'echo ok'); \
	case "$$out" in *"DIFFTEST: EQUAL"*) ;; *) \
	  printf '%s\n' "$$out"; echo "FAIL: busybox difftest not EQUAL"; exit 1;; esac; \
	printf '%s\n' "$$out" | grep -Fxq ok || { echo "FAIL: busybox missing ok"; exit 1; }; \
	echo PASS

.PHONY: difftest test-p3-lima

## ------------------------------------------------------------------ ##
##  Phase 5 — L5e: x87/SSE fixture + oracle golden vectors (RC5)       ##
##  RC5/test-p5-lima is executed by the coordinator inside the arm64  ##
##  docker VM with an aarch64 _build/i686rt on the PATH-rooted cwd.   ##
## ------------------------------------------------------------------ ##

fixture-p5: $(BUILD_DIR)/test_p5_fpu_sse ## Build the x87/SSE i386 fixture into _build (docker linux/386, -msse -msse2)

$(BUILD_DIR)/test_p5_fpu_sse: tests/test_p5_fpu_sse.c tools/mkgolden.sh
	@mkdir -p $(BUILD_DIR)
	BUILD_DIR="$(BUILD_DIR)" tools/mkgolden.sh --fixture-only

golden-p5: ## Regenerate tests/golden/p5.txt and p5_x87_80.txt from the docker linux/386 QEMU oracle
	tools/mkgolden.sh

test-p5-lima: fixture-p5 ## RC5: fixture under ./_build/i686rt vs goldens, --x87-64 + --x87-80 (single PASS)
	@set -e; \
	d=$(BUILD_DIR)/p5check; mkdir -p $$d; \
	grep -v '^CASE X87ONLY ' tests/golden/p5.txt | grep -e '^CASE ' -e '^DONE' > $$d/gold_default.txt; \
	grep -e '^CASE ' -e '^DONE' tests/golden/p5_x87_80.txt > $$d/gold_x87_80.txt; \
	timeout -k 5s 120s "$(I686RT_BIN)" --x87-64 -- $(BUILD_DIR)/test_p5_fpu_sse > $$d/act_default.raw; \
	grep -v '^CASE X87ONLY ' $$d/act_default.raw > $$d/act_default.txt; \
	timeout -k 5s 120s "$(I686RT_BIN)" --x87-80 -- $(BUILD_DIR)/test_p5_fpu_sse > $$d/act_x87_80.txt; \
	if cmp -s $$d/gold_default.txt $$d/act_default.txt && \
	   cmp -s $$d/gold_x87_80.txt $$d/act_x87_80.txt; then \
	  echo PASS; \
	else \
	  echo "FAIL: RC5 i686rt output vs golden"; \
	  diff $$d/gold_default.txt $$d/act_default.txt | sed -n 1,40p || true; \
	  diff $$d/gold_x87_80.txt $$d/act_x87_80.txt | sed -n 1,40p || true; \
	  exit 1; \
	fi

.PHONY: fixture-p5 golden-p5 test-p5-lima

## ------------------------------------------------------------------ ##
##  Phase 6 — L6b: hl smoke targets (RC6; coordinator executes at S6   ##
##  with the L6a-built hl; every smoke is bounded by timeout 120)      ##
## ------------------------------------------------------------------ ##

# Inputs for the RC6 smokes.  I686RT_BIN is already assigned in the
# build section above, so the ?= here defers to it (same path, kept
# relative to the repo root); an explicit I686RT_BIN= on the command
# line wins either way.
HL_BIN       ?= ../hyper-linux/_build/hl
I686RT_BIN   ?= $(abspath $(BUILD_DIR)/i686rt)
BUSYBOX_I686 ?= $(BUILD_DIR)/busybox-i686

test-p1-hl: $(BUILD_DIR)/test_p1_isa ## Run the ISA fixture through hl and require PASS
	$(call run-pass,"$(HL_BIN)" --i686rt "$(I686RT_BIN)" "$<")

test-p2-hl: busybox ## RC2 through hl: busybox sh -c 'echo ok' smoke (coordinator executes at S6)
	tools/hl-smoke.sh "$(HL_BIN)" "$(I686RT_BIN)" "$(BUSYBOX_I686)"

test-p3-hl: busybox ## RC3 through hl: busybox sh -c 'echo ok' smoke (coordinator executes at S6)
	tools/hl-smoke.sh "$(HL_BIN)" "$(I686RT_BIN)" "$(BUSYBOX_I686)"

SYSROOT ?= $(or $(I686RT_SYSROOT),_sysroot/debian-i386)
$(BUILD_DIR)/test_p4_glibc: tests/test_p4_glibc.c tools/run_i386.sh
	@mkdir -p "$(dir $@)"
	tools/run_i386.sh debian:bookworm-slim sh -ec '\
	  export DEBIAN_FRONTEND=noninteractive; apt-get -qq update; \
	  apt-get -qq install -y --no-install-recommends gcc libc6-dev; \
	  gcc -O2 -std=c11 -D_POSIX_C_SOURCE=200809L -Wall -Wextra -Werror -Werror=vla -pedantic -pthread "$$1" -o "$$2.tmp"; \
	  readelf -l "$$2.tmp" | grep -Fq /lib/ld-linux.so.2; mv "$$2.tmp" "$$2"' sh "$<" "$@"

test-p4-hl: $(BUILD_DIR)/test_p4_glibc ## Run the glibc fixture through hl with SYSROOT and require PASS
	@test -d "$(SYSROOT)" || { echo "missing SYSROOT=$(SYSROOT)" >&2; exit 1; }
	$(call run-pass,"$(HL_BIN)" --i686rt "$(I686RT_BIN)" --sysroot "$(SYSROOT)" -- "$<")

test-p5-hl: busybox ## RC5 through hl: busybox sh -c 'echo ok' smoke (coordinator executes at S6)
	tools/hl-smoke.sh "$(HL_BIN)" "$(I686RT_BIN)" "$(BUSYBOX_I686)"

.PHONY: test-p1-hl test-p2-hl test-p3-hl test-p4-hl test-p5-hl

## ------------------------------------------------------------------ ##
##  Phase H — H2: musl libc-test + LTP subset runners (hardening)      ##
## ------------------------------------------------------------------ ##

h2-report: ## Assemble tests/hardening/h2-report.md from the committed runner logs (run tools/run-libctest.sh and tools/run-ltp.sh first)
	tests/hardening/mkreport.sh

.PHONY: h2-report

## ------------------------------------------------------------------ ##
##  Wave U3 — lane u3-i686: two-regime vm32, dual backends, AOT sites   ##
## ------------------------------------------------------------------ ##

check-line-limits: ## Enforce the <= 900-line rule on all .c/.h/.S files
	@find src include tests experiments tools -type f \( -name '*.c' -o -name '*.h' -o -name '*.S' \) \
		-exec awk 'FNR == 901 {print "OVER LIMIT: " FILENAME; failed = 1} END {exit failed}' {} +
	@echo "check-line-limits: all .c/.h/.S files <= 900 lines"

# Native macOS arm64 standalone translator build (_build/i686rt-darwin +
# _build/i686rt-darwin-arm64 symlink). Compiles every translator TU and
# src/trampoline.S warning-clean under the host toolchain and runs the
# Wave U3 host check.
DARWIN_OS_SRCS := $(filter-out src/os/backend_linux.c src/os/backend_linux_sys.c,$(wildcard src/os/*.c))
DARWIN_C_SRCS := src/main.c $(wildcard src/rt32/*.c) $(wildcard src/x86/*.c) \
        $(wildcard src/interp/*.c) $(DARWIN_OS_SRCS) \
        $(wildcard src/vm/*.c) \
        $(wildcard src/dbt/*.c) $(wildcard src/dbt/aot/*.c)
DARWIN_OBJS := $(patsubst src/%.c,$(OBJ_DIR)-darwin/%.o,$(DARWIN_C_SRCS)) \
        $(OBJ_DIR)-darwin/trampoline.o
I686RT_DARWIN := $(BUILD_DIR)/i686rt-darwin

$(OBJ_DIR)-darwin/%.o: src/%.c $(HDRS)
	@mkdir -p $(dir $@)
	$(HOST_CC) $(CFLAGS) $(REQUIRED_CFLAGS) $(HOST_DEFS) -c $< -o $@

$(OBJ_DIR)-darwin/%.o: src/%.S $(HDRS)
	@mkdir -p $(dir $@)
	$(HOST_CC) $(CFLAGS) $(REQUIRED_CFLAGS) $(HOST_DEFS) -c $< -o $@

$(I686RT_DARWIN): $(DARWIN_OBJS)
	@printf "\033[32m▸ Linking\033[0m $@\n"
	$(HOST_CC) $(CFLAGS) $(REQUIRED_CFLAGS) $(HOST_DEFS) $(DARWIN_OBJS) -pthread -o $@
	@ln -sf i686rt-darwin $(BUILD_DIR)/i686rt-darwin-arm64

build-darwin: $(I686RT_DARWIN) test-u3 ## Build native macOS arm64 i686rt translator + run the host check

.PHONY: i686rt-slim test-g02 test-x87 test-x87-cli
i686rt-slim: $(I686RT_BIN) ## Build the AArch64 Linux G02-x86 entry point
	ln -sf i686rt $(BUILD_DIR)/i686rt-slim

ifeq ($(shell uname),Darwin)
X87_RUNNER := $(I686RT_DARWIN)
G02_RUNTIME := $(filter-out $(OBJ_DIR)-darwin/main.o,$(DARWIN_OBJS))
else ifeq ($(shell uname -m),aarch64)
X87_RUNNER := $(I686RT_BIN)
G02_RUNTIME := $(filter-out $(OBJ_DIR)/main.o,$(OBJS))
else
X87_RUNNER := $(I686RT_X64)
G02_RUNTIME := $(filter-out $(OBJ_DIR)-x64/main.o,$(OBJS_X64))
G02_DEFS := -DI686RT_NO_DBT
endif

X87_TEST_SRCS := tests/unit/test_l5c.c tests/unit/test_l5c_cases.c
$(BUILD_DIR)/test_x87: $(X87_TEST_SRCS) tests/unit/test_l5c_internal.h $(G02_RUNTIME) $(HDRS)
	$(HOST_CC) $(CFLAGS) $(REQUIRED_CFLAGS) $(HOST_DEFS) $(G02_DEFS) $(X87_TEST_SRCS) $(G02_RUNTIME) -pthread -lm -o $@

test-x87: $(BUILD_DIR)/test_x87 ## Exercise both x87 modes with the production interpreter
	timeout --kill-after=30s 30s ./$<

test-x87-cli: $(X87_RUNNER) $(BUILD_DIR)/hello ## Check x87 CLI precedence with the hello fixture
	@set -eu; export I686RT_X87=invalid I686RT_HOST=none; \
	for mode in --x87-64 --x87-80; do \
	  out=$$(timeout --kill-after=30s 10s "$<" "$$mode" -- "$(BUILD_DIR)/hello"); \
	  test "$$out" = hello; \
	done; \
	rc=0; timeout --kill-after=30s 10s "$<" -- "$(BUILD_DIR)/hello" 2>/dev/null || rc=$$?; \
	test "$$rc" = 2; \
	rc=0; timeout --kill-after=30s 10s "$<" --x87-64 -- 2>/dev/null || rc=$$?; \
	test "$$rc" = 2; echo "X87-CLI OK"

$(BUILD_DIR)/test_g02: tests/unit/test_g02.c $(wildcard tests/unit/g02_*.h) $(G02_RUNTIME) $(HDRS)
	$(HOST_CC) $(CFLAGS) $(REQUIRED_CFLAGS) $(HOST_DEFS) $(G02_DEFS) $< $(G02_RUNTIME) -pthread -lm -o $@

test-g02: $(BUILD_DIR)/test_g02 ## Run the standalone G02-x86 mock and thunk differential
	timeout --kill-after=30s 90s ./$< --difftest

# Portable host check: layout pins, AOT round-trip, Provider A promotion,
# regime selection, and the dual-backend smoke set. Uses the host
# toolchain (never the cross CC).
U3_TEST_SRCS := tests/unit/test_u3_sites.c src/dbt/aot/aot.c \
        src/vm/vm32.c src/vm/vm_shared.c src/vm/vm_file.c src/rt32/rt32_vm.c src/rt32/rt32_vm_mmap.c \
        src/os/backend_linux.c src/os/backend_linux_sys.c \
        src/os/backend_darwin.c src/os/backend_darwin_io.c \
        src/os/backend_darwin_net.c src/os/backend_darwin_epoll.c src/os/darwin_futex.c

test-u3: ## Build and run the Wave U3 host check (must print U3-I686 OK)
	@mkdir -p $(BUILD_DIR)
	$(HOST_CC) $(CFLAGS) $(REQUIRED_CFLAGS) $(HOST_DEFS) -DI686RT_NO_DBT $(U3_TEST_SRCS) -o $(BUILD_DIR)/test_u3_sites -pthread
	timeout --kill-after=30s 30s ./$(BUILD_DIR)/test_u3_sites

DBT_ACTIVE_TEST_SRCS := tests/unit/test_dbt_active.c src/dbt/engine_tcache.c

test-dbt-active: ## Build and run the DBT active-slot host check (must print DBT-ACTIVE OK)
	@mkdir -p $(BUILD_DIR)
	$(HOST_CC) $(CFLAGS) $(REQUIRED_CFLAGS) $(HOST_DEFS) $(DBT_ACTIVE_TEST_SRCS) -o $(BUILD_DIR)/test_dbt_active -pthread
	timeout --kill-after=30s 30s ./$(BUILD_DIR)/test_dbt_active

.PHONY: check-line-limits build-darwin test-u3 test-dbt-active

## ------------------------------------------------------------------ ##
##  Phase H — H3: CoreMark performance (interp vs dbt vs oracle)        ##
## ------------------------------------------------------------------ ##

h3-coremark: ## Assemble tests/hardening/h3-coremark.md from the committed CoreMark logs (run tools/run-coremark.sh first)
	tools/run-coremark.sh report

.PHONY: h3-coremark

## ------------------------------------------------------------------ ##
##  Integrated host regressions                                        ##
## ------------------------------------------------------------------ ##

.PHONY: check-full test-exec-vm test-threads test-epoll test-recipes
# Run natively with the host compiler on Darwin arm64, Linux arm64 or
# Linux x86_64 (interpreter only). Prebuild hello or provide Docker linux/386.
check-full: check test-g02 test-x87 test-x87-cli test-exec-vm test-threads test-epoll test-recipes ## Full host matrix (i386 hello fixture or Docker required)

test-recipes: ## Check fixture dependencies, runner errors and exact PASS output
	@mkdir -p $(BUILD_DIR)
	@$(MAKE) --no-print-directory -n test-p3-lima >$(BUILD_DIR)/p3-recipe.sh
	@/bin/sh -n $(BUILD_DIR)/p3-recipe.sh
	@$(MAKE) --no-print-directory -n BUILD_DIR=$(BUILD_DIR)/fixture-check test-x87-cli >$(BUILD_DIR)/cli-recipe.sh
	@grep -q 'tools/build_fixture.sh tests/hello.c .*fixture-check/hello' $(BUILD_DIR)/cli-recipe.sh
	@MAKE="$(MAKE)" timeout -k 5s 60s sh tests/test_recipes.sh "$(BUILD_DIR)"
	@echo "RECIPES OK"

test-epoll: ## Verify native epoll stride and full i386 event cookies
	@mkdir -p $(BUILD_DIR)
	$(HOST_CC) $(CFLAGS) $(REQUIRED_CFLAGS) $(HOST_DEFS) -DI686_TEST_EPOLL_ONLY tests/unit/test_l2e.c src/os/sys_misc_conv.c -o $(BUILD_DIR)/test_l2e_epoll
	timeout --kill-after=5s 10s ./$(BUILD_DIR)/test_l2e_epoll

$(BUILD_DIR)/test_exec_vm: tests/unit/test_exec_vm.c $(G02_RUNTIME) $(HDRS)
	$(HOST_CC) $(CFLAGS) $(REQUIRED_CFLAGS) $(HOST_DEFS) $(G02_DEFS) $< $(G02_RUNTIME) -pthread -lm -o $@

test-exec-vm: $(BUILD_DIR)/test_exec_vm ## Exercise exec replacement, VM and syscall errors
	timeout --kill-after=5s 30s ./$<

THREAD_RUNTIME := $(filter-out %/os/clone.o,$(G02_RUNTIME))
$(BUILD_DIR)/test_threads: tests/unit/test_threads.c tests/unit/thread_resources.h src/os/clone.c $(THREAD_RUNTIME) $(HDRS)
	$(HOST_CC) $(CFLAGS) $(REQUIRED_CFLAGS) $(HOST_DEFS) $(G02_DEFS) $< $(THREAD_RUNTIME) -pthread -lm -o $@

test-threads: $(BUILD_DIR)/test_threads ## Exercise clone, exit, wait4 and robust futex ownership
	timeout --kill-after=5s 30s ./$<
	$(HOST_CC) $(CFLAGS) $(REQUIRED_CFLAGS) $(HOST_DEFS) tests/unit/test_pthread_errors.c -o $(BUILD_DIR)/test_pthread_errors -pthread
	timeout --kill-after=5s 10s ./$(BUILD_DIR)/test_pthread_errors

.PHONY: test-vm-rollback
check-full: test-vm-rollback test-l1d test-r2-fp
VM_TEST_RUNTIME := $(filter-out %/rt32/rt32_vm_mmap.o,$(G02_RUNTIME))
$(BUILD_DIR)/test_vm_rollback: tests/unit/test_vm_rollback.c src/rt32/rt32_vm_mmap.c $(VM_TEST_RUNTIME) $(HDRS)
	$(HOST_CC) $(CFLAGS) $(REQUIRED_CFLAGS) $(HOST_DEFS) $(G02_DEFS) $< $(VM_TEST_RUNTIME) -pthread -lm -o $@

test-vm-rollback: $(BUILD_DIR)/test_vm_rollback ## Check protection and data rollback on failed VM changes
	timeout --kill-after=5s 15s ./$<

UNIT_FLAGS = $(CFLAGS) $(REQUIRED_CFLAGS) $(HOST_DEFS) $(G02_DEFS)
.PHONY: test-r2-fp test-l1d
$(BUILD_DIR)/test_r2_fp: tests/unit/test_r2_fp.c tests/unit/test_r5_isa.h tests/unit/test_r6_isa.h $(G02_RUNTIME) $(HDRS)
	$(HOST_CC) $(UNIT_FLAGS) $< $(G02_RUNTIME) -pthread -lm -o $@

test-r2-fp: $(BUILD_DIR)/test_r2_fp ## Check x87 restore faults and SIMD results and exceptions
	timeout --kill-after=5s 30s ./$<

.PHONY: test-l2d test-r8
$(BUILD_DIR)/test_l2d: tests/unit/test_l2d.c $(G02_RUNTIME) $(HDRS)
	$(HOST_CC) $(UNIT_FLAGS) $< $(G02_RUNTIME) -pthread -lm -o $@

test-l2d: $(BUILD_DIR)/test_l2d ## Check i386 time32 and time64 conversions and dispatch
	timeout --kill-after=5s 30s ./$<

# Exercise stack failure paths alongside the normal host entropy backend.
$(BUILD_DIR)/r8_stack.o: src/rt32/rt32_stack32.c $(HDRS)
	@mkdir -p $(dir $@)
	$(HOST_CC) $(UNIT_FLAGS) -Drt_host_getrandom=r8_getrandom -Drt32_stack_setup=r8_stack_setup -c $< -o $@

$(BUILD_DIR)/test_r8: tests/unit/test_r8.c $(BUILD_DIR)/r8_stack.o $(G02_RUNTIME) $(HDRS)
	$(HOST_CC) $(UNIT_FLAGS) $< $(BUILD_DIR)/r8_stack.o $(G02_RUNTIME) -pthread -lm -o $@

test-r8: $(BUILD_DIR)/test_r8 ## Check fstat64 error order, ELF bias and startup entropy
	timeout --kill-after=5s 30s ./$<

.PHONY: test-r7
$(BUILD_DIR)/test_r7: tests/unit/test_r7.c $(G02_RUNTIME) $(HDRS)
	$(HOST_CC) $(UNIT_FLAGS) $< $(G02_RUNTIME) -pthread -lm -o $@

test-r7: $(BUILD_DIR)/test_r7 ## Check split string stores and signed bit-string indices
	timeout --kill-after=5s 30s ./$<

# The driver inspects the production interpreter's private handler table.
L1D_RUNTIME := $(filter-out %/interp/interp.o,$(G02_RUNTIME))
$(BUILD_DIR)/test_l1d: tests/unit/test_l1d.c tests/unit/test_l1d_cases.c tests/unit/test_l1d_internal.h src/interp/interp.c $(L1D_RUNTIME) $(HDRS)
	$(HOST_CC) $(UNIT_FLAGS) $< tests/unit/test_l1d_cases.c $(L1D_RUNTIME) -pthread -lm -o $@

test-l1d: $(BUILD_DIR)/test_l1d ## Check branch, bit and trap handlers
	timeout --kill-after=5s 15s ./$<

.PHONY: test-l1b test-l1c test-l5b
check-full: test-l1b test-l1c test-l5b
# Exercise the production decoder, flags and handler registry as in L1d.
$(BUILD_DIR)/test_l1b: tests/unit/test_l1b.c tests/unit/test_l1b_cases.c tests/unit/test_l1b_internal.h src/interp/interp.c $(L1D_RUNTIME) $(HDRS)
	$(HOST_CC) $(UNIT_FLAGS) $< tests/unit/test_l1b_cases.c $(L1D_RUNTIME) -pthread -lm -o $@

$(BUILD_DIR)/test_l1c: tests/unit/test_l1c.c src/interp/interp.c $(L1D_RUNTIME) $(HDRS)
	$(HOST_CC) $(UNIT_FLAGS) $< $(L1D_RUNTIME) -pthread -lm -o $@

$(BUILD_DIR)/test_l5b: tests/unit/test_l5b.c tests/unit/test_l5b_cases.c tests/unit/test_l5b_internal.h src/interp/interp.c $(L1D_RUNTIME) $(HDRS)
	$(HOST_CC) $(UNIT_FLAGS) $< tests/unit/test_l5b_cases.c $(L1D_RUNTIME) -pthread -lm -o $@

test-l1b test-l1c test-l5b: test-%: $(BUILD_DIR)/test_%
	timeout --kill-after=5s 30s ./$<

ifeq ($(G02_DEFS),)
DBT_SUITES := test-l3a test-l3b test-l3c test-l4c test-l5a
.PHONY: $(DBT_SUITES)
check-full: $(DBT_SUITES)
$(BUILD_DIR)/test_l3%: tests/unit/test_l3%.c tests/unit/test_l3_jit.h $(G02_RUNTIME) $(HDRS)
	$(HOST_CC) $(UNIT_FLAGS) $< $(G02_RUNTIME) -pthread -lm -o $@

$(DBT_SUITES): test-%: $(BUILD_DIR)/test_%
	timeout --kill-after=5s 30s ./$<

$(BUILD_DIR)/test_l4c: tests/unit/test_l4c.c tests/unit/test_l3_jit.h $(G02_RUNTIME) $(HDRS)
	$(HOST_CC) $(UNIT_FLAGS) $< $(G02_RUNTIME) -pthread -lm -o $@

$(BUILD_DIR)/test_l5a: tests/unit/test_l5a.c tests/unit/test_l5a_cases.c tests/unit/test_l5a_internal.h tests/unit/test_l3_jit.h $(G02_RUNTIME) $(HDRS)
	$(HOST_CC) $(UNIT_FLAGS) tests/unit/test_l5a.c tests/unit/test_l5a_cases.c $(G02_RUNTIME) -pthread -lm -o $@
endif

.PHONY: test-l2c
check-full: test-l2c
$(BUILD_DIR)/test_l2c: tests/unit/test_l2c.c $(G02_RUNTIME) $(HDRS)
	$(HOST_CC) $(UNIT_FLAGS) $< $(G02_RUNTIME) -pthread -lm -o $@

test-l2c: $(BUILD_DIR)/test_l2c ## Check i386 IPC layouts and dispatch guards
	timeout --kill-after=5s 15s ./$<

.PHONY: test-launch
check-full: test-launch
$(BUILD_DIR)/test_launch: tests/unit/test_launch.c src/main.c $(G02_RUNTIME) $(HDRS)
	$(HOST_CC) $(UNIT_FLAGS) $< $(G02_RUNTIME) -pthread -lm -o $@

test-launch: $(BUILD_DIR)/test_launch $(BUILD_DIR)/hello
	@printf '#!%s\n' "$(BUILD_DIR)/hello" >$(BUILD_DIR)/launch-script
	@chmod +x $(BUILD_DIR)/launch-script
	@I686RT_HOST=none timeout -k 5 15 ./$< $(BUILD_DIR)/launch-script

ifeq ($(shell uname),Darwin)
.PHONY: test-l2a
check-full: test-l2a
$(BUILD_DIR)/test_l2a: tests/unit/test_l2a.c $(G02_RUNTIME) $(HDRS)
	$(HOST_CC) $(UNIT_FLAGS) $< $(G02_RUNTIME) -pthread -lm -o $@

test-l2a: $(BUILD_DIR)/test_l2a ## Check i386 stat layouts and Darwin fstatat64 translation
	timeout --kill-after=30s 15s ./$<

.PHONY: test-darwin-epoll
check-full: test-darwin-epoll
$(BUILD_DIR)/test_darwin_epoll: tests/unit/test_darwin_epoll.c $(G02_RUNTIME) $(HDRS)
	$(HOST_CC) $(UNIT_FLAGS) $< $(G02_RUNTIME) -pthread -lm -o $@

test-darwin-epoll: $(BUILD_DIR)/test_darwin_epoll
	timeout -k 5 10 ./$<
endif

.PHONY: test-r5-signal
check-full: test-r5-signal
$(BUILD_DIR)/test_r5_signal: tests/unit/test_r5_signal.c $(G02_RUNTIME) $(HDRS)
	$(HOST_CC) $(UNIT_FLAGS) $< $(G02_RUNTIME) -pthread -lm -o $@

test-r5-signal: $(BUILD_DIR)/test_r5_signal ## Check signal frames, queues, process dispositions and wait status
	timeout -k 5s 90s ./$<

.PHONY: test-r5-vm
check-full: test-r5-vm
$(BUILD_DIR)/test_r5_vm: tests/unit/test_r5_vm.c $(G02_RUNTIME) $(HDRS)
	$(HOST_CC) $(UNIT_FLAGS) $< $(G02_RUNTIME) -pthread -lm -o $@

test-r5-vm: $(BUILD_DIR)/test_r5_vm ## Exercise file and anonymous remap, sharing, discard and rollback
	timeout --kill-after=5s 30s ./$<

.PHONY: test-r9
check: test-r9
# Include the production engine in the test TU for deterministic epoch races.
R9_RUNTIME := $(filter-out %/dbt/engine.o,$(G02_RUNTIME))
$(BUILD_DIR)/test_r9: tests/unit/test_r9.c src/dbt/engine.c $(R9_RUNTIME) $(HDRS)
	$(HOST_CC) $(UNIT_FLAGS) $< $(R9_RUNTIME) -pthread -lm -o $@

test-r9: $(BUILD_DIR)/test_r9 ## Check IBTC publication, fork, robust exit and AOT recovery
	timeout --kill-after=5s 30s ./$<

.PHONY: test-r10
check: test-r10
$(BUILD_DIR)/test_r10: tests/unit/test_r10.c $(G02_RUNTIME) $(HDRS)
	$(HOST_CC) $(UNIT_FLAGS) $< $(G02_RUNTIME) -pthread -lm -o $@

test-r10: $(BUILD_DIR)/test_r10 ## Check proc snapshots, brk rollback, remap shrink and exec vectors
	timeout --kill-after=5s 30s ./$<
