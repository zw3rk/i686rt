#!/bin/sh
# Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
# SPDX-License-Identifier: Apache-2.0
# Run the real recipes, substituting only the external runner and fixtures.
set -eu
d=$(mktemp -d "$1/recipes.XXXXXX")
trap 'rm -rf "$d"' EXIT
trap 'exit 1' INT TERM HUP
export TMPDIR="$PWD/$d"
cat > "$d/runner" <<'RUN'
#!/bin/sh
case "$*" in
    *busybox-i686*) if [ "${RC2:-}" = 1 ]; then echo "$OUTPUT"; exit "$STATUS"; fi
                    echo ok; exit 0 ;;
    *test_p5_fpu_sse*) printf '%s\n' "$1" >> "$TMPDIR/modes" || exit 78
        case "$1" in
        --x87-64) grep -E '^(CASE |DONE)' tests/golden/p5.txt ;;
        --x87-80) grep -E '^(CASE |DONE)' tests/golden/p5_x87_80.txt ;;
        *) exit 78 ;;
    esac ;;
    "-- "*test_p1_isa*) [ "${I686RT_TRACE:-}" = 1 ] || [ "$I686RT_ENGINE" = interp ] || exit 79
                         echo "$OUTPUT"; exit "$STATUS" ;;
    *test_p1_isa*|*test_p4_glibc*) echo "$OUTPUT"; exit "$STATUS" ;;
    *) exit 77 ;;
esac
RUN
cat > "$d/docker" <<'MOCK'
#!/bin/sh
case "$1" in
    run) echo "$OUTPUT"; exit "$STATUS" ;;
    rm|ps) exit 0 ;;
    inspect) exit 1 ;;
    *) exit 77 ;;
esac
MOCK
chmod +x "$d/runner" "$d/docker"
export PATH="$PWD/$d:$PATH"
export I686RT_ENGINE=dbt I686RT_X87=80
mkdir -p "$d/sysroot"
touch "$d/test_p1_isa" "$d/test_p5_fpu_sse"
run() {
    "$MAKE" -s --no-print-directory -o fixtures -o busybox -o "$d/test_p4_glibc" BUILD_DIR="$d" \
        HL_BIN="$d/runner" I686RT_BIN="$d/runner" SYSROOT="$d/sysroot" "$@"
}
failed=0
# Resolve the real fixture from an empty build directory before mocking
# external builds for the runner exit-status and output tests.
if ! "$MAKE" -n --no-print-directory BUILD_DIR="$d" HL_BIN="$d/runner" test-p4-hl |
     grep -Fq 'tests/test_p4_glibc.c'; then
    echo 'missing P4 dynamic glibc fixture rule'; failed=1
fi
printf '%s\n' --x87-64 --x87-80 > "$d/expected-modes"
if ! run test-p5-lima >"$d/log" 2>&1 ||
   ! LC_ALL=C sort "$d/modes" > "$d/actual-modes" ||
   ! cmp -s "$d/expected-modes" "$d/actual-modes"; then
    echo 'P5 must explicitly select both x87 modes'; failed=1
fi
for target in test-p2-lima test-p2-busybox-oracle; do
    if ! RC2=1 OUTPUT=ok STATUS=0 run "$target" >"$d/log" 2>&1; then
        echo "$target rejected ok"; failed=1
    fi
    if RC2=1 OUTPUT=ok STATUS=7 run "$target" >"$d/log" 2>&1; then
        echo "$target accepted failing exit"; failed=1
    fi
    if RC2=1 OUTPUT=broken-ok STATUS=0 run "$target" >"$d/log" 2>&1; then
        echo "$target accepted missing ok"; failed=1
    fi
done
if ! run -n test-p1-fixture | grep -Fq 'tools/run_i386.sh alpine:3.20'; then
    echo 'missing bounded P1 oracle'; failed=1
fi
# With only BUILD_DIR supplied, both recipes must use the computed
# translator for each engine and each guest. A command-line I686RT_BIN
# would be exported automatically and hide a missing recipe assignment.
cat > "$d/i686rt" <<'CUSTOM'
#!/bin/sh
echo "$I686RT_ENGINE" >> "$TMPDIR/engines"
exec "$TMPDIR/runner" "$@"
CUSTOM
chmod +x "$d/i686rt"
for target in difftest test-p3-lima; do
    : > "$d/engines"
    count=2
    if [ "$target" = test-p3-lima ]; then count=4; fi
    if ! OUTPUT=PASS STATUS=0 "$MAKE" -s --no-print-directory -o build -o fixtures -o busybox \
         BUILD_DIR="$d" "$target" >"$d/log" 2>&1 ||
       [ "$(wc -l < "$d/engines")" -ne "$count" ]; then
        cat "$d/log"
        echo "$target missed the translator in BUILD_DIR"
        failed=1
    fi
done
for target in test-p1-fixture test-p1-lima test-p1-hl test-p4-hl test-p3-lima; do
    OUTPUT=PASS STATUS=0 run "$target" >"$d/log" 2>&1 || { cat "$d/log"; exit 1; }
    if OUTPUT=PASS STATUS=7 run "$target" >"$d/log" 2>&1; then
        echo "$target accepted failing exit"; failed=1
    fi
    if OUTPUT=BYPASS STATUS=0 run "$target" >"$d/log" 2>&1; then
        echo "$target accepted missing PASS"; failed=1
    fi
done
if ! run -n -W tests/test_p1_isa_internal.h "$d/test_p1_isa" | grep -q 'tools/build_fixture.sh'; then
    echo 'missing P1 header dependency'; failed=1
fi
if ! run -n -W tests/test_p5_fpu_sse.c "$d/test_p5_fpu_sse" | grep -q 'tools/mkgolden.sh --fixture-only'; then
    echo 'missing P5 source dependency'; failed=1
fi
flags=$(run -n CFLAGS=-O2 test-u3)
for flag in -O2 -std=c11 -D_POSIX_C_SOURCE=200809L -pedantic -Wall -Wextra -Werror=vla -Iinclude -Isrc -Isrc/rt32; do
    case " $flags " in
        *" $flag "*) ;;
        *) echo "missing $flag with user CFLAGS"; failed=1 ;;
    esac
done
sh tests/run_c2_fixtures.sh --list > "$d/standalone"
if grep -Fxq c2_rt32_pthread_cancel_repro "$d/standalone" ||
   ! grep -Fxq c2_futex_pi "$d/standalone"; then
    echo "incorrect C2 standalone fixture discovery"; failed=1
fi
# Drive the guest section against an empty build without calling a translator
# or requiring other repositories. Every required input must leave a GAP row.
sed -n '/^# --- guest execution parity/,/^# --- AOT cache/p' tests/parity_suite.sh > "$d/guests.sh"
(
    ROOT=$TMPDIR
    DO_HL=1
    BENCH_I686=$ROOT/missing-bench
    HL_BIN=$ROOT/runner
    RT_LINUX=$ROOT/runner
    parity_row() { printf '%s %s %s\n' "$2" "$3" "$5"; }
    . "$ROOT/guests.sh"
) > "$d/rows"
for guest in hello test_p1_isa test_h1_smc test_p5_fpu_sse test_p2_libc p3_torture \
             tcg_smoke test_p4_threads_signals test_p5_dyn test_h4_cxx bench-i686-smoke; do
    if ! grep -Fxq "darwin $guest GAP" "$d/rows"; then
        echo "missing Darwin GAP for $guest"; failed=1
    fi
done
for guest in hello test_p1_isa bench-i686-smoke; do
    if ! grep -Fxq "hl $guest GAP" "$d/rows"; then
        echo "missing hl GAP for $guest"; failed=1
    fi
done
exit "$failed"
