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
    *test_p5_fpu_sse*) case "$1" in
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
if ! run test-p5-lima >"$d/log" 2>&1; then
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
for target in test-p1-lima test-p1-hl test-p4-hl test-p3-lima; do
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
exit "$failed"
