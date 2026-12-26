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
    *busybox-i686*) echo ok; exit 0 ;;
    *test_p1_isa*|*test_p4_glibc*) echo "$OUTPUT"; exit "$STATUS" ;;
    *) exit 77 ;;
esac
RUN
chmod +x "$d/runner"
mkdir -p "$d/sysroot"
touch "$d/test_p1_isa" "$d/test_p4_glibc" "$d/test_p5_fpu_sse"
run() {
    "$MAKE" -s --no-print-directory -o fixtures -o busybox BUILD_DIR="$d" \
        HL_BIN="$d/runner" I686RT_BIN="$d/runner" SYSROOT="$d/sysroot" "$@"
}
failed=0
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
