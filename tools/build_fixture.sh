#!/bin/sh
#
# tools/build_fixture.sh — build a freestanding i386 static ELF fixture
#
# Usage: tools/build_fixture.sh <src.c> <out>
#
# E06-proven path (experiments/E06-nixpkgs-attrs/FINDINGS.md): docker
# --platform linux/386 alpine:3.20 runs a real i386 environment (QEMU
# TCG inside Docker Desktop) whose gcc is natively 32-bit, so no -m32
# is needed.  The output is a genuine static ELF32 EM_386 executable,
# verified with file(1) before this script reports success.
#
# Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
# SPDX-License-Identifier: Apache-2.0

set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: tools/build_fixture.sh <src.c> <out>" >&2
    exit 2
fi

src=$1
out=$2

case $src in /*) ;; *) src=$PWD/$src ;; esac
case $out in /*) ;; *) out=$PWD/$out ;; esac

if [ ! -f "$src" ]; then
    echo "build_fixture.sh: no such source: $src" >&2
    exit 2
fi

# Both paths must live under the repository root so a single docker
# volume mount covers the source and the output.
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)

case $src in
    "$root"/*) src=${src#"$root"/} ;;
    *) echo "build_fixture.sh: source must live under $root" >&2; exit 2 ;;
esac
case $out in
    "$root"/*) out=${out#"$root"/} ;;
    *) echo "build_fixture.sh: output must live under $root" >&2; exit 2 ;;
esac

mkdir -p "$root/$(dirname -- "$out")"

extra_src=
if [ -f "$root/${src%.c}_cases.c" ]; then
    extra_src="${src%.c}_cases.c"
fi

cname="i686rt-fixture-$$-$(date +%s)"
cleanup_container() {
    timeout --kill-after=5s 15s docker rm -f "$cname" >/dev/null 2>&1 || :
    if timeout --kill-after=5s 10s docker inspect "$cname" >/dev/null 2>&1; then
        echo "fixture container still running: $cname" >&2
        exit 1
    fi
}
trap cleanup_container EXIT
trap 'exit 130' INT TERM HUP
echo "Building fixture in $cname"

timeout --kill-after=30s 120s docker run --rm \
    --name "$cname" \
    --cpus=2 --memory=1g \
    --platform linux/386 \
    -v "$root":/w \
    alpine:3.20 \
    timeout -k 5 100 sh -c "apk add --no-cache gcc musl-dev >/dev/null &&
           cd /w &&
           cc -pipe -std=c11 -Wall -Wextra -Werror=vla -pedantic -ffreestanding -static -nostdlib -O2 \
              -march=i686 -mno-mmx -mno-sse -mno-sse2 \
              -fno-pie -fno-stack-protector \
              -o '$out' '$src' $extra_src"

desc=$(file -b "$out")
case $desc in
    *"ELF 32-bit LSB executable, Intel 80386"*)
        echo "build_fixture.sh: $out: $desc"
        ;;
    *)
        echo "build_fixture.sh: $out is not an i386 static ELF: $desc" >&2
        exit 1
        ;;
esac
