#!/bin/sh
# Copyright 2026 Moritz Angermann <moritz@zw3rk.com>, zw3rk pte. ltd.
# SPDX-License-Identifier: Apache-2.0
# Run a bounded i386 fixture command from the repository root.
set -eu
image=$1
shift
name="i686rt-i386-$$-$(date +%s)"
cleanup() {
    timeout -k 3 15 docker rm -f "$name" >/dev/null 2>&1 || :
    left=$(timeout -k 3 10 docker ps -a --filter "name=^/$name$" --format '{{.Names}}') || exit 1
    if [ -n "$left" ]; then
        echo "Container still present: $name" >&2
        exit 1
    fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM HUP
timeout -k 10 300 docker run --rm --name "$name" --platform linux/386 \
    --cpus=2 --memory=1g -v "$PWD:/w" -w /w "$image" timeout -k 5 240 "$@"
