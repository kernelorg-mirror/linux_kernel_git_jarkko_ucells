#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
# Copyright (c) 2026 Jarkko Sakkinen

set -euo pipefail

MAKE="${MAKE:-make}"
BPF_CLANG="${BPF_CLANG:-clang}"
BPFTOOL="${BPFTOOL:-bpftool}"
CLANG_FORMAT="${CLANG_FORMAT:-clang-format}"
SHELLCHECK="${SHELLCHECK:-shellcheck}"

for tool in "$MAKE" "$BPF_CLANG" "$BPFTOOL" "$CLANG_FORMAT" "$SHELLCHECK" awk; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    printf 'error: missing required tool: %s\n' "$tool" >&2
    exit 1
  fi
done

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
"$SHELLCHECK" scripts/ci.sh

awk 'length($0) > 80 {
  printf "error: %s:%d exceeds 80 columns (%d)\n", FILENAME, FNR, length($0) > "/dev/stderr"
  bad = 1
}
END { exit bad }' README.md

"$CLANG_FORMAT" --dry-run --Werror src/*.c src/*.h

build_dir=$(mktemp -d)
trap 'rm -rf -- "$build_dir"' EXIT
"$MAKE" -j"${JOBS:-4}" BUILD_DIR="$build_dir" BPF_CLANG="$BPF_CLANG" \
  BPFTOOL="$BPFTOOL"
