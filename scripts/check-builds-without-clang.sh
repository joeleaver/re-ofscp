#!/usr/bin/env bash
# Fail if the server's native build needs clang, libclang or bindgen.
#
# jkbase's Rust build image (Wolfi) has gcc, pkgconf and openssl-dev but no
# clang. aws-lc-sys (through str0m's DTLS) builds there only while it compiles
# with plain `cc` and uses its prebuilt bindings, so never runs bindgen
# (decision 0028, *SFU: str0m, in process*). A bump that loses either would
# pass CI on GitHub's runners, which have clang, and break the next deploy.
# So:
#
# 1. No crate of the server's build graph may depend on `bindgen` or
#    `clang-sys` (which load libclang, whatever PATH says).
# 2. The workspace must pass `cargo check --release` (jkbase's graph, with
#    the features it gets and every build script run; `check` does not link
#    the final binary, so link arguments meant only for it go untested)
#    with `clang`, `clang++` and `bindgen` on PATH replaced by commands that
#    fail and no libclang to find. It runs in fresh target and build dirs,
#    and fails unless every aws-lc-sys build script that ran is seen
#    choosing its `cc` builder, so a cached build script cannot make it pass
#    unchecked, and neither can a second aws-lc-sys that picks CMake.
set -euo pipefail

cd "$(dirname "$0")/.."

graph=$(cargo tree --locked --workspace -e normal,build --prefix none --format '{p}')
offenders=$(grep -E '^(bindgen|clang-sys) ' <<<"$graph" | sort -u || true)
if [ -n "$offenders" ]; then
    echo "error: the build graph needs libclang, which jkbase's image lacks:" >&2
    echo "$offenders" >&2
    exit 1
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/bin"
for tool in clang clang++ bindgen; do
    printf '#!/bin/sh\necho "%s is not available in the jkbase build image" >&2\nexit 127\n' \
        "$tool" >"$work/bin/$tool"
    chmod +x "$work/bin/$tool"
done

echo "checking the workspace (release) without clang, libclang or bindgen"
status=0
PATH="$work/bin:$PATH" LIBCLANG_PATH="$work/no-libclang" \
    CARGO_TARGET_DIR="$work/target" CARGO_BUILD_BUILD_DIR="$work/build" \
    cargo check --locked --release --workspace -vv >"$work/build.log" 2>&1 || status=$?
if [ "$status" -ne 0 ]; then
    grep -E "^error|failed to run|not available in the jkbase" "$work/build.log" | head -40 >&2 || true
    tail -20 "$work/build.log" >&2
    exit "$status"
fi
# One `[aws-lc-sys <version>] ...` prefix per build script that ran.
ran=$(grep -oE '\[aws-lc-sys [0-9][^]]*\]' "$work/build.log" | sort -u || true)
with_cc=$(grep -oE '\[aws-lc-sys [0-9][^]]*\] cargo:warning=Building with: CC' "$work/build.log" |
    grep -oE '\[aws-lc-sys [0-9][^]]*\]' | sort -u || true)
if [ -z "$ran" ] || [ "$ran" != "$with_cc" ]; then
    echo "error: not every aws-lc-sys build script ran with its cc builder:" >&2
    echo "ran: ${ran:-none}; with cc: ${with_cc:-none}" >&2
    grep -E 'aws-lc-sys' "$work/build.log" | grep -iE 'building with|fresh|cmake' | head >&2 || true
    exit 1
fi
echo "ok: aws-lc-sys built with its cc builder; nothing needed clang or bindgen"
