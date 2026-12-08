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
# 2. aws-lc-sys, with the features the workspace gives it, must build
#    with `clang`, `clang++` and `bindgen` on PATH replaced by commands that
#    fail. It builds into a fresh target dir outside `target/`, so a cached
#    build script cannot skip the check.
set -euo pipefail

cd "$(dirname "$0")/.."

graph=$(cargo tree --locked -p re-ofscp-server -e normal,build --prefix none --format '{p}')
offenders=$(grep -E '^(bindgen|clang-sys) ' <<<"$graph" | sort -u || true)
if [ -n "$offenders" ]; then
    echo "error: the server's build graph needs libclang, which jkbase's image lacks:" >&2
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

# `-p aws-lc-sys` builds it with the features the workspace resolves for
# it, the server's.
echo "building aws-lc-sys without clang or bindgen"
PATH="$work/bin:$PATH" CC=gcc CXX=g++ LIBCLANG_PATH="$work/no-libclang" \
    cargo build --locked -vv -p aws-lc-sys --target-dir "$work/target" 2>&1 \
    | tee "$work/build.log" | grep -E '^(error|warning: unused)|Finished' || true
grep -q 'Finished' "$work/build.log" || { tail -40 "$work/build.log" >&2; exit 1; }
