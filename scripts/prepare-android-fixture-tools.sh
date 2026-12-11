#!/usr/bin/env bash
# ABI-correct versions of the additional tools shipped by the production module.
# Does not start a proxy; these are installation payloads.
set -euo pipefail
# readelf output below is parsed, so keep its field names stable on every host.
export LC_ALL=C
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="${1:?usage: prepare-android-fixture-tools.sh OUTPUT_DIRECTORY}"
mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

# Read only the reviewed literal pin; never source a build hook to discover it.
revision="$(sed -n 's/^PINNED_REV="\([0-9a-f]*\)"$/\1/p' "$ROOT/hooks/pre-build/4910.update_proxylink.sh")"
[[ "$revision" =~ ^[0-9a-f]{40}$ ]] || { echo 'invalid Proxylink pin' >&2; exit 1; }
git init -q "$WORK/proxylink-src"
git -C "$WORK/proxylink-src" remote add origin https://github.com/Fanju6/Proxylink.git
timeout 180 git -C "$WORK/proxylink-src" fetch -q --depth 1 origin "$revision"
git -C "$WORK/proxylink-src" checkout -q --detach "$revision"
[[ "$(git -C "$WORK/proxylink-src" rev-parse HEAD)" == "$revision" ]]
(
    cd "$WORK/proxylink-src/Proxylink"
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
        timeout 300 go build -mod=readonly -trimpath -ldflags='-s -w' -o "$WORK/proxylink" .
)
readelf -h "$WORK/proxylink" >"$WORK/header"
grep -Eq 'Machine:.*X86-64' "$WORK/header"
readelf -l "$WORK/proxylink" >"$WORK/segments"
if grep -q INTERP "$WORK/segments"; then
    grep -Fq '[Requesting program interpreter: /system/bin/linker64]' "$WORK/segments"
fi
install -m 0755 "$WORK/proxylink" "$OUT/proxylink"
