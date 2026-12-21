#!/usr/bin/env bash
# Host execution and Android compile checks for the exact checked-out fork.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
test_root="$(mktemp -d "$PWD/.sing-box-ebpf-tests.XXXXXX")"
cleanup() {
    rm -rf "$test_root"
}
trap cleanup EXIT
(
    cd sing-box
    CGO_ENABLED=0 GOTOOLCHAIN=local GOWORK=off \
        go test -count=1 -mod=readonly -tags with_ebpf \
        ./common/ebpf ./protocol/ebpf ./include ./option
    # Exercise the fork's unexported CLI binding without modifying the pinned submodule.
    python3 - "$ROOT" > "$test_root/rebind.json" <<'PY'
import json
from pathlib import Path
import sys
root = Path(sys.argv[1])
name = "magicnet_rebind_test.go"
print(json.dumps({"Replace": {
    str(root / "sing-box/protocol/tailscale" / name): str(root / "scripts/fixtures" / name),
}}))
PY
    CGO_ENABLED=0 GOTOOLCHAIN=local GOWORK=off \
        go test -count=1 -mod=readonly -overlay="$test_root/rebind.json" \
        -tags with_ebpf,with_tailscale,with_clash_api,with_lx_probe \
        ./experimental/clashapi ./protocol/tailscale
    # The vendored device has no native prefix. Magicsock expects eight
    # writable bytes on every datagram, including direct UDP after rebind.
    CGO_ENABLED=0 GOTOOLCHAIN=local GOWORK=off \
        go test -count=1 -mod=readonly -tags with_tailscale \
        -run '^TestTailscaleBind' github.com/sagernet/wireguard-go/device
    package_index=0
    for package in ./common/ebpf ./protocol/ebpf ./include ./option; do
        package_index=$((package_index + 1))
        CGO_ENABLED=0 GOOS=android GOARCH=arm64 GOTOOLCHAIN=local GOWORK=off \
            go test -c -mod=readonly -tags with_ebpf \
            -o "$test_root/package-${package_index}.test" "$package"
    done
)
