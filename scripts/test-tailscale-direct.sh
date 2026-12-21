#!/usr/bin/env bash
# Local integration test for MagicNet #472. Requires Linux user/network namespaces,
# iproute2, util-linux, curl and a Go cache containing tailscale.com@v1.104.5.
# Run separately from portable CI. No real Tailnet, subscription or root required.
set -euo pipefail
if [[ ${1:-} != --isolated ]]; then
    root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
    work="$(mktemp -d)"
    trap 'rm -rf -- "$work"' EXIT
    for tool in unshare nsenter ip ss curl go timeout; do command -v "$tool" >/dev/null; done
    export GOWORK=off GOPROXY=off GOTOOLCHAIN=local CGO_ENABLED=0
    peer_module="$(go env GOMODCACHE)/tailscale.com@v1.104.5"
    if [[ ! -d "$peer_module" ]]; then
        echo 'Pre-cache tailscale.com@v1.104.5 and its tsnet and tstest/integration/testcontrol dependencies.' >&2
        exit 1
    fi
    (
        cd "$peer_module"
        go build -mod=readonly -o "$work/peer" "$root/scripts/fixtures/tailscale_peer.go"
    )
    if [[ $# -eq 0 ]]; then
        bash "$root/scripts/build-sing-box.sh" linux "$(go env GOARCH)" "$work/box"
        bin="$work/box"
    else
        bin="$(realpath "$1")"
        test -x "$bin"
    fi
    parent_ns="$(readlink /proc/self/ns/net)"
    timeout -k 5 120 unshare -Urn -- env -i PATH="$PATH" PARENT_NS="$parent_ns" HOME="$work/isolated" \
        BIN="$bin" PEER="$work/peer" TS_NO_LOGS_NO_SUPPORT=true bash "$root/scripts/test-tailscale-direct.sh" --isolated
    exit 0
fi

# Refuse to change any links outside the empty, freshly created namespace.
: "${PARENT_NS:?missing parent namespace}" "${HOME:?}" "${PEER:?}" "${BIN:?}"
test "$(readlink /proc/self/ns/net)" != "$PARENT_NS" || exit 112
test "$(ip -o link | wc -l)" -eq 1 || exit 113
umask 077
mkdir -p "$HOME"
cd "$HOME"
ip link set lo up
unshare -n -- sleep 140 &
peer_ns=$!
cleanup() {
    for p in "$box_pid" "$peer_pid" "$peer_ns"; do
        if test -n "$p"; then kill "$p" 2>/dev/null || :; fi
    done
    wait || :
}
box_pid=""
peer_pid=""
trap cleanup EXIT
trap 'exit 2' TERM INT
sleep .15
test "$(readlink /proc/self/ns/net)" != "$(readlink "/proc/$peer_ns/ns/net")" || exit 115
run_in_peer_namespace() { nsenter --net -t "$peer_ns" -- "$@"; }
run_in_peer_namespace ip link set lo up
run_in_peer_namespace ip addr add 203.0.113.1/32 dev lo
ip link add wlan0 type veth peer name ap0 netns "$peer_ns"
ip link add rmnet_data2 type veth peer name lte0 netns "$peer_ns"
ip addr add 192.0.2.1/24 dev wlan0
ip addr add 198.51.100.1/24 dev rmnet_data2
run_in_peer_namespace ip addr add 192.0.2.2/24 dev ap0
run_in_peer_namespace ip addr add 198.51.100.2/24 dev lte0
run_in_peer_namespace ip link set ap0 up
run_in_peer_namespace ip link set lte0 up
ip link set wlan0 up
ip link set rmnet_data2 down
ip route replace default via 192.0.2.2 dev wlan0
MAGICNET_TEST_PEER=isolated nsenter --net -t "$peer_ns" -- "$PEER" >peer.log 2>&1 &
peer_pid=$!
for _ in $(seq 1 155); do
    kill -0 "$peer_pid" || {
        echo 'peer exited'
        exit 11
    }
    if test -s ip; then break; fi
    sleep .2
done
test -s ip || {
    echo 'no testcontrol endpoint'
    exit 12
}
echo 'isolated control and local peer ready'
cat >config.json <<'JSON'
{"log":{"level":"trace","disabled":false,"timestamp":false},"endpoints":[{"type":"tailscale","tag":"ts-local","state_directory":"./test-state","hostname":"isolated-test","ephemeral":true,"listen_port":41641,"system_interface":false,"control_url":"http://203.0.113.1:8888"}],"inbounds":[{"type":"socks","tag":"local","listen":"127.0.0.1","listen_port":19431}],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"auto_detect_interface":true,"rules":[{"inbound":["local"],"action":"route","outbound":"ts-local"}],"final":"direct"}}
JSON
"$BIN" check -c "$HOME/config.json"
"$BIN" run -c "$HOME/config.json" >"$HOME/runtime.log" 2>&1 &
box_pid=$!
echo "sing-box PID=$box_pid"
address=$(cat ip)
attempt=0
check_path() {
    nic=$1
    expected=$2
    echo "waiting for $nic"
    for _ in $(seq 1 55); do
        kill -0 "$box_pid" || {
            echo "unexpected box exit"
            return 19
        }
        kill -0 "$peer_pid" || {
            echo "unexpected peer exit"
            return 20
        }
        attempt=$((attempt + 1))
        if ss -H -4 -l -n -u -p 'sport = :41641' | grep -F "0.0.0.0%$nic:41641" | grep -q "pid=$box_pid,"; then
            reply=$(curl -fs --connect-timeout 1 --max-time 1.5 -x socks5h://127.0.0.1:19431 "http://$address:8080/mark-$attempt" || :)
            if [ "$reply" = "OK:/mark-$attempt:$expected:41641" ]; then
                echo "verified new HTTP request $attempt and direct endpoint $nic on 41641 via peer status"
                return 0
            fi
            if grep -q 'Geneve header length' runtime.log; then break; fi
        fi
        sleep .3
    done
    if grep -q 'Geneve header length' runtime.log; then echo 'Tailscale rejected the UDP packet offset'; fi
    echo "could not verify $nic"
    return 17
}
check_path wlan0 192.0.2.1
ip link set rmnet_data2 up
ip route replace default via 198.51.100.2 dev rmnet_data2
ip link set wlan0 down
check_path rmnet_data2 198.51.100.1
ip link set wlan0 up
ip route replace default via 192.0.2.2 dev wlan0
ip link set rmnet_data2 down
check_path wlan0 192.0.2.1
if grep -q 'Geneve header length' runtime.log; then
    echo 'Tailscale rejected the UDP packet offset'
    exit 18
fi
echo 'BIDIRECTIONAL DIRECT TEST PASSED'
