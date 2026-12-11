#!/usr/bin/env bash
# Execute the production transaction, native provider parser and overrides.
# Only external core/process/network effects are fixtures.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ -z "${MAGICNET_TEST_CLI:-}" ]]; then
    command -v cargo >/dev/null && command -v rustc >/dev/null || {
        echo 'Provider flow requires Cargo/Rust or an explicit MAGICNET_TEST_CLI host binary.' >&2
        exit 2
    }
    host_target="$(rustc -vV | sed -n 's/^host: //p')"
    [[ -n "$host_target" ]] || { echo 'Could not determine the Rust host target.' >&2; exit 2; }
    host_target_dir="${CARGO_TARGET_DIR:-$ROOT/target}"
    [[ "$host_target_dir" = /* ]] || host_target_dir="$ROOT/$host_target_dir"
    cargo build --locked --manifest-path "$ROOT/Cargo.toml" --package magicnet-cli \
        --bin magicnet-cli --target "$host_target" --target-dir "$host_target_dir"
    MAGICNET_TEST_CLI="$host_target_dir/$host_target/debug/magicnet-cli"
fi
[[ -x "$MAGICNET_TEST_CLI" ]] || { echo 'MAGICNET_TEST_CLI must identify an executable host build.' >&2; exit 2; }
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
MODDIR="$WORK/module"
export MODDIR MAGICNET_TEST_CLI
mkdir -p "$MODDIR"/{bin,lib,.config/sing-box,.config/magicnet,.state/sing-box/subscription-work}
cp -R "$ROOT/src/MagicNet/lib/magicnet" "$MODDIR/lib/magicnet"
ln -s "$ROOT/src/MagicNet/lib/kamfw" "$MODDIR/lib/kamfw"
ln -s "$ROOT/src/MagicNet/lib/magicnet_singbox_subscribe.sh" "$MODDIR/lib/magicnet_singbox_subscribe.sh"
ln -s "$(command -v jq)" "$MODDIR/bin/jq"
ln -s "$MAGICNET_TEST_CLI" "$MODDIR/bin/magicnet-cli"
cp "$ROOT/src/MagicNet/.config/sing-box/config.json" "$MODDIR/lib/magicnet/default-sing-box.json"
cp "$MODDIR/lib/magicnet/default-sing-box.json" "$MODDIR/.config/sing-box/config.json"
cat >"$MODDIR/cli" <<'SH'
#!/bin/sh
exec "$MAGICNET_TEST_CLI" "$@"
SH
# JSON/shape acceptance is a bounded core dependency fixture. Protocol validity
# has separate tests against the real sing-box core.
cat >"$MODDIR/bin/sing-box" <<'SH'
#!/bin/sh
[ "$1" = check ] && [ "$2" = -c ] || exit 97
jq -e 'type == "object" and (.inbounds | type == "array" and length > 0)
  and (.outbounds | type == "array" and length > 0)' "$3" >/dev/null
SH
cat >"$MODDIR/bin/curl" <<'SH'
#!/bin/sh
echo 'Unexpected network request in provider subscription fixture' >&2
exit 97
SH
chmod +x "$MODDIR/cli" "$MODDIR/bin/sing-box" "$MODDIR/bin/curl"
PATH="$MODDIR/bin:$PATH"
export PATH
info() { :; }
success() { :; }
warn() { printf '%s\n' "$*" >&2; }
error() { printf '%s\n' "$*" >&2; }
import() { :; }
set_i18n() { :; }
# shellcheck disable=SC1091
. "$MODDIR/lib/magicnet/common.sh"
. "$MODDIR/lib/magicnet_singbox_subscribe.sh"
. "$MODDIR/lib/magicnet/dns.sh"
. "$MODDIR/lib/magicnet/network.sh"
. "$MODDIR/lib/magicnet/transparent_dns.sh"
. "$MODDIR/lib/magicnet/transparent.sh"
. "$MODDIR/lib/magicnet/routes.sh"
. "$MODDIR/lib/magicnet/supervisors.sh"
. "$MODDIR/lib/magicnet/webui_panel.sh"
. "$MODDIR/lib/magicnet/core.sh"
. "$MODDIR/lib/magicnet/runtime_config.sh"
TEST_CORE_RUNNING=0
magicnet_singbox_is_running() { [[ "$TEST_CORE_RUNNING" = 1 ]]; }
magicnet_kernel_running() { [[ "$TEST_CORE_RUNNING" = 1 ]]; }
is_singbox_running() { [[ "$TEST_CORE_RUNNING" = 1 ]]; }
magicnet_fswatch_status() { return 1; }
magicnet_hotspot_proxy_enabled() { return 1; }
magicnet_singbox_api_has_nodes() { return 0; }
magicnet_singbox_google_works() { return 0; }
# Core restarts execute real config materialization while all process and
# Android network ownership effects remain local, deterministic fixtures.
magicnet_singbox_stop_owned_config() { TEST_CORE_RUNNING=0; }
magicnet_singbox_api_listener_exists() { return 1; }
magicnet_supervisors_stop_workers() { :; }
magicnet_supervisors_start() { :; }
magicnet_hotspot_route_cleanup() { :; }
magicnet_disable_dns_capture() { :; }
magicnet_disable_dns_leak_guard() { :; }
magicnet_reapply_post_start_policy() { :; }
magicnet_singbox_owned_ready() { [[ "$TEST_CORE_RUNNING" = 1 ]]; }
magicnet_singbox_stop_owned_after_failure() { TEST_CORE_RUNNING=0; }
magicnet_singbox_ensure_start_owned() {
    magicnet_materialize_singbox_runtime || return $?
    if [[ -f "$WORK/fail-next-launch" ]]; then
        rm "$WORK/fail-next-launch"
        return 1
    fi
    TEST_CORE_RUNNING=1
}
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
CONFIG="$MODDIR/.config/sing-box/config.json"
ACTIVE_WORK="$MODDIR/.state/sing-box/subscription-work"
CHECKPOINT="$MODDIR/.state/override-materialization/checkpoint.json"
cat >"$WORK/provider.json" <<'JSON'
{
  "dns":{"servers":[{"type":"https","tag":"provider-dns","server":"192.0.2.53","detour":"provider-group"}],
    "final":"provider-dns","strategy":"prefer_ipv6",
    "rules":[{"domain_suffix":["provider.example"],"server":"provider-dns"}]},
  "outbounds":[
    {"type":"trojan","tag":"provider-node","server":"node.example","server_port":443,"password":"fixture-only"},
    {"type":"direct","tag":"provider-direct"},
    {"type":"selector","tag":"provider-group","outbounds":["provider-node","provider-direct"],"default":"provider-node","interrupt_exist_connections":false}
  ],
  "inbounds":[{"type":"tun","tag":"provider-tun","interface_name":"provider0"}],
  "route":{"final":"provider-group","rules":[{"domain_suffix":["provider.example"],"outbound":"provider-group"}]},
  "experimental":{"clash_api":{"external_controller":"0.0.0.0:9999"}}
}
JSON
apply_local() (
    local candidate="$MODDIR/.state/sing-box/fixture-source.$$"
    cp "$1" "$candidate"
    export MAGICNET_SUB_CANDIDATE_SOURCE_FILE="$candidate"
    magicnet_singbox_update_subscription
)
printf 'provider\n' >"$MODDIR/.config/magicnet/config-source"
cp "$CONFIG" "$WORK/old-magicnet.json"
apply_local "$WORK/provider.json"
jq -e --slurpfile provider "$WORK/provider.json" --slurpfile previous "$WORK/old-magicnet.json" '
  .dns == $provider[0].dns and .route.rules == $provider[0].route.rules
  and .route.final == "provider-group" and .outbounds == $provider[0].outbounds
  and .experimental.clash_api == $previous[0].experimental.clash_api
  and .inbounds == $previous[0].inbounds
' "$CONFIG" >/dev/null || fail 'provider import lost DNS, business rules, groups or the local API boundary'
[[ "$(cat "$ACTIVE_WORK/config-source")" = provider ]] || fail 'provider source was not committed'
[[ -s "$ACTIVE_WORK/full-base-generation" ]] || fail 'provider base generation missing'
[[ ! -e "$MODDIR/.state/sing-box/subscription-transaction" ]] || fail 'successful import left a journal'
cmp "$WORK/provider.json" "$MODDIR/.config/sing-box/subscription.local"
# Node presence does not require MagicNet group names or duplicate the core's
# protocol registry. HTTP counts here; direct-only is not a proxy.
(
    cp "$CONFIG" "$WORK/node-presence-original"
    jq '.outbounds[0].type = "http"' "$WORK/node-presence-original" >"$CONFIG"
    magicnet_singbox_config_has_nodes || fail 'provider HTTP node rejected by default group checks'
    jq '.outbounds = [{"type":"direct","tag":"direct","server":"example.invalid"}]' "$WORK/node-presence-original" >"$CONFIG"
    if magicnet_singbox_config_has_nodes; then fail 'direct counted as a provider proxy'; fi
    cp "$WORK/node-presence-original" "$CONFIG"
)
# Import while stopped, then run the real startup materializer and Rust
# override engine. No live core or API is needed to preserve the user's patch.
printf '{"schema":1,"revision":1,"patch":{"dns":{"cache_capacity":777}}}\n' \
    >"$MODDIR/.config/magicnet/config-override-active.json"
magicnet_materialize_singbox_runtime
jq -e '.dns.cache_capacity == 777 and .dns.final == "provider-dns"
  and .outbounds[2].interrupt_exist_connections == false' "$CONFIG" >/dev/null || fail 'stopped import lost override on startup'
jq -e --slurpfile active "$CONFIG" '.effective == $active[0] and .base_generation != null' \
    "$CHECKPOINT" >/dev/null || fail 'override checkpoint does not describe final provider configuration'
# Fail after a genuinely materialized new provider generation, including once
# after source/work publication. The production rollback must recover all four
# persisted pieces together. The fault hook is the pipeline's own test hook.
cp "$CONFIG" "$WORK/rollback-config"
cp -a "$ACTIVE_WORK" "$WORK/rollback-work"
cp "$CHECKPOINT" "$WORK/rollback-checkpoint"
cp "$MODDIR/.config/sing-box/subscription.local" "$WORK/rollback-source"
jq '.dns.final = "provider-next-dns" | .dns.servers[0].tag = "provider-next-dns"
  | .dns.rules[0].server = "provider-next-dns"
  | .route.rules[0].domain_suffix = ["next.provider.example"]
  | .outbounds[2].default = "provider-direct"' "$WORK/provider.json" >"$WORK/provider-next.json"
assert_provider_restored() {
    jq -e -s '.[0] == .[1]' "$CONFIG" "$WORK/rollback-config" >/dev/null || fail 'failure did not restore the active provider config'
    diff -qr "$ACTIVE_WORK" "$WORK/rollback-work" >/dev/null || fail 'failure did not restore source ownership/work generation'
    cmp "$CHECKPOINT" "$WORK/rollback-checkpoint" || fail 'failure did not restore the override checkpoint'
    cmp "$MODDIR/.config/sing-box/subscription.local" "$WORK/rollback-source" || fail 'failure committed the new subscription source'
    [[ ! -e "$MODDIR/.state/sing-box/subscription-transaction" ]] || fail 'recovered failure left a pending journal'
}
for failure in after-source-commit launch; do
    # Real CLI updates have distinct PIDs. This in-process shell fixture uses
    # one PID, so advance the generation clock before another full base.
    sleep 1
    TEST_CORE_RUNNING=1
    if [[ "$failure" = launch ]]; then
        touch "$WORK/fail-next-launch"
        if apply_local "$WORK/provider-next.json" >"$WORK/failure.log" 2>&1; then fail 'injected launch failure reported success'; fi
    else
        if MAGICNET_SUB_FAULT="$failure" apply_local "$WORK/provider-next.json" >"$WORK/failure.log" 2>&1; then fail 'injected commit failure reported success'; fi
    fi
    assert_provider_restored
    TEST_CORE_RUNNING=0
done
# Wrong-format provider input also fails without changing that generation.
printf '{"outbounds":[{"type":"trojan","tag":"nodes-only","server":"node.example"}]}\n' >"$WORK/nodes-only.json"
if apply_local "$WORK/nodes-only.json" >"$WORK/failure.log" 2>&1; then fail 'node-only JSON was accepted as provider configuration'; fi
assert_provider_restored

# Exercise the actual share-link parser and default group generator too.
sleep 1
printf 'trojan://fixture-only@node.example:443?sni=node.example#US%%20fixture\n' >"$WORK/nodes.txt"
printf 'magicnet\n' >"$MODDIR/.config/magicnet/config-source"
apply_local "$WORK/nodes.txt"
jq -e --slurpfile template "$MODDIR/lib/magicnet/default-sing-box.json" '
  .dns == $template[0].dns and .route == $template[0].route
  and all(.outbounds[]; .tag != "provider-group")
  and any(.outbounds[]; .type == "trojan" and .server == "node.example")
  and any(.outbounds[]; .tag == "proxy")
' "$CONFIG" >/dev/null || fail 'switch back reused provider policy instead of the clean MagicNet template'
[[ "$(cat "$ACTIVE_WORK/config-source")" = magicnet ]] || fail 'MagicNet source was not committed'
printf 'provider subscription: native import, stopped overrides, rollback and clean default return passed\n'
