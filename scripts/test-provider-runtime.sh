#!/bin/sh
# Execute the real provider materializers against a temporary module only.
# No core is launched and no host network/firewall command is called.
set -eu
ROOT=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT HUP INT TERM
MODDIR="$WORK/module"
export MODDIR
mkdir -p "$MODDIR/bin" "$MODDIR/.config/sing-box" "$MODDIR/.config/magicnet" \
    "$MODDIR/.state/sing-box/subscription-work"
ln -s "$ROOT/src/MagicNet/lib" "$MODDIR/lib"
ln -s "$(command -v jq)" "$MODDIR/bin/jq"
printf 'provider\n' >"$MODDIR/.state/sing-box/subscription-work/config-source"
TEST_CONFIG="$MODDIR/.config/sing-box/config.json"
import() { :; }
set_i18n() { :; }
warn() { printf '%s\n' "$*" >&2; }
# shellcheck disable=SC1091
. "$MODDIR/lib/magicnet/common.sh"
. "$MODDIR/lib/kamfw/__singbox__.sh"
. "$MODDIR/lib/magicnet/dns.sh"
. "$MODDIR/lib/magicnet/network.sh"
. "$MODDIR/lib/magicnet/transparent_dns.sh"
# shellcheck disable=SC1090
. "${MAGICNET_TEST_TRANSPARENT_SOURCE:-$MODDIR/lib/magicnet/transparent.sh}"
. "$MODDIR/lib/magicnet/routes.sh"
. "$MODDIR/lib/magicnet/supervisors.sh"
. "$MODDIR/lib/magicnet/webui_panel.sh"
. "$MODDIR/lib/magicnet/core.sh"
. "$MODDIR/lib/magicnet/runtime_config.sh"
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
# Avoid downstream discovery; this test only changes module-local JSON.
magicnet_hotspot_proxy_enabled() { return 1; }

cat >"$WORK/provider.json" <<'JSON'
{
  "dns":{
    "strategy":"prefer_ipv6",
    "final":"provider-proxy-dns",
    "rules":[{"domain_suffix":["provider.test"],"server":"provider-local-dns"}],
    "servers":[
      {"type":"udp","tag":"provider-local-dns","server":"192.0.2.53","routing_mark":7},
      {"type":"udp","tag":"provider-direct-dns","server":"192.0.2.54","detour":"provider-direct"},
      {"type":"udp","tag":"provider-selected-dns","server":"192.0.2.55","detour":"provider-choice"},
      {"type":"udp","tag":"provider-proxy-dns","server":"192.0.2.56","detour":"provider-proxy","routing_mark":15},
      {"type":"https","tag":"provider-https-dns","server":"dns.provider.test","routing_mark":18}
    ]
  },
  "outbounds":[
    {"type":"direct","tag":"provider-direct","routing_mark":"0x22"},
    {"type":"direct","tag":"provider-fallback","routing_mark":"0o_17"},
    {"type":"direct","tag":"provider-unrelated","routing_mark":"077"},
    {"type":"vless","tag":"provider-proxy","server":"node.provider.test","server_port":443},
    {"type":"selector","tag":"provider-choice","outbounds":["provider-proxy","provider-fallback"],"interrupt_exist_connections":false},
    {"type":"block","tag":"block"}
  ],
  "inbounds":[{"type":"tun","tag":"tun-in","interface_name":"magicnet0"}],
  "route":{
    "final":"provider-choice",
    "rules":[
      {"domain_suffix":["first.provider.test"],"outbound":"provider-proxy"},
      {"action":"sniff","inbound":["tun-in"],"timeout":"400ms"},
      {"action":"hijack-dns","inbound":["mixed-in"],"port":5353},
      {"protocol":"icmp","outbound":"block"},
      {"ip_version":6,"action":"reject","method":"default","no_drop":true},
      {"domain_suffix":["last.provider.test"],"outbound":"provider-direct"}
    ]
  },
  "experimental":{"clash_api":{"external_controller":"127.0.0.1:9090"}}
}
JSON
cp "$WORK/provider.json" "$TEST_CONFIG"
magicnet_singbox_apply_dns_socket_mark
jq -e --slurpfile original "$WORK/provider.json" '
  .dns.servers[0].routing_mark == 1073741831
  and .outbounds[0].routing_mark == 1073741858
  and .outbounds[1].routing_mark == 1073741839
  and .outbounds[2].routing_mark == "077"
  and (del(.dns.servers[0].routing_mark, .outbounds[0].routing_mark, .outbounds[1].routing_mark)
       == ($original[0] | del(.dns.servers[0].routing_mark, .outbounds[0].routing_mark, .outbounds[1].routing_mark)))
' "$TEST_CONFIG" >/dev/null || fail 'DNS boundary changed provider policy or unrelated mark bits'
[ "$(stat -c '%a' "$TEST_CONFIG")" = 600 ] || fail 'DNS publication permissions'
cp "$TEST_CONFIG" "$WORK/marked.json"
magicnet_singbox_apply_dns_socket_mark
cmp -s "$TEST_CONFIG" "$WORK/marked.json" || fail 'DNS boundary is not idempotent'
magicnet_dns_capture_singbox_udp_marked || fail 'combined resolver mark was not detected'

# A direct detour needs the exemption even with no directly dialled DNS server.
jq '.dns.servers = [.dns.servers[1]]' "$WORK/marked.json" >"$TEST_CONFIG"
magicnet_dns_capture_singbox_udp_marked || fail 'direct outbound socket mark was not detected'
# A proxy server field cannot prove that its detoured socket carries the mark.
jq '.dns.servers = [.dns.servers[3] | .routing_mark = 1073741824]' "$WORK/marked.json" >"$TEST_CONFIG"
if magicnet_dns_capture_singbox_udp_marked; then fail 'proxy dialer mark was treated as a direct socket'; fi
# Selector cycles must terminate; its direct member still receives the bit.
jq '.outbounds[4].outbounds += ["provider-choice"]' "$WORK/provider.json" >"$TEST_CONFIG"
magicnet_singbox_apply_dns_socket_mark
jq -e '.outbounds[1].routing_mark == 1073741839' "$TEST_CONFIG" >/dev/null || fail 'cyclic selector traversal'

# Match sing-box's base-0 unsigned mark parser, including legal separators.
while IFS='|' read -r encoded expected; do
    jq --argjson encoded "$encoded" '.dns.servers[0].routing_mark = $encoded' "$WORK/provider.json" >"$TEST_CONFIG"
    magicnet_singbox_apply_dns_socket_mark
    jq -e --argjson expected "$expected" '.dns.servers[0].routing_mark == $expected' "$TEST_CONFIG" >/dev/null \
        || fail "mark normalization disagrees with sing-box: $encoded"
done <<'MARKS'
0|1073741824
"0"|1073741824
"0x_22"|1073741858
"0X22"|1073741858
"0b_1010"|1073741834
"0o_17"|1073741839
"077"|1073741887
"0_77"|1073741887
"1_024"|1073742848
4294967295|4294967295
MARKS

# Missing/numeric-zero/string-zero dialer marks inherit route.default_mark in
# the core. Preserve that fallback, but never merge it into an explicit mark.
jq '.route.default_mark = "0x20"
  | .outbounds[1].routing_mark = "0"
  | .dns.servers += [
      {type:"udp",tag:"default-missing",server:"192.0.2.57"},
      {type:"udp",tag:"default-zero",server:"192.0.2.58",routing_mark:0},
      {type:"udp",tag:"default-string-zero",server:"192.0.2.59",routing_mark:"0"}]' \
  "$WORK/provider.json" >"$TEST_CONFIG"
magicnet_singbox_apply_dns_socket_mark
jq -e '.route.default_mark == "0x20" and .dns.servers[0].routing_mark == 1073741831
  and all(.dns.servers[5:][]; .routing_mark == 1073741856)
  and .outbounds[0].routing_mark == 1073741858
  and .outbounds[1].routing_mark == 1073741856' "$TEST_CONFIG" >/dev/null \
  || fail 'DNS socket boundary lost inherited marks or mixed an explicit mark with the default'
cp "$TEST_CONFIG" "$WORK/inherited-once.json"
magicnet_singbox_apply_dns_socket_mark
cmp -s "$TEST_CONFIG" "$WORK/inherited-once.json" || fail 'inherited marks were not idempotent'

# Invalid marks fail before publication and preserve the previous bytes.
for invalid in '-1' '4294967296' '"0xGG"' '"09"' '"1__2"' '"0x__1"' '"0x1_"' '"1_"' '"0_o1"' '"+1"'; do
    jq --argjson invalid "$invalid" '.dns.servers[0].routing_mark = $invalid' "$WORK/provider.json" >"$TEST_CONFIG"
    cp "$TEST_CONFIG" "$WORK/invalid.json"
    if magicnet_singbox_apply_dns_socket_mark >/dev/null 2>&1; then fail "invalid mark accepted: $invalid"; fi
    cmp -s "$TEST_CONFIG" "$WORK/invalid.json" || fail 'invalid mark replaced active JSON'
done

# Execute the real transparent materializer for both local entrypoint modes.
# The local IPv4 boundary must not reorder/drop provider sniff, ICMP, IPv6 or
# custom DNS-hijack rules, or replace the provider DNS strategy.
printf 'MAGICNET_APP_MODE=whitelist\n' >"$MODDIR/.config/magicnet/app-mode.conf"
for test_mode in tun ebpf; do
    printf 'MAGICNET_TRANSPARENT_MODE=%s\n' "$test_mode" >"$MODDIR/.config/magicnet/transparent-mode.conf"
    # Start from the opposite mode so the target's older saved snapshot is
    # restored rather than overwritten by the current inbound snapshot.
    jq --arg mode "$test_mode" '.inbounds =
      [if $mode == "tun" then {"type":"ebpf","tag":"tun-in","local":{"exclude_uid":[0]}}
       else {"type":"tun","tag":"tun-in","interface_name":"magicnet0","exclude_uid":[0]} end]' \
      "$WORK/marked.json" >"$TEST_CONFIG"
    mkdir -p "$MODDIR/.state/transparent-mode"
    jq -n --arg mode "$test_mode" '
      {include_uid:[10042],exclude_uid:[0,10043],
       include_package:["old.only"],exclude_package:["old.bypass"]} as $old
      | if $mode == "tun" then $old + {type:"tun",tag:"tun-in"}
        else {type:"ebpf",tag:"tun-in",local:$old} end' \
      >"$MODDIR/.state/transparent-mode/$test_mode.json"
    MAGICNET_IPV6_MODE=ipv4_only magicnet_singbox_apply_transparent_mode
    if [ "$test_mode" = tun ]; then boundary_count=2; else boundary_count=3; fi
    jq -e --argjson boundary "$boundary_count" --arg mode "$test_mode" --slurpfile original "$WORK/marked.json" '
      .dns == $original[0].dns
      and .outbounds == $original[0].outbounds
      and .route.final == $original[0].route.final
      and .route.rules[$boundary:] == $original[0].route.rules
      and ([.inbounds[] | select(.tag == "tun-in") | .type] == [$mode])
      and ([.inbounds[].tag] | sort) == ["magicnet-dns-in","mixed-in","tun-in"]
    ' "$TEST_CONFIG" >/dev/null || fail "$test_mode changed provider business rules"
    jq -e 'first(.inbounds[] | select(.tag == "tun-in"))
      | (if .type == "ebpf" then .local else . end)
      | .exclude_uid == [0] and (has("include_uid") | not)
        and (has("include_package") | not) and (has("exclude_package") | not)' \
      "$TEST_CONFIG" >/dev/null || fail "$test_mode restored stale app UID/package filters"
    [ "$(cat "$MODDIR/.config/magicnet/app-mode.conf")" = MAGICNET_APP_MODE=whitelist ] \
      || fail 'provider normalization changed persistent app intent'
    cp "$TEST_CONFIG" "$WORK/once.json"
    MAGICNET_IPV6_MODE=ipv4_only magicnet_singbox_apply_transparent_mode
    cmp -s "$TEST_CONFIG" "$WORK/once.json" || fail "$test_mode boundary is not idempotent"
    MAGICNET_IPV6_MODE=prefer_ipv6 magicnet_singbox_apply_transparent_mode
    if [ "$test_mode" = tun ]; then boundary_count=1; else boundary_count=2; fi
    jq -e --argjson boundary "$boundary_count" --slurpfile original "$WORK/marked.json" '
      .dns == $original[0].dns
      and .route.rules[$boundary:] == $original[0].route.rules
      and ([.inbounds[].tag] | sort) == ["magicnet-dns-in","magicnet-dns6-in","mixed-in","tun-in"]
    ' "$TEST_CONFIG" >/dev/null || fail "$test_mode retained stale local guard or removed provider IPv6 rule"
done

# Provider DNS must not inherit a previous MagicNet app bypass. Observe the
# actual UID reader and rule renderer; an invalid owner must stop before writes.
(
    mkdir -p "$MODDIR/.state/app-policy"
    printf '0\n10042\n' >"$MODDIR/.state/app-policy/exclude-uids.list"
    _dns_capture_port=1053
    _dns_capture_singbox_marked=0
    _dns_capture_singbox_mark=1073741824
    _dns_capture_bypass_uids="$(magicnet_dns_capture_bypass_uids)"
    [ -z "$_dns_capture_bypass_uids" ] || fail 'provider inherited old app DNS bypass'
    magicnet_dns_capture_expected_rules >"$WORK/provider-dns-rules"
    if grep -q -- '--uid-owner' "$WORK/provider-dns-rules"; then fail 'provider retained a UID RETURN rule'; fi
    printf 'magicnet\n' >"$MODDIR/.state/sing-box/subscription-work/config-source"
    _dns_capture_bypass_uids="$(magicnet_dns_capture_bypass_uids)"
    [ "$_dns_capture_bypass_uids" = 10042 ] || fail 'default mode lost its app bypass or exempted root'
    magicnet_dns_capture_expected_rules >"$WORK/default-dns-rules"
    grep -q -- '--uid-owner 10042 -j RETURN' "$WORK/default-dns-rules" || fail 'default bypass rule missing'
    printf 'unknown\n' >"$MODDIR/.state/sing-box/subscription-work/config-source"
    if magicnet_dns_capture_bypass_uids >/dev/null 2>&1; then fail 'unknown owner was treated as default'; fi
    magicnet_cmd_exists() { return 0; }
    magicnet_xtables_table_probe() { return 0; }
    magicnet_dns_capture_install_family() { touch "$WORK/unexpected-dns-write"; return 1; }
    magicnet_disable_dns_capture() { touch "$WORK/unexpected-dns-write"; }
    printf 'MAGICNET_TRANSPARENT_MODE=tun\n' >"$MODDIR/.config/magicnet/transparent-mode.conf"
    if MAGIC_DNS_CAPTURE=1 magicnet_enable_dns_capture; then fail 'unknown owner installed DNS capture'; fi
    [ ! -e "$WORK/unexpected-dns-write" ] || fail 'bad owner changed DNS rules'
    printf 'provider\n' >"$MODDIR/.state/sing-box/subscription-work/config-source"
    [ "$(cat "$MODDIR/.state/app-policy/exclude-uids.list")" = "$(printf '0\n10042')" ] \
      || fail 'provider deleted the saved app bypass state'
)

# A provider config is not compared to the MagicNet hotspot template.
magicnet_singbox_render_hotspot_policy() { touch "$WORK/unexpected-hotspot-render"; return 2; }
magicnet_singbox_hotspot_policy_current || fail 'provider hotspot is always stale'
[ ! -e "$WORK/unexpected-hotspot-render" ] || fail 'provider hotspot template was rendered'
magicnet_hotspot_watchdog_stop_unlocked() { printf 'stop\n' >>"$WORK/watcher-calls"; }
magicnet_hotspot_watchdog_start_unlocked
[ "$(cat "$WORK/watcher-calls")" = stop ] || fail 'provider did not reclaim the old watcher'
(
    magicnet_hotspot_watchdog_stop_unlocked() { return 2; }
    if magicnet_hotspot_watchdog_start_unlocked; then fail 'watcher cleanup failure was hidden'; fi
)

# Switching source releases an old runtime hotspot boundary without enabling
# it again or discarding a preference that can be used on return to MagicNet.
(
    printf '{"hotspot":"proxy","other":"keep"}\n' >"$MODDIR/.config/magicnet/selector-selections.json"
    cp "$MODDIR/.config/magicnet/selector-selections.json" "$WORK/selections-before.json"
    magicnet_hotspot_offload_restore() { touch "$WORK/offload-restored"; }
    magicnet_hotspot_offload_prepare
    [ -f "$WORK/offload-restored" ] || fail 'provider startup retained the old hotspot boundary'
    cmp -s "$WORK/selections-before.json" "$MODDIR/.config/magicnet/selector-selections.json" \
        || fail 'source switch discarded a saved hotspot preference'
    if magicnet_hotspot_offload_enable >/dev/null 2>&1; then fail 'provider enabled the MagicNet hotspot policy'; fi
)

# Exercise real startup/apply orchestration with only process/network effects
# stubbed. The real DNS boundary must run before the override snapshot.
magicnet_prepare_singbox_nodes_unlocked() { :; }
magicnet_override_materialize_unlocked() {
    magicnet_dns_capture_singbox_udp_marked || return 1
    touch "$WORK/override-observed-mark"
}
magicnet_ipset_lkm_prepare() { :; }
magicnet_wifi_policy_start() { :; }
magicnet_kernel_running() { return 1; }
magicnet_disable_dns_capture() { :; }
magicnet_disable_dns_leak_guard() { :; }
for orchestrator in magicnet_materialize_singbox_runtime magicnet_apply_runtime_config_unlocked; do
    cp "$WORK/provider.json" "$TEST_CONFIG"
    rm -f "$WORK/override-observed-mark"
    "$orchestrator"
    [ -f "$WORK/override-observed-mark" ] || fail "$orchestrator omitted the socket boundary before overrides"
    jq -e '.dns.final == "provider-proxy-dns" and .dns.rules == [{"domain_suffix":["provider.test"],"server":"provider-local-dns"}]' \
        "$TEST_CONFIG" >/dev/null || fail "$orchestrator applied default DNS policy"
done
# The actual shared launcher must retain provider selector behavior without a
# third-party patch. Stub process/TUN launch effects, not its config handling.
(
    is_singbox_running() { return 1; }
    singbox_prepare_dataplane() { :; }
    magicnet_core_launch() { touch "$WORK/launched"; }
    info() { :; }
    success() { :; }
    cp "$WORK/provider.json" "$TEST_CONFIG"
    magicnet_launch_singbox_runtime
    [ -f "$WORK/launched" ] || fail 'shared launcher was bypassed'
    cmp -s "$TEST_CONFIG" "$WORK/provider.json" || fail 'shared launcher rewrote provider selectors'
    printf 'magicnet\n' >"$MODDIR/.state/sing-box/subscription-work/config-source"
    magicnet_launch_singbox_runtime
    jq -e '.outbounds[4].interrupt_exist_connections == true and .route.auto_detect_interface == false' \
        "$TEST_CONFIG" >/dev/null || fail 'default mode no longer uses the shared route preparer'
    printf 'provider\n' >"$MODDIR/.state/sing-box/subscription-work/config-source"
)
printf 'provider runtime: DNS socket marks, policy fidelity, local boundaries and watcher ownership passed\n'
