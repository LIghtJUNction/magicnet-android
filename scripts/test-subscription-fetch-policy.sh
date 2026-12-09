#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
export MODDIR="$tmp/module"
export MAGICNET_FETCH_TEST_LOG="$tmp/log"
. "$ROOT/src/MagicNet/lib/magicnet/singbox_subscribe/fetch.sh"

magicnet_singbox_subscription_url_file() {
  printf '%s\n' "$tmp/subscription.url"
}

magicnet_singbox_subscription_user_agent_file() {
  printf '%s\n' "$tmp/subscription.user-agent"
}

error() {
  printf 'error %s\n' "$*" >>"$MAGICNET_FETCH_TEST_LOG"
}

warn() {
  printf 'warn %s\n' "$*" >>"$MAGICNET_FETCH_TEST_LOG"
}

mkdir "$tmp/bin"
mkdir -p "$MODDIR"
cat >"$tmp/bin/curl" <<'SH'
#!/bin/sh
printf 'env=%s/%s/%s/%s\n' "${http_proxy-}" "${HTTP_PROXY-}" "${all_proxy-}" "${ALL_PROXY-}" >>"$MAGICNET_FETCH_TEST_LOG"
printf 'loader=%s/%s\n' "${LD_PRELOAD-}" "${LD_LIBRARY_PATH-}" >>"$MAGICNET_FETCH_TEST_LOG"
printf 'curl %s\n' "$*" >>"$MAGICNET_FETCH_TEST_LOG"
case " $* " in
  *' http://127.0.0.1:19090/version '*)
    printf '%s\n' '{"version":"test"}'
    exit 0
    ;;
  *'https://dns.alidns.com/resolve'*|*'https://doh.pub/dns-query'*)
    doh_body=
    doh_args="$*"
    set -- $doh_args
    while [ "$#" -gt 0 ]; do
      case "$1" in -o) shift; doh_body=$1 ;; esac
      shift
    done
    [ -n "$doh_body" ] || exit 1
    case " $doh_args " in
      *'https://dns.alidns.com/resolve'*)
        [ "${MAGICNET_DOH_ALIDNS_FAIL:-0}" = 1 ] && exit 1
        ;;
    esac
    if [ "${MAGICNET_DOH_HUGE:-0}" = 1 ]; then
      dd if=/dev/zero bs=70000 count=1 2>/dev/null >"$doh_body"
      exit 0
    fi
    case " $doh_args " in
      *'type=AAAA'*) doh_json=${MAGICNET_DOH_AAAA_BODY:-'{"Status":0,"Answer":[]}'} ;;
      *) doh_json=${MAGICNET_DOH_BODY:-'{"Status":0,"Answer":[{"type":1,"data":"1.1.1.1"}]}'} ;;
    esac
    printf '%s\n' "$doh_json" >"$doh_body"
    exit 0
    ;;
esac
if [ "${MAGICNET_FETCH_DIRECT_FAIL:-0}" = 1 ]; then
  case " $* " in
    *' --proxy http://127.0.0.1:'*|*' --proxy http://[::1]:'*) ;;
    *) exit 7 ;;
  esac
fi
[ "${MAGICNET_FETCH_FAIL:-0}" = 1 ] && exit 1
agent=
while [ "$#" -gt 0 ]; do
  case "$1" in -o) shift; body=$1 ;; --dump-header) shift; headers=$1 ;; --user-agent) shift; agent=$1 ;; esac
  shift
done
case "${MAGICNET_FETCH_FORBID:-}" in
  default) [ -n "$agent" ] || forbid=1 ;;
  all) forbid=1 ;;
esac
if [ "${forbid:-0}" = 1 ]; then
  printf 'HTTP/2 403\r\n\r\n' >"$headers"
  : >"$body"
  printf '403\n\n'
  exit 22
fi
if [ -n "${MAGICNET_FETCH_HTTP_ERROR:-}" ] &&
  { [ "${MAGICNET_FETCH_HTTP_ERROR_ONCE:-0}" != 1 ] ||
    [ "$(grep -c '^curl ' "$MAGICNET_FETCH_TEST_LOG")" -eq 1 ]; }; then
  printf 'HTTP/2 %s\r\n\r\n' "$MAGICNET_FETCH_HTTP_ERROR" >"$headers"
  : >"$body"
  printf '%s\n\n' "$MAGICNET_FETCH_HTTP_ERROR"
  exit 22
fi
printf 'HTTP/2 200\r\n\r\n' >"$headers"
printf '200\n\n'
exec >"$body"
if [ "${MAGICNET_FETCH_OVERFLOW:-0}" = 1 ]; then
  dd if=/dev/zero bs=8388610 count=1 2>/dev/null
elif [ "${MAGICNET_FETCH_LARGE:-0}" = 1 ]; then
  dd if=/dev/zero bs=131072 count=1 2>/dev/null
else
  printf ok
fi
SH
cat >"$MODDIR/cli" <<'SH'
#!/bin/sh
printf 'resolver %s\n' "$*" >>"$MAGICNET_FETCH_TEST_LOG"
if [ "${1:-}" = __singbox-launch ]; then
  # This suite verifies ownership/restart ordering. The Rust service_launch
  # integration suite runs the real session, pipe and parent-death protocol.
  "$MODDIR/bin/sing-box" run -c "$MODDIR/.config/sing-box/config.json" -D "$MODDIR/.config/sing-box" &
  child=$!
  printf '%s\n' "$child" >"$MODDIR/.state/test-launch.pid"
  acknowledgement=$(cat)
  [ "$acknowledgement" != R ] || exit 0
  kill "$child" 2>/dev/null || true
  wait "$child" 2>/dev/null || true
  exit 1
fi
if [ "${1:-}" = api ] && [ "${2:-}" = endpoint ]; then
  printf '%s\n' 'http://127.0.0.1:19090'
  exit 0
fi
[ "${1:-}" = sub ] && [ "${2:-}" = resolve-host ] || exit 2
case "${MAGICNET_RESOLVE_RESULT:-public}" in
  public) printf '%s\n' "1.1.1.1" "2606:4700:4700::1111" ;;
  mapped) printf '%s\n' "::ffff:1.1.1.1" ;;
  mapped-private) printf '%s\n' "::ffff:127.0.0.1" ;;
  private) printf '%s\n' "127.0.0.1" ;;
  empty) ;;
  fail) exit 1 ;;
esac
SH
cat >"$tmp/bin/timeout" <<'SH'
#!/bin/sh
printf 'timeout %s\n' "$1" >>"$MAGICNET_FETCH_TEST_LOG"
shift
exec "$@"
SH
chmod +x "$tmp/bin/"* "$MODDIR/cli"
for special_address in \
  192.0.0.1 \
  192.0.2.1 \
  192.31.196.1 \
  192.52.193.1 \
  192.88.99.1 \
  192.168.1.1 \
  192.175.48.1 \
  198.18.0.1 \
  198.51.100.1 \
  203.0.113.1; do
  if magicnet_singbox_public_address "$special_address"; then
    printf 'special-use address was accepted: %s\n' "$special_address" >&2
    exit 1
  fi
done
for special_ipv6 in \
  '::' \
  '::1' \
  'fc00::1' \
  'fe80::1' \
  '100::1' \
  '64:ff9b::1' \
  '2001:0::1' \
  '2001:2::1' \
  '2001:10::1' \
  '2001:20::1' \
  '2001:db8::1' \
  'ff02::1' \
  '::ffff:127.0.0.1' \
  '::ffff:192.0.2.1'; do
  if magicnet_singbox_public_address "$special_ipv6"; then
    printf 'special-use IPv6 address was accepted: %s\n' "$special_ipv6" >&2
    exit 1
  fi
done
for malformed_ipv6 in \
  '2001:db8' \
  '2001:db8:::1' \
  '2001:0:0:0:0:0:0:0:1' \
  '2001:db8:1:2:3:4:5:6:7' \
  '::2'; do
  if magicnet_singbox_public_address "$malformed_ipv6"; then
    printf 'malformed or non-public IPv6 address was accepted: %s\n' "$malformed_ipv6" >&2
    exit 1
  fi
done
magicnet_singbox_public_address '2001:4860:4860::8888'
magicnet_singbox_public_address 1.1.1.1
magicnet_singbox_subscription_parse_authority 'https://edge-node.example.invalid/sub'
for invalid_url in \
  'https://-edge.example.invalid/sub' \
  'https://edge-.example.invalid/sub' \
  'https://edge..example.invalid/sub'; do
  if magicnet_singbox_subscription_parse_authority "$invalid_url"; then
    printf 'invalid subscription hostname was accepted: %s\n' "$invalid_url" >&2
    exit 1
  fi
done
http_proxy=http://bad HTTP_PROXY=http://bad all_proxy=http://bad ALL_PROXY=http://bad \
  LD_PRELOAD=/tmp/evil.so LD_LIBRARY_PATH=/tmp/evil \
  PATH="$tmp/bin:$PATH" magicnet_singbox_try_fetch_subscription https://example.invalid/sub "$tmp/direct" 2 7
grep -q '^env=///$' "$tmp/log"
grep -q '^loader=/$' "$tmp/log"
grep -q 'curl .*--noproxy \*' "$tmp/log"
grep -q 'curl .*--resolve example.invalid:443:1.1.1.1' "$tmp/log"
grep -Fq -- '--resolve example.invalid:443:1.1.1.1,[2606:4700:4700::1111]' "$tmp/log"
grep -q 'curl -q .* -o .*\.stream ' "$tmp/log"
if grep -q -- '--proxy' "$tmp/log"; then
  exit 1
fi
test "$(cat "$tmp/direct")" = ok
: >"$tmp/log"
MAGICNET_FETCH_HTTP_ERROR=522 MAGICNET_FETCH_HTTP_ERROR_ONCE=1 PATH="$tmp/bin:$PATH" \
  magicnet_singbox_try_fetch_subscription https://example.invalid/sub "$tmp/origin-timeout" 2 7
test "$(grep -c '^curl ' "$tmp/log")" -eq 2
grep -q '^warn Subscription HTTP status: 522$' "$tmp/log"
test "$(cat "$tmp/origin-timeout")" = ok
: >"$tmp/log"
PATH="$tmp/bin:$PATH" \
  magicnet_singbox_try_fetch_subscription HTTPS://example.invalid/sub "$tmp/uppercase" 2 7
grep -q 'resolver sub resolve-host example.invalid 443' "$tmp/log"
test "$(cat "$tmp/uppercase")" = ok
: >"$tmp/log"
PATH="$tmp/bin:$PATH" \
  magicnet_singbox_try_fetch_subscription https://1.1.1.1:8443/sub "$tmp/public-ip" 2 7
grep -q '^resolver sub resolve-host 1.1.1.1 8443$' "$tmp/log"
grep -q 'curl .*--resolve 1.1.1.1:8443:1.1.1.1' "$tmp/log"
test "$(cat "$tmp/public-ip")" = ok
: >"$tmp/log"
if MAGICNET_RESOLVE_RESULT=private PATH="$tmp/bin:$PATH" \
  magicnet_singbox_try_fetch_subscription https://example.invalid/sub "$tmp/private" 2 7; then
  exit 1
fi
test ! -e "$tmp/private"
: >"$tmp/log"
if MAGICNET_RESOLVE_RESULT=empty PATH="$tmp/bin:$PATH" \
  magicnet_singbox_try_fetch_subscription https://example.invalid/sub "$tmp/unresolved" 2 7; then
  exit 1
fi
test ! -e "$tmp/unresolved"
: >"$tmp/log"
MAGICNET_FETCH_LARGE=1 PATH="$tmp/bin:$PATH" \
  magicnet_singbox_try_fetch_subscription https://example.invalid/sub "$tmp/large" 2 11
test "$(wc -c <"$tmp/large")" -eq 131072
: >"$tmp/log"
if MAGICNET_FETCH_OVERFLOW=1 PATH="$tmp/bin:$PATH" \
  magicnet_singbox_try_fetch_subscription https://example.invalid/sub "$tmp/overflow" 2 11; then
  exit 1
fi
test ! -e "$tmp/overflow"
: >"$tmp/log"
printf '%s\n' 'mihomo/1.19.0' >"$tmp/subscription.user-agent"
PATH="$tmp/bin:$PATH" \
  magicnet_singbox_fetch_one_subscription \
  https://example.invalid/sub "$tmp/custom-ua" "" "" "" '#1'
grep -q 'curl .*--user-agent mihomo/1.19.0.*https://example.invalid/sub' "$tmp/log"
test "$(cat "$tmp/custom-ua")" = ok
rm -f "$tmp/subscription.user-agent"
: >"$tmp/log"

# Issue #434: a provider/CDN 403 for curl's default User-Agent retries once
# with the Clash-compatible fallback; it never overrides a configured value.
unset MAGICNET_SUB_USER_AGENT
MAGICNET_FETCH_FORBID=default PATH="$tmp/bin:$PATH" \
  magicnet_singbox_try_fetch_subscription https://example.invalid/sub "$tmp/ua-fallback" 2 7
test "$(grep -c '^curl ' "$tmp/log")" -eq 2
grep -q 'curl .*--user-agent clash.meta.*https://example.invalid/sub' "$tmp/log"
grep -q '^warn Subscription HTTP status: 403; retrying once with the clash.meta User-Agent$' "$tmp/log"
test "$(cat "$tmp/ua-fallback")" = ok
: >"$tmp/log"
if MAGICNET_FETCH_FORBID=all PATH="$tmp/bin:$PATH" \
  magicnet_singbox_try_fetch_subscription https://example.invalid/sub "$tmp/ua-forbidden" 2 7; then
  exit 1
fi
test "$(grep -c '^curl ' "$tmp/log")" -eq 2
grep -q '^warn Subscription server refused the request' "$tmp/log"
test ! -e "$tmp/ua-forbidden"
: >"$tmp/log"
printf '%s\n' 'v2rayNG' >"$tmp/subscription.user-agent"
if MAGICNET_FETCH_FORBID=all PATH="$tmp/bin:$PATH" \
  magicnet_singbox_fetch_one_subscription \
  https://example.invalid/sub "$tmp/ua-configured" "" "" "" '#1'; then
  exit 1
fi
test "$(grep -c '^curl ' "$tmp/log")" -eq 1
if grep -q 'clash.meta' "$tmp/log"; then
  exit 1
fi
rm -f "$tmp/subscription.user-agent"
unset MAGICNET_SUB_USER_AGENT
: >"$tmp/log"

# IPv4-mapped DNS answers are validated and pinned as the embedded IPv4.
magicnet_singbox_public_address '::ffff:1.1.1.1'
test "$(magicnet_singbox_subscription_pin_address '::ffff:1.1.1.1')" = 1.1.1.1
test "$(magicnet_singbox_subscription_pin_address '2606:4700:4700::1111')" = '[2606:4700:4700::1111]'
MAGICNET_RESOLVE_RESULT=mapped PATH="$tmp/bin:$PATH" \
  magicnet_singbox_try_fetch_subscription https://example.invalid/sub "$tmp/mapped" 2 7
grep -Fq -- '--resolve example.invalid:443:1.1.1.1 ' "$tmp/log"
if grep -q 'ffff' "$tmp/log"; then
  exit 1
fi
test "$(cat "$tmp/mapped")" = ok
: >"$tmp/log"
if MAGICNET_RESOLVE_RESULT=mapped-private PATH="$tmp/bin:$PATH" \
  magicnet_singbox_try_fetch_subscription https://example.invalid/sub "$tmp/mapped-private" 2 7; then
  exit 1
fi
test ! -e "$tmp/mapped-private"
: >"$tmp/log"

# A failed publish must not fall through to normalizing the previous source
# and report a fresh subscription as successful.
stale_source="$tmp/stale-source.yaml"
printf '%s\n' 'old-source' >"$stale_source"
if (
  mv() {
    if [ "${MAGICNET_FETCH_FAIL_PUBLISH:-0}" = 1 ] &&
      [ "${3:-}" = "$stale_source" ]; then
      unset MAGICNET_FETCH_FAIL_PUBLISH
      return 1
    fi
    command mv "$@"
  }
  MAGICNET_FETCH_FAIL_PUBLISH=1 PATH="$tmp/bin:$PATH" \
    magicnet_singbox_fetch_one_subscription \
    https://example.invalid/sub "$stale_source" "" "" "" '#publish-failure'
); then
  printf '%s\n' 'subscription publish failure must not be reported as success' >&2
  exit 1
fi
test "$(cat "$stale_source")" = old-source
test ! -e "${stale_source}.download"
: >"$tmp/log"

cache_file="$tmp/cache.yaml"
cache_identity="$tmp/cache.yaml.identity"
cache_stage="$tmp/cache-stage.yaml"
printf '%s\n' 'cached-source' >"$cache_file"
printf '%s\n' 'cache-identity' >"$cache_identity"
if (
  cp() { return 1; }
  magicnet_singbox_use_cached_subscription \
    "$cache_stage" "$cache_file" "$cache_identity" cache-identity
); then
  printf '%s\n' 'cache fallback must fail when staging the cache fails' >&2
  exit 1
fi
test ! -e "$cache_stage"

# Permanent missing/gone responses must never re-import a verified cache.
for status in 404 410; do
  : >"$tmp/log"
  if MAGICNET_FETCH_HTTP_ERROR="$status" PATH="$tmp/bin:$PATH" \
    magicnet_singbox_fetch_one_subscription \
    https://example.invalid/sub "$cache_stage" "$cache_file" "$cache_identity" cache-identity '#1'; then
    printf 'HTTP %s must fail even with a verified cached subscription\n' "$status" >&2
    exit 1
  fi
  test "$(grep -c '^curl ' "$tmp/log")" -eq 1
  grep -qx "warn Subscription HTTP status: $status" "$tmp/log"
  grep -q '^error Subscription #1 is unavailable at the provider' "$tmp/log"
  test ! -e "$cache_stage"
  test "$(cat "$cache_file")" = cached-source
done

# An ordinary transport failure may still fall back to the same verified cache.
MAGICNET_FETCH_FAIL=1 PATH="$tmp/bin:$PATH" \
  magicnet_singbox_fetch_one_subscription \
  https://example.invalid/sub "$cache_stage" "$cache_file" "$cache_identity" cache-identity '#1'
test "$(cat "$cache_stage")" = cached-source
: >"$tmp/log"
unset cache_file cache_identity cache_stage
MAGICNET_FETCH_FAIL=1 MAGICNET_SUB_PROXY=http://127.0.0.1:7892 PATH="$tmp/bin:$PATH" \
  magicnet_singbox_fetch_one_subscription \
  https://example.invalid/sub "$tmp/missing" "" "" "" '#1' 2>/dev/null && exit 1 || true
grep -qx 'error Explicit subscription proxy is unsupported because it bypasses destination verification' "$tmp/log"
if grep -q '^curl ' "$tmp/log"; then
  exit 1
fi
: >"$tmp/log"
MAGICNET_FETCH_FAIL=1 PATH="$tmp/bin:$PATH" \
  magicnet_singbox_fetch_one_subscription \
  https://example.invalid/sub "$tmp/local-proxy" "" "" "" '#1' 2>/dev/null && exit 1 || true
grep -q '^curl ' "$tmp/log"
: >"$tmp/log"

# System DNS with no answer must not fail the import before curl. Ask the pinned
# public DoH resolver, keep the public-address check, and still pin --resolve.
install -d "$MODDIR/bin" "$MODDIR/.state"
cp "$(command -v jq)" "$MODDIR/bin/jq"
if magicnet_singbox_subscription_resolve_doh 'bad_host.example' 443; then
  printf '%s\n' 'unsafe DoH query name was accepted' >&2
  exit 1
fi
if MAGICNET_RESOLVE_RESULT=empty PATH="$tmp/bin:$PATH" \
  magicnet_singbox_try_fetch_subscription https://1.1.1.1/sub "$tmp/literal-empty" 2 7; then
  printf '%s\n' 'an IP literal must not be sent to public DoH' >&2
  exit 1
fi
if grep -q 'dns.alidns.com/resolve' "$tmp/log" || grep -q 'doh.pub/dns-query' "$tmp/log"; then
  exit 1
fi
: >"$tmp/log"
MAGICNET_RESOLVE_RESULT=empty PATH="$tmp/bin:$PATH" \
  magicnet_singbox_try_fetch_subscription https://example.invalid/sub "$tmp/doh" 2 12
grep -q 'https://dns.alidns.com/resolve?name=example.invalid&type=A' "$tmp/log"
grep -q 'https://dns.alidns.com/resolve?name=example.invalid&type=AAAA' "$tmp/log"
if grep -q 'doh.pub/dns-query' "$tmp/log"; then
  printf '%s\n' 'successful AliDNS lookup must not query doh.pub' >&2
  exit 1
fi
grep -q -- '--resolve dns.alidns.com:443:223.5.5.5,223.6.6.6' "$tmp/log"
grep -q -- '--resolve example.invalid:443:1.1.1.1' "$tmp/log"
test "$(cat "$tmp/doh")" = ok
: >"$tmp/log"
MAGICNET_RESOLVE_RESULT=empty MAGICNET_SUB_DOH_BUDGET=1 PATH="$tmp/bin:$PATH" \
  magicnet_singbox_try_fetch_subscription https://example.invalid/sub "$tmp/doh-budget" 2 1
grep -q -- '--max-time 1' "$tmp/log"
test "$(cat "$tmp/doh-budget")" = ok
unset MAGICNET_SUB_DOH_BUDGET
: >"$tmp/log"
if MAGICNET_RESOLVE_RESULT=empty MAGICNET_DOH_BODY='{"Status":0,"Answer":[{"type":1,"data":"10.0.0.1"}]}' \
  PATH="$tmp/bin:$PATH" \
  magicnet_singbox_try_fetch_subscription https://example.invalid/sub "$tmp/doh-private" 2 12; then
  printf '%s\n' 'a private DoH answer must fail closed' >&2
  exit 1
fi
if grep -q -- '--resolve example.invalid:443:10.0.0.1' "$tmp/log"; then
  exit 1
fi
test ! -e "$tmp/doh-private"
: >"$tmp/log"
MAGICNET_RESOLVE_RESULT=empty MAGICNET_DOH_ALIDNS_FAIL=1 PATH="$tmp/bin:$PATH" \
  magicnet_singbox_try_fetch_subscription https://example.invalid/sub "$tmp/doh-fallback" 2 12
grep -q 'https://doh.pub/dns-query?name=example.invalid&type=A' "$tmp/log"
grep -q -- '--resolve doh.pub:443:1.12.12.12,120.53.53.53' "$tmp/log"
ali_line=$(grep -n 'dns.alidns.com/resolve?name=example.invalid&type=A' "$tmp/log" | head -n 1 | cut -d: -f1)
pub_line=$(grep -n 'doh.pub/dns-query?name=example.invalid&type=A' "$tmp/log" | head -n 1 | cut -d: -f1)
test -n "$ali_line" && test -n "$pub_line" && test "$ali_line" -lt "$pub_line"
test "$(cat "$tmp/doh-fallback")" = ok
: >"$tmp/log"
if MAGICNET_RESOLVE_RESULT=empty MAGICNET_DOH_HUGE=1 PATH="$tmp/bin:$PATH" \
  magicnet_singbox_try_fetch_subscription https://example.invalid/sub "$tmp/doh-huge" 2 12; then
  printf '%s\n' 'an oversized DoH body must fail closed' >&2
  exit 1
fi
if grep -q -- '--resolve example.invalid:443:' "$tmp/log"; then
  exit 1
fi
: >"$tmp/log"
MAGICNET_RESOLVE_RESULT=empty \
  MAGICNET_DOH_BODY='{"Status":0,"Answer":[]}' \
  MAGICNET_DOH_AAAA_BODY='{"Status":0,"Answer":[{"type":28,"data":"2606:4700:4700::1111"}]}' \
  PATH="$tmp/bin:$PATH" \
  magicnet_singbox_try_fetch_subscription https://example.invalid/sub "$tmp/doh-aaaa" 2 12
grep -Fq -- '--resolve example.invalid:443:[2606:4700:4700::1111]' "$tmp/log"
test "$(cat "$tmp/doh-aaaa")" = ok
unset MAGICNET_DOH_BODY MAGICNET_DOH_AAAA_BODY MAGICNET_DOH_HUGE MAGICNET_DOH_ALIDNS_FAIL MAGICNET_RESOLVE_RESULT
: >"$tmp/log"

# Root never enters TUN. After a direct transport failure, retry once through
# the module's own mixed-in listener. The retry still pins the public address.
# HTTP errors, a custom inbound, and an unowned port do not.
install -d "$MODDIR/.config/sing-box" "$MODDIR/bin"
python_bin=$(readlink -f "$(command -v python3)")
[ -x "$python_bin" ] || { printf '%s\n' 'python3 is required for the listener fixture' >&2; exit 1; }
cp "$python_bin" "$MODDIR/bin/sing-box"
"$MODDIR/bin/sing-box" -c 'import socket,time; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("127.0.0.1", 28792)); s.listen(1); time.sleep(60)' &
listener_pid=$!
trap 'kill "$listener_pid" 2>/dev/null || true; rm -rf "$tmp"' EXIT
for _ in 1 2 3 4 5 6 7 8 9 10; do
  magicnet_singbox_module_owns_listener 28792 0 && break
  sleep 0.1
done
magicnet_singbox_module_owns_listener 28792 0
printf '%s\n' '{"inbounds":[{"type":"mixed","tag":"custom","listen":"127.0.0.1","listen_port":28792}]}' \
  >"$MODDIR/.config/sing-box/config.json"
if magicnet_singbox_local_mixed_proxy >/dev/null; then
  printf '%s\n' 'a custom loopback inbound must not be selected' >&2
  exit 1
fi
printf '%s\n' '{"inbounds":[{"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":28792}]}' \
  >"$MODDIR/.config/sing-box/config.json"
test "$(magicnet_singbox_local_mixed_proxy)" = 'http://127.0.0.1:28792'
if MAGICNET_FETCH_HTTP_ERROR=404 PATH="$tmp/bin:$PATH" \
  magicnet_singbox_fetch_one_subscription \
  https://example.invalid/sub "$tmp/missing-proxy" "" "" "" '#1'; then
  printf '%s\n' 'HTTP 404 must not be retried through the local listener' >&2
  exit 1
fi
test "$(grep -c '^curl ' "$tmp/log")" -eq 1
if grep -q -- '--proxy' "$tmp/log"; then
  exit 1
fi
: >"$tmp/log"
MAGICNET_SUB_FETCH_PROXY=http://127.0.0.1:9 MAGICNET_FETCH_DIRECT_FAIL=1 PATH="$tmp/bin:$PATH" \
  magicnet_singbox_fetch_one_subscription \
  https://example.invalid/sub "$tmp/loopback" "" "" "" '#1'
if grep -q -- '--proxy http://127.0.0.1:9' "$tmp/log"; then
  printf '%s\n' 'an environment proxy must not be used' >&2
  exit 1
fi
first_curl=$(grep '^curl ' "$tmp/log" | head -n 1)
case "$first_curl" in
  *'--proxy'*) printf '%s\n' 'loopback retry ran before the direct attempt' >&2; exit 1 ;;
esac
test "$(grep -c -- '--proxy http://127.0.0.1:28792' "$tmp/log")" -eq 1
proxy_line=$(grep -- '--proxy http://127.0.0.1:28792' "$tmp/log")
case "$proxy_line" in
  *'--resolve example.invalid:443:1.1.1.1'*) ;;
  *) printf '%s\n' 'loopback retry must pin the validated address' >&2; exit 1 ;;
esac
grep -qx 'warn Direct subscription fetch failed; retrying once through the local proxy listener' "$tmp/log"
test "$(cat "$tmp/loopback")" = ok
kill "$listener_pid" 2>/dev/null || true
wait "$listener_pid" 2>/dev/null || true
: >"$tmp/log"
if MAGICNET_FETCH_DIRECT_FAIL=1 PATH="$tmp/bin:$PATH" \
  magicnet_singbox_fetch_one_subscription \
  https://example.invalid/sub "$tmp/unowned" "" "" "" '#1'; then
  printf '%s\n' 'an unowned listener must not receive the retry' >&2
  exit 1
fi
if grep -q -- '--proxy' "$tmp/log"; then
  exit 1
fi
printf '%s\n' '{}' >"$MODDIR/.config/sing-box/config.json"
unset MAGICNET_FETCH_DIRECT_FAIL MAGICNET_FETCH_HTTP_ERROR MAGICNET_SUB_FETCH_PROXY
: >"$tmp/log"
. "$ROOT/src/MagicNet/lib/magicnet/singbox_subscribe/update.sh"
magicnet_singbox_update_lock_acquire
if (magicnet_singbox_update_lock_acquire) 2>/dev/null; then
  exit 1
fi
magicnet_singbox_update_lock_release
mkdir -p "$MODDIR/.state/sing-box/subscription-update.lock"
printf '999999:0:stale\n' >"$MODDIR/.state/sing-box/subscription-update.lock/owner"
magicnet_singbox_update_lock_acquire
magicnet_singbox_update_lock_release
mkdir -p "$MODDIR/.state/sing-box/subscription-update.lock"
start=$(awk '{print $22}' "/proc/$$/stat")
printf '%s:%s:0\n' "$$" "$start" >"$MODDIR/.state/sing-box/subscription-update.lock/owner"
if (magicnet_singbox_update_lock_acquire) 2>/dev/null; then
  exit 1
fi
rm -rf "$MODDIR/.state/sing-box/subscription-update.lock"
magicnet_singbox_update_lock_acquire
old_token=$_update_token
printf 'replacement-owner\n' >"$MODDIR/.state/sing-box/subscription-update.lock/owner"
_update_token=$old_token
magicnet_singbox_update_lock_release
test -d "$MODDIR/.state/sing-box/subscription-update.lock"
rm -rf "$MODDIR/.state/sing-box/subscription-update.lock"
order_log="$tmp/order.log"
magicnet_singbox_update_subscription_unlocked() { printf 'update-body\n' >>"$order_log"; }
# Invoked indirectly by the update wrapper.
# shellcheck disable=SC2329
magicnet_with_config_lock() {
  test -d "$MODDIR/.state/sing-box/subscription-update.lock"
  printf 'global-lock\n' >>"$order_log"
  "$@"
}
magicnet_singbox_update_subscription
test "$(tr '\n' ' ' <"$order_log")" = 'global-lock global-lock update-body '
test ! -d "$MODDIR/.state/sing-box/subscription-update.lock"
: >"$order_log"
global_lock="$tmp/global.lock"
mkdir "$global_lock"
# Invoked indirectly by the update wrapper.
# shellcheck disable=SC2329
magicnet_with_config_lock() {
  while [ -d "$global_lock" ]; do sleep 0.02; done
  printf 'global-after-apply\n' >>"$order_log"
  "$@"
}
(
  sleep 0.1
  test -d "$MODDIR/.state/sing-box/subscription-update.lock"
  printf 'update-waited\n' >>"$order_log"
  rmdir "$global_lock"
) &
waiter=$!
magicnet_singbox_update_subscription
wait "$waiter"
test "$(tr '\n' ' ' <"$order_log")" = 'update-waited global-after-apply global-after-apply update-body '
. "$ROOT/src/MagicNet/lib/magicnet/runtime_config.sh"
. "$ROOT/src/MagicNet/lib/magicnet/primitives.sh"
. "$ROOT/scripts/test-lib/proc-reader-hook.sh"
. "$ROOT/src/MagicNet/lib/magicnet/singbox_subscribe/config.sh"
mkdir -p "$MODDIR/bin" "$tmp/foreign"
cat >"$tmp/sing-box.c" <<'C'
#include <unistd.h>

int main(void) {
    sleep(30);
    return 0;
}
C
cc -o "$MODDIR/bin/sing-box" "$tmp/sing-box.c"
cc -o "$tmp/foreign/sing-box" "$tmp/sing-box.c"
"$MODDIR/bin/sing-box" run -c "$tmp/config.json" -D "$tmp" &
old_core=$!
magicnet_singbox_pids() { kill -0 "$old_core" 2>/dev/null && printf '%s\n' "$old_core"; }
magicnet_singbox_is_running() { kill -0 "$old_core" 2>/dev/null; }
magicnet_supervisors_stop_workers() { printf 'stop\n' >>"$order_log"; }
magicnet_hotspot_route_cleanup() { :; }
magicnet_disable_dns_capture() { :; }
magicnet_disable_dns_leak_guard() { :; }
magicnet_after_kernel_start_unlocked() { :; }
magicnet_fswatch_start() { printf 'start\n' >>"$order_log"; }
magicnet_fswatch_status() { return 0; }
magicnet_kernel_running() { return 0; }
magicnet_supervisors_start() { magicnet_fswatch_start; }
magicnet_singbox_listener_owned() { kill -0 "$1" 2>/dev/null; }
magicnet_singbox_subscription_config_file() { printf '%s\n' "$tmp/config.json"; }
: >"$tmp/config.json"
# Android Toybox/BusyBox awk treats the NUL-delimited cmdline as one record.
# Ownership parsing must use the shell's NUL-safe read loop instead of awk.
awk() { return 99; }
magicnet_singbox_pid_owned "$old_core" "$tmp/config.json"
unset -f awk
cc -o "$tmp/replacement-sing-box" "$tmp/sing-box.c"
mv "$tmp/replacement-sing-box" "$MODDIR/bin/sing-box"
magicnet_singbox_pid_owned "$old_core" "$tmp/config.json"
kill "$old_core"
wait "$old_core" 2>/dev/null || true
"$MODDIR/bin/sing-box" run -c "$tmp/config.json" -D "$tmp" &
old_core=$!
magicnet_singbox_pid_owned "$old_core" "$tmp/config.json"
mkdir -p "$tmp/proc/12345"
printf 'sing-box\n' >"$tmp/proc/12345/comm"
printf '12345 (sing-box) S 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 1 12345 0\n' >"$tmp/proc/12345/stat"
printf 'sing-box\0sing-box\0run\0-c\0%s\0-D\0%s\0' "$tmp/config.json" "$tmp" >"$tmp/proc/12345/cmdline"
MAGICNET_SINGBOX_PROC_ROOT="$tmp/proc" magicnet_singbox_pid_owned 12345 "$tmp/config.json"
mkdir -p "$tmp/proc/505"
printf 'sing-box\n' >"$tmp/proc/505/comm"
if MAGICNET_SINGBOX_PROC_ROOT="$tmp/proc" magicnet_singbox_pid_live 505; then
  printf 'magicnet_singbox_pid_live accepted a PID with unreadable proc stat\n' >&2
  exit 1
fi
MAGICNET_SINGBOX_PROC_ROOT="$tmp/proc" magicnet_singbox_pid_owned 12345 "$tmp/other.json" && exit 1 || true
rm -rf "$tmp/proc"
"$tmp/foreign/sing-box" run -c "$tmp/config.json" -D "$tmp" &
foreign_exe=$!
magicnet_singbox_pid_owned "$foreign_exe" "$tmp/config.json" && exit 1 || true
cc -o "$tmp/foreign-replacement" "$tmp/sing-box.c"
mv "$tmp/foreign-replacement" "$tmp/foreign/sing-box"
magicnet_singbox_pid_owned "$foreign_exe" "$tmp/config.json" && exit 1 || true
kill "$foreign_exe"
wait "$foreign_exe" 2>/dev/null || true
"$MODDIR/bin/sing-box" run -c "$tmp/other.json" -D "$tmp" &
wrong_config=$!
magicnet_singbox_pid_owned "$wrong_config" "$tmp/config.json" && exit 1 || true
kill "$wrong_config"
wait "$wrong_config" 2>/dev/null || true
"$MODDIR/bin/sing-box" run -c "$tmp/config.json" -D "$tmp/other-work" &
wrong_work=$!
magicnet_singbox_pid_owned "$wrong_work" "$tmp/config.json" && exit 1 || true
kill "$wrong_work"
wait "$wrong_work" 2>/dev/null || true
newline_config=$(printf '%s\n%s' '-c' "$tmp/config.json")
"$MODDIR/bin/sing-box" run "$newline_config" -D "$tmp" &
newline_arg=$!
magicnet_singbox_pid_owned "$newline_arg" "$tmp/config.json" && exit 1 || true
kill "$newline_arg"
wait "$newline_arg" 2>/dev/null || true
"$MODDIR/bin/sing-box" run -c "$tmp/config.json" -c "$tmp/config.json" -D "$tmp" &
duplicate_config=$!
magicnet_singbox_pid_owned "$duplicate_config" "$tmp/config.json" && exit 1 || true
kill "$duplicate_config"
wait "$duplicate_config" 2>/dev/null || true
"$MODDIR/bin/sing-box" run -c "$tmp/config.json" -D "$tmp" -D "$tmp" &
duplicate_work=$!
magicnet_singbox_pid_owned "$duplicate_work" "$tmp/config.json" && exit 1 || true
kill "$duplicate_work"
wait "$duplicate_work" 2>/dev/null || true
: >"$order_log"
# Activation uses the canonical runtime path; the ownership probes above
# intentionally retain arbitrary paths to cover foreign/wrong config cases.
kill "$old_core" 2>/dev/null || true
wait "$old_core" 2>/dev/null || true
mkdir -p "$MODDIR/.config/sing-box"
printf '{}\n' >"$MODDIR/.config/sing-box/config.json"
magicnet_singbox_subscription_config_file() { printf '%s\n' "$MODDIR/.config/sing-box/config.json"; }
"$MODDIR/bin/sing-box" run -c "$MODDIR/.config/sing-box/config.json" -D "$MODDIR/.config/sing-box" &
old_core=$!
PATH="$tmp/bin:$PATH" magicnet_singbox_restart_if_running
wait "$old_core" 2>/dev/null || true
kill "$(cat "$MODDIR/.state/test-launch.pid")" 2>/dev/null || true
test "$(tr '\n' ' ' <"$order_log")" = 'stop start '
(
  "$tmp/foreign/sing-box" run -c "$tmp/foreign.json" -D "$tmp/foreign" &
  foreign=$!
  magicnet_singbox_pids() { printf '%s\n' "$foreign"; }
  magicnet_supervisors_stop_workers() { :; }
  magicnet_fswatch_status() { return 0; }
  magicnet_fswatch_start() { :; }
  ss() { printf 'LISTEN 0 4096 127.0.0.1:19090 0.0.0.0:* users:(("foreign",pid=%s,fd=1))\n' "$foreign"; }
  magicnet_singbox_restart_owned "$tmp/config.json" && exit 1 || true
  kill -0 "$foreign"
  kill "$foreign"
)
(
  magicnet_singbox_owned_pids_to_file() {
    printf '999999\n' >"$2"
    return 0
  }
  magicnet_supervisors_stop_workers() { :; }
  magicnet_fswatch_status() { return 1; }
  kill() { :; }
  MAGICNET_SUB_STOP_TIMEOUT=0 MAGICNET_SUB_KILL_TIMEOUT=0 \
    magicnet_singbox_restart_owned "$tmp/config.json" && exit 1 || true
)
(
  magicnet_singbox_owned_pids_to_file() {
    : >"$2"
    return 1
  }
  magicnet_supervisors_stop_workers() { :; }
  magicnet_fswatch_status() { return 0; }
  magicnet_fswatch_start() { return 1; }
  ss() { :; }
  magicnet_singbox_ensure_start_owned() { return 0; }
  magicnet_singbox_restart_owned "$tmp/config.json" && exit 1 || true
)
printf 'subscription fetch policy test passed\n'
