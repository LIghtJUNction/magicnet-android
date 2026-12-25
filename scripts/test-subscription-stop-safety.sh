#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fixture="$(mktemp -d)"
trap 'rm -rf "$fixture"' EXIT

set_i18n() { :; }
# shellcheck source=src/MagicNet/lib/magicnet/supervisors.sh
. "$ROOT/src/MagicNet/lib/magicnet/supervisors.sh"

magicnet_subscription_refresh_owner_file() { printf '%s/owner\n' "$fixture"; }
magicnet_subscription_refresh_loop_pids() { return "$scan_rc"; }
magicnet_watchdog_stop() { return 0; }
magicnet_fswatch_stop() { return 0; }
magicnet_wifi_policy_stop() { return 0; }
magicnet_hotspot_route_cleanup() { : >"$fixture/route-cleanup"; }
export MAGICNET_SUB_PRESERVE_REFRESH=0

assert_status() {
    local expected="$1" actual=0
    shift
    "$@" || actual=$?
    if [ "$actual" -ne "$expected" ]; then
        printf 'subscription stop safety: %s returned %s, expected %s\n' "$*" "$actual" "$expected" >&2
        exit 1
    fi
}

# No owner is not proof of absence: only a trustworthy empty scan permits
# aggregate stop to clean routes. An orphan or failed scan remains uncertain.
for scan_rc in 2 0 1; do
    expected=2
    [ "$scan_rc" -ne 1 ] || expected=0
    assert_status "$expected" magicnet_subscription_refresh_stop
    rm -f "$fixture/route-cleanup"
    assert_status "$expected" magicnet_supervisors_stop
    if [ "$expected" -eq 0 ]; then
        test -f "$fixture/route-cleanup"
    else
        test ! -e "$fixture/route-cleanup"
    fi
done

# With an owner record, an indeterminate PID must not reach the reaper.
# Once the PID is known dead, preserve the reaper's own tri-state result.
printf '123:456:subscription-refresh-v1\n' >"$fixture/owner"
magicnet_subscription_refresh_owner_matches() { return 1; }
magicnet_subscription_refresh_owner_pid_state() { return "$pid_state_rc"; }
magicnet_subscription_refresh_reap_state() {
    : >"$fixture/reaped"
    return "$reap_rc"
}
reap_rc=0
for pid_state_rc in 0 2; do
    expected=1
    [ "$pid_state_rc" -ne 2 ] || expected=2
    assert_status "$expected" magicnet_subscription_refresh_stop
    test ! -e "$fixture/reaped"
    test -f "$fixture/owner"
done
pid_state_rc=1
for reap_rc in 0 1 2; do
    assert_status "$reap_rc" magicnet_subscription_refresh_stop
    test -f "$fixture/reaped"
done

# Cross-boot owner records (recorded boot_id != current boot_id) are guaranteed
# dead metadata from an earlier boot and must be reclaimed even when the new
# boot has reused the same PID for an unrelated process.
rm -f "$fixture/reaped"
printf '123:456:subscription-refresh-v1:old-boot-1111\n' >"$fixture/owner"
magicnet_subscription_refresh_boot_id() { printf '%s\n' 'new-boot-2222'; }
pid_state_rc=0
reap_rc=0
assert_status 0 magicnet_subscription_refresh_stop
test -f "$fixture/reaped"

# Same-boot live PID mismatch must still refuse to reap.
rm -f "$fixture/reaped"
printf '123:456:subscription-refresh-v1:new-boot-2222\n' >"$fixture/owner"
assert_status 1 magicnet_subscription_refresh_stop
test ! -e "$fixture/reaped"

# Overdue subscription status must clamp initial delay to 60s without relying
# on GNU awk extensions rejected by Android one-true-awk.
MODDIR="$fixture"; mkdir -p "$MODDIR/.state/sing-box"
printf 'attempt_epoch=1700000000\nsuccess_epoch=1700000010\n' >"$MODDIR/.state/sing-box/subscription-status"
delay_overdue=$(magicnet_subscription_refresh_initial_delay 43200 1700100000)
test "$delay_overdue" = "60"
delay_remaining=$(magicnet_subscription_refresh_initial_delay 43200 1700010010)
test "$delay_remaining" = "33200"

printf 'subscription stop safety tests passed\n'
