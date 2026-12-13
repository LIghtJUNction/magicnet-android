#!/bin/sh
set -eu

SCRIPT_DIR=${0%/*}
[ "$SCRIPT_DIR" != "$0" ] || SCRIPT_DIR=.
ROOT=$(cd "$SCRIPT_DIR/.." && pwd)
HELPER="$ROOT/src/MagicNet/lib/magicnet/install_onboarding.sh"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT HUP INT TERM

fail() {
    printf 'not ok - %s\n' "$1" >&2
    exit 1
}

MODPATH="$TMP/module"
export MODPATH
mkdir -p "$MODPATH/.config/sing-box" "$MODPATH/lib/magicnet/onboarding"
: >"$MODPATH/lib/magicnet/onboarding/messages.sh"

# Only the decision logic is under test here. The full browser/CGI path remains
# covered by install-onboarding-test.py and the Playwright workflow.
# shellcheck source=/dev/null
. "$HELPER"
unset MAGICNET_INSTALL_ONBOARDING MAGICNET_SETUP MAGICNET_NONINTERACTIVE MAGIC_SINGBOX
BOOTMODE=true
export BOOTMODE
magicnet_onboarding_android_ready() { return 0; }
magicnet_onboarding_collect() {
    printf '%s\n' collected >"$TMP/collected"
    return 0
}

# Routine upgrades and first installs must not launch or wait for a browser.
printf '%s\n' 'https://existing.example.test/sub' >"$MODPATH/.config/sing-box/subscription.url"
magicnet_install_onboarding || fail 'upgrade failed'
[ ! -e "$TMP/collected" ] || fail 'upgrade opened onboarding'
[ "$(cat "$MODPATH/.config/sing-box/subscription.url")" = 'https://existing.example.test/sub' ] || fail 'upgrade changed subscription'
rm -f "$MODPATH/.config/sing-box/subscription.url"
magicnet_install_onboarding || fail 'fresh install failed'
[ ! -e "$TMP/collected" ] || fail 'fresh install opened onboarding'
[ ! -e "$MODPATH/.state" ] || fail 'routine install created onboarding state'

# Explicit opt-in retains the original guided flow; explicit disabling wins.
MAGICNET_INSTALL_ONBOARDING=1 magicnet_install_onboarding || fail 'explicit setup failed'
[ -f "$TMP/collected" ] || fail 'explicit setup did not open onboarding'
rm -f "$TMP/collected"
printf '%s\n' 'https://existing.example.test/sub' >"$MODPATH/.config/sing-box/subscription.url"
MAGICNET_SETUP=force magicnet_install_onboarding || fail 'forced upgrade onboarding failed'
[ -f "$TMP/collected" ] || fail 'forced upgrade did not open onboarding'
rm -f "$TMP/collected"
MAGICNET_INSTALL_ONBOARDING=0 MAGICNET_SETUP=force magicnet_install_onboarding || fail 'opt-out failed'
[ ! -e "$TMP/collected" ] || fail 'opt-out opened onboarding'
MAGICNET_NONINTERACTIVE=1 MAGICNET_SETUP=force magicnet_install_onboarding || fail 'noninteractive failed'
[ ! -e "$TMP/collected" ] || fail 'noninteractive opened onboarding'

printf '%s\n' 'ok - install onboarding decision paths'
