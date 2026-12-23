#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENTRY="$ROOT/src/MagicNet/lib/magicnet/entry.sh"
ACTION_MENU="$ROOT/src/MagicNet/lib/magicnet/action_menu.sh"

fail() {
    printf 'module entrypoint test failed: %s\n' "$*" >&2
    exit 1
}

for script in service.sh action.sh boot-completed.sh; do
    first_line=$(head -n 1 "$ROOT/src/MagicNet/$script")
    [[ "$first_line" == '#!/system/bin/sh' ]] || fail "$script is not directly executable by Android's shell"
done

fixture=$(mktemp -d)
trap 'rm -rf "$fixture"' EXIT
mkdir -p "$fixture/lib/kamfw" "$fixture/lib"
printf '%s\n' 'id=MagicNet' > "$fixture/module.prop"
printf '%s\n' 'import() { :; }' > "$fixture/lib/kamfw/.kamfwrc"
printf '%s\n' 'magicnet_prepare_runtime_dirs() { :; }' > "$fixture/lib/magicnet.sh"

MODDIR="$fixture" sh -c '. "$1"' entry-test "$ENTRY" || fail 'valid bootstrap fixture did not load'

# Reproduce inherited KSU_MODULE using the pinned Kamfw config writer, with a
# fake ksud executable that records the targeted namespace instead of invoking
# a real manager or altering a module.
mkdir -p "$fixture/bin"
cat > "$fixture/bin/ksud" <<'EOF'
#!/bin/sh
[ "$1 $2 $3 $4" = "module config set override.description" ] || exit 1
printf '%s\n' "$5" > "$MODDIR/config-$KSU_MODULE"
EOF
chmod 755 "$fixture/bin/ksud"
cat > "$fixture/lib/kamfw/.kamfwrc" <<'EOF'
import() { :; }
is_ksu() { return 0; }
. "$PINNED_KAMFW/self.sh"
EOF
KSU_MODULE=ssmcp MODPATH=/tmp/foreign-module MODDIR="$fixture" \
    PINNED_KAMFW="$ROOT/src/MagicNet/lib/kamfw" PATH="$fixture/bin:$PATH" sh -c '
    . "$1" || exit 1
    [ "$KSU_MODULE" = MagicNet ] && [ -z "${MODPATH+x}" ] &&
        config set override.description "sing-box running"
' entry-cross-module "$ENTRY" || fail 'cross-module bootstrap did not bind MagicNet identity'
[[ "$(cat "$fixture/config-MagicNet")" == 'sing-box running' ]] || fail 'MagicNet description not written'
[[ ! -e "$fixture/config-ssmcp" ]] || fail 'foreign module description was overwritten'
printf '%s\n' 'id=ssmcp' > "$fixture/module.prop"
if KSU_MODULE=ssmcp MODDIR="$fixture" sh -c '. "$1"' entry-foreign "$ENTRY"; then
    fail 'foreign module identity accepted'
fi
printf '%s\n' 'id=MagicNet' 'id=MagicNet' > "$fixture/module.prop"
if MODDIR="$fixture" sh -c '. "$1"' entry-duplicate "$ENTRY"; then
    fail 'duplicate module identity accepted'
fi
printf '%s\n' 'id=MagicNet' > "$fixture/module.prop"
printf '%s\n' 'import() { :; }' > "$fixture/lib/kamfw/.kamfwrc"


# Inherited loader/shell hooks and subscription path overrides must be
# stripped before Kamfw or MagicNet load. The module re-exports transaction
# variables after bootstrap.
set +e
output=$(
    LD_PRELOAD=/tmp/evil.so \
        LD_LIBRARY_PATH=/tmp/evil-lib \
        BASH_ENV=/tmp/evil.rc \
        ENV=/tmp/evil.rc \
        CDPATH=/tmp \
        GCONV_PATH=/tmp/evil-gconv \
        NLSPATH=/tmp/evil-nls \
        HOSTALIASES=/tmp/evil-hosts \
        MAGICNET_LIB_DIR=/tmp/evil-lib \
        MAGICNET_SUB_CONFIG_FILE=/tmp/evil-config.json \
        MAGICNET_SUB_URL_FILE=/tmp/evil-url \
        MAGICNET_SUB_SOURCE_FILE=/tmp/evil-source \
        MAGICNET_SINGBOX_PROC_ROOT=/tmp/evil-proc \
        MAGICNET_PROC_ROOT=/tmp/evil-proc \
        MAGICNET_PROCESS_CGROUP_ROOTS=/tmp/evil-cgroup \
        MAGICNET_MEMINFO_PATH=/tmp/evil-meminfo \
        KAM_FSWATCH_BUSYBOX_BIN=/tmp/evil-busybox \
        KAM_LAUNCH_BUSYBOX=/tmp/evil-busybox \
        KAM_HOME=/tmp/evil-kam \
        MODDIR="$fixture" sh -c '
            . "$1"
            [ -z "${LD_PRELOAD+x}" ] || exit 11
            [ -z "${LD_LIBRARY_PATH+x}" ] || exit 12
            [ -z "${BASH_ENV+x}" ] || exit 13
            [ -z "${ENV+x}" ] || exit 14
            [ -z "${CDPATH+x}" ] || exit 15
            [ -z "${GCONV_PATH+x}" ] || exit 21
            [ -z "${NLSPATH+x}" ] || exit 22
            [ -z "${HOSTALIASES+x}" ] || exit 23
            [ -z "${MAGICNET_LIB_DIR+x}" ] || exit 16
            [ -z "${MAGICNET_SUB_CONFIG_FILE+x}" ] || exit 17
            [ -z "${MAGICNET_SUB_URL_FILE+x}" ] || exit 18
            [ -z "${MAGICNET_SUB_SOURCE_FILE+x}" ] || exit 19
            [ -z "${KAM_HOME+x}" ] || exit 24
            [ -z "${MAGICNET_SINGBOX_PROC_ROOT+x}" ] || exit 25
            [ -z "${MAGICNET_PROC_ROOT+x}" ] || exit 26
            [ -z "${MAGICNET_PROCESS_CGROUP_ROOTS+x}" ] || exit 27
            [ -z "${MAGICNET_MEMINFO_PATH+x}" ] || exit 28
            [ -z "${KAM_FSWATCH_BUSYBOX_BIN+x}" ] || exit 29
            [ -z "${KAM_LAUNCH_BUSYBOX+x}" ] || exit 30
        ' entry-env "$ENTRY" 2>&1
)
status=$?
set -e
[[ "$status" -eq 0 ]] || fail "bootstrap did not strip inherited loader/shell hooks (status=$status output=$output)"

rm -f "$fixture/lib/kamfw/.kamfwrc"
set +e
output=$(MODDIR="$fixture" sh -c '. "$1"' entry-test "$ENTRY" 2>&1)
status=$?
set -e
[[ "$status" -ne 0 ]] || fail 'missing framework bootstrap unexpectedly succeeded'
[[ "$output" == *'MagicNet: required framework file is missing:'* ]] || fail 'missing framework error is not actionable'
[[ "$output" != *'abort: not found'* ]] || fail 'missing framework path still calls an undefined abort helper'

# entry.sh is normally sourced, but direct execution must still fail cleanly
# instead of falling through after an invalid top-level return.
set +e
output=$(MODDIR="$fixture" sh "$ENTRY" 2>&1)
status=$?
set -e
[[ "$status" -ne 0 ]] || fail 'direct bootstrap execution unexpectedly succeeded without framework'
[[ "$output" == *'MagicNet: required framework file is missing:'* ]] || fail 'direct bootstrap failure lost its diagnostic'
[[ "$output" != *'return:'* ]] || fail 'direct bootstrap failure leaked a shell return error'

# Module entry scripts source entry.sh. A bootstrap failure must stop them before
# they attempt to call Kamfw, rather than turning one actionable error into a
# second misleading "kamfw: not found" failure.
mkdir -p "$fixture/lib/magicnet"
cp "$ENTRY" "$fixture/lib/magicnet/entry.sh"
for script in service.sh action.sh boot-completed.sh; do
    cp "$ROOT/src/MagicNet/$script" "$fixture/$script"
    set +e
    output=$(sh "$fixture/$script" 2>&1)
    status=$?
    set -e
    [[ "$status" -ne 0 ]] || fail "$script unexpectedly continued after bootstrap failure"
    [[ "$output" == *'MagicNet: required framework file is missing:'* ]] || fail "$script hid the bootstrap error"
    [[ "$output" != *'kamfw: not found'* ]] || fail "$script continued into Kamfw after bootstrap failure"
done

# The action menu is sourced by Kamfw after i18n is available. Stub only that
# registration hook here so the diagnostic helpers can be exercised directly.
set_i18n() { :; }
# shellcheck source=/dev/null
. "$ACTION_MENU"
export MODDIR="$fixture"
printf '%s\n' 'version=v9.9.9' > "$fixture/module.prop"
magicnet_transparent_mode() { printf '%s\n' ebpf; }
[[ "$(magicnet_diag_module_version)" == v9.9.9 ]] || fail 'diagnostics did not report the module version'
[[ "$(magicnet_diag_transparent_mode)" == ebpf ]] || fail 'diagnostics did not report transparent mode'

cat > "$fixture/network-check.sh" <<'EOF'
printf '%s\n' "$*" > "$MODDIR/network-check.args"
EOF
magicnet_action_network_acceptance || fail 'network acceptance action failed to launch'
[[ "$(cat "$fixture/network-check.args")" == '--rounds 1 --jobs 4' ]] || fail 'network acceptance action used unexpected arguments'

python3 "$ROOT/scripts/test-boot-ip-dispatch.py" || fail 'boot ip dispatch regression failed'

printf 'module entrypoint regression passed\n'
