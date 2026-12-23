# shellcheck shell=ash
#
# Shared Kamfw bootstrap for MagicNet entry scripts.

# Inherited loader and shell hooks can execute attacker-controlled code
# before MagicNet validates its runtime. Strip them at bootstrap.
unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT LD_DEBUG LD_DYNAMIC_WEAK
unset LD_ORIGIN_PATH LD_PROFILE LD_SHOW_AUXV LD_TRACE_LOADED_OBJECTS
unset LD_USE_LOAD_BIAS LD_VERBOSE LD_WARN
unset ENV BASH_ENV CDPATH GCONV_PATH NLSPATH HOSTALIASES
# Magisk/service entries must not honor a caller-injected library or
# subscription path. The module re-exports transaction variables later.
unset MAGICNET_LIB_DIR
unset MAGICNET_SUB_CANDIDATE_URL_FILE MAGICNET_SUB_CANDIDATE_SOURCE_FILE
unset MAGICNET_SUB_CONFIG_FILE MAGICNET_SUB_FILTER_FILE
unset MAGICNET_SUB_SOURCE_FILE MAGICNET_SUB_URL_FILE MAGICNET_SUB_USER_AGENT_FILE
unset MAGICNET_SUB_FAULT MAGICNET_SUB_FAULT_EXIT137 MAGICNET_SUB_FAULT_TERM
unset MAGICNET_SUB_REFRESH_OWNER_WRITE_FAIL MAGICNET_SUB_REFRESH_PROC_ROOT
unset MAGICNET_SUB_DEFER_FSWATCH_RESTORE MAGICNET_SUB_FSWATCH_RESTORE_PENDING
unset MAGICNET_SUB_DEFER_SUPERVISORS_RESTORE MAGICNET_SUB_SUPERVISORS_RESTORE_PENDING
unset MAGICNET_SUB_FSWATCH_WAS_ACTIVE MAGICNET_SUB_PRESERVE_REFRESH
# Inherited proc/cgroup/meminfo/BusyBox overrides can redirect PID ownership
# or execute a caller-supplied binary. Host fixtures set these after bootstrap.
unset MAGICNET_SINGBOX_PROC_ROOT MAGICNET_PROC_ROOT MAGICNET_PROCESS_CGROUP_ROOTS
unset MAGICNET_MEMINFO_PATH
unset KAM_FSWATCH_BUSYBOX_BIN KAM_LAUNCH_BUSYBOX
# Kamfw re-exports KAM_HOME from the resolved module root. A caller-injected
# value must not redirect supervisor pidfiles or watchdog state.
# Kamfw prefers MODPATH and KSU_MODULE over the resolved runtime root.
# A root shell launched by another module may inherit its identity.
unset KAM_HOME MODPATH KSU_MODULE

case "$0" in
    */*) MODDIR=${0%/*} ;;
    *) MODDIR=${MODDIR:-$(pwd)} ;;
esac

_kamfw_rc="${MODDIR}/lib/kamfw/.kamfwrc"
if [ ! -f "$_kamfw_rc" ]; then
    printf '%s\n' "MagicNet: required framework file is missing: $_kamfw_rc" >&2
    unset _kamfw_rc
    # `command return` exits a sourced bootstrap immediately. When this file is
    # executed directly, return is invalid and the explicit exit preserves the
    # same failure status without an unreachable `return || exit` construct.
    if ! command return 1 2>/dev/null; then
        exit 1
    fi
fi
# Bind the manager configuration namespace to this installed module, not the
# module that happened to launch us. Reject missing/ambiguous/foreign metadata.
_magicnet_id=$(
    [ -f "$MODDIR/module.prop" ] && [ ! -L "$MODDIR/module.prop" ] || exit 1
    _id=
    while IFS= read -r _line || [ -n "$_line" ]; do
        case "$_line" in
            id=*) [ -z "$_id" ] && [ "$_line" = id=MagicNet ] || exit 1
                  _id=MagicNet ;;
        esac
    done <"$MODDIR/module.prop"
    [ "$_id" = MagicNet ] || exit 1
    printf '%s' "$_id"
) || {
    printf '%s\n' 'MagicNet: refusing foreign or invalid module identity' >&2
    if ! command return 1 2>/dev/null; then exit 1; fi
}
export MODDIR KSU_MODULE="$_magicnet_id"
unset _magicnet_id
. "$_kamfw_rc"
unset _kamfw_rc

import __runtime__
. "${MODDIR}/lib/magicnet.sh"
magicnet_prepare_runtime_dirs
