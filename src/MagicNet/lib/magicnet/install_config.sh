# shellcheck shell=ash
# Rebuild from this ZIP, importing subscription nodes rather than old policy.

# Keep installer diagnostics useful without exposing config contents or core
# output, which can include node addresses and credentials.
magicnet_install_config_failure() {
    printf '! sing-box config install: phase=%s\n' "$1" >&2
    return 1
}

# Fresh installs and upgrades use one private candidate layout. Component
# releases have already verified their rules and executables into MODPATH; the
# core ZIP intentionally contains neither payload. A raw KAM archive extracts
# its payload at exit, so it must supply those files here before validation.
magicnet_stage_install_config() (
    _stage="$1"
    _candidate_root="$_stage/.config/sing-box"
    mkdir -p "$_candidate_root" || { magicnet_install_config_failure stage; return 1; }
    unzip -p "$ZIPFILE" '.config/sing-box/config.json' >"$_candidate_root/config.json" 2>/dev/null &&
        [ -s "$_candidate_root/config.json" ] || { magicnet_install_config_failure template-extract; return 1; }

    _component_release=0
    # BusyBox unzip -p succeeds with empty output when an entry is absent.
    # Check the actual manifest bytes, not only the unzip exit status.
    if unzip -p "$ZIPFILE" components.json 2>/dev/null | grep -q .; then
        _component_release=1
    fi
    for _checker in jq sing-box; do
        [ ! -L "${MODPATH}/bin" ] && [ ! -L "${MODPATH}/bin/$_checker" ] || {
            magicnet_install_config_failure checker-path
            return 1
        }
        if [ "$_component_release" = 0 ]; then
            unzip -o "$ZIPFILE" "bin/$_checker" -d "$MODPATH" >/dev/null 2>&1 &&
                chmod 0755 "${MODPATH}/bin/$_checker" || {
                magicnet_install_config_failure "checker-$_checker"
                return 1
            }
        fi
        [ -x "${MODPATH}/bin/$_checker" ] || {
            magicnet_install_config_failure "checker-$_checker"
            return 1
        }
    done
    "${MODPATH}/bin/jq" -e 'type == "object"' "$_candidate_root/config.json" >/dev/null 2>&1 || {
        magicnet_install_config_failure template-json
        return 1
    }
    # A release template must not make the installer fetch a remote rule set.
    # Check before importing nodes: that helper also invokes sing-box check.
    "${MODPATH}/bin/jq" -e 'all((.route.rule_set // [])[]; .type != "remote")' \
        "$_candidate_root/config.json" >/dev/null 2>&1 || {
        magicnet_install_config_failure rules-offline
        return 1
    }
    if [ "$_component_release" = 1 ]; then
        _rules="${MODPATH}/.config/sing-box/rules"
        [ -d "$_rules" ] && [ ! -L "$_rules" ] &&
            cp -R "$_rules" "$_candidate_root/rules" || {
            magicnet_install_config_failure rules-component
            return 1
        }
    else
        unzip -o "$ZIPFILE" '.config/sing-box/rules/*' -d "$_stage" >/dev/null 2>&1 || {
            magicnet_install_config_failure rules-extract
            return 1
        }
    fi
    # The checker must not read outside its private rule tree through a link.
    _unsafe_rule="$(find "$_candidate_root/rules" ! -type d ! -type f -print -quit 2>/dev/null)" &&
        [ -z "$_unsafe_rule" ] || { magicnet_install_config_failure rules-path; return 1; }
)

magicnet_validate_install_config() {
    "${MODPATH}/bin/jq" -e 'type == "object"' "$1" >/dev/null 2>&1 || {
        magicnet_install_config_failure candidate-json
        return 1
    }
    "${MODPATH}/bin/sing-box" check -c "$1" -D "${1%/*}" >/dev/null 2>&1 || {
        magicnet_install_config_failure core-check
        return 1
    }
}

# Upgrade only the exact repository pin shipped by the previous managed
# default. Custom repositories, refs, digests, extra settings and unsafe path
# layouts are left untouched.
magicnet_migrate_install_config_repository() (
    _repo="${MODPATH}/.config/magicnet/singbox-config-repo.conf"
    _repo_parent="${_repo%/*}"
    [ -L "${MODPATH}/.config" ] && return 1
    [ -L "$_repo_parent" ] && return 1
    [ -L "$_repo" ] && return 1
    [ -e "$_repo" ] || return 0
    [ -f "$_repo" ] || return 1

    _old_url='MAGICNET_SINGBOX_CONFIG_REPO_URL=https://github.com/LIghtJUNction/MagicSingBox.git'
    _old_path='MAGICNET_SINGBOX_CONFIG_REPO_PATH=config.json'

    grep -Fqx "$_old_url" "$_repo" &&
        grep -Fqx "$_old_path" "$_repo" || return 0
    _setting_count="$(grep -Ec '^MAGICNET_SINGBOX_CONFIG_REPO_[A-Z0-9_]+=' "$_repo" 2>/dev/null || true)"
    [ "$_setting_count" = 4 ] || return 0
    _old_ref="$(sed -n 's/^MAGICNET_SINGBOX_CONFIG_REPO_REF=//p' "$_repo")"
    _old_sha="$(sed -n 's/^MAGICNET_SINGBOX_CONFIG_REPO_SHA256=//p' "$_repo")"
    case "$_old_ref:$_old_sha" in
    ba67cdbe771dff7e06c06bd754cc67699eeea8c0:6faa2cfcc44c305e30bc64cec84202b95d0a1592f012ab1f8dd65eae6d489258 | \
        a12e472c8152e9a40af48cfa1e2d4c4242f33d50:35d54f908ccc9cc615fabf06b1037bbfc1f6d1d9712c86ba6c9b5252cc98ae03 | \
        6da399473a1ab3f99661556886e0b6701581af24:6365ee9b4144974ced6012dc99b9712ceef3f721f58ae9eb0943024373b81d81 | \
        b1fa62b6912861292c895db58a88b8c5bdff3451:50585d94942620e569ae0569dd475977a35d45797bfe2bfbd6afc6cb14da2355 | \
        dacc776dad4bd2519d5dd0dfbf3839713f9e438c:08996a10e24adc6ffb6a75f96d436a543264734d95f50f9952a7a265bb58213e | \
        6b5f68a261818a4ffda6eb9a11b21eef9b755650:cda86a582c15e6976e6b9eb1e3c7a00811b6efea4e604bcf3f44ecae443a3db3 | \
        ba5793b41fd06704102116fe2536eef5988f2905:e269e2303cf1e23d3b4ce69dcb7cca39f0f53dc647c5d03aace4c4bd7f986be0 | \
        da3d375d024e0982265bc67c48a87de7bb4f9424:fe741b83040191dfeca2543c6bd630d92b06a3e6e373506a2ee32cc87fc8c9b8 | \
        e4ecf47499c35bf25e10d04257a21a4f7975ebad:eeffe5b7540c6a2f92629ba95a2488efcbcde553d9f70035d3e2ae8ecb65edbf) ;;
    *) return 0 ;;
    esac

    _tmp="${_repo}.migrate.$$"
    trap 'rm -f "$_tmp"' 0
    (
        umask 077
        set -C
        : >"$_tmp"
    ) || return 1
    printf '%s\n' \
        '# Managed by MagicNet; edit through the config repository controls.' \
        'MAGICNET_SINGBOX_CONFIG_REPO_URL=https://github.com/LIghtJUNction/MagicSingBox.git' \
        'MAGICNET_SINGBOX_CONFIG_REPO_REF=4c0fbdec48a623bcca8219c6c118191ef537a5ef' \
        'MAGICNET_SINGBOX_CONFIG_REPO_PATH=config.json' \
        'MAGICNET_SINGBOX_CONFIG_REPO_SHA256=8e57dea400157bfe4a021e8286c017b7a886817b1e1c3716fc72a1ac8d44e20b' >"$_tmp" || return 1
    chmod 600 "$_tmp" || return 1
    mv -f "$_tmp" "$_repo" || return 1
)

# Runs in a subshell so installer paths, traps and runtime helpers stay isolated.
magicnet_refresh_install_config() (
    umask 077
    MODDIR="$MODPATH"
    PATH="${MODDIR}/bin:${MODDIR}/system/bin:${PATH:-}"
    export MODDIR PATH
    magicnet_migrate_install_config_repository || return 1
    _refresh_config="${MODDIR}/.config/sing-box/config.json"
    _refresh_previous="${MAGICNET_BACKUP_DIR}/.config/sing-box/config.json"
    _refresh_backup="${_refresh_config}.pre-upgrade"
    _refresh_work="${MODDIR}/.state/install-config.$$"
    _refresh_candidate="$_refresh_work/.config/sing-box/config.json"
    for _refresh_path in "${MODDIR}/.config" "${MODDIR}/.config/sing-box" \
        "${MODDIR}/.state" "$_refresh_config" "$_refresh_backup"; do
        [ ! -L "$_refresh_path" ] || return 1
    done
    for _refresh_path in "$_refresh_config" "$_refresh_backup"; do
        [ ! -e "$_refresh_path" ] || [ -f "$_refresh_path" ] || return 1
    done
    mkdir -p "${MODDIR}/.state" || return 1
    mkdir "$_refresh_work" || return 1
    trap 'rm -rf "$_refresh_work"' 0
    trap 'exit 1' 1 2 3 15

    # Never use the installed config as the template, including in-place flashes.
    magicnet_stage_install_config "$_refresh_work" || return 1
    cp "$_refresh_candidate" "$_refresh_work/packaged-template.json" || return 1
    _refresh_policy=magicnet
    _refresh_policy_file="${MODDIR}/.state/sing-box/subscription-work/config-source"
    if [ -e "$_refresh_policy_file" ] || [ -L "$_refresh_policy_file" ]; then
        [ -f "$_refresh_policy_file" ] && [ ! -L "$_refresh_policy_file" ] || return 1
        case "$(stat -c '%s' "$_refresh_policy_file")" in 8 | 9) ;; *) return 1 ;; esac
        _refresh_policy=$(awk 'NR == 1 && ($0 == "magicnet" || $0 == "provider") { value=$0; next }
            { invalid=1 } END { if (NR == 1 && !invalid) print value; else exit 1 }' "$_refresh_policy_file") || return 1
    fi
    _refresh_cached="${MODDIR}/.state/sing-box/subscription-work/outbounds.json"
    _refresh_restored=0
    _refresh_preserved_standalone=0
    if [ "$_refresh_policy" = provider ]; then
        # The source choice is not an instruction to replace committed policy.
        # Preserve the validated provider generation across module upgrades.
        [ -f "$_refresh_previous" ] && [ ! -L "$_refresh_previous" ] || return 1
        cp "$_refresh_previous" "$_refresh_candidate" || return 1
        _refresh_restored=1
    elif [ -s "$_refresh_cached" ] || [ -s "$_refresh_previous" ]; then
        . "${MODDIR}/lib/magicnet_singbox_subscribe.sh" || return 1
        for _refresh_source in "$_refresh_cached" "$_refresh_previous"; do
            [ -f "$_refresh_source" ] && [ ! -L "$_refresh_source" ] || continue
            # Accept array/object caches and the legacy '"outbounds": [...],'
            # fragment. Never import DNS, routes, inbounds or old selectors.
            jq -R -s -e '
                (. as $raw | try fromjson catch ($raw | sub(",[[:space:]]*$"; "") | ("{" + . + "}") | fromjson))
                | if type == "array" then . else .outbounds end
                | select(type == "array")
                | map(select(type == "object" and (.server | type) == "string"))
                | select(length > 0)
            ' "$_refresh_source" >"$_refresh_work/nodes.json" 2>/dev/null || continue
            magicnet_singbox_build_outbounds_file_with_jq \
                "$_refresh_work/nodes.json" "$_refresh_work/outbounds.json" >/dev/null 2>&1 || {
                magicnet_install_config_failure node-prepare
                return 1
            }
            jq -e 'any(.[]; (.server | type) == "string")' \
                "$_refresh_work/outbounds.json" >/dev/null || continue
            MAGICNET_SUB_CONFIG_FILE="$_refresh_candidate"
            export MAGICNET_SUB_CONFIG_FILE
            if ! magicnet_singbox_update_config_with_nodes "$_refresh_work/outbounds.json" >/dev/null 2>&1; then
                magicnet_install_config_failure node-merge
                error "The regenerated sing-box config failed validation; the previous config was not replaced."
                return 1
            fi
            _refresh_restored=1
            break
        done
    fi
    if [ "$_refresh_restored" = 0 ] && [ -f "${MODDIR}/.config/sing-box/standalone-config" ]; then
        if [ -f "$_refresh_previous" ] && [ ! -L "$_refresh_previous" ] &&
            jq -e 'type == "object" and (.endpoints | type == "array" and length > 0) and any(.endpoints[]; type == "object" and (.type | type == "string" and length > 0))' "$_refresh_previous" >/dev/null 2>&1; then
            cp "$_refresh_previous" "$_refresh_candidate" || return 1
            _refresh_restored=1
            _refresh_preserved_standalone=1
        else
            error "Cannot migrate standalone nodes to the new template; the previous config was not replaced."
            return 1
        fi
    fi

    # Validate even when there were no saved nodes to import. A nonempty ZIP
    # entry is not evidence of a usable config. Keep diagnostics private: core
    # errors can contain node addresses and credentials.
    magicnet_validate_install_config "$_refresh_candidate" || return 1

    # Keep one private, recoverable copy, not an ever-growing credential history.
    if [ -f "$_refresh_previous" ]; then
        cp "$_refresh_previous" "$_refresh_work/previous.json" &&
            chmod 600 "$_refresh_work/previous.json" &&
            mv -f "$_refresh_work/previous.json" "$_refresh_backup" || return 1
    fi
    _refresh_template="${MODDIR}/lib/magicnet/default-sing-box.json"
    [ ! -L "${MODDIR}/lib" ] && [ ! -L "${_refresh_template%/*}" ] && [ ! -L "$_refresh_template" ] || return 1
    mkdir -p "${_refresh_template%/*}" || return 1
    chmod 644 "$_refresh_work/packaged-template.json" &&
        mv -f "$_refresh_work/packaged-template.json" "$_refresh_template" || return 1
    chmod 600 "$_refresh_candidate" &&
        mv -f "$_refresh_candidate" "$_refresh_config" || return 1
    if [ "$_refresh_policy" = magicnet ]; then
        _refresh_generation_dir="${MODDIR}/.state/sing-box/subscription-work"
        [ ! -L "$_refresh_generation_dir" ] || return 1
        mkdir -p "$_refresh_generation_dir" || return 1
        printf '%s\n' magicnet >"${_refresh_generation_dir}/config-source.install.$$" &&
            mv -f "${_refresh_generation_dir}/config-source.install.$$" "${_refresh_generation_dir}/config-source" || return 1
        printf 'install-%s-%s\n' "$(date +%s)" "$$" >"${_refresh_generation_dir}/full-base-generation.install.$$" &&
            mv -f "${_refresh_generation_dir}/full-base-generation.install.$$" "${_refresh_generation_dir}/full-base-generation" || return 1
    fi
    # The full file now belongs to the new managed template unless we preserved an endpoint-only standalone config.
    if [ "$_refresh_preserved_standalone" = 1 ]; then
        rm -f "${_refresh_config}.update" || return 1
    else
        rm -f "${MODDIR}/.config/sing-box/standalone-config" \
            "${_refresh_config}.update" || return 1
    fi
    if [ "$_refresh_policy" = provider ]; then
        info "Preserved the provider configuration and installed the new MagicNet fallback template."
    elif [ "$_refresh_preserved_standalone" = 1 ]; then
        info "Preserved the endpoint-only standalone sing-box configuration and installed the new MagicNet fallback template."
    elif [ "$_refresh_restored" = 1 ]; then
        info "Rebuilt the complete sing-box config from the new template with saved subscription nodes."
    else
        info "Installed the new sing-box template; saved subscriptions will be prepared at startup."
    fi
)
