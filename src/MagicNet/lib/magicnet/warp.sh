magicnet_warp_conf() {
    printf '%s\n' "${MODDIR}/.config/magicnet/warp.conf"
}

magicnet_warp_endpoint_file() {
    printf '%s\n' "${MODDIR}/.config/magicnet/warp-endpoint.json"
}

magicnet_warp_enabled() {
    _enabled="${MAGICNET_WARP_ENABLED:-}"
    if [ -z "$_enabled" ]; then
        _enabled="$(magicnet_conf_value "$(magicnet_warp_conf)" MAGICNET_WARP_ENABLED 2>/dev/null || true)"
    fi
    case "$_enabled" in
        1|true|yes|on) return 0 ;;
        *) return 1 ;;
    esac
}

magicnet_warp_configured() {
    [ -s "$(magicnet_warp_endpoint_file)" ]
}

magicnet_warp_apply_singbox() {
    _config="$(magicnet_singbox_config_file)"
    [ -f "$_config" ] || {
        unset _config
        return 0
    }
    _jq="$(magicnet_require_jq "packaged jq is unavailable; WARP apply rejected")" || {
        unset _config
        return 1
    }
    _endpoint="$(magicnet_warp_endpoint_file)"
    _tmp="${_config}.magicnet-warp.new"
    if magicnet_warp_enabled && magicnet_warp_configured; then
        magicnet_jq_install_config "$_config" "$_tmp" "$_jq" --slurpfile warp "$_endpoint" -e '
          def with_warp($items):
            reduce (($items // []) + ["warp"])[] as $item ([]; if ($item == "" or index($item)) then . else . + [$item] end);
          .endpoints = ((.endpoints // []) | map(select((.tag // "") != "warp")) + [$warp[0]])
          | .outbounds = ((.outbounds // []) | map(
              if (.type == "selector" and ((.tag // "") | IN("select", "proxy-rule", "final"))) then
                .outbounds = with_warp(.outbounds)
              else .
              end
            ))
        ' "$_config"
    else
        magicnet_jq_install_config "$_config" "$_tmp" "$_jq" -e '
          def without_warp($items): ($items // []) | map(select(. != "warp"));
          .endpoints = ((.endpoints // []) | map(select((.tag // "") != "warp")))
          | if (.endpoints | length) == 0 then del(.endpoints) else . end
          | .outbounds = ((.outbounds // []) | map(
              if (.type == "selector") then
                (.outbounds = without_warp(.outbounds))
                | if (.default // "") == "warp" then .default = ((.outbounds // ["direct"])[0] // "direct") else . end
              else .
              end
            ))
        ' "$_config"
    fi
    _rc=$?
    unset _config _jq _endpoint _tmp
    return "$_rc"
}

magicnet_wireguard_standalone_ready() (
    _profile="${MODDIR}/.config/magicnet/wireguard-profile.json"
    [ -f "$_profile" ] && [ ! -L "$_profile" ] || return 1
    [ "$(magicnet_singbox_config_source)" = magicnet ] || return 1
    magicnet_singbox_config_shape_valid "$(magicnet_singbox_config_file)" || return 1
    _jq="$(magicnet_jq)" || return 1
    "$_jq" -e '.enabled == true and .standalone == true and .endpoint.type == "wireguard" and .endpoint.tag == "wireguard-import"' "$_profile" >/dev/null 2>&1
)

# Only the persisted profile can own the reserved endpoint. A provider or
# existing standalone configuration using the same tag is not ours. Check
# before WARP materializes anything; the same lock covers the subsequent write.
magicnet_wireguard_validate_singbox() (
    _profile="${MODDIR}/.config/magicnet/wireguard-profile.json"
    _config="$(magicnet_singbox_config_file)"
    [ -e "$_profile" ] || { [ ! -L "$_profile" ]; return $?; }
    [ -f "$_profile" ] && [ ! -L "$_profile" ] || return 1
    [ -f "$_config" ] || return 0
    _jq="$(magicnet_require_jq "packaged jq is unavailable; WireGuard apply rejected")" || return 1
    "$_jq" --slurpfile profile "$_profile" -e '
      ($profile | length == 1) and ($profile[0].enabled | type == "boolean")
      and ($profile[0].endpoint.type == "wireguard" and $profile[0].endpoint.tag == "wireguard-import")
      and (all(.outbounds[]?; .tag != "wireguard-import"))
      and (([.endpoints[]? | select(.tag == "wireguard-import")]) as $owned
        | ($owned | length) <= 1
          and (if ($owned | length) == 1 then $owned[0] == $profile[0].endpoint
               else all(.outbounds[]?; .type != "selector"
                 or ((.default // "") != "wireguard-import"
                     and all(.outbounds[]?; . != "wireguard-import"))) end))
    ' "$_config" >/dev/null 2>&1
)

# The separate local WireGuard slot uses the same configuration lock and
# atomic private staging path as WARP, without taking over the WARP tag.
magicnet_wireguard_apply_singbox() (
    _profile="${MODDIR}/.config/magicnet/wireguard-profile.json"
    _config="$(magicnet_singbox_config_file)"
    [ -f "$_config" ] || return 0
    magicnet_wireguard_validate_singbox || return 1
    [ -e "$_profile" ] || return 0
    _jq="$(magicnet_require_jq "packaged jq is unavailable; WireGuard apply rejected")" || return 1
    magicnet_jq_install_config "$_config" "${_config}.magicnet-wireguard.new" "$_jq" --slurpfile profile "$_profile" -e '
      def remove_wg: map(select(. != "wireguard-import"));
      if any(.outbounds[]?; .tag == "wireguard-import") then error("reserved tag conflict") else . end
      | .endpoints = ((.endpoints // []) | map(select(.tag != "wireguard-import")) +
        (if $profile[0].enabled then [$profile[0].endpoint] else [] end))
      | if (.endpoints | length) == 0 then del(.endpoints) else . end
      | .outbounds |= map(
          if .type == "selector" then
            .outbounds = ((.outbounds // []) | remove_wg)
            | if ($profile[0].enabled and (.tag | IN("proxy", "select", "proxy-rule", "final")))
              then
                if ($profile[0].standalone == true and .tag == "proxy" and
                  (.outbounds | length > 0 and all(.[]; . == "block")))
                then .outbounds += ["wireguard-import"] | .default = "wireguard-import"
                else .outbounds += ["wireguard-import"] end
              else if .default == "wireguard-import" then .default = (.outbounds[0] // "direct") else . end end
          else . end)
      | if (.route.rules | type) == "array" then
          .route.rules |= map(select(.outbound != "wireguard-import"))
        else . end
      | if ($profile[0].enabled and (($profile[0].route_cidrs // []) | type == "array" and length > 0)) then
          .route = (.route // {})
          | .route.rules = (.route.rules // [])
          | (.route.rules) as $rules
          | (([$rules | to_entries[] | select(.value.ip_is_private == true) | .key] | first)
             // ((([$rules | to_entries[] | select(
                   (.value.action | IN("sniff", "hijack-dns", "resolve", "route-options"))
                   or (.value | has("clash_mode"))
                 ) | .key] | last) // -1) + 1)) as $at
          | .route.rules = ($rules[:$at] + [{"ip_cidr": $profile[0].route_cidrs, "outbound": "wireguard-import"}] + $rules[$at:])
        else . end
    ' "$_config" 2>/dev/null
)

magicnet_warp_apply_unlocked() {
    magicnet_wireguard_validate_singbox && magicnet_warp_apply_singbox && magicnet_wireguard_apply_singbox
}

magicnet_warp_apply() {
    magicnet_with_config_lock magicnet_warp_apply_unlocked
}

magicnet_wireguard_return_rules_file() {
    printf '%s\n' "${MODDIR}/.state/wireguard-return-rules"
}

magicnet_wireguard_return_rule_present() (
    _family="$1"
    _prio="$2"
    _addr="$3"
    _table="$4"
    _bare="${_addr%/*}"
    case "$_family" in
    4) _rules="$(ip -4 rule show 2>/dev/null)" || return 2 ;;
    6) _rules="$(ip -6 rule show 2>/dev/null)" || return 2 ;;
    *) return 2 ;;
    esac
    printf '%s\n' "$_rules" | awk -v prio="${_prio}:" -v addr="$_addr" -v bare="$_bare" -v table="$_table" '
        $1 == prio {
            from_ok = 0; table_ok = 0
            for (i = 2; i <= NF; i++) {
                if ($i == "from" && i < NF && ($(i + 1) == addr || $(i + 1) == bare)) from_ok = 1
                if ($i == "lookup" && i < NF && $(i + 1) == table) table_ok = 1
            }
            if (from_ok && table_ok) found = 1
        }
        END { exit found ? 0 : 1 }
    '
)

magicnet_wireguard_return_rule_delete() (
    _family="$1"
    _prio="$2"
    _addr="$3"
    _table="$4"
    case "$_family" in
    4) _ip_fam="-4" ;;
    6) _ip_fam="-6" ;;
    *) return 1 ;;
    esac
    _attempts=0
    while [ "$_attempts" -lt 8 ]; do
        magicnet_wireguard_return_rule_present "$_family" "$_prio" "$_addr" "$_table"
        _prc=$?
        [ "$_prc" -eq 1 ] && return 0
        [ "$_prc" -eq 0 ] || return 2
        ip "$_ip_fam" rule del priority "$_prio" from "$_addr" lookup "$_table" >/dev/null 2>&1 ||
            ip "$_ip_fam" rule del priority "$_prio" from "${_addr%/*}" lookup "$_table" >/dev/null 2>&1 ||
            return 1
        _attempts=$((_attempts + 1))
    done
    magicnet_wireguard_return_rule_present "$_family" "$_prio" "$_addr" "$_table"
    [ $? -eq 1 ]
)

magicnet_wireguard_discover_iface_by_ip() (
    _family="$1"
    _ip="$2"
    case "$_family" in
    4) _ip_fam="-4" ;;
    6) _ip_fam="-6" ;;
    *) return 1 ;;
    esac
    ip "$_ip_fam" -o addr show 2>/dev/null | awk -v ip="$_ip" '
        {
            addr = $4
            sub(/\/.*/, "", addr)
            if (addr == ip) { print $2; exit 0 }
        }
    '
)

magicnet_wireguard_discover_tables_for_iface() (
    _family="$1"
    _iface="$2"
    case "$_family" in
    4) _ip_fam="-4" ;;
    6) _ip_fam="-6" ;;
    *) return 1 ;;
    esac
    ip "$_ip_fam" route show table all dev "$_iface" 2>/dev/null | awk '
        {
            for (i = 1; i < NF; i++) {
                if ($i == "table") {
                    t = $(i + 1)
                    if (t ~ /^[0-9]+$/ && t != "0" && t != "253" && t != "254" && t != "255" && t != "2022") {
                        if (!seen[t]++) print t
                    }
                }
            }
        }
    '
)

magicnet_wireguard_return_routes_cleanup() (
    _state="$(magicnet_wireguard_return_rules_file)"
    if [ ! -e "$_state" ] && [ ! -L "$_state" ]; then
        return 0
    fi
    [ -f "$_state" ] && [ ! -L "$_state" ] || return 1
    _rc=0
    while IFS='|' read -r _family _prio _addr _table || [ -n "$_family$_prio$_addr$_table" ]; do
        [ -n "$_family" ] && [ -n "$_prio" ] && [ -n "$_addr" ] && [ -n "$_table" ] || continue
        magicnet_wireguard_return_rule_delete "$_family" "$_prio" "$_addr" "$_table" || _rc=1
    done <"$_state"
    [ "$_rc" -eq 0 ] && rm -f "$_state"
    return "$_rc"
)

# Maintain source-based policy routing (from <endpoint-ip> lookup <sing-box-table>)
# for system: true WireGuard endpoints so inbound return traffic does not escape
# to the default Android cellular/Wi-Fi table.
magicnet_wireguard_return_routes_sync() (
    _config="$(magicnet_singbox_config_file)"
    _state="$(magicnet_wireguard_return_rules_file)"
    if [ ! -f "$_config" ]; then
        magicnet_wireguard_return_routes_cleanup
        return $?
    fi
    _jq="$(magicnet_jq)" || return 2
    _entries="$("$_jq" -r '
        [.endpoints[]? | select(type == "object" and .type == "wireguard" and .system == true)
         | (.name // .interface_name // "") as $ifname
         | (.address // [])[]? | select(type == "string" and length > 0)
         | "\($ifname)|\(.)"] | .[]
    ' "$_config" 2>/dev/null)" || return 2
    if [ -z "$_entries" ]; then
        magicnet_wireguard_return_routes_cleanup
        return $?
    fi
    _prio=8995
    _desired=""
    _missing=0
    while IFS='|' read -r _ifname _cidr || [ -n "$_ifname$_cidr" ]; do
        [ -n "$_cidr" ] || continue
        _ip="${_cidr%%/*}"
        case "$_ip" in
        *:*) _family=6; _host_cidr="${_ip}/128" ;;
        *.*) _family=4; _host_cidr="${_ip}/32" ;;
        *) continue ;;
        esac
        _resolved_iface="$_ifname"
        if [ -z "$_resolved_iface" ]; then
            _resolved_iface="$(magicnet_wireguard_discover_iface_by_ip "$_family" "$_ip")"
        fi
        if [ -z "$_resolved_iface" ]; then
            _missing=1
            continue
        fi
        _tables="$(magicnet_wireguard_discover_tables_for_iface "$_family" "$_resolved_iface")"
        if [ -z "$_tables" ]; then
            _missing=1
            continue
        fi
        for _table in $_tables; do
            _tuple="${_family}|${_prio}|${_host_cidr}|${_table}"
            case "
${_desired}
" in
            *"
${_tuple}
"*) ;;
            *) _desired="${_desired:+${_desired}
}${_tuple}" ;;
            esac
        done
    done <<EOF_WG_ENTRIES
$_entries
EOF_WG_ENTRIES

    if [ -f "$_state" ] && [ ! -L "$_state" ]; then
        while IFS='|' read -r _of _op _oa _ot || [ -n "$_of$_op$_oa$_ot" ]; do
            [ -n "$_of" ] && [ -n "$_op" ] && [ -n "$_oa" ] && [ -n "$_ot" ] || continue
            _old_tuple="${_of}|${_op}|${_oa}|${_ot}"
            case "
${_desired}
" in
            *"
${_old_tuple}
"*) ;;
            *) magicnet_wireguard_return_rule_delete "$_of" "$_op" "$_oa" "$_ot" || true ;;
            esac
        done <"$_state"
    fi

    _installed=""
    if [ -n "$_desired" ]; then
        while IFS='|' read -r _df _dp _da _dt || [ -n "$_df$_dp$_da$_dt" ]; do
            [ -n "$_df" ] && [ -n "$_dp" ] && [ -n "$_da" ] && [ -n "$_dt" ] || continue
            case "$_df" in
            4) _ip_fam="-4" ;;
            6) _ip_fam="-6" ;;
            *) continue ;;
            esac
            if magicnet_wireguard_return_rule_present "$_df" "$_dp" "$_da" "$_dt"; then
                _installed="${_installed:+${_installed}
}${_df}|${_dp}|${_da}|${_dt}"
            elif ip "$_ip_fam" rule add priority "$_dp" from "$_da" lookup "$_dt" >/dev/null 2>&1; then
                _installed="${_installed:+${_installed}
}${_df}|${_dp}|${_da}|${_dt}"
            else
                _missing=1
            fi
        done <<EOF_WG_DESIRED
$_desired
EOF_WG_DESIRED
    fi

    if [ -n "$_installed" ]; then
        umask 077
        mkdir -p "${_state%/*}" || return 2
        _tmp="${_state}.new.$$"
        if printf '%s\n' "$_installed" >"$_tmp" && mv -f "$_tmp" "$_state"; then
            :
        else
            rm -f "$_tmp" 2>/dev/null || true
            return 2
        fi
    else
        rm -f "$_state" 2>/dev/null || true
    fi
    [ "$_missing" -eq 0 ]
)
