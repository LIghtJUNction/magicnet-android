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
    ' "$_config" 2>/dev/null
)

magicnet_warp_apply_unlocked() {
    magicnet_wireguard_validate_singbox && magicnet_warp_apply_singbox && magicnet_wireguard_apply_singbox
}

magicnet_warp_apply() {
    magicnet_with_config_lock magicnet_warp_apply_unlocked
}
