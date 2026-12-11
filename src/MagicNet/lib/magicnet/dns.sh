magicnet_dns_conf() {
    printf '%s\n' "${MODDIR}/.config/magicnet/dns.conf"
}

magicnet_dns_profile() {
    _profile="${MAGICNET_DNS_PROFILE:-}"
    if [ -z "$_profile" ]; then
        _profile="$(magicnet_conf_value "$(magicnet_dns_conf)" MAGICNET_DNS_PROFILE 2>/dev/null || true)"
    fi
    case "${_profile:-default}" in
    default | cloudflare-doh | cloudflare-dot | cloudflare-udp) printf '%s\n' "${_profile:-default}" ;;
    cloudflare | doh) printf '%s\n' "cloudflare-doh" ;;
    dot) printf '%s\n' "cloudflare-dot" ;;
    udp | 1.1.1.1) printf '%s\n' "cloudflare-udp" ;;
    *) printf '%s\n' "default" ;;
    esac
    unset _profile
}

# Materialization selects a fixed compatible resolver without Internet probes.
# Only prefer_ipv6 can choose the IPv6 address; every other policy uses IPv4.
magicnet_dns_bootstrap_server() {
    set -- "${MAGICNET_IPV6_MODE:-$(magicnet_network_policy_value MAGICNET_IPV6_MODE 2>/dev/null || true)}"
    if [ "$1" = prefer_ipv6 ] && command -v ip >/dev/null 2>&1 &&
        ip -6 route show default 2>/dev/null | grep -q '^default'; then
        printf '%s\n' '2400:3200::1'
    else
        printf '%s\n' '223.6.6.6'
    fi
}

# Keep provider resolver policy intact while exempting only sing-box's own
# direct UDP DNS sockets from Android's local DNS capture. Preserve other mark
# bits; a detour's socket is owned by its direct outbound, not the DNS server.
magicnet_singbox_apply_dns_socket_mark() (
    _dns_socket_config="$(magicnet_singbox_config_file)"
    [ -f "$_dns_socket_config" ] || return 0
    _dns_socket_jq="$(magicnet_require_jq "packaged jq is unavailable; DNS socket boundary rejected")" || return 1
    _dns_socket_filter="$(magicnet_lib_dir)/dns_socket_mark.jq"
    [ -f "$_dns_socket_filter" ] && [ ! -L "$_dns_socket_filter" ] || return 1
    magicnet_jq_install_config "$_dns_socket_config" "${_dns_socket_config}.dns-socket.new" \
        "$_dns_socket_jq" --arg operation apply \
        --argjson dns_capture_singbox_mark "$(magicnet_dns_capture_singbox_mark)" \
        -f "$_dns_socket_filter" "$_dns_socket_config"
)

magicnet_dns_apply_singbox() {
    _profile="$(magicnet_dns_profile)"
    _bootstrap_server="$(magicnet_dns_bootstrap_server)"
    _config="$(magicnet_singbox_config_file)"
    [ -f "$_config" ] || {
        unset _profile _bootstrap_server _config
        return 0
    }
    _jq="$(magicnet_require_jq "packaged jq is unavailable; DNS profile apply rejected")" || {
        unset _profile _bootstrap_server _config
        return 1
    }
    _tmp="${_config}.magicnet-dns.new"
    # A validated standalone config owns its resolver graph. The default
    # profile must not replace an offline/custom final resolver with AliDNS.
    _standalone_dns=0
    if [ "$_profile" = default ] && [ -f "${_config%/*}/standalone-config" ]; then
        _standalone_dns=1
    fi
    _proxy_bootstrap_policy=/dev/null
    _proxy_bootstrap_path="${MODDIR}/.config/magicnet/proxy-bootstrap-dns.json"
    if [ "$_standalone_dns" = 0 ] && { [ -e "$_proxy_bootstrap_path" ] || [ -L "$_proxy_bootstrap_path" ]; }; then
        if [ ! -f "$_proxy_bootstrap_path" ] || [ -L "$_proxy_bootstrap_path" ] ||
            ! [ "$(wc -c <"$_proxy_bootstrap_path")" -le 4096 ]; then
            return 1
        fi
        _proxy_bootstrap_policy="$_proxy_bootstrap_path"
    fi
    magicnet_jq_install_config "$_config" "$_tmp" "$_jq" --arg profile "$_profile" --arg bootstrap_server "$_bootstrap_server" \
        --argjson standalone_dns "$_standalone_dns" \
        --arg proxy_bootstrap_path "$_proxy_bootstrap_policy" --slurpfile proxy_bootstrap "$_proxy_bootstrap_policy" \
        --argjson dns_capture_singbox_mark "$(magicnet_dns_capture_singbox_mark)" -e '
      def cf_udp($tag; $server):
        {"type":"udp","tag":$tag,"server":$server,"detour":"proxy"};
      def cf_tls($tag; $server):
        {"type":"tls","tag":$tag,"server":$server,"server_port":853,"detour":"proxy","tls":{"server_name":"cloudflare-dns.com"}};
      def cf_https($tag; $server):
        {"type":"https","tag":$tag,"server":$server,"server_port":443,"detour":"proxy","path":"/dns-query","tls":{"server_name":"cloudflare-dns.com"}};
      def default_bootstrap:
        {"type":"https","tag":"bootstrap-local-dns","server":$bootstrap_server,"server_port":443,"path":"/dns-query","headers":{"Host":"dns.alidns.com"},"tls":{"server_name":"dns.alidns.com"}};
      def ensure_default_remote:
        [.[] | select(.tag == "doh-cloudflare")] as $remote
        | if ($remote | length) == 0 then . + [cf_https("doh-cloudflare"; "1.1.1.1")]
          elif ($remote | length) == 1 and $remote[0].type == "https"
            and $remote[0].detour == "proxy"
            and (($remote[0].tls.insecure // false) == false)
            and ($remote[0].server | type == "string" and length > 0) then .
          else error("default DNS requires one doh-cloudflare HTTPS server with proxy detour and verified TLS")
          end;
      def server_for($profile; $tag; $server):
        if $profile == "cloudflare-udp" then cf_udp($tag; $server)
        elif $profile == "cloudflare-dot" then cf_tls($tag; $server)
        else cf_https($tag; $server)
        end;
      def normalize_domain: ascii_downcase | sub("\\.$"; "");
      def hostname:
        type == "string" and length <= 253
        and (normalize_domain | split(".") | all(test("^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")));
      def proxy_bootstrap_policy:
        if $proxy_bootstrap_path == "/dev/null" then null
        elif ($proxy_bootstrap | length) == 1
          and ($proxy_bootstrap[0] | type == "object" and keys == ["domain_suffix", "port", "server"]
            and (.domain_suffix | hostname)
            and (.server | hostname)
            and (.port | type == "number" and . == floor and . >= 1 and . <= 65535))
        then $proxy_bootstrap[0]
        else error("invalid proxy bootstrap DNS policy")
        end;
      def apply_proxy_bootstrap:
        "magicnet-proxy-bootstrap-dns" as $tag
        | proxy_bootstrap_policy as $policy
        | .dns.servers |= map(select(.tag != $tag))
        | if $policy == null then .
          else .dns.servers += [{type:"tcp",tag:$tag,server:($policy.server | normalize_domain),
            server_port:$policy.port,domain_resolver:"bootstrap-local-dns"}]
          end
        | ($policy.domain_suffix // "" | normalize_domain) as $suffix
        | if (.outbounds | type) == "array" then
            .outbounds |= map(
              (if .domain_resolver == $tag then del(.domain_resolver) else . end)
              | if $policy != null and (has("domain_resolver") | not)
                and (.type | IN("shadowsocks","vmess","vless","trojan","hysteria","hysteria2","tuic",
                  "anytls","socks","http","ssh","naive")) and (.server | type) == "string"
                and (.server | normalize_domain | . == $suffix or endswith("." + $suffix))
                then .domain_resolver = $tag else . end)
          else . end;
      # An absent/empty standalone resolver graph is intentional. Do not
      # iterate null, invent resolvers, or enable a DNS cache for that config.
      # Reject malformed fields instead of silently treating false as null.
      if .dns != null and (.dns | type) != "object" then error("invalid DNS object")
      elif .dns.servers != null and (.dns.servers | type) != "array" then error("invalid DNS server list")
      elif $standalone_dns == 1 and ((.dns.servers // []) == []) then . else
      (if $standalone_dns == 1 then . else
      .dns.servers = (
        (.dns.servers // [])
        | map(select((.tag // "") as $tag |
          ($tag != "bootstrap-local-dns" and
           $tag != "cloudflare-profile-dns" and
           $tag != "cloudflare-backup-dns")))
        | if $profile == "default" then [default_bootstrap] + ensure_default_remote
           else [default_bootstrap,
                 server_for($profile; "cloudflare-profile-dns"; "1.1.1.1"),
                 server_for($profile; "cloudflare-backup-dns"; "1.0.0.1")] + .
           end
      )
      # Unclassified application queries belong to the proxy. The direct
      # bootstrap resolver remains available to explicit direct rules and
      # proxy endpoint resolution, never as a fallback when the proxy fails.
      | if $profile == "default" then .dns.final = "doh-cloudflare"
        else .dns.final = "cloudflare-profile-dns"
        end
      # Use the 1.14 response pipeline explicitly. Mixed domain/IP rule sets
      # above match their domain branches before a response exists; they must
      # not silently enable deprecated post-query address filtering.
      | .dns.rules = (((.dns.rules // []) | map(select(
          ((.action == "evaluate" and .tag == "magicnet-final-dns") or
           (.action == "respond" and .match_response == "magicnet-final-dns")) | not)))
          + [{"action":"evaluate","server":.dns.final,"tag":"magicnet-final-dns"},
             {"match_response":"magicnet-final-dns","action":"respond"}])
      end)
      # Direct UDP DNS servers are contacted by sing-box itself. Mark those
      # sockets so the kernel DNS redirect can exempt them without exempting
      # every UID-0 Android resolver query.
      | .dns.servers |= map(
          if (.type == "udp" and (.detour // "") == "") then
            .routing_mark = $dns_capture_singbox_mark
          else .
          end
        )
      # sing-box 1.14 requires an explicit outbound domain resolver once there
      # are multiple DNS servers. Managed proxy endpoints must bootstrap
      # directly: using the proxied final resolver here creates a cycle.
      # Standalone configs retain their own resolver graph and final server.
      | if ((.route.default_domain_resolver // "") == "" and (.dns.final // "") != "") then
          .route.default_domain_resolver = (if $standalone_dns == 1 then .dns.final else "bootstrap-local-dns" end)
        else . end
      | if $standalone_dns == 0 then apply_proxy_bootstrap else . end
      # sing-box 1.14 adds per-query timeout, optimistic DNS caching and DNS
      # cache persistence. Apply conservative defaults only when the user has
      # not made an explicit choice. A disabled cache remains disabled.
      | if (.dns | has("timeout") | not) then .dns.timeout = "8s" else . end
      | if ((.dns.disable_cache // false) == false) then
          (if (.dns | has("cache_capacity") | not) then .dns.cache_capacity = 4096 else . end)
          | (if ((.dns.disable_expire // false) == false and (.dns | has("optimistic") | not)) then
               .dns.optimistic = {"enabled":true,"timeout":"30m"}
             else . end)
          | (if ((.experimental // null) | type) != "object" then .experimental = {} else . end)
          | (if ((.experimental.cache_file // null) | type) != "object" then .experimental.cache_file = {} else . end)
          | (if (.experimental.cache_file | has("enabled") | not) then .experimental.cache_file.enabled = true else . end)
          | (if ((.experimental.cache_file.enabled // false) == true and (.experimental.cache_file | has("store_dns") | not)) then
               .experimental.cache_file.store_dns = true
             else . end)
        else . end
      end
    ' "$_config"
    _rc=$?
    unset _profile _bootstrap_server _config _jq _tmp _standalone_dns _proxy_bootstrap_policy _proxy_bootstrap_path
    return "$_rc"
}

magicnet_dns_apply_unlocked() {
    magicnet_dns_apply_singbox
}

magicnet_dns_apply() {
    magicnet_with_config_lock magicnet_dns_apply_unlocked
}
