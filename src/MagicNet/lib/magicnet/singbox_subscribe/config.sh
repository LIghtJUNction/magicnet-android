# Isolated subscription tests and recovery paths may load this file without
# the normal module entrypoint. Reuse the canonical endpoint helpers whenever
# they have not already been loaded.
if ! command -v magicnet_singbox_api_listener_exists >/dev/null 2>&1; then
    if command -v magicnet_lib_dir >/dev/null 2>&1; then
        # shellcheck disable=SC1090
        . "$(magicnet_lib_dir)/api.sh"
    elif [ -f "${MODDIR}/lib/magicnet/api.sh" ]; then
        # shellcheck disable=SC1091
        . "${MODDIR}/lib/magicnet/api.sh"
    fi
fi

magicnet_singbox_runtime_curl() {
    if command -v magicnet_trusted_curl_exec >/dev/null 2>&1; then
        magicnet_trusted_curl_exec "$@"
        return
    fi
    _runtime_curl=$(command -v curl 2>/dev/null) || {
        unset _runtime_curl
        return 127
    }
    "$_runtime_curl" -q "$@"
    _runtime_curl_rc=$?
    unset _runtime_curl
    return "$_runtime_curl_rc"
}

magicnet_singbox_emitted_node_port_valid() {
    _emitted_port=$(printf '%s' "$1" |
        sed -n 's/.*"server_port":\([0-9][0-9]*\)[,}].*/\1/p')
    case "$_emitted_port" in
    '' | 0 | 0* | *[!0-9]*) return 1 ;;
    esac
    [ "$_emitted_port" -le 65535 ] 2>/dev/null
}

magicnet_singbox_disambiguate_outbound_tags() (
    _identity_input="$1"
    _identity_output="$2"
    _identity_jq=$(command -v jq 2>/dev/null) || return 1
    _identity_rows="${_identity_output}.rows.$$"
    _identity_lines="${_identity_output}.lines.$$"
    _identity_node_file="${_identity_output}.node.$$"
    umask 077
    trap 'rm -f "$_identity_rows" "$_identity_lines" "$_identity_node_file"' 0 1 2 3 15

    # shellcheck disable=SC2016 # jq filters are intentionally single-quoted to avoid shell interpolation.
    _identity_status=$("$_identity_jq" -r '
      def normalize_tag:
        if type == "string"
        then gsub("[\\r\\n\\t]"; " ") | gsub("[[:cntrl:]]"; "")
        else ""
        end;
      def proxy_candidate:
        (.type == "shadowsocks" or .type == "vmess" or .type == "vless" or .type == "trojan"
          or .type == "hysteria2" or .type == "anytls" or .type == "tuic" or .type == "socks")
          and (.tag | type == "string" and length > 0)
          and (.server | type == "string" and length > 0)
          and (.server_port | type == "number" and . == floor and . >= 1 and . <= 65535);
      def referenced_tags:
        [ .[]
          | [(.detour? | select(type == "string")),
             (.default? | select(type == "string")),
             (if (.outbounds | type) == "array" then .outbounds[] | select(type == "string") else empty end)]
          | .[] | normalize_tag
        ] | unique;
      ([ .[] | select(proxy_candidate) | .tag |= normalize_tag ]) as $nodes
      | (referenced_tags) as $references
      | ($nodes | group_by(.tag)
          | map(select(([.[] | del(.tag)] | unique | length) > 1) | .[0].tag)) as $conflicting_tags
      | if any($conflicting_tags[]; . as $tag | any($references[]; . == $tag)) then
          "unsafe"
        else
          ($conflicting_tags | length > 0)
        end
    ' "$_identity_input") || return 1
    case "$_identity_status" in
    unsafe) return 1 ;;
    true) ;;
    false)
        cat "$_identity_input" >"$_identity_output" || return 1
        chmod 600 "$_identity_output"
        return $?
        ;;
    *) return 1 ;;
    esac

    "$_identity_jq" -c '.[]' "$_identity_input" >"$_identity_lines" || return 1
    : >"$_identity_rows" || return 1
    while IFS= read -r _identity_line || [ -n "$_identity_line" ]; do
        _identity_node=$(printf '%s' "$_identity_line" | "$_identity_jq" -cS '
          def normalize_tag:
            if type == "string"
            then gsub("[\\r\\n\\t]"; " ") | gsub("[[:cntrl:]]"; "")
            else ""
            end;
          if type == "object" and (.tag | type == "string") then .tag |= normalize_tag else . end
        ') || return 1
        _identity_mergeable=$(printf '%s' "$_identity_node" | "$_identity_jq" -r '
          (.type == "shadowsocks" or .type == "vmess" or .type == "vless" or .type == "trojan"
            or .type == "hysteria2" or .type == "anytls" or .type == "tuic" or .type == "socks")
            and (.tag | type == "string" and length > 0)
            and (.server | type == "string" and length > 0)
            and (.server_port | type == "number" and . == floor and . >= 1 and . <= 65535)
        ') || return 1
        if [ "$_identity_mergeable" = true ]; then
            _identity_tag=$(printf '%s' "$_identity_node" | "$_identity_jq" -r '.tag') || return 1
            _identity_semantics=$(printf '%s' "$_identity_node" | "$_identity_jq" -cS 'del(.tag)') || return 1
            _identity_hash=$(magicnet_singbox_subscription_fingerprint "$_identity_semantics") || return 1
            printf '%s\n' "$_identity_node" >"$_identity_node_file" || return 1
            # shellcheck disable=SC2016 # jq filters are intentionally single-quoted to avoid shell interpolation.
            "$_identity_jq" -n --slurpfile node "$_identity_node_file" --arg base "$_identity_tag" \
                --arg fingerprint "$_identity_hash" --argjson semantics "$_identity_semantics" \
                '{node:$node[0],base:$base,identity:{base:$base,semantics:$semantics},semantics:$semantics,fingerprint:$fingerprint,mergeable:true}' \
                >>"$_identity_rows" || return 1
        else
            printf '%s\n' "$_identity_node" >"$_identity_node_file" || return 1
            # shellcheck disable=SC2016 # jq filters are intentionally single-quoted to avoid shell interpolation.
            "$_identity_jq" -n --slurpfile node "$_identity_node_file" \
                '{node:$node[0],mergeable:false}' >>"$_identity_rows" || return 1
        fi
    done <"$_identity_lines"

    # shellcheck disable=SC2016 # jq filters are intentionally single-quoted to avoid shell interpolation.
    "$_identity_jq" -n -e --slurpfile rows "$_identity_rows" '
      (reduce $rows[] as $row (
        {items: [], identities: []};
        if $row.mergeable and any(.identities[]; .identity == $row.identity)
        then .
        else
          .items += [$row]
          | if $row.mergeable then .identities += [{identity:$row.identity}] else . end
        end
      )) as $collected
      | [
          $collected.items[]
          | . as $row
          | if $row.mergeable then
              ([$collected.items[] | select(.mergeable and .base == $row.base) | .semantics] | unique | length) as $variants
              | (if $variants > 1 then ($row.base[0:32] + "--mn-" + $row.fingerprint) else $row.base end) as $tag
              | {node:($row.node | .tag = $tag), tag:$tag, mergeable:true}
            else {node:$row.node, mergeable:false}
            end
      ] as $mapped
      | [$mapped[] | .node] as $raw_nodes
      | (reduce $raw_nodes[] as $node (
          [];
          if any(.[]; .tag == $node.tag and (del(.tag) == ($node | del(.tag)))) then . else . + [$node] end
        )) as $nodes
      | [$nodes[] | .tag | select(type == "string")] as $tags
      | if ($tags | length) == ($tags | unique | length)
        then $nodes
        else error("subscription outbound tag collision")
        end
    ' >"$_identity_output" || return 1
    chmod 600 "$_identity_output"
)

magicnet_singbox_build_outbounds_file() (
    _nodes_dir="$1"
    _out_file="$2"
    umask 077
    trap 'rm -f "${_out_file}.nodes"' 0 1 2 3 15
    _first=1
    _imported=0
    _skipped=0

    printf '[' >"${_out_file}.nodes"
    for _node_file in "$_nodes_dir"/node-*.yaml "$_nodes_dir"/node-*.link; do
        [ -f "$_node_file" ] || continue
        case "$_node_file" in
        *.link) _json=$(magicnet_singbox_emit_share_link_json "$_node_file" 2>/dev/null) || _json= ;;
        *) _json=$(magicnet_singbox_emit_node_json "$_node_file" 2>/dev/null) || _json= ;;
        esac
        if [ -n "$_json" ] && magicnet_singbox_emitted_node_port_valid "$_json"; then
            _tag=$(printf '%s' "$_json" | sed -n 's/.*"tag":"\([^"]*\)".*/\1/p')
            if [ -z "$_tag" ] || magicnet_singbox_tag_is_reserved "$_tag" ||
                magicnet_singbox_is_info_tag "$_tag" ||
                magicnet_singbox_tag_matches_filter "$_tag"; then
                _skipped=$((_skipped + 1))
                continue
            fi
            [ "$_first" -eq 1 ] || printf ',' >>"${_out_file}.nodes"
            printf '%s' "$_json" >>"${_out_file}.nodes"
            _first=0
            _imported=$((_imported + 1))
        else
            _skipped=$((_skipped + 1))
        fi
    done
    printf ']' >>"${_out_file}.nodes"

    magicnet_singbox_build_outbounds_file_with_jq "${_out_file}.nodes" "$_out_file" || return 1
    _final_imported=$(magicnet_singbox_count_valid_outbounds_nodes "$_out_file") || return 1
    if [ "$_final_imported" -lt "$_imported" ]; then
        _skipped=$((_skipped + _imported - _final_imported))
    fi
    _imported=$_final_imported
    printf '%s %s\n' "$_imported" "$_skipped"
)

magicnet_singbox_build_outbounds_file_with_jq() (
    _nodes_json="$1"
    _out_file="$2"
    command -v jq >/dev/null 2>&1 || return 1
    umask 077
    _semantic_nodes="${_out_file}.semantic.nodes.$$"
    _out_tmp="${_out_file}.new.$$"
    trap 'rm -f "$_semantic_nodes" "$_out_tmp"' 0 1 2 3 15
    _filter_file=$(magicnet_singbox_subscription_filter_file)
    [ -f "$_filter_file" ] || _filter_file=/dev/null
    magicnet_singbox_disambiguate_outbound_tags "$_nodes_json" "$_semantic_nodes" || return 1
    _ai_lib="$(magicnet_jq_ai_tags_lib)"
    jq -L "$_ai_lib" -n --slurpfile nodes "$_semantic_nodes" \
        --rawfile configured_filters "$_filter_file" -e 'include "ai-node-tags";
      def normalize_tag:
        if type == "string"
        then gsub("[\\r\\n\\t]"; " ") | gsub("[[:cntrl:]]"; "")
        else ""
        end;
      def reserved_tag:
        . as $tag
        | [
            "proxy-auto", "proxy", "select", "lan", "hotspot", "ad-block", "ad-allow", "cn-direct",
            "chain", "chain-hop1", "chain-exit", "chain-auto",
            "apple-cn", "microsoft-cn", "google-cn", "icloud", "bing", "dns-guard", "network-test",
            "ai-proxy", "ai-chatgpt", "ai-chatgpt-auto", "ai-gemini", "ai-gemini-auto",
            "ai-grok", "ai-grok-auto", "ai-claude", "ai-claude-auto", "proxy-rule", "dev-proxy",
            "social-proxy", "media-proxy", "game-proxy", "telegram-proxy", "google-proxy", "youtube-proxy", "github-proxy", "discord-proxy", "netflix-proxy", "spotify-proxy", "twitter-proxy", "whatsapp-proxy", "download-direct",
            "final", "direct", "block", "warp"
          ]
        | index($tag) != null or ($tag | startswith("magicnet-chain-"));
      def valid_proxy_node:
        (.tag | type == "string" and length > 0 and (reserved_tag | not))
          and (.server | type == "string" and length > 0)
          and (.server_port
            | type == "number" and . == floor and . >= 1 and . <= 65535)
          and (if .type == "shadowsocks" then
              (.method | type == "string" and length > 0)
                and (.password | type == "string" and length > 0)
            elif .type == "vmess" or .type == "vless" then
              (.uuid | type == "string" and length > 0)
            elif .type == "trojan" or .type == "hysteria2" or .type == "anytls" then
              (.password | type == "string" and length > 0)
            elif .type == "tuic" then
              (.uuid | type == "string" and length > 0)
                and (.password | type == "string" and length > 0)
            elif .type == "socks" then
              (.version == "4" or .version == "4a" or .version == "5")
                and (((has("username") | not) and (has("password") | not))
                  or ((.username | type == "string" and length > 0)
                    and (.password | type == "string" and length > 0)))
            else false
            end);
      def with_base($outs; $fallback):
        reduce ([$fallback] + $outs + ["direct", "block"])[] as $item
          ([]; if ($item == "" or index($item)) then . else . + [$item] end);
    def selector($tag; $outs; $fallback):
      (with_base($outs; $fallback)) as $items
      | {"type": "selector", "tag": $tag, "outbounds": $items, "default": $items[0]};
    def selector_exact($tag; $outs; $fallback):
      (reduce ([$fallback] + $outs)[] as $item
        ([]; if ($item == "" or index($item)) then . else . + [$item] end)) as $items
      | {"type": "selector", "tag": $tag, "outbounds": $items, "default": $fallback};
    def urltest($tag; $url; $interval; $tags):
      {"type": "urltest", "tag": $tag, "outbounds": $tags,
       "url": $url, "interval": $interval, "tolerance": 30, "idle_timeout": "10m",
       "interrupt_exist_connections": false, "lazy_start": true};
    def proxy_selector($tags):
      if ($tags | length) > 0
        then {"type": "selector", "tag": "proxy",
              "outbounds": ($tags + ["proxy-auto", "direct", "block"]),
              "default": $tags[0]}
        else {"type": "selector", "tag": "proxy", "outbounds": ["block"], "default": "block"}
        end;
    def network_test_selector($tags):
      if ($tags | length) > 0
        then {"type": "selector", "tag": "network-test",
              "outbounds": ["proxy-auto", "proxy", "direct", "block"],
              "default": "proxy-auto"}
        else {"type": "selector", "tag": "network-test",
              "outbounds": ["block"], "default": "block"}
        end;
    def ai_proxy_selector($tags):
      if ($tags | length) > 0
        then {"type": "selector", "tag": "ai-proxy", "outbounds": $tags, "default": $tags[0]}
        else {"type": "selector", "tag": "ai-proxy", "outbounds": ["block"], "default": "block"}
        end;
    def ai_urltest($tag; $url; $tags):
      urltest(($tag + "-auto"); $url; "10m"; $tags);
    # Manual-first: list all eligible nodes, default to first node.
    # Keep *-auto urltest as an optional choice for users who still want auto.
    def pinned_ai_selector($tag; $tags):
      if ($tags | length) > 0
      then {"type": "selector", "tag": $tag,
            "outbounds": ($tags + ["block", ($tag + "-auto")]),
            "default": $tags[0]}
      else {"type": "selector", "tag": $tag, "outbounds": ["block"], "default": "block"}
      end;
    def ai_service_outbounds($tags):
      [
        {tag: "ai-chatgpt", url: "https://chatgpt.com/"},
        {tag: "ai-gemini", url: "https://gemini.google.com/"},
        {tag: "ai-grok", url: "https://grok.com/"},
        {tag: "ai-claude", url: "https://claude.ai/"}
      ]
      | map(. as $service
          | if ($tags | length) > 0
            then [ai_urltest($service.tag; $service.url; $tags), pinned_ai_selector($service.tag; $tags)]
            else [pinned_ai_selector($service.tag; $tags)]
            end)
      | add;
      ($configured_filters
        | split("\n")
        | map(gsub("\r"; "") | select(length > 0) | ascii_downcase)) as $filters
      | ($nodes[0] // []
        | map(.tag = ((.tag // "") | normalize_tag))
        | map(select(
            valid_proxy_node
            and (((.tag // "") | test("剩余流量|到期|过期|套餐|官网|订阅|Traffic|traffic|Expire|expire|Expired|expired|Subscription|subscription|官方网站|更新订阅")) | not)
            and ((.tag // "" | ascii_downcase) as $tag
              | ($filters | any(. as $filter | $tag | contains($filter))) | not)
          ))
        | reduce .[] as $node
            ([]; if any(.[]; .tag == $node.tag and (del(.tag) == ($node | del(.tag)))) then . else . + [$node] end)
      ) as $nodes
      | ([ $nodes[] | .tag ]) as $tags
      | ($tags | prioritize_ai_tags) as $ai_tags
      | (if ($tags | length) > 0
          then [urltest("proxy-auto"; "https://www.gstatic.com/generate_204"; "10m"; $tags)]
          else []
        end) + [
          proxy_selector($tags),
          selector("select"; ["proxy", "direct"]; "proxy"),
          selector("lan"; ["direct"]; "direct"),
          selector_exact("hotspot"; ["direct", "proxy"]; "direct"),
          selector("ad-block"; ["block", "direct", "proxy"]; "block"),
          selector_exact("ad-allow"; ["final", "direct", "proxy"]; "final"),
          selector("cn-direct"; ["direct", "proxy"]; "direct"),
          selector("apple-cn"; ["direct", "proxy"]; "direct"),
          selector("microsoft-cn"; ["direct", "proxy"]; "direct"),
          selector("icloud"; ["direct", "proxy"]; "direct"),
          selector("bing"; ["proxy", "direct"]; "proxy"),
          selector("dns-guard"; ["proxy", "block", "direct"]; "proxy"),
          network_test_selector($tags),
          ai_proxy_selector($ai_tags)
        ] + ai_service_outbounds($ai_tags) + [
          selector("proxy-rule"; ["proxy", "direct"]; "proxy"),
          selector("dev-proxy"; ["proxy", "direct"]; "proxy"),
          selector("social-proxy"; ["proxy", "direct"]; "proxy"),
          selector("media-proxy"; ["proxy", "direct"]; "proxy"),
          selector("game-proxy"; ["proxy", "direct"]; "proxy"),
          selector("telegram-proxy"; (["proxy", "direct"] + $tags); "proxy"),
          selector("google-proxy"; (["proxy", "direct"] + $tags); "proxy"),
          selector("youtube-proxy"; (["proxy", "direct"] + $tags); "proxy"),
          selector("github-proxy"; (["proxy", "direct"] + $tags); "proxy"),
          selector("discord-proxy"; (["proxy", "direct"] + $tags); "proxy"),
          selector("netflix-proxy"; (["proxy", "direct"] + $tags); "proxy"),
          selector("spotify-proxy"; (["proxy", "direct"] + $tags); "proxy"),
          selector("twitter-proxy"; (["proxy", "direct"] + $tags); "proxy"),
          selector("whatsapp-proxy"; (["proxy", "direct"] + $tags); "proxy"),
          selector("download-direct"; ["direct", "proxy"]; "direct"),
          selector("final"; ["proxy", "direct", "block"]; "proxy")
        ] + $nodes + [
          {"type": "direct", "tag": "direct"},
          {"type": "block", "tag": "block"}
        ]
    ' >"$_out_tmp" || return 1
    chmod 600 "$_out_tmp" && mv -f "$_out_tmp" "$_out_file"
)

# A per-source lower bound, not a proof of complete conversion. The native
# grammar cannot count every converter format; keep that result unknown.
# Isolate the extractors' shell variables from the converter's source loop.
magicnet_singbox_count_source_native_nodes() (
    _source_native_input="$1"
    umask 077
    _source_native_dir=$(mktemp -d "${2}.native.XXXXXX") || return 1
    trap 'rm -rf "$_source_native_dir"' 0
    trap 'exit 1' 1 2 3 15
    if magicnet_singbox_source_is_clash "$_source_native_input"; then
        magicnet_singbox_extract_clash_nodes "$_source_native_input" "$_source_native_dir" >/dev/null || return 1
    else
        # awk's ordinary no-match is 1; an unreadable source is not an
        # unsupported format and must not turn into an unknown lower bound.
        [ "$?" -eq 1 ] || return 1
        magicnet_singbox_extract_share_links "$_source_native_input" "$_source_native_dir" >/dev/null || return 1
    fi
    _source_native_count=$(magicnet_singbox_count_native_nodes "$_source_native_dir" true) || return 1
    case "$_source_native_count" in '' | *[!0-9]*) return 1 ;; esac
    if [ "$_source_native_count" -gt 0 ]; then
        printf '%s\n' "$_source_native_count"
    else
        printf 'unknown\n'
    fi
)

magicnet_singbox_count_native_nodes() (
    _native_nodes_dir="$1"
    _native_include_info_tags="${2:-true}"
    _native_json="${_native_nodes_dir}/.magicnet-native-count.$$"
    umask 077
    trap 'rm -f "$_native_json"' 0 1 2 3 15
    printf '[' >"$_native_json" || return 1
    _native_first=1
    for _native_node_file in "$_native_nodes_dir"/node-*.yaml "$_native_nodes_dir"/node-*.link; do
        [ -f "$_native_node_file" ] || continue
        case "$_native_node_file" in
        *.link) _native_json_node=$(magicnet_singbox_emit_share_link_json "$_native_node_file" 2>/dev/null) || _native_json_node= ;;
        *) _native_json_node=$(magicnet_singbox_emit_node_json "$_native_node_file" 2>/dev/null) || _native_json_node= ;;
        esac
        if [ -n "$_native_json_node" ] && magicnet_singbox_emitted_node_port_valid "$_native_json_node"; then
            [ "$_native_first" -eq 1 ] || printf ',' >>"$_native_json"
            printf '%s' "$_native_json_node" >>"$_native_json" || return 1
            _native_first=0
        fi
    done
    printf ']\n' >>"$_native_json" || return 1
    magicnet_singbox_count_valid_outbounds_nodes "$_native_json" "$_native_include_info_tags"
)

magicnet_singbox_count_valid_outbounds_nodes() {
    _nodes_json="$1"
    command -v jq >/dev/null 2>&1 || return 1
    # Completeness compares against native extraction before notice-name
    # filtering. Keep protocol validation, reserved-tag rejection and dedupe
    # in both modes so invalid rows cannot stand in for lost real nodes.
    jq -n -r --slurpfile nodes "$_nodes_json" \
      --argjson include_info_tags "${2:-false}" \
      --argjson require_complete "${3:-false}" '
      def normalize_tag:
        if type == "string"
        then gsub("[\\r\\n\\t]"; " ") | gsub("[[:cntrl:]]"; "")
        else ""
        end;
      def reserved_tag:
        . as $tag
        | [
            "proxy-auto", "proxy", "select", "lan", "hotspot", "ad-block", "ad-allow", "cn-direct",
            "chain", "chain-hop1", "chain-exit", "chain-auto",
            "apple-cn", "microsoft-cn", "google-cn", "icloud", "bing", "dns-guard", "network-test",
            "ai-proxy", "ai-chatgpt", "ai-chatgpt-auto", "ai-gemini", "ai-gemini-auto",
            "ai-grok", "ai-grok-auto", "ai-claude", "ai-claude-auto", "proxy-rule", "dev-proxy",
            "social-proxy", "media-proxy", "game-proxy", "telegram-proxy", "google-proxy", "youtube-proxy", "github-proxy", "discord-proxy", "netflix-proxy", "spotify-proxy", "twitter-proxy", "whatsapp-proxy", "download-direct",
            "final", "direct", "block", "warp"
          ]
        | index($tag) != null or ($tag | startswith("magicnet-chain-"));
      def info_tag:
        test("剩余流量|到期|过期|套餐|官网|订阅|Traffic|traffic|Expire|expire|Expired|expired|Subscription|subscription|官方网站|更新订阅");
      def valid_proxy_node:
        (.tag | type == "string" and length > 0 and (reserved_tag | not))
          and (.server | type == "string" and length > 0)
          and (.server_port
            | type == "number" and . == floor and . >= 1 and . <= 65535)
          and (if .type == "shadowsocks" then
              (.method | type == "string" and length > 0)
                and (.password | type == "string" and length > 0)
            elif .type == "vmess" or .type == "vless" then
              (.uuid | type == "string" and length > 0)
            elif .type == "trojan" or .type == "hysteria2" or .type == "anytls" then
              (.password | type == "string" and length > 0)
            elif .type == "tuic" then
              (.uuid | type == "string" and length > 0)
                and (.password | type == "string" and length > 0)
            elif .type == "socks" then
              (.version == "4" or .version == "4a" or .version == "5")
                and (((has("username") | not) and (has("password") | not))
                  or ((.username | type == "string" and length > 0)
                    and (.password | type == "string" and length > 0)))
            else false
            end);
      ($nodes[0] // [] | map(.tag = ((.tag // "") | normalize_tag))) as $all
      | if $require_complete and any($all[];
          (.type == "shadowsocks" or .type == "vmess" or .type == "vless"
            or .type == "trojan" or .type == "hysteria2" or .type == "anytls"
            or .type == "tuic" or .type == "socks")
          and (.tag | (reserved_tag or info_tag) | not)
          and (valid_proxy_node | not))
        then error("converter emitted an invalid proxy node")
        else .
        end
      | ($all
        | map(select(
            valid_proxy_node
            and ($include_info_tags or (.tag | info_tag | not))
          ))) as $valid
      | reduce $valid[] as $node (
          [];
          if any(.[]; .tag == $node.tag and (del(.tag) == ($node | del(.tag)))) then . else . + [$node] end
        )
      | length
    '
}

magicnet_singbox_sanitize_generated_config() {
    _sanitize_config_file="$1"
    _sanitize_jq="$(command -v jq 2>/dev/null || true)"
    _sanitize_filter_file=$(magicnet_singbox_subscription_filter_file)
    [ -f "$_sanitize_filter_file" ] || _sanitize_filter_file=/dev/null
    [ -n "$_sanitize_jq" ] || return 1
    magicnet_json_object_valid "$_sanitize_config_file" "$_sanitize_jq" || return 1

    _sanitize_tmp_file="${_sanitize_config_file}.sanitized"
    _sanitize_ai_lib="$(magicnet_jq_ai_tags_lib)"
    # shellcheck disable=SC2016
    (
        umask 077
        "$_sanitize_jq" -L "$_sanitize_ai_lib" --rawfile configured_filters "$_sanitize_filter_file" -e 'include "ai-node-tags"; include "selector-groups";
      def proxy_node_type:
        .type == "shadowsocks" or .type == "vmess" or .type == "vless" or .type == "trojan"
          or .type == "hysteria2" or .type == "anytls" or .type == "tuic" or .type == "socks";
      def reserved_tag:
        . as $tag
        | [
            "proxy-auto", "proxy", "select", "lan", "hotspot", "ad-block", "ad-allow", "cn-direct",
            "chain", "chain-hop1", "chain-exit", "chain-auto",
            "apple-cn", "microsoft-cn", "google-cn", "icloud", "bing", "dns-guard", "network-test",
            "ai-proxy", "ai-chatgpt", "ai-chatgpt-auto", "ai-gemini", "ai-gemini-auto",
            "ai-grok", "ai-grok-auto", "ai-claude", "ai-claude-auto", "proxy-rule", "dev-proxy",
            "social-proxy", "media-proxy", "game-proxy", "telegram-proxy", "google-proxy", "youtube-proxy", "github-proxy", "discord-proxy", "netflix-proxy", "spotify-proxy", "twitter-proxy", "whatsapp-proxy", "download-direct",
            "final", "direct", "block", "warp"
          ]
        | index($tag) != null or ($tag | startswith("magicnet-chain-"));
      def proxy_node:
        proxy_node_type
          and ((.tag // "") | startswith("magicnet-chain-") | not)
          and (.tag | type == "string" and length > 0 and (reserved_tag | not))
          and (.server | type == "string" and length > 0)
          and (.server_port
            | type == "number" and . == floor and . >= 1 and . <= 65535)
          and (if .type == "shadowsocks" then
              (.method | type == "string" and length > 0)
                and (.password | type == "string" and length > 0)
            elif .type == "vmess" or .type == "vless" then
              (.uuid | type == "string" and length > 0)
            elif .type == "trojan" or .type == "hysteria2" or .type == "anytls" then
              (.password | type == "string" and length > 0)
            elif .type == "tuic" then
              (.uuid | type == "string" and length > 0)
                and (.password | type == "string" and length > 0)
            elif .type == "socks" then
              (.version == "4" or .version == "4a" or .version == "5")
                and (((has("username") | not) and (has("password") | not))
                  or ((.username | type == "string" and length > 0)
                    and (.password | type == "string" and length > 0)))
            else false
            end);
      def dedupe_proxy_nodes:
        reduce .[] as $outbound (
          {items: [], node_tags: []};
          if ($outbound | proxy_node) then
            ($outbound.tag // "") as $tag
            | if (.node_tags | index($tag)) == null
              then .items += [$outbound] | .node_tags += [$tag]
              else .
              end
          elif ($outbound | proxy_node_type) then .
          else .items += [$outbound]
          end
        )
        | .items;
      def proxy_urltest($tags):
        {"type": "urltest", "tag": "proxy-auto", "outbounds": $tags,
         "url": "https://www.gstatic.com/generate_204", "interval": "10m", "tolerance": 30,
         "idle_timeout": "10m", "interrupt_exist_connections": false, "lazy_start": true};
      def proxy_selector($tags):
        if ($tags | length) > 0
        then {"type": "selector", "tag": "proxy",
              "outbounds": ($tags + ["proxy-auto", "direct", "block"]), "default": $tags[0]}
        else {"type": "selector", "tag": "proxy", "outbounds": ["block"], "default": "block"}
        end;
      def proxy_outbounds($tags):
        if ($tags | length) > 0 then [proxy_urltest($tags), proxy_selector($tags)]
        else [proxy_selector($tags)]
        end;
      def maintained_service_selectors($tags; $previous):
        ["google-proxy", "youtube-proxy", "github-proxy", "discord-proxy", "netflix-proxy", "spotify-proxy", "twitter-proxy", "whatsapp-proxy", "telegram-proxy"]
        | map(. as $service
          | (if ($tags | length) > 0 then (["proxy"] + $tags + ["direct", "block"]) else ["block"] end) as $choices
          | ([$previous[] | select(.tag == $service and .type == "selector")
              # Legacy generated groups lacked `proxy` and were accidentally
              # pinned to the first node. Migrate those to follow `proxy`;
              # explicit direct/block choices and canonical pins survive.
              | select(((.outbounds // []) | index("proxy")) != null
                  or .default == "direct" or .default == "block")
              | .default | select(. as $choice | $choices | index($choice))][0]) as $saved
          | {type: "selector", tag: $service, outbounds: $choices,
             default: ($saved // $choices[0])});
      def ai_proxy_selector($tags):
        if ($tags | length) > 0
        then {"type": "selector", "tag": "ai-proxy", "outbounds": $tags, "default": $tags[0]}
        else {"type": "selector", "tag": "ai-proxy", "outbounds": ["block"], "default": "block"}
        end;
      def ai_urltest($tag; $url; $tags):
        {"type": "urltest", "tag": ($tag + "-auto"), "outbounds": $tags,
         "url": $url, "interval": "10m", "tolerance": 30, "idle_timeout": "10m",
         "interrupt_exist_connections": false, "lazy_start": true};
      # Manual-first AI service selectors
      def pinned_ai_selector($tag; $tags):
        if ($tags | length) > 0
        then {"type": "selector", "tag": $tag,
              "outbounds": ($tags + ["block", ($tag + "-auto")]),
              "default": $tags[0]}
        else {"type": "selector", "tag": $tag, "outbounds": ["block"], "default": "block"}
        end;
      def ai_service_outbounds($tags):
        [
          {tag: "ai-chatgpt", url: "https://chatgpt.com/"},
          {tag: "ai-gemini", url: "https://gemini.google.com/"},
          {tag: "ai-grok", url: "https://grok.com/"},
          {tag: "ai-claude", url: "https://claude.ai/"}
        ]
        | map(. as $service
            | if ($tags | length) > 0
              then [ai_urltest($service.tag; $service.url; $tags), pinned_ai_selector($service.tag; $tags)]
              else [pinned_ai_selector($service.tag; $tags)]
              end)
        | add;
      def has_match($rule):
        [
          "inbound",
          "clash_mode",
          "package_name",
          "domain",
          "domain_suffix",
          "domain_keyword",
          "rule_set",
          "network",
          "port",
          "protocol",
          "ip_cidr",
          "ip_is_private",
          "source_ip_cidr",
          "source_port",
          "process_name",
          "user",
          "user_id"
        ] | any(. as $key | $rule | has($key));
      ($configured_filters
        | split("\n")
        | map(gsub("\r"; "") | select(length > 0) | ascii_downcase)) as $filters
      | (.outbounds // []) as $outbounds
      | ($outbounds
          | map(select(
              (proxy_node
                and ((.tag // "" | ascii_downcase) as $tag
                  | $filters | any(. as $filter | $tag | contains($filter)))) | not
            ))
          | dedupe_proxy_nodes) as $deduped_outbounds
      | ([$deduped_outbounds[]
          | select(proxy_node)
          | .tag // empty]) as $node_tags
      | ($node_tags | prioritize_ai_tags) as $ai_tags
      | ([$outbounds[] | select(.tag == "proxy")][0]) as $previous_proxy
      | proxy_group_choices($previous_proxy; $deduped_outbounds) as $group_choices
      | .outbounds = ($deduped_outbounds
          | map(select(.tag as $tag | [
              "proxy", "proxy-auto", "chain", "chain-hop1", "chain-exit", "chain-auto",
              "ai-proxy",
              "ai-chatgpt", "ai-gemini", "ai-grok", "ai-claude",
              "ai-chatgpt-auto", "ai-gemini-auto", "ai-grok-auto", "ai-claude-auto",
              "google-proxy", "youtube-proxy", "github-proxy", "discord-proxy", "netflix-proxy", "spotify-proxy", "twitter-proxy", "whatsapp-proxy", "telegram-proxy"
            ] | index($tag) == null))
          | (proxy_outbounds($node_tags)
              | map(if .tag == "proxy" then .outbounds = ($group_choices + .outbounds) else . end)) + .
          | if any(.tag == "dns-guard") then .
            else . + [{"type": "selector", "tag": "dns-guard", "outbounds": ["proxy", "block", "direct"], "default": "proxy"}]
            end
          | . + [ai_proxy_selector($ai_tags)]
          | . + maintained_service_selectors($node_tags; $outbounds)
          | . + ai_service_outbounds($ai_tags))
      | .route.rules = ((.route.rules // [])
        | map(select(((has("outbound") and (has_match(.) | not) and (has("action") | not)) | not))))
    ' "$_sanitize_config_file" >"$_sanitize_tmp_file"
    ) &&
        magicnet_json_object_valid "$_sanitize_tmp_file" "$_sanitize_jq" &&
        chmod 600 "$_sanitize_tmp_file" &&
        mv -f "$_sanitize_tmp_file" "$_sanitize_config_file" &&
        chmod 600 "$_sanitize_config_file"
    _sanitize_rc=$?
    [ "$_sanitize_rc" -eq 0 ] || rm -f "$_sanitize_tmp_file" 2>/dev/null || true
    if [ "$_sanitize_rc" -eq 0 ]; then
        unset _sanitize_config_file _sanitize_jq _sanitize_filter_file _sanitize_tmp_file _sanitize_rc _sanitize_return
        return 0
    fi
    unset _sanitize_config_file _sanitize_jq _sanitize_filter_file _sanitize_tmp_file _sanitize_rc _sanitize_return
    return 1
}

magicnet_singbox_merge_subscription_groups() (
    _group_sources="$1"
    _group_outbounds="$2"
    if [ "$(awk 'NF { count++ } END { print count + 0 }' "$_group_sources")" != 1 ]; then
        error "Preserving subscription groups requires one subscription source"
        return 1
    fi
    IFS= read -r _group_source <"$_group_sources" || return 1
    # Link lists are not Clash documents. Some provider YAML uses an inline
    # mapping or proxy-providers, so also recognize the group key itself.
    if ! magicnet_singbox_source_is_clash "$_group_source" &&
        ! grep -q 'proxy-groups' "$_group_source"; then
        return 0
    fi
    umask 077
    _group_candidate="${_group_outbounds}.groups"
    trap 'rm -f "$_group_candidate"' 0
    timeout 15 "${MODDIR}/cli" __subscription-merge-groups "$_group_source" "$_group_outbounds" >"$_group_candidate" ||
        return 1
    [ -s "$_group_candidate" ] && mv -f "$_group_candidate" "$_group_outbounds"
)

magicnet_singbox_update_config_with_nodes() (
    _config_file=$(magicnet_singbox_subscription_config_file)
    _outbounds_file="$1"
    _tmp_file="${_config_file}.new"
    trap 'rm -f "$_tmp_file"' 0 1 2 3 15

    _update_jq="$(command -v jq 2>/dev/null || true)"
    [ -n "$_update_jq" ] || return 1
    magicnet_json_object_valid "$_config_file" "$_update_jq" || {
        error "Active sing-box config is not one JSON object; generation aborted"
        return 1
    }
    (
        umask 077
        "$_update_jq" --rawfile generated_outbounds "$_outbounds_file" '
      def decoded_outbounds:
        try ($generated_outbounds | fromjson)
        catch ($generated_outbounds
          | sub(",[[:space:]]*$"; "")
          | ("{" + . + "}")
          | fromjson
          | .outbounds);
      . as $base
      | ["google-proxy", "youtube-proxy", "github-proxy", "discord-proxy", "netflix-proxy", "spotify-proxy", "twitter-proxy", "whatsapp-proxy", "telegram-proxy"] as $services
      | [.outbounds[]? | select(.type == "selector")
          | select(.tag as $tag | $services | index($tag))
          | select(((.outbounds // []) | index("proxy")) != null
              or .default == "direct" or .default == "block")
          | {key: .tag, value: .default}] | from_entries as $saved
      | (decoded_outbounds) as $generated
      | if ($generated | type) == "array" then
          $generated | map(. as $group
            | if .type == "selector" and ($saved[.tag] != null)
                and ((.outbounds // []) | index($saved[$group.tag])) != null
              then .default = $saved[.tag] else . end) as $next
          | $base | .outbounds = $next
        else
          error("generated outbounds must be a JSON array")
        end
    ' "$_config_file" >"$_tmp_file"
    ) || return 1

    magicnet_singbox_sanitize_generated_config "$_tmp_file" || {
        error "Generated sing-box config failed sanitization"
        return 1
    }

    magicnet_singbox_chain_apply "$_tmp_file" || {
        error "Generated sing-box config failed proxy chain materialization"
        return 1
    }

    magicnet_json_object_valid "$_tmp_file" "$_update_jq" || {
        error "Generated sing-box config is not one JSON object"
        return 1
    }

    if command -v sing-box >/dev/null 2>&1; then
        sing-box check -c "$_tmp_file" -D "${_config_file%/*}" >/dev/null || {
            error "Generated sing-box config failed validation"
            return 1
        }
    fi

    chmod 600 "$_tmp_file" &&
        mv -f "$_tmp_file" "$_config_file" &&
        chmod 600 "$_config_file" || return 1
    trap - 0 1 2 3 15
)

magicnet_singbox_replay_cached_outbounds() {
    _replay_source=$(magicnet_singbox_config_source) || return 1
    [ "$_replay_source" != provider ] || return 1
    _cached_outbounds="${MODDIR}/.state/sing-box/subscription-work/outbounds.json"
    [ -s "$_cached_outbounds" ] || {
        unset _cached_outbounds
        return 1
    }
    grep -Eq '"type"[[:space:]]*:[[:space:]]*"(vless|hysteria2|trojan|vmess|shadowsocks|anytls|tuic|socks)"' \
        "$_cached_outbounds" || {
        unset _cached_outbounds
        return 1
    }

    _config_file=$(magicnet_singbox_subscription_config_file)
    _previous_config="${_config_file}.cache-replay.previous"
    (
        umask 077
        cp -f "$_config_file" "$_previous_config"
    ) || {
        unset _cached_outbounds _config_file _previous_config
        return 1
    }
    if magicnet_singbox_update_config_with_nodes "$_cached_outbounds" &&
        magicnet_singbox_verify_subscription_ready; then
        rm -f "$_previous_config"
        unset _cached_outbounds _config_file _previous_config
        return 0
    fi

    chmod 600 "$_previous_config" 2>/dev/null &&
        mv -f "$_previous_config" "$_config_file" 2>/dev/null &&
        chmod 600 "$_config_file" 2>/dev/null || true
    unset _cached_outbounds _config_file _previous_config
    return 1
}

magicnet_singbox_config_has_clash_api() {
    _api_config="$1"
    [ -f "$_api_config" ] || {
        unset _api_config
        return 1
    }
    _api_jq="${MODDIR:-}/bin/jq"
    [ -x "$_api_jq" ] || _api_jq="$(command -v jq 2>/dev/null || true)"
    if [ -n "$_api_jq" ] &&
        "$_api_jq" -e '
            (.experimental.clash_api.external_controller // "")
            | type == "string" and length > 0
        ' "$_api_config" >/dev/null 2>&1; then
        unset _api_config _api_jq
        return 0
    fi
    if [ -z "$_api_jq" ] &&
        awk '
            /"clash_api"[[:space:]]*:[[:space:]]*\{/ { in_clash_api = 1; next }
            in_clash_api &&
                /"external_controller"[[:space:]]*:[[:space:]]*"[^"]+"/ {
                found_controller = 1
            }
            in_clash_api && /\}/ { in_clash_api = 0 }
            END { exit(found_controller ? 0 : 1) }
        ' "$_api_config"; then
        unset _api_config _api_jq
        return 0
    fi
    unset _api_config _api_jq
    return 1
}

# Process discovery uses a tri-state contract throughout this file:
#   0 = one or more matching processes were found
#   1 = the process set is authoritatively empty
#   2 = discovery or identity is indeterminate
# Callers must preserve 2 and must never interpret it as an empty process set.
magicnet_singbox_pid_live() (
    _live_pid="$1"
    case "$_live_pid" in
    '' | *[!0-9]* | 0) return 1 ;;
    esac
    _live_proc_root="${MAGICNET_SINGBOX_PROC_ROOT:-/proc}"
    if command -v magicnet_effective_proc_root >/dev/null 2>&1; then
        _live_proc_root="$(magicnet_effective_proc_root "$_live_proc_root")"
    fi
    _live_proc_dir="$_live_proc_root/$_live_pid"
    [ -d "$_live_proc_dir" ] || {
        unset _live_pid _live_proc_root _live_proc_dir
        return 1
    }
    _live_state="$(magicnet_proc_state "$_live_pid" "$_live_proc_root")" || {
        if [ -d "$_live_proc_dir" ]; then
            _live_rc=2
        else
            _live_rc=1
        fi
        unset _live_pid _live_proc_root _live_proc_dir _live_state
        return "$_live_rc"
    }
    [ -n "$_live_state" ] && [ "$_live_state" != Z ]
    _live_rc=$?
    unset _live_pid _live_proc_root _live_proc_dir _live_state
    return "$_live_rc"
)

magicnet_singbox_pids_to_file() (
    _singbox_output="$1"
    [ -f "$_singbox_output" ] && [ ! -L "$_singbox_output" ] || return 2
    chmod 600 "$_singbox_output" 2>/dev/null || return 2
    : >"$_singbox_output" || return 2
    _singbox_proc_root="${MAGICNET_SINGBOX_PROC_ROOT:-/proc}"
    if command -v magicnet_effective_proc_root >/dev/null 2>&1; then
        _singbox_proc_root="$(magicnet_effective_proc_root "$_singbox_proc_root")"
    fi
    _singbox_candidates=$(magicnet_proc_query_temp_create) || return 2
    _singbox_found=0

    if [ "$_singbox_proc_root" = /proc ] || command -v pidof >/dev/null 2>&1; then
        if magicnet_proc_named_pids_to_file sing-box "$_singbox_candidates"; then
            _singbox_lookup_rc=0
        else
            _singbox_lookup_rc=$?
        fi
        case "$_singbox_lookup_rc" in
        1)
            rm -f "$_singbox_candidates"
            return 1
            ;;
        0) ;;
        *)
            rm -f "$_singbox_candidates"
            return 2
            ;;
        esac
    else
        # Only custom test roots may use the bounded per-entry fallback.
        for _proc_comm in "$_singbox_proc_root"/[0-9]*/comm; do
            [ -r "$_proc_comm" ] || continue
            _pid=${_proc_comm#"$_singbox_proc_root"/}
            _pid=${_pid%/comm}
            _proc_name="$(magicnet_proc_comm "$_pid" "$_singbox_proc_root")" || {
                [ -d "$_singbox_proc_root/$_pid" ] || continue
                rm -f "$_singbox_candidates"
                unset _singbox_output _singbox_proc_root _singbox_candidates
                unset _singbox_found _proc_comm _proc_name _pid
                return 2
            }
            [ "$_proc_name" = sing-box ] || continue
            printf '%s\n' "$_pid" >>"$_singbox_candidates" || {
                rm -f "$_singbox_candidates"
                return 2
            }
        done
    fi

    _singbox_loop_rc=0
    while IFS= read -r _pid; do
        if magicnet_singbox_pid_live "$_pid"; then
            _singbox_live_rc=0
        else
            _singbox_live_rc=$?
        fi
        case "$_singbox_live_rc" in
        0)
            if printf '%s\n' "$_pid" >>"$_singbox_output"; then
                _singbox_found=1
            else
                _singbox_loop_rc=2
                break
            fi
            ;;
        1) ;;
        *)
            _singbox_loop_rc=2
            break
            ;;
        esac
    done <"$_singbox_candidates"
    rm -f "$_singbox_candidates"
    if [ "$_singbox_loop_rc" -eq 2 ]; then
        : >"$_singbox_output" 2>/dev/null || true
        return 2
    fi
    _singbox_rc=1
    [ "$_singbox_found" -eq 0 ] || _singbox_rc=0
    unset _singbox_output _singbox_proc_root _singbox_candidates
    unset _singbox_found _singbox_lookup_rc _singbox_live_rc _pid _proc_comm _proc_name
    return "$_singbox_rc"
)

# Compatibility emitter for diagnostics/tests. Lifecycle code must use the
# explicit *_to_file API so command substitution cannot erase the tri-state.
magicnet_singbox_pids() (
    _singbox_emit=$(magicnet_proc_query_temp_create) || return 2
    if magicnet_singbox_pids_to_file "$_singbox_emit"; then
        _singbox_emit_rc=0
    else
        _singbox_emit_rc=$?
    fi
    if [ "$_singbox_emit_rc" -eq 0 ]; then
        while IFS= read -r _singbox_emit_pid; do
            printf '%s\n' "$_singbox_emit_pid"
        done <"$_singbox_emit"
    fi
    rm -f "$_singbox_emit"
    unset _singbox_emit _singbox_emit_pid
    return "$_singbox_emit_rc"
)

magicnet_singbox_pid_owned() (
    _owned_pid="$1"
    _owned_config="$2"
    if magicnet_singbox_pid_live "$_owned_pid"; then
        _owned_live_rc=0
    else
        _owned_live_rc=$?
    fi
    [ "$_owned_live_rc" -ne 2 ] || return 2
    [ "$_owned_live_rc" -eq 0 ] || return 1
    [ -x "${MODDIR}/bin/sing-box" ] || return 2
    _owned_expected=$(readlink -f "${MODDIR}/bin/sing-box" 2>/dev/null) || return 2
    _owned_proc_root="${MAGICNET_SINGBOX_PROC_ROOT:-/proc}"
    if command -v magicnet_effective_proc_root >/dev/null 2>&1; then
        _owned_proc_root="$(magicnet_effective_proc_root "$_owned_proc_root")"
    fi
    _owned_proc_dir="$_owned_proc_root/$_owned_pid"
    _owned_comm="$(magicnet_proc_comm "$_owned_pid" "$_owned_proc_root")" || {
        [ -d "$_owned_proc_dir" ] && return 2
        return 1
    }
    [ "$_owned_comm" = sing-box ] || return 1
    _owned_exe_link=$(readlink "$_owned_proc_dir/exe" 2>/dev/null || true)
    _owned_exe_visible=0
    _owned_exe_match=0
    if [ -n "$_owned_exe_link" ]; then
        _owned_exe_path=${_owned_exe_link% (deleted)}
        _owned_exe_visible=1
        [ "$_owned_exe_path" = "$_owned_expected" ] && _owned_exe_match=1
    fi
    _owned_argv=$(magicnet_proc_query_temp_create) || return 2
    magicnet_proc_cmdline_lines "$_owned_pid" "$_owned_proc_root" >"$_owned_argv" 2>/dev/null
    _owned_argv_rc=$?
    if [ "$_owned_argv_rc" -ne 0 ]; then
        rm -f "$_owned_argv"
        [ -d "$_owned_proc_dir" ] && return 2
        return 1
    fi

    _argv_count=0
    _argv1=
    _argv2=
    _argv3=
    _argv4=
    _argv5=
    _argv6=
    _argv7=
    while IFS= read -r _argv_arg || [ -n "$_argv_arg" ]; do
        _argv_count=$((_argv_count + 1))
        case "$_argv_count" in
        1) _argv1="$_argv_arg" ;;
        2) _argv2="$_argv_arg" ;;
        3) _argv3="$_argv_arg" ;;
        4) _argv4="$_argv_arg" ;;
        5) _argv5="$_argv_arg" ;;
        6) _argv6="$_argv_arg" ;;
        7) _argv7="$_argv_arg" ;;
        *) _argv_count=8; break ;;
        esac
    done <"$_owned_argv"
    rm -f "$_owned_argv"

    _argv_direct=0
    if [ "$_argv_count" -eq 6 ] &&
        { [ "$_argv1" = "$_owned_expected" ] ||
            [ "$_argv1" = "${MODDIR}/bin/sing-box" ] ||
            [ "$_argv1" = sing-box ]; } &&
        [ "$_argv2" = run ] && [ "$_argv3" = -c ] &&
        [ "$_argv4" = "$_owned_config" ] && [ "$_argv5" = -D ] &&
        [ "$_argv6" = "${_owned_config%/*}" ]; then
        _argv_direct=1
    fi
    _argv_wrapper=0
    case "${_argv1##*/}" in
    sh | ash | dash | bash | ksh | mksh)
        if [ "$_argv_count" -eq 7 ] &&
            { [ "$_argv2" = "$_owned_expected" ] ||
                [ "$_argv2" = "${MODDIR}/bin/sing-box" ]; } &&
            [ "$_argv3" = run ] && [ "$_argv4" = -c ] &&
            [ "$_argv5" = "$_owned_config" ] && [ "$_argv6" = -D ] &&
            [ "$_argv7" = "${_owned_config%/*}" ]; then
            _argv_wrapper=1
        fi
        ;;
    esac
    # Some Android launchers publish argv as `sing-box sing-box run ...` while
    # hiding /proc/<pid>/exe. Accept only that complete, position-anchored form.
    _argv_compat=0
    if [ "$_argv_count" -eq 7 ] && [ "$_argv1" = sing-box ] &&
        [ "$_argv2" = sing-box ] && [ "$_argv3" = run ] &&
        [ "$_argv4" = -c ] && [ "$_argv5" = "$_owned_config" ] &&
        [ "$_argv6" = -D ] && [ "$_argv7" = "${_owned_config%/*}" ]; then
        _argv_compat=1
    fi
    _owned_rc=1
    if { [ "$_argv_direct" -eq 1 ] || [ "$_argv_wrapper" -eq 1 ] ||
        [ "$_argv_compat" -eq 1 ]; } && {
        [ "$_owned_exe_match" -eq 1 ] || [ "$_argv_wrapper" -eq 1 ] ||
            { [ "$_owned_exe_visible" -eq 0 ] &&
                { [ "$_argv_direct" -eq 1 ] || [ "$_argv_compat" -eq 1 ]; }; }
    }; then
        _owned_rc=0
    fi
    unset _owned_pid _owned_config _owned_live_rc _owned_expected _owned_proc_root
    unset _owned_proc_dir _owned_comm _owned_exe_link _owned_exe_visible
    unset _owned_exe_match _owned_exe_path _owned_argv _owned_argv_rc
    unset _argv_count _argv1 _argv2 _argv3 _argv4 _argv5 _argv6 _argv7
    unset _argv_arg _argv_direct _argv_wrapper _argv_compat
    return "$_owned_rc"
)

magicnet_singbox_owned_pids_to_file() (
    _owned_list_config="$1"
    _owned_list_output="$2"
    [ -f "$_owned_list_output" ] && [ ! -L "$_owned_list_output" ] || return 2
    chmod 600 "$_owned_list_output" 2>/dev/null || return 2
    : >"$_owned_list_output" || return 2
    _owned_list_candidates=$(magicnet_proc_query_temp_create) || return 2
    if magicnet_singbox_pids_to_file "$_owned_list_candidates"; then
        _owned_list_lookup_rc=0
    else
        _owned_list_lookup_rc=$?
    fi
    case "$_owned_list_lookup_rc" in
    1)
        rm -f "$_owned_list_candidates"
        return 1
        ;;
    0) ;;
    *)
        rm -f "$_owned_list_candidates"
        return 2
        ;;
    esac
    _owned_list_found=0
    _owned_list_loop_rc=0
    while IFS= read -r _owned_list_pid; do
        if magicnet_singbox_pid_owned "$_owned_list_pid" "$_owned_list_config"; then
            _owned_list_pid_rc=0
        else
            _owned_list_pid_rc=$?
        fi
        case "$_owned_list_pid_rc" in
        0)
            if printf '%s\n' "$_owned_list_pid" >>"$_owned_list_output"; then
                _owned_list_found=1
            else
                _owned_list_loop_rc=2
                break
            fi
            ;;
        1) ;;
        *)
            _owned_list_loop_rc=2
            break
            ;;
        esac
    done <"$_owned_list_candidates"
    rm -f "$_owned_list_candidates"
    if [ "$_owned_list_loop_rc" -eq 2 ]; then
        : >"$_owned_list_output" 2>/dev/null || true
        return 2
    fi
    _owned_list_rc=1
    [ "$_owned_list_found" -eq 0 ] || _owned_list_rc=0
    unset _owned_list_config _owned_list_output _owned_list_candidates
    unset _owned_list_lookup_rc _owned_list_found _owned_list_pid _owned_list_pid_rc
    return "$_owned_list_rc"
)

magicnet_singbox_owned_pids() (
    _owned_emit=$(magicnet_proc_query_temp_create) || return 2
    if magicnet_singbox_owned_pids_to_file "$1" "$_owned_emit"; then
        _owned_emit_rc=0
    else
        _owned_emit_rc=$?
    fi
    if [ "$_owned_emit_rc" -eq 0 ]; then
        while IFS= read -r _owned_emit_pid; do
            printf '%s\n' "$_owned_emit_pid"
        done <"$_owned_emit"
    fi
    rm -f "$_owned_emit"
    unset _owned_emit _owned_emit_pid
    return "$_owned_emit_rc"
)

magicnet_singbox_is_running() (
    _running_config="${1:-$(magicnet_singbox_subscription_config_file)}"
    _running_pids=$(magicnet_proc_query_temp_create) || return 2
    if magicnet_singbox_owned_pids_to_file "$_running_config" "$_running_pids"; then
        _running_rc=0
    else
        _running_rc=$?
    fi
    rm -f "$_running_pids"
    unset _running_config _running_pids
    return "$_running_rc"
)


magicnet_singbox_owned_ready() {
    _ready_owned_config="$1"
    _ready_owned_pids=$(magicnet_proc_query_temp_create) || return 2
    if magicnet_singbox_owned_pids_to_file "$_ready_owned_config" "$_ready_owned_pids"; then
        _ready_lookup_rc=0
    else
        _ready_lookup_rc=$?
    fi
    case "$_ready_lookup_rc" in
    1)
        rm -f "$_ready_owned_pids"
        return 1
        ;;
    0) ;;
    *)
        rm -f "$_ready_owned_pids"
        return 2
        ;;
    esac
    _ready_api_expected=0
    _ready_found=0
    magicnet_singbox_config_has_clash_api "$_ready_owned_config" && _ready_api_expected=1
    while IFS= read -r _ready_owned_pid; do
        if [ "$_ready_api_expected" -eq 0 ] || {
            magicnet_singbox_listener_owned "$_ready_owned_pid" &&
                magicnet_singbox_runtime_curl -fsS --max-time 1 "$(magicnet_singbox_api_endpoint)/version" 2>/dev/null |
                grep -q '"version"'
        }; then
            _ready_found=1
            break
        fi
    done <"$_ready_owned_pids"
    rm -f "$_ready_owned_pids"
    _ready_rc=1
    [ "$_ready_found" -eq 0 ] || _ready_rc=0
    unset _ready_owned_config _ready_api_expected _ready_owned_pid _ready_found
    return "$_ready_rc"
}

magicnet_singbox_supervisor_restore() {
    # Never give a stopped/unknown generation workers that could revive it.
    if magicnet_kernel_running; then _restore_core_rc=0; else _restore_core_rc=$?; fi
    case "$_restore_core_rc" in 0) ;; 1) return 0 ;; *) return 2 ;; esac
    _restore_fswatch_active="${1:-${_owned_fswatch_active:-0}}"
    # Reuse the normal configured set, including Wi-Fi/hotspot/refresh. Every
    # caller holding the config lock must defer this until after lock release.
    if magicnet_supervisors_start "$_restore_fswatch_active"; then
        _restore_rc=0
    else
        _restore_rc=$?
        unset _restore_fswatch_active
        return "$_restore_rc"
    fi
    [ "$_restore_fswatch_active" -eq 1 ] || {
        unset _restore_fswatch_active
        return 0
    }
    magicnet_fswatch_status >/dev/null 2>&1
    _restore_rc=$?
    unset _restore_fswatch_active
    return "$_restore_rc"
}

magicnet_singbox_ensure_start_owned() {
    _owned_config="$1"
    # Runtime activation always uses the published canonical configuration;
    # candidate paths are validated/materialized before reaching this point.
    [ "$_owned_config" = "${MODDIR}/.config/sing-box/config.json" ] || return 2
    _owned_binary="${MODDIR}/bin/sing-box"
    _owned_start_pids=$(magicnet_proc_query_temp_create) || return 2
    if magicnet_singbox_owned_pids_to_file "$_owned_config" "$_owned_start_pids"; then
        _owned_start_lookup_rc=0
    else
        _owned_start_lookup_rc=$?
    fi
    rm -f "$_owned_start_pids"
    case "$_owned_start_lookup_rc" in
    1) ;;
    0) return 1 ;;
    *) return 2 ;;
    esac
    [ -x "$_owned_binary" ] || return 1
    magicnet_singbox_api_listener_exists && return 1
    if magicnet_core_launch magicnet_singbox_wait_owned_ready "$_owned_config"; then
        return 0
    fi
    # Readiness failure still needs graceful teardown. Never leave a rejected
    # TERM or an unresolved generation behind for the journal's next restart.
    if ! magicnet_singbox_stop_owned_config "$_owned_config"; then
        return 2
    fi
    return 1
}

magicnet_singbox_wait_owned_ready() (
    _wait_owned_config="$1"
    _wait_owned_seconds="${MAGICNET_SUB_READY_TIMEOUT:-15}"
    case "$_wait_owned_seconds" in '' | *[!0-9]* | 0*) _wait_owned_seconds=15 ;; esac
    if [ "${#_wait_owned_seconds}" -gt 3 ] || [ "$_wait_owned_seconds" -gt 180 ]; then
        _wait_owned_seconds=180
    fi
    _wait_owned_deadline=$(($(date +%s) + _wait_owned_seconds))
    while [ "$(date +%s)" -lt "$_wait_owned_deadline" ]; do
        if magicnet_singbox_owned_ready "$_wait_owned_config"; then
            return 0
        else
            _wait_owned_rc=$?
        fi
        [ "$_wait_owned_rc" -eq 1 ] || return 2
        sleep 1 || return 2
    done
    return 1
)

magicnet_singbox_signal_pids_file() (
    _signal_file="$1"
    _signal_number="$2"
    _signal_config="$3"
    _signal_probe=
    trap '[ -z "$_signal_probe" ] || rm -f "$_signal_probe"' EXIT
    [ -f "$_signal_file" ] && [ ! -L "$_signal_file" ] || return 2
    case "$_signal_number" in 15 | 9) ;; *) return 2 ;; esac
    while IFS= read -r _signal_pid; do
        magicnet_pid_valid "$_signal_pid" || return 2
        if kill "-$_signal_number" "$_signal_pid" 2>/dev/null; then
            continue
        fi
        # Match the normal lifecycle's signal contract without importing
        # kamfw into the isolated subscription loader. ESRCH-like races are
        # harmless only after a complete query proves this target disappeared.
        [ -n "$_signal_probe" ] ||
            _signal_probe=$(magicnet_proc_query_temp_create) || return 2
        if magicnet_singbox_owned_pids_to_file "$_signal_config" "$_signal_probe"; then
            if grep -Fx "$_signal_pid" "$_signal_probe" >/dev/null 2>&1; then
                :
            else
                _signal_probe_rc=$?
                [ "$_signal_probe_rc" -ne 1 ] || continue
            fi
        else
            _signal_probe_rc=$?
            [ "$_signal_probe_rc" -ne 1 ] || continue
        fi
        return 2
    done <"$_signal_file"
)

# Refresh the destination until the owned set is empty or the deadline passes.
# The return code remains tri-state: 0=still found at deadline, 1=empty,
# 2=indeterminate. A failed lookup is never accepted as successful shutdown.
magicnet_singbox_wait_owned_state() {
    _wait_config="$1"
    _wait_output="$2"
    _wait_deadline="$3"
    while :; do
        if magicnet_singbox_owned_pids_to_file "$_wait_config" "$_wait_output"; then
            _wait_rc=0
        else
            _wait_rc=$?
        fi
        case "$_wait_rc" in
        1) return 1 ;;
        0)
            [ "$(date +%s)" -lt "$_wait_deadline" ] || return 0
            sleep 1 || return 2
            ;;
        *) return 2 ;;
        esac
    done
}

# Restart and failed-start cleanup must use the same signal/wait semantics.
# Keep the initial set separate so a replacement never inherits an expired
# generation's KILL deadline. Snapshots and scratch stay private to this subshell.
magicnet_singbox_stop_owned_config() (
    _stop_config="$1"
    _stop_initial=$(magicnet_proc_query_temp_create) || return 2
    _stop_live=$(magicnet_proc_query_temp_create) || {
        rm -f "$_stop_initial"
        return 2
    }
    trap 'rm -f "$_stop_initial" "$_stop_live"' EXIT
    if magicnet_singbox_owned_pids_to_file "$_stop_config" "$_stop_initial"; then
        _stop_rc=0
    else
        _stop_rc=$?
    fi
    case "$_stop_rc" in
    0) ;;
    1) return 0 ;;
    *) return 2 ;;
    esac
    magicnet_singbox_signal_pids_file "$_stop_initial" 15 "$_stop_config" || return 2
    _stop_deadline=$(($(date +%s) + ${MAGICNET_SUB_STOP_TIMEOUT:-10}))
    if magicnet_singbox_wait_owned_state \
        "$_stop_config" "$_stop_live" "$_stop_deadline"; then
        _stop_rc=0
    else
        _stop_rc=$?
    fi
    case "$_stop_rc" in
    0) ;;
    1) return 0 ;;
    *) return 2 ;;
    esac
    while IFS= read -r _stop_pid; do
        grep -Fx "$_stop_pid" "$_stop_initial" >/dev/null 2>&1 || return 2
    done <"$_stop_live"
    magicnet_singbox_signal_pids_file "$_stop_live" 9 "$_stop_config" || return 2
    _stop_deadline=$(($(date +%s) + ${MAGICNET_SUB_KILL_TIMEOUT:-3}))
    if magicnet_singbox_wait_owned_state \
        "$_stop_config" "$_stop_live" "$_stop_deadline"; then
        return 1
    else
        _stop_rc=$?
    fi
    [ "$_stop_rc" -eq 1 ] || return 2
    return 0
)

magicnet_singbox_stop_owned_after_failure() {
    # The core owns its TUN/TC teardown. This standalone loader cannot prove
    # that a lingering magicnet0 belongs to the stopped generation; eBPF does
    # not own that interface at all. Preserve unknown external resources.
    magicnet_singbox_stop_owned_config "$1"
}

magicnet_singbox_reset_bootstrap_cache() {
    _bootstrap_config="$1"
    _bootstrap_cache_path=$(jq -er '
      .experimental.cache_file
      | select(.enabled == true)
      | (.path // "cache.db")
    ' "$_bootstrap_config" 2>/dev/null) || return 0

    # Only the packaged cache basename belongs to MagicNet. Never follow a
    # custom path from a user-edited config.
    [ "$_bootstrap_cache_path" = cache.db ] || {
        unset _bootstrap_config _bootstrap_cache_path
        return 0
    }
    _bootstrap_cache_dir=${_bootstrap_config%/*}
    [ "$_bootstrap_cache_dir" != "$_bootstrap_config" ] || _bootstrap_cache_dir=.
    rm -f "$_bootstrap_cache_dir"/cache.db \
        "$_bootstrap_cache_dir"/cache.db-wal \
        "$_bootstrap_cache_dir"/cache.db-shm \
        "$_bootstrap_cache_dir"/cache.db-journal
    _bootstrap_cache_rc=$?
    unset _bootstrap_config _bootstrap_cache_path _bootstrap_cache_dir
    return "$_bootstrap_cache_rc"
}

magicnet_singbox_restart_owned() {
    _owned_config="$1"
    _owned_fswatch_active="${MAGICNET_SUB_FSWATCH_WAS_ACTIVE:-0}"
    if [ -z "${MAGICNET_SUB_FSWATCH_WAS_ACTIVE+x}" ]; then
        magicnet_fswatch_status >/dev/null 2>&1 && _owned_fswatch_active=1
    fi

    # Establish an authoritative owned-process set before touching DNS, TUN,
    # supervisors, or any process. An indeterminate lookup leaves the complete
    # running generation unchanged and must not be treated as an empty set.
    if magicnet_singbox_stop_owned_config "$_owned_config"; then
        _owned_query_rc=0
    else
        _owned_query_rc=$?
    fi
    case "$_owned_query_rc" in
    0) ;;
    2)
        warn "sing-box stop state is indeterminate; preserving TUN, DNS rules, and supervisors"
        return 2
        ;;
    *)
        warn "sing-box did not stop before the bounded restart deadline"
        return 1
        ;;
    esac
    # A listener with no authoritatively owned process is not safe to replace.
    if magicnet_singbox_api_listener_exists; then
        warn "sing-box API listener ownership is unknown; restart aborted"
        return 2
    fi

    # Only now is the old core definitely absent. Keep all network policy and
    # supervisor state intact throughout discovery and stop-wait uncertainty.
    if [ "${MAGICNET_SUB_DEFER_SUPERVISORS_RESTORE:-0}" -eq 1 ]; then
        # Set before the first worker mutation so signal cleanup can restore
        # the complete set even when fswatch was off. Latch its original active
        # state across a failed activation followed by journal rollback.
        MAGICNET_SUB_SUPERVISORS_RESTORE_PENDING=1
        [ "$_owned_fswatch_active" -ne 1 ] || MAGICNET_SUB_FSWATCH_RESTORE_PENDING=1
    fi
    _owned_cleanup_rc=0
    magicnet_supervisors_stop_workers >/dev/null 2>&1 || _owned_cleanup_rc=$?
    if [ "$_owned_cleanup_rc" -eq 0 ]; then
        # Hotspot policy already reconciles after startup and in its watcher.
        # Preserve its ownership checks and warning, but do not leave the core
        # stopped solely because this independent cleanup could not finish.
        magicnet_hotspot_route_cleanup >/dev/null 2>&1 ||
            warn "Hotspot route cleanup is incomplete; post-start reconciliation will retry"
    fi
    magicnet_disable_dns_capture >/dev/null 2>&1 ||
        { warn "Failed to clear DNS capture before subscription restart"; [ "$_owned_cleanup_rc" -ne 0 ] || _owned_cleanup_rc=1; }
    magicnet_disable_dns_leak_guard >/dev/null 2>&1 ||
        { warn "Failed to clear DNS leak guard before subscription restart"; [ "$_owned_cleanup_rc" -ne 0 ] || _owned_cleanup_rc=1; }
    # The listener is gone. Even a supervisor failure must not skip independent
    # interception cleanup and strand apps behind a dead local DNS port.
    [ "$_owned_cleanup_rc" -eq 0 ] || return "$_owned_cleanup_rc"

    _restart_rc=0
    if [ "${MAGICNET_SUB_RESET_BOOTSTRAP_CACHE:-0}" = 1 ]; then
        magicnet_singbox_reset_bootstrap_cache "$_owned_config" || _restart_rc=1
    fi
    if [ "$_restart_rc" -eq 0 ]; then
        if magicnet_singbox_ensure_start_owned "$_owned_config"; then
            _restart_rc=0
        else
            _restart_rc=$?
        fi
        if [ "$_restart_rc" -eq 0 ]; then
            # The core is started outside magicnet_start_kernel, so its normal
            # post-start network phase does not run automatically here. DNS
            # interception and the TUN/app policy must be rebuilt while the
            # subscription transaction still owns the config lock.
            _post_start_rc=0
            magicnet_reapply_post_start_policy || _post_start_rc=1
            if [ "$_post_start_rc" -ne 0 ]; then
                magicnet_disable_dns_capture >/dev/null 2>&1 || true
                magicnet_disable_dns_leak_guard >/dev/null 2>&1 || true
                _restart_rc=1
                magicnet_singbox_stop_owned_after_failure "$_owned_config" || _restart_rc=$?
            else
                magicnet_singbox_record_runtime_fingerprint ||
                    warn "Failed to record the running sing-box configuration fingerprint"
            fi
        fi
        unset _post_start_rc
    fi
    if [ "${MAGICNET_SUB_DEFER_SUPERVISORS_RESTORE:-0}" -ne 1 ]; then
        magicnet_singbox_supervisor_restore "$_owned_fswatch_active" || _restart_rc=1
    fi
    unset _owned_query_rc _owned_cleanup_rc
    return "$_restart_rc"
}

magicnet_singbox_restart_if_running() {
    _config_file=$(magicnet_singbox_subscription_config_file)
    magicnet_singbox_restart_owned "$_config_file"
}

magicnet_singbox_google_works() {
    magicnet_singbox_runtime_curl -fsSI --max-time "${MAGICNET_GOOGLE_TEST_MAX_TIME:-15}" \
        -x http://127.0.0.1:7892 \
        https://www.google.com >/dev/null 2>&1
}

magicnet_singbox_verify_subscription_ready() {
    if magicnet_singbox_is_running "$(magicnet_singbox_subscription_config_file)"; then
        _verify_running_rc=0
    else
        _verify_running_rc=$?
    fi
    if [ "$_verify_running_rc" -eq 0 ]; then
        magicnet_singbox_restart_if_running || {
            error "sing-box restart failed after subscription update"
            return 1
        }
        magicnet_singbox_api_has_nodes || {
            warn "sing-box API did not expose proxy nodes; generated config contains nodes"
        }
        magicnet_singbox_google_works || {
            warn "sing-box proxy test failed: https://www.google.com is not reachable"
        }
        return 0
    fi
    if [ "$_verify_running_rc" -eq 2 ]; then
        error "sing-box process state is indeterminate; subscription activation aborted"
        return 2
    fi

    magicnet_singbox_config_has_nodes || {
        error "sing-box generated config contains no proxy nodes"
        return 1
    }
}
