# Only this numeric allowlist survives the response. Raw headers can contain
# cookies or credentials and must never be saved in the generation or logs.
magicnet_singbox_parse_subscription_usage() {
    LC_ALL=C awk -v updated="$(date +%s)" '
      function reset() { for (key in values) delete values[key]; for (key in seen) delete seen[key] }
      function number(key) { return seen[key] == 1 && values[key] ~ /^[0-9]+$/ && length(values[key]) <= 16 && values[key] + 0 <= 9007199254740991 ? sprintf("%.0f", values[key] + 0) : "null" }
      {
        bytes += length($0) + 1
        sub(/\r$/, "")
        if ($0 ~ /^HTTP\/[0-9.]+ [0-9][0-9][0-9]/) { reset(); status = $2; ended = 0; next }
        if ($0 == "") { ended = 1; next }
        if (ended || tolower($0) !~ /^subscription-userinfo[ \t]*:/) next
        sub(/^[^:]*:[ \t]*/, "")
        count = split($0, fields, ";")
        for (i = 1; i <= count; i++) {
          if (split(fields[i], pair, "=") != 2) continue
          key = tolower(pair[1]); gsub(/^[ \t]+|[ \t]+$/, "", key)
          if (key !~ /^(upload|download|total|expire)$/) continue
          value = pair[2]; gsub(/^[ \t]+|[ \t]+$/, "", value)
          seen[key]++; values[key] = value
        }
      }
      END {
        if (bytes > 65536 || status !~ /^2[0-9][0-9]$/ || !ended) reset()
        expiry = number("expire"); if (expiry == "0") expiry = "null"
        printf "{\"state\":\"fresh\",\"upload_bytes\":%s,\"download_bytes\":%s,\"total_bytes\":%s,\"expire_epoch\":%s,\"updated_epoch\":%.0f}\n", number("upload"), number("download"), number("total"), expiry, updated
      }'
}

magicnet_singbox_cache_subscription_usage() (
    _usage_source="$1"
    _usage_target="$2"
    if [ -s "$_usage_source" ]; then
        jq -ce '.state = "cached"' "$_usage_source" >"${_usage_target}.tmp" 2>/dev/null ||
            printf '%s\n' '{"state":"cached"}' >"${_usage_target}.tmp"
    else
        printf '%s\n' '{"state":"cached"}' >"${_usage_target}.tmp"
    fi
    if ! mv -f "${_usage_target}.tmp" "$_usage_target"; then
        rm -f "${_usage_target}.tmp" "$_usage_target" 2>/dev/null || true
        return 1
    fi
)

magicnet_singbox_use_cached_subscription() {
    _source_file="$1"
    _cache_file="$2"
    _identity_file="$3"
    _expected_identity="$4"
    if [ "${MAGICNET_SUB_REQUIRE_FRESH:-0}" = "1" ]; then
        error "Subscription download failed and fresh subscription is required"
        return 1
    fi
    if [ -s "$_source_file" ]; then
        warn "Using staged subscription source"
        magicnet_singbox_cache_subscription_usage "${_source_file}.usage.json" "${_source_file}.usage.json" || return 1
        return 0
    fi
    if [ -n "$_cache_file" ] && [ -s "$_cache_file" ] &&
        [ -n "$_identity_file" ] && [ -s "$_identity_file" ] &&
        [ -n "$_expected_identity" ] &&
        [ "$(sed -n '1p' "$_identity_file" 2>/dev/null)" = "$_expected_identity" ]; then
        warn "Using identity-verified subscription cache"
        if ! cp "$_cache_file" "$_source_file"; then
            rm -f "$_source_file" 2>/dev/null || true
            return 1
        fi
        magicnet_singbox_cache_subscription_usage "${_cache_file}.usage.json" "${_source_file}.usage.json" || return 1
        return 0
    fi
    return 1
}

# A single per-subscription response limit. Keep this fixed so scheduled
# refreshes cannot be expanded through an environment override.
MAGICNET_SUB_MAX_RESPONSE_BYTES=8388608
MAGICNET_SUB_RESOLVE_TIMEOUT=10
# Used once, only for a 403 under the default curl User-Agent (issue #434).
MAGICNET_SUB_FALLBACK_USER_AGENT=clash.meta

magicnet_singbox_subscription_trust_configured() {
    [ -n "${MODDIR:-}" ] && {
        [ -e "${MODDIR}/.config/sing-box/subscription-trust.list" ] ||
            [ -L "${MODDIR}/.config/sing-box/subscription-trust.list" ]
    }
}

magicnet_singbox_subscription_hostname_valid() (
    _subscription_hostname="$1"
    case "$_subscription_hostname" in
        '' | .* | *. | *[!ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-]* | *..*) return 1 ;;
    esac
    [ "${#_subscription_hostname}" -le 253 ] || return 1
    _subscription_hostname_ifs=$IFS
    IFS=.
    # shellcheck disable=SC2086 # the hostname was restricted to DNS-label characters above
    set -- $_subscription_hostname
    IFS=$_subscription_hostname_ifs
    for _subscription_label in "$@"; do
        [ -n "$_subscription_label" ] && [ "${#_subscription_label}" -le 63 ] || return 1
        case "$_subscription_label" in -* | *-) return 1 ;; esac
    done
)

magicnet_singbox_subscription_parse_authority() {
    _subscription_url="$1"
    _subscription_scheme=${_subscription_url%%://*}
    case "$_subscription_scheme" in
        [hH][tT][tT][pP][sS]) _subscription_scheme=https; _subscription_default_port=443 ;;
        [hH][tT][tT][pP]) _subscription_scheme=http; _subscription_default_port=80 ;;
        *) return 1 ;;
    esac
    _subscription_rest=${_subscription_url#*://}
    case "$_subscription_url" in *[[:space:][:cntrl:]]* | *\\*) return 1 ;; esac
    _subscription_authority=${_subscription_rest%%/*}
    _subscription_authority=${_subscription_authority%%\?*}
    _subscription_authority=${_subscription_authority%%\#*}
    [ -n "$_subscription_authority" ] || return 1
    case "$_subscription_authority" in *@* | *:) return 1 ;; esac

    case "$_subscription_authority" in
        \[* )
            _subscription_after_open=${_subscription_authority#\[}
            _subscription_host=${_subscription_after_open%%\]*}
            [ "$_subscription_host" != "$_subscription_after_open" ] || return 1
            _subscription_suffix=${_subscription_after_open#*\]}
            case "$_subscription_suffix" in ''|:[0-9]*) ;; *) return 1 ;; esac
            _subscription_port=${_subscription_suffix#:}
            case "$_subscription_host" in *[!0-9A-Fa-f:.]*|'') return 1 ;; esac
            ;;
        *)
            case "$_subscription_authority" in
                *:*)
                    _subscription_host=${_subscription_authority%:*}
                    _subscription_port=${_subscription_authority##*:}
                    case "$_subscription_host" in *:*) return 1 ;; esac
                    ;;
                *)
                    _subscription_host=$_subscription_authority
                    _subscription_port=
                    ;;
            esac
            magicnet_singbox_subscription_hostname_valid "$_subscription_host" || return 1
            ;;
    esac
    if [ -n "$_subscription_port" ]; then
        case "$_subscription_port" in *[!0-9]*) return 1 ;; esac
        [ "$_subscription_port" -ge 1 ] 2>/dev/null &&
            [ "$_subscription_port" -le 65535 ] 2>/dev/null || return 1
    else
        _subscription_port=$_subscription_default_port
    fi
}

magicnet_singbox_percent_encode_url_suffix() (
    _suffix_input="$1"
    command -v od >/dev/null 2>&1 || return 1
    printf '%s' "$_suffix_input" | LC_ALL=C od -An -tu1 -v | LC_ALL=C awk '
      { for (i = 1; i <= NF; i++) {
          byte = $i + 0
          if (byte >= 128) printf "%%%02X", byte
          else printf "%c", byte
        }
      }
    '
)

magicnet_singbox_normalize_subscription_url() (
    _normalize_raw="$1"
    _normalize_url=$(printf '%s' "$_normalize_raw" | sed 's/[[:space:]]*#.*$//; s/^[[:space:]]*//; s/[[:space:]]*$//')
    [ -n "$_normalize_url" ] || return 1
    magicnet_singbox_subscription_parse_authority "$_normalize_url" || return 1
    if [ "$_subscription_scheme" = http ] || magicnet_singbox_subscription_trust_configured; then
        [ -n "${MODDIR:-}" ] || return 1
        timeout "$MAGICNET_SUB_RESOLVE_TIMEOUT" "${MODDIR}/cli" sub check-source \
            "$_subscription_scheme" "$_subscription_host" "$_subscription_port" >/dev/null 2>&1 || return 1
    fi

    _normalize_host=$(printf '%s' "$_subscription_host" | LC_ALL=C tr '[:upper:]' '[:lower:]')
    case "$_normalize_host" in *:*) _normalize_host="[$_normalize_host]" ;; esac
    _normalize_rest=${_normalize_url#*://}
    case "$_normalize_rest" in
    *\?*)
        _normalize_before_query=${_normalize_rest%%\?*}
        _normalize_query="?${_normalize_rest#*\?}"
        case "$_normalize_before_query" in
        */*) _normalize_path="/${_normalize_before_query#*/}" ;;
        *) _normalize_path=/ ;;
        esac
        _normalize_suffix="${_normalize_path}${_normalize_query}"
        ;;
    */*) _normalize_suffix="/${_normalize_rest#*/}" ;;
    *) _normalize_suffix=/ ;;
    esac
    _normalize_suffix=$(magicnet_singbox_percent_encode_url_suffix "$_normalize_suffix") || return 1

    if [ "$_subscription_port" -eq "$_subscription_default_port" ] 2>/dev/null; then
        _normalize_port=
    else
        _normalize_port=$(awk -v port="$_subscription_port" 'BEGIN { printf "%d", port + 0 }')
        _normalize_port=":$_normalize_port"
    fi
    printf '%s://%s%s%s\n' "$_subscription_scheme" "$_normalize_host" "$_normalize_port" "$_normalize_suffix"
)

magicnet_singbox_public_ipv4() {
    _subscription_ipv4="$1"
    case "$_subscription_ipv4" in *[!0-9.]*|*..*|.*|*.) return 1 ;; esac
    _subscription_old_ifs=$IFS
    IFS=.
    # shellcheck disable=SC2086 # splitting the already character-checked IPv4 octets
    set -- $_subscription_ipv4
    IFS=$_subscription_old_ifs
    [ "$#" -eq 4 ] || return 1
    for _subscription_octet in "$@"; do
        [ "$_subscription_octet" -ge 0 ] 2>/dev/null &&
            [ "$_subscription_octet" -le 255 ] 2>/dev/null || return 1
    done
    _subscription_first=$1
    _subscription_second=$2
    _subscription_third=$3
    [ "$_subscription_first" -ne 0 ] &&
        [ "$_subscription_first" -ne 10 ] &&
        [ "$_subscription_first" -ne 127 ] &&
        [ "$_subscription_first" -lt 224 ] || return 1
    [ "$_subscription_first" -ne 100 ] ||
        { [ "$_subscription_second" -lt 64 ] || [ "$_subscription_second" -gt 127 ]; } || return 1
    [ "$_subscription_first" -ne 169 ] || [ "$_subscription_second" -ne 254 ] || return 1
    [ "$_subscription_first" -ne 172 ] ||
        { [ "$_subscription_second" -lt 16 ] || [ "$_subscription_second" -gt 31 ]; } || return 1
    if [ "$_subscription_first" -eq 192 ]; then
        case "$_subscription_second/$_subscription_third" in
            0/*|2/*|168/*|31/196|52/193|88/99|175/48) return 1 ;;
        esac
    fi
    [ "$_subscription_first" -ne 198 ] ||
        {
            {
                [ "$_subscription_second" -lt 18 ] ||
                [ "$_subscription_second" -gt 19 ];
            } && [ "$_subscription_second" -ne 51 ];
        } || return 1
    [ "$_subscription_first" -ne 203 ] ||
        [ "$_subscription_second" -ne 0 ] ||
        [ "$_subscription_third" -ne 113 ] || return 1
}

magicnet_singbox_public_ipv6() (
    _subscription_ipv6="$1"
    case "$_subscription_ipv6" in *:*) ;; *) return 1 ;; esac
    case "$_subscription_ipv6" in *[!0-9A-Fa-f:]*|'') return 1 ;; esac

    _subscription_left=
    _subscription_right=
    _subscription_count=0
    _subscription_left_values=
    _subscription_right_values=
    _subscription_values=
    case "$_subscription_ipv6" in
        *::*)
            _subscription_left=${_subscription_ipv6%%::*}
            _subscription_right=${_subscription_ipv6#*::}
            case "$_subscription_left" in *::*|:*|*:) return 1 ;; esac
            case "$_subscription_right" in *::*|:*|*:) return 1 ;; esac
            if [ -n "$_subscription_left" ]; then
                _subscription_old_ifs=$IFS
                IFS=:
                # shellcheck disable=SC2086 # splitting character-checked hextets
                set -- $_subscription_left
                IFS=$_subscription_old_ifs
                for _subscription_hextet in "$@"; do
                    [ -n "$_subscription_hextet" ] || return 1
                    [ "${#_subscription_hextet}" -le 4 ] || return 1
                    case "$_subscription_hextet" in *[!0-9A-Fa-f]*) return 1 ;; esac
                    _subscription_value=$(printf '%d' "0x$_subscription_hextet" 2>/dev/null) || return 1
                    if [ -n "$_subscription_left_values" ]; then
                        _subscription_left_values="$_subscription_left_values $_subscription_value"
                    else
                        _subscription_left_values=$_subscription_value
                    fi
                    _subscription_count=$((_subscription_count + 1))
                done
            else
                # A leading `::` compresses zero-valued hextets, so the
                # first address group is zero even when the right side starts
                # with a non-zero group.
                :
            fi
            if [ -n "$_subscription_right" ]; then
                _subscription_old_ifs=$IFS
                IFS=:
                # shellcheck disable=SC2086 # splitting character-checked hextets
                set -- $_subscription_right
                IFS=$_subscription_old_ifs
                for _subscription_hextet in "$@"; do
                    [ -n "$_subscription_hextet" ] || return 1
                    [ "${#_subscription_hextet}" -le 4 ] || return 1
                    case "$_subscription_hextet" in *[!0-9A-Fa-f]*) return 1 ;; esac
                    _subscription_value=$(printf '%d' "0x$_subscription_hextet" 2>/dev/null) || return 1
                    if [ -n "$_subscription_right_values" ]; then
                        _subscription_right_values="$_subscription_right_values $_subscription_value"
                    else
                        _subscription_right_values=$_subscription_value
                    fi
                    _subscription_count=$((_subscription_count + 1))
                done
            fi
            # `::` must compress at least one hextet; eight explicit hextets
            # would make the address overlong rather than compressed.
            [ "$_subscription_count" -lt 8 ] || return 1
            ;;
        *)
            case "$_subscription_ipv6" in :*|*:) return 1 ;; esac
            _subscription_old_ifs=$IFS
            IFS=:
            # shellcheck disable=SC2086 # splitting character-checked hextets
            set -- $_subscription_ipv6
            IFS=$_subscription_old_ifs
            [ "$#" -eq 8 ] || return 1
            for _subscription_hextet in "$@"; do
                [ -n "$_subscription_hextet" ] || return 1
                [ "${#_subscription_hextet}" -le 4 ] || return 1
                case "$_subscription_hextet" in *[!0-9A-Fa-f]*) return 1 ;; esac
                _subscription_value=$(printf '%d' "0x$_subscription_hextet" 2>/dev/null) || return 1
                if [ -n "$_subscription_values" ]; then
                    _subscription_values="$_subscription_values $_subscription_value"
                else
                    _subscription_values=$_subscription_value
                fi
            done
            ;;
    esac

    case "$_subscription_ipv6" in
        *::*)
            _subscription_missing=$((8 - _subscription_count))
            [ "$_subscription_missing" -ge 1 ] || return 1
            _subscription_values=$_subscription_left_values
            _subscription_index=0
            while [ "$_subscription_index" -lt "$_subscription_missing" ]; do
                if [ -n "$_subscription_values" ]; then
                    _subscription_values="$_subscription_values 0"
                else
                    _subscription_values=0
                fi
                _subscription_index=$((_subscription_index + 1))
            done
            if [ -n "$_subscription_right_values" ]; then
                if [ -n "$_subscription_values" ]; then
                    _subscription_values="$_subscription_values $_subscription_right_values"
                else
                    _subscription_values=$_subscription_right_values
                fi
            fi
            ;;
    esac
    _subscription_old_ifs=$IFS
    IFS=' '
    # shellcheck disable=SC2086 # splitting normalized decimal hextet values
    set -- $_subscription_values
    IFS=$_subscription_old_ifs
    [ "$#" -eq 8 ] || return 1
    _subscription_segment1=$1
    _subscription_segment2=$2
    _subscription_segment3=$3
    _subscription_segment4=$4
    _subscription_segment5=$5
    _subscription_segment6=$6
    _subscription_first_value=$_subscription_segment1
    # Unspecified, loopback and IPv4-mapped forms are not usable public
    # subscription endpoints even when their textual shape is valid.
    [ "$_subscription_first_value" -ne 0 ] || return 1
    [ "$_subscription_first_value" -lt 64512 ] || [ "$_subscription_first_value" -gt 65023 ] || return 1
    [ "$_subscription_first_value" -lt 65152 ] || [ "$_subscription_first_value" -gt 65215 ] || return 1
    [ "$_subscription_first_value" -lt 65280 ] || return 1
    # Match the Rust resolver policy for documentation, benchmarking,
    # discard, Teredo, and well-known NAT64 ranges.
    [ "$_subscription_segment1" -eq 256 ] &&
        [ "$_subscription_segment2" -eq 0 ] &&
        [ "$_subscription_segment3" -eq 0 ] &&
        [ "$_subscription_segment4" -eq 0 ] && return 1
    [ "$_subscription_segment1" -eq 100 ] &&
        [ "$_subscription_segment2" -eq 65435 ] &&
        [ "$_subscription_segment3" -eq 0 ] &&
        [ "$_subscription_segment4" -eq 0 ] &&
        [ "$_subscription_segment5" -eq 0 ] &&
        [ "$_subscription_segment6" -eq 0 ] && return 1
    if [ "$_subscription_segment1" -eq 8193 ] && {
        [ "$_subscription_segment2" -eq 0 ] ||
            { [ "$_subscription_segment2" -eq 2 ] && [ "$_subscription_segment3" -eq 0 ]; } ||
            [ "$_subscription_segment2" -eq 3512 ] ||
            { [ "$_subscription_segment2" -ge 16 ] && [ "$_subscription_segment2" -le 31 ]; } ||
            { [ "$_subscription_segment2" -ge 32 ] && [ "$_subscription_segment2" -le 47 ]; }
    }; then
        return 1
    fi
    return 0
)

# Print the address curl should pin. IPv4-mapped IPv6 (::ffff:a.b.c.d) is the
# embedded IPv4 destination; old Android curl also rejects IPv6 --resolve.
magicnet_singbox_subscription_pin_address() {
    case "$1" in
        ::[Ff][Ff][Ff][Ff]:*.*) printf '%s\n' "${1#::[Ff][Ff][Ff][Ff]:}" ;;
        *:*) printf '[%s]\n' "$1" ;;
        *) printf '%s\n' "$1" ;;
    esac
}

magicnet_singbox_public_address() (
    _subscription_address="$1"
    case "$_subscription_address" in
        ::[Ff][Ff][Ff][Ff]:*.*)
            magicnet_singbox_public_ipv4 "${_subscription_address#::[Ff][Ff][Ff][Ff]:}"
            return
            ;;
        *.*)
            _subscription_tail=${_subscription_address##*:}
            magicnet_singbox_public_ipv4 "$_subscription_tail" || return 1
            case "$_subscription_address" in
                *:*) _subscription_address="${_subscription_address%:*}:0:0" ;;
                *) return 0 ;;
            esac
            ;;
    esac
    magicnet_singbox_public_ipv6 "$_subscription_address"
)

# libc getaddrinfo follows the transparent DNS redirect. A stopped core, or a
# leftover redirect from another VPN, then fails every subscription fetch before
# curl runs. Ask a pinned public DoH resolver on port 443 instead. Only the
# operator-submitted hostname is queried, never the path, query, or token. A
# resolver that returned any private address fails the whole lookup; this path
# is only for "no answer". The third argument is the remaining fetch budget.
magicnet_singbox_subscription_resolve_doh() (
    _doh_name=$1
    _doh_port=$2
    _doh_budget=${3:-10}
    case "$_doh_budget" in ''|*[!0-9]*) return 1 ;; esac
    [ "$_doh_budget" -gt 0 ] || return 1
    _doh_curl=$(magicnet_singbox_trusted_curl) || return 1
    _doh_jq="${MODDIR}/bin/jq"
    [ -x "$_doh_jq" ] || return 1
    [ -n "${MODDIR:-}" ] || return 1
    mkdir -p "${MODDIR}/.state" || return 1
    _doh_body="${MODDIR}/.state/subscription-doh.$$"
    umask 077
    trap 'rm -f "$_doh_body"' EXIT
    _doh_deadline=$(($(magicnet_singbox_fetch_clock) + _doh_budget))
    _doh_found=1
    _doh_query() {
        _doh_resolver=$1
        _doh_pins=$2
        _doh_url=$3
        _doh_left=$((_doh_deadline - $(magicnet_singbox_fetch_clock)))
        [ "$_doh_left" -gt 0 ] || return 1
        _doh_connect=$_doh_left
        [ "$_doh_connect" -le 5 ] || _doh_connect=5
        _doh_max=$_doh_left
        [ "$_doh_max" -le 10 ] || _doh_max=10
        rm -f "$_doh_body"
        magicnet_singbox_fetch_curl_env \
            "$_doh_curl" -q -fsS --noproxy '*' --proto '=https' --max-redirs 0 \
            --connect-timeout "$_doh_connect" --max-time "$_doh_max" \
            --max-filesize 65536 \
            --resolve "${_doh_resolver}:443:${_doh_pins}" \
            -H 'accept: application/dns-json' \
            -o "$_doh_body" "$_doh_url" >/dev/null 2>&1 || return 1
        [ -f "$_doh_body" ] && [ ! -L "$_doh_body" ] || return 1
        [ "$(wc -c <"$_doh_body")" -le 65536 ] || return 1
        "$_doh_jq" -r '
            .Answer[]? | select((.type == 1 or .type == 28) and (.data | type == "string")) | .data
        ' "$_doh_body" 2>/dev/null || return 1
    }
    # name, pinned addresses. Return 2 when any answer is not public.
    _doh_try() {
        _doh_resolver=$1
        _doh_pins=$2
        _doh_lines=
        _doh_saw=1
        for _doh_type in A AAAA; do
            _doh_records=$(_doh_query "$_doh_resolver" "$_doh_pins" \
                "https://${_doh_resolver}${3}?name=${_doh_query_name}&type=${_doh_type}") || {
                [ "$_doh_type" = A ] && return 1
                break
            }
            [ -n "$_doh_records" ] || continue
            while IFS= read -r _doh_address; do
                [ -n "$_doh_address" ] || continue
                magicnet_singbox_public_address "$_doh_address" || return 2
                _doh_pin=$(magicnet_singbox_subscription_pin_address "$_doh_address")
                _doh_lines="${_doh_lines}${_doh_name}|${_doh_port}|${_doh_pin}
"
                _doh_saw=0
            done <<EOF
$_doh_records
EOF
        done
        [ "$_doh_saw" -eq 0 ] || return 1
        printf '%s' "$_doh_lines"
    }
    _doh_query_name=$(printf '%s' "$_doh_name" | sed 's/[^ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-]//g')
    [ "$_doh_query_name" = "$_doh_name" ] || return 1
    _doh_try dns.alidns.com "223.5.5.5,223.6.6.6" "/resolve" && _doh_found=0
    _doh_try_rc=$?
    if [ "$_doh_found" -ne 0 ] && [ "$_doh_try_rc" -eq 2 ]; then
        return 1
    fi
    if [ "$_doh_found" -ne 0 ]; then
        _doh_try doh.pub "1.12.12.12,120.53.53.53" "/dns-query" && _doh_found=0
        [ "$?" -ne 2 ] || return 1
    fi
    return "$_doh_found"
)

magicnet_singbox_subscription_resolve_public() {
    _subscription_url="$1"
    magicnet_singbox_subscription_parse_authority "$_subscription_url" || return 1
    [ "$_subscription_scheme" = https ] || return 1
    [ -x "${MODDIR}/cli" ] || return 1
    _subscription_addresses=$(timeout "$MAGICNET_SUB_RESOLVE_TIMEOUT" \
        "${MODDIR}/cli" sub resolve-host "$_subscription_host" "$_subscription_port" 2>/dev/null) || _subscription_addresses=
    if [ -z "$_subscription_addresses" ]; then
        # IP literals are not names a public resolver can usefully answer.
        case "$_subscription_host" in *:*) return 1 ;; esac
        if magicnet_singbox_public_ipv4 "$_subscription_host"; then
            return 1
        fi
        magicnet_singbox_subscription_resolve_doh "$_subscription_host" "$_subscription_port" \
            "${MAGICNET_SUB_DOH_BUDGET:-$MAGICNET_SUB_RESOLVE_TIMEOUT}"
        return
    fi
    while IFS= read -r _subscription_address; do
        magicnet_singbox_public_address "$_subscription_address" || return 1
        _subscription_resolve_address=$(magicnet_singbox_subscription_pin_address "$_subscription_address")
        printf '%s|%s|%s\n' "$_subscription_host" "$_subscription_port" "$_subscription_resolve_address"
    done <<EOF
$_subscription_addresses
EOF
}

# The configured port must be held by this module's sing-box binary. A stale
# config is not proof that the listener is ours.
magicnet_singbox_module_owns_listener() {
    _listen_port=$1
    _listen_v6=$2
    [ -n "${MODDIR:-}" ] && [ -x "${MODDIR}/bin/sing-box" ] || return 1
    _listen_expected=$(readlink -f "${MODDIR}/bin/sing-box" 2>/dev/null) || return 1
    _listen_hex=$(printf '%04X' "$_listen_port")
    _listen_table=/proc/net/tcp
    _listen_ip=0100007F
    if [ "$_listen_v6" -eq 1 ]; then
        _listen_table=/proc/net/tcp6
        _listen_ip=00000000000000000000000001000000
    fi
    [ -r "$_listen_table" ] || return 1
    _listen_inodes=$(awk -v ip="$_listen_ip" -v port="$_listen_hex" '
        $4 == "0A" {
            split($2, addr, ":")
            if (toupper(addr[1]) == ip && toupper(addr[2]) == port) print $10
        }' "$_listen_table")
    [ -n "$_listen_inodes" ] || return 1
    for _listen_pid_dir in /proc/[0-9]*; do
        _listen_exe=$(readlink -f "$_listen_pid_dir/exe" 2>/dev/null || true)
        [ "$_listen_exe" = "$_listen_expected" ] || continue
        for _listen_fd in "$_listen_pid_dir"/fd/*; do
            _listen_target=$(readlink "$_listen_fd" 2>/dev/null || true)
            for _listen_inode in $_listen_inodes; do
                [ "$_listen_target" = "socket:[$_listen_inode]" ] && return 0
            done
        done
    done
    return 1
}

# Only the managed mixed-in listener, and only while this module's sing-box
# process holds it. An environment proxy is not accepted.
magicnet_singbox_local_mixed_proxy() {
    [ -n "${MODDIR:-}" ] || return 1
    _mixed_jq="${MODDIR}/bin/jq"
    _mixed_config="${MODDIR}/.config/sing-box/config.json"
    [ -x "$_mixed_jq" ] && [ -f "$_mixed_config" ] || return 1
    _mixed_proxy=$("$_mixed_jq" -r '
        [ .inbounds[]?
          | select(.tag == "mixed-in" and .type == "mixed")
          | select(.listen == "127.0.0.1" or .listen == "::1")
          | select(((.users // []) | length) == 0)
          | select(.listen_port | type == "number" and . >= 1 and . <= 65535)
          | [.listen, (.listen_port | tostring)] | join(" ")
        ][0] // empty
    ' "$_mixed_config" 2>/dev/null) || return 1
    _mixed_listen=${_mixed_proxy%% *}
    _mixed_port=${_mixed_proxy##* }
    case "$_mixed_listen:$_mixed_port" in
        127.0.0.1:[0-9]*) _mixed_v6=0 ;;
        ::1:[0-9]*) _mixed_v6=1 ;;
        *) return 1 ;;
    esac
    magicnet_singbox_module_owns_listener "$_mixed_port" "$_mixed_v6" || return 1
    if [ "$_mixed_v6" -eq 1 ]; then
        printf 'http://[::1]:%s\n' "$_mixed_port"
    else
        printf 'http://127.0.0.1:%s\n' "$_mixed_port"
    fi
}

# Trust is selected by the initial origin, never by a redirect target. The Rust
# helper validates the complete DNS set and optional loopback SOCKS5 route before
# emitting any addresses. A failed helper cannot leave usable partial output.
magicnet_singbox_subscription_resolve_source() {
    magicnet_singbox_subscription_parse_authority "$1" || return 1
    _resolve_origin_scheme=${_fetch_origin_scheme:-$_subscription_scheme}
    _resolve_origin_host=${_fetch_origin_host:-$_subscription_host}
    _resolve_origin_port=${_fetch_origin_port:-$_subscription_port}
    if [ "$_subscription_scheme" = https ] && [ "$_resolve_origin_scheme" = https ] &&
        ! magicnet_singbox_subscription_trust_configured; then
        magicnet_singbox_subscription_resolve_public "$1"
        return
    fi
    [ -n "${MODDIR:-}" ] && [ -x "${MODDIR}/cli" ] || return 1
    _subscription_addresses=$(timeout "$MAGICNET_SUB_RESOLVE_TIMEOUT" "${MODDIR}/cli" sub resolve-source \
        "$_subscription_scheme" "$_subscription_host" "$_subscription_port" \
        "$_resolve_origin_scheme" "$_resolve_origin_host" "$_resolve_origin_port" 2>/dev/null) || return 1
    [ -n "$_subscription_addresses" ] || return 1
    while IFS='|' read -r _subscription_address _subscription_route; do
        [ -n "$_subscription_address" ] && [ -n "$_subscription_route" ] || return 1
        _subscription_resolve_address=$(magicnet_singbox_subscription_pin_address "$_subscription_address")
        printf '%s|%s|%s|%s\n' "$_subscription_host" "$_subscription_port" "$_subscription_resolve_address" "$_subscription_route"
    done <<EOF
$_subscription_addresses
EOF
}

# Linux/Android monotonic seconds: changing the wall clock cannot extend a fetch.
magicnet_singbox_fetch_clock() {
    IFS=' ' read -r _fetch_uptime _fetch_idle </proc/uptime || return 1
    printf '%s\n' "${_fetch_uptime%%.*}"
}

# Isolated fetch fixtures may load this file without primitives.sh.
magicnet_singbox_trusted_curl() {
    if command -v magicnet_trusted_curl >/dev/null 2>&1; then
        magicnet_trusted_curl
        return
    fi
    if [ -n "${MODDIR:-}" ] && [ -x "${MODDIR}/bin/curl" ]; then
        printf '%s\n' "${MODDIR}/bin/curl"
        return 0
    fi
    if [ -n "${MODDIR:-}" ] && [ -x "${MODDIR}/system/bin/curl" ]; then
        printf '%s\n' "${MODDIR}/system/bin/curl"
        return 0
    fi
    if [ -x /system/bin/curl ]; then
        printf '%s\n' /system/bin/curl
        return 0
    fi
    command -v curl 2>/dev/null || return 1
}

magicnet_singbox_fetch_curl_env() {
    if command -v magicnet_trusted_curl_env >/dev/null 2>&1; then
        magicnet_trusted_curl_env "$@"
        return
    fi
    env -u http_proxy -u https_proxy -u all_proxy -u no_proxy \
        -u HTTP_PROXY -u HTTPS_PROXY -u ALL_PROXY -u NO_PROXY \
        -u LD_PRELOAD -u LD_LIBRARY_PATH -u LD_AUDIT -u LD_DEBUG \
        -u LD_DYNAMIC_WEAK -u LD_ORIGIN_PATH -u LD_PROFILE \
        -u LD_SHOW_AUXV -u LD_TRACE_LOADED_OBJECTS \
        -u LD_USE_LOAD_BIAS -u LD_VERBOSE -u LD_WARN \
        -u ENV -u BASH_ENV -u CDPATH -u GCONV_PATH -u NLSPATH -u HOSTALIASES \
        "$@"
}

# One authorized, pinned hop. The caller owns the small, private .response sidecar;
# raw headers are streamed only into the numeric usage parser, never persisted.
magicnet_singbox_fetch_response() (
    umask 077
    _url="$1"
    _download_file="$2"
    _connect_timeout="$3"
    _max_time="$4"
    _resolve_file="${_download_file}.resolve"
    _stream_fifo="${_download_file}.stream"
    _headers_fifo="${_download_file}.headers"
    _curl_pid=
    _headers_pid=
    _response_start=$(magicnet_singbox_fetch_clock) || return 1
    trap 'exit 130' HUP INT TERM
    trap '
        [ -z "$_curl_pid" ] || { kill "$_curl_pid" 2>/dev/null || true; wait "$_curl_pid" 2>/dev/null || true; }
        exec 9>&-
        [ -z "$_headers_pid" ] || { kill "$_headers_pid" 2>/dev/null || true; wait "$_headers_pid" 2>/dev/null || true; }
        rm -f "$_resolve_file" "$_stream_fifo" "$_headers_fifo"
    ' EXIT
    _curl_bin=$(magicnet_singbox_trusted_curl) || return 127
    rm -f "$_download_file" "${_download_file}.usage.json" "${_download_file}.response" "$_resolve_file" "$_stream_fifo" "$_headers_fifo"
    magicnet_singbox_subscription_parse_authority "$_url" || return 3
    [ "$_max_time" -ge "$MAGICNET_SUB_RESOLVE_TIMEOUT" ] || MAGICNET_SUB_RESOLVE_TIMEOUT=$_max_time
    # The optional fifth argument is the managed loopback listener. It is never
    # read from the environment. The destination is still resolved and pinned.
    unset MAGICNET_SUB_FETCH_PROXY
    _fetch_proxy=${5:-}
    case "$_fetch_proxy" in
        ''|http://127.0.0.1:[0-9]*|http://\[::1\]:[0-9]*) ;;
        *) return 6 ;;
    esac
    MAGICNET_SUB_DOH_BUDGET=$_max_time
    magicnet_singbox_subscription_resolve_source "$_url" >"$_resolve_file" || return 6
    [ -s "$_resolve_file" ] || return 6
    _max_time=$((_max_time - $(magicnet_singbox_fetch_clock) + _response_start))
    [ "$_max_time" -gt 0 ] || return 28
    mkfifo "$_stream_fifo" "$_headers_fifo" || return 1
    # The header writer guard covers failures before curl opens its outputs.
    exec 9<>"$_headers_fifo"
    (exec 9>&-; head -c 65537 <"$_headers_fifo" | magicnet_singbox_parse_subscription_usage) >"${_download_file}.usage.json" &
    _headers_pid=$!
    # -q must be first: neither .curlrc nor environment proxies may change the
    # source policy. Never use -L: every redirect must be resolved/checked.
    set -- -q -fs --globoff --path-as-is --max-redirs 0 --proto "=$_subscription_scheme" --proto-redir "=$_subscription_scheme" \
        --compressed --max-filesize "$MAGICNET_SUB_MAX_RESPONSE_BYTES" --dump-header "$_headers_fifo"
    [ -z "${MAGICNET_SUB_USER_AGENT:-}" ] || set -- "$@" --user-agent "$MAGICNET_SUB_USER_AGENT"
    # Repeating --resolve for the same authority replaces, rather than extends,
    # its address set. Keep all validated A/AAAA records in a single entry.
    _resolve_authority=
    _resolve_addresses=
    _resolve_route=
    while IFS='|' read -r _resolved_host _resolved_port _resolved_address _resolved_route; do
        [ -n "$_resolved_address" ] || return 6
        _resolved_route=${_resolved_route:-direct}
        if [ -z "$_resolve_authority" ]; then
            _resolve_authority="${_resolved_host}:${_resolved_port}"
            _resolve_route=$_resolved_route
        fi
        [ "$_resolve_authority" = "${_resolved_host}:${_resolved_port}" ] || return 6
        [ "$_resolve_route" = "$_resolved_route" ] || return 6
        _resolve_addresses="${_resolve_addresses:+${_resolve_addresses},}${_resolved_address}"
    done <"$_resolve_file"
    case "$_resolve_route" in
        direct)
            if [ -n "$_fetch_proxy" ]; then
                set -- "$@" --noproxy '' --proxy "$_fetch_proxy"
            else
                set -- "$@" --noproxy '*'
            fi
            ;;
        socks5://*)
            # A validated SOCKS route already pins the destination. Do not add
            # a second proxy, and do not let an HTTP listener replace it.
            [ -z "$_fetch_proxy" ] || return 6
            set -- "$@" --noproxy '' --proxy "$_resolve_route"
            ;;
        *) return 6 ;;
    esac
    # Literal IPv6 URLs need no DNS override (old Android curl versions do not
    # accept an IPv6 host in --resolve). The resolver validated the literal above.
    case "$_subscription_host" in
        *:*) ;;
        *) set -- "$@" --resolve "${_resolve_authority}:${_resolve_addresses}" ;;
    esac
    set -- "$@" --connect-timeout "$_connect_timeout" --max-time "$_max_time" \
        --write-out '%{http_code}\n%{redirect_url}\n' -o "$_stream_fifo" "$_url"
    # FD 8 is a write-only body guard. Even failures before curl opens -o close
    # this descriptor and deliver EOF to head; an oversized body still gets EPIPE.
    magicnet_singbox_fetch_curl_env \
        timeout "$_max_time" "$_curl_bin" "$@" >"${_download_file}.response" 8>"$_stream_fifo" 9>&- &
    _curl_pid=$!
    _stream_result=0
    head -c "$((MAGICNET_SUB_MAX_RESPONSE_BYTES + 1))" <"$_stream_fifo" >"$_download_file" || _stream_result=$?
    if [ "$_stream_result" -ne 0 ]; then
        kill "$_curl_pid" 2>/dev/null || true
    fi
    _fetch_result=0
    wait "$_curl_pid" || _fetch_result=$?
    _curl_pid=
    exec 9>&-
    wait "$_headers_pid" || true
    _headers_pid=
    [ "$_stream_result" -eq 0 ] || return 23
    [ "$(wc -c <"$_download_file")" -le "$MAGICNET_SUB_MAX_RESPONSE_BYTES" ] || return 63
    [ "$(wc -c <"${_download_file}.response")" -le 65536 ] || return 63
    return "$_fetch_result"
)

# One total budget includes DNS, redirects, retry backoff and the body. A
# certificate failure is never retried insecurely; cache use is decided above.
magicnet_singbox_try_fetch_subscription() (
    _fetch_url="$1"
    _fetch_target="$2"
    _fetch_connect="$3"
    _fetch_budget="$4"
    magicnet_singbox_subscription_parse_authority "$_fetch_url" || return 1
    _fetch_origin_scheme=$_subscription_scheme
    _fetch_origin_host=$_subscription_host
    _fetch_origin_port=$_subscription_port
    case "$_fetch_connect:$_fetch_budget" in *[!0-9:]*) return 1 ;; esac
    [ "${#_fetch_connect}" -le 3 ] && [ "${#_fetch_budget}" -le 3 ] || return 1
    [ "$_fetch_connect" -gt 0 ] && [ "$_fetch_budget" -gt 0 ] || return 1
    _fetch_connect=$(printf '%s' "$_fetch_connect" | sed 's/^0*//')
    _fetch_budget=$(printf '%s' "$_fetch_budget" | sed 's/^0*//')
    [ "$_fetch_connect" -le 30 ] || _fetch_connect=30
    [ "$_fetch_budget" -le 120 ] || _fetch_budget=120
    _fetch_deadline=$(($(magicnet_singbox_fetch_clock) + _fetch_budget))
    _fetch_hops=0
    _fetch_retries=0
    _fetch_via=${5:-}
    case "$_fetch_via" in
        ''|http://127.0.0.1:[0-9]*|http://\[::1\]:[0-9]*) ;;
        *) return 6 ;;
    esac
    _fetch_complete=0
    _fetch_ua_fallback=0
    _fetch_kind=other
    trap 'exit 130' HUP INT TERM
    trap '
        rm -f "${_fetch_target}.response"
        if [ "$_fetch_complete" -ne 1 ]; then rm -f "$_fetch_target" "${_fetch_target}.usage.json"; fi
    ' EXIT
    while :; do
        _fetch_left=$((_fetch_deadline - $(magicnet_singbox_fetch_clock)))
        [ "$_fetch_left" -gt 0 ] || { warn "Subscription fetch timed out"; return 1; }
        _fetch_rc=0
        magicnet_singbox_fetch_response "$_fetch_url" "$_fetch_target" "$_fetch_connect" "$_fetch_left" "$_fetch_via" || _fetch_rc=$?
        _fetch_http=$(sed -n '1p' "${_fetch_target}.response" 2>/dev/null || true)
        case "$_fetch_rc:$_fetch_http" in
            0:2[0-9][0-9])
                [ -s "$_fetch_target" ] || { warn "Subscription response is empty"; return 1; }
                _fetch_complete=1
                return 0
                ;;
            0:301|0:302|0:303|0:307|0:308)
                [ "$_fetch_hops" -lt 5 ] || { warn "Subscription redirect limit exceeded"; return 1; }
                _fetch_url=$(sed -n '2p' "${_fetch_target}.response")
                # libcurl resolves relative Location values but does not fetch
                # them. The next hop rechecks the original source's policy.
                magicnet_singbox_subscription_parse_authority "$_fetch_url" || {
                    warn "Subscription redirect has an invalid URL"
                    return 1
                }
                _fetch_hops=$((_fetch_hops + 1))
                continue
                ;;
            22:408|22:429|22:500|22:502|22:503|22:504) _fetch_kind=http ;;
            6:*|7:*|18:*|28:*|52:*|55:*|56:*|92:*|124:*) _fetch_kind=transport ;;
            22:522) warn "Subscription HTTP status: 522" ;;
            22:404|22:410)
                warn "Subscription HTTP status: $_fetch_http"
                # A missing subscription must not be re-imported from cache.
                return 22
                ;;
            22:403)
                # Many providers and CDN bot filters reject curl's default
                # User-Agent. Without a user-chosen value, retry this hop once
                # with a client UA whose Clash response is parsed natively.
                # The fallback is never persisted and never replaces a
                # configured User-Agent.
                if [ -z "${MAGICNET_SUB_USER_AGENT:-}" ] && [ "$_fetch_ua_fallback" -eq 0 ]; then
                    _fetch_ua_fallback=1
                    MAGICNET_SUB_USER_AGENT=$MAGICNET_SUB_FALLBACK_USER_AGENT
                    warn "Subscription HTTP status: 403; retrying once with the $MAGICNET_SUB_FALLBACK_USER_AGENT User-Agent"
                    continue
                fi
                warn "Subscription HTTP status: 403"
                warn "Subscription server refused the request; if the provider requires a client identity, choose a User-Agent in subscription settings"
                return 1
                ;;
            127:*) return 127 ;;
            *)
                # Only numeric codes are disclosed; URLs and response bodies
                # can include subscription credentials.
                case "$_fetch_http" in [0-9][0-9][0-9]) warn "Subscription HTTP status: $_fetch_http" ;; esac
                warn "Subscription fetch failed (transport code $_fetch_rc)"
                return 1
                ;;
        esac
        [ "$_fetch_retries" -lt 2 ] || {
            [ "$_fetch_kind" = transport ] && return "$_fetch_rc"
            return 1
        }
        _fetch_retries=$((_fetch_retries + 1))
        _fetch_left=$((_fetch_deadline - $(magicnet_singbox_fetch_clock)))
        [ "$_fetch_left" -gt "$_fetch_retries" ] || return 1
        warn "Retrying subscription fetch ($_fetch_retries/2)"
        sleep "$_fetch_retries"
    done
)

magicnet_singbox_normalize_subscription_file() {
    _source_file="$1"
    _tmp_file="${_source_file}.normalized"

    if ! tr -d '\r' <"$_source_file" >"$_tmp_file"; then
        rm -f "$_tmp_file" 2>/dev/null || true
        return 1
    fi
    if ! mv -f "$_tmp_file" "$_source_file"; then
        rm -f "$_tmp_file" 2>/dev/null || true
        return 1
    fi
}

magicnet_singbox_fetch_one_subscription() {
    _url="$1"
    _source_file="$2"
    _cache_file="$3"
    _identity_file="$4"
    _expected_identity="$5"
    _label="$6"
    _url_file=$(magicnet_singbox_subscription_url_file)
    _download_file="${_source_file}.download"
    _user_agent_file=$(magicnet_singbox_subscription_user_agent_file)
    MAGICNET_SUB_USER_AGENT=
    if [ -s "$_user_agent_file" ]; then
        IFS= read -r MAGICNET_SUB_USER_AGENT <"$_user_agent_file" || true
    fi
    export MAGICNET_SUB_USER_AGENT

    if [ -z "$_url" ]; then
        error "Subscription URL is empty in $_url_file"
        return 1
    fi

    mkdir -p "${_source_file%/*}" || return 1
    rm -f "$_download_file"

    _connect_timeout="${MAGICNET_SUB_CONNECT_TIMEOUT:-10}"
    _max_time="${MAGICNET_SUB_MAX_TIME:-45}"

    if [ -n "${MAGICNET_SUB_PROXY:-}" ]; then
        error "Explicit subscription proxy is unsupported because it bypasses destination verification"
        rm -f "$_download_file"
        magicnet_singbox_use_cached_subscription "$_source_file" "$_cache_file" "$_identity_file" "$_expected_identity" || return 1
        return 0
    fi

    unset MAGICNET_SUB_FETCH_PROXY
    _fetch_started=$(magicnet_singbox_fetch_clock) || return 1
    _fetch_rc=0
    magicnet_singbox_try_fetch_subscription "$_url" "$_download_file" "$_connect_timeout" "$_max_time" || _fetch_rc=$?
    # Root is excluded from the TUN. After a direct transport failure, retry
    # once through the module's own mixed-in listener. The retry keeps the
    # public-address pin and the remaining budget. HTTP results do not retry.
    case "$_fetch_rc" in
        7|18|28|52|55|56|92|124)
            _fetch_left=$((_max_time - $(magicnet_singbox_fetch_clock) + _fetch_started))
            _mixed_proxy=$(magicnet_singbox_local_mixed_proxy 2>/dev/null || true)
            case "$_mixed_proxy" in
                http://127.0.0.1:[0-9]* | http://\[::1\]:[0-9]*)
                    [ "$_fetch_left" -gt 0 ] || _mixed_proxy=
                    ;;
                *) _mixed_proxy= ;;
            esac
            if [ -n "$_mixed_proxy" ]; then
                warn "Direct subscription fetch failed; retrying once through the local proxy listener"
                _fetch_rc=0
                magicnet_singbox_try_fetch_subscription "$_url" "$_download_file" "$_connect_timeout" "$_fetch_left" "$_mixed_proxy" || _fetch_rc=$?
            fi
            ;;
    esac
    if [ "$_fetch_rc" -eq 22 ]; then
        error "Subscription ${_label} is unavailable at the provider. Check the subscription link. Keeping the previous configuration."
        return 1
    fi
    if [ "$_fetch_rc" -eq 127 ]; then
        error "No downloader found with HTTPS address pinning: curl"
        return 1
    fi
    if [ "$_fetch_rc" -ne 0 ]; then
        warn "Failed to download subscription ${_label} with curl"
        rm -f "$_download_file"
        magicnet_singbox_use_cached_subscription "$_source_file" "$_cache_file" "$_identity_file" "$_expected_identity" || return 1
        return 0
    fi

    [ -s "$_download_file" ] || {
        error "Downloaded subscription ${_label} is empty"
        rm -f "$_download_file"
        magicnet_singbox_use_cached_subscription "$_source_file" "$_cache_file" "$_identity_file" "$_expected_identity" || return 1
        return 0
    }

    if ! mv -f "$_download_file" "$_source_file"; then
        rm -f "$_download_file" "${_download_file}.usage.json" 2>/dev/null || true
        return 1
    fi
    if ! magicnet_singbox_normalize_subscription_file "$_source_file"; then
        rm -f "$_source_file" "${_source_file}.normalized" "${_source_file}.usage.json" "${_download_file}.usage.json" 2>/dev/null || true
        return 1
    fi
    if [ -f "${_download_file}.usage.json" ]; then
        mv -f "${_download_file}.usage.json" "${_source_file}.usage.json" || return 1
    else
        rm -f "${_source_file}.usage.json"
    fi
    unset _fetch_rc
}

magicnet_singbox_fetch_subscription() {
    if [ -n "${MAGICNET_SUB_SOURCE_FILE:-}" ]; then
        magicnet_singbox_fetch_local_subscription "$1"
        return $?
    fi
    _url_file=$(magicnet_singbox_subscription_url_file)
    _generation_dir=${1%/*}
    _source_dir="${_generation_dir}/sources"
    _cache_dir=$(magicnet_singbox_subscription_cache_dir)
    _cache_map="${_generation_dir}/cache-map.txt"
    _sources_file="$1"
    _url_lines_file="${_generation_dir}/urls.normalized.$$"
    _url_unique_file="${_generation_dir}/urls.unique.$$"
    _url_seen_file="${_generation_dir}/urls.seen.$$"

    if [ ! -s "$_url_file" ]; then
        error "Missing subscription URL file: $_url_file"
        return 1
    fi

    mkdir -p "$_source_dir" "$_cache_dir" || return 1
    : >"$_sources_file" || return 1
    : >"$_cache_map" || return 1
    _url_old_umask=$(umask)
    umask 077
    if ! tr '\015' '\012' <"$_url_file" >"$_url_lines_file"; then
        rm -f "$_url_lines_file" "$_url_unique_file" "$_url_seen_file"
        umask "$_url_old_umask"
        return 1
    fi
    : >"$_url_unique_file" && : >"$_url_seen_file" || {
        rm -f "$_url_lines_file" "$_url_unique_file" "$_url_seen_file"
        umask "$_url_old_umask"
        return 1
    }
    chmod 600 "$_url_lines_file" "$_url_unique_file" "$_url_seen_file" || {
        rm -f "$_url_lines_file" "$_url_unique_file" "$_url_seen_file"
        umask "$_url_old_umask"
        return 1
    }
    umask "$_url_old_umask"

    _index=0
    _line_index=0
    _input_invalid=0
    _url_write_failed=0
    while IFS= read -r _url || [ -n "$_url" ]; do
        _url=$(printf '%s' "$_url" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//')
        [ -n "$_url" ] || continue

        _line_index=$((_line_index + 1))
        if ! _url=$(magicnet_singbox_normalize_subscription_url "$_url"); then
            warn "Subscription #${_line_index} has an invalid URL"
            _input_invalid=1
            continue
        fi
        _duplicate=0
        while IFS= read -r _seen_url || [ -n "$_seen_url" ]; do
            if [ "$_seen_url" = "$_url" ]; then
                _duplicate=1
                break
            fi
        done <"$_url_seen_file"
        [ "$_duplicate" -eq 0 ] || continue
        _index=$((_index + 1))
        if [ "$_index" -gt 5 ]; then
            _input_invalid=1
            continue
        fi
        if ! printf '%s\n' "$_url" >>"$_url_seen_file" ||
            ! printf '%s\n' "$_url" >>"$_url_unique_file"; then
            _url_write_failed=1
            break
        fi
    done <"$_url_lines_file"
    rm -f "$_url_lines_file" "$_url_seen_file"

    if [ "$_url_write_failed" -ne 0 ]; then
        rm -f "$_url_unique_file"
        return 1
    fi
    if [ "$_input_invalid" -ne 0 ]; then
        rm -f "$_url_unique_file"
        error "Subscription URL list is invalid or exceeds five unique URLs"
        return 1
    fi
    if [ "$_index" -eq 0 ]; then
        rm -f "$_url_unique_file"
        error "Subscription URL file is empty: $_url_file"
        return 1
    fi

    _ok=0
    _fetch_index=0
    _fetch_record_failed=0
    while IFS= read -r _url || [ -n "$_url" ]; do
        [ -n "$_url" ] || continue
        _fetch_index=$((_fetch_index + 1))
        _fingerprint=
        if _fingerprint=$(magicnet_singbox_subscription_fingerprint "$_url" 2>/dev/null) &&
            printf '%s' "$_fingerprint" | grep -Eq '^[0-9a-fA-F]{64}$'; then
            _fingerprint=$(printf '%s' "$_fingerprint" | tr 'A-F' 'a-f')
            _source_file="${_source_dir}/${_fingerprint}.yaml"
            _cache_file="${_cache_dir}/${_fingerprint}.yaml"
            _identity_file="${_cache_file}.identity"
        else
            warn "Subscription #${_fetch_index}: persistent cache disabled because SHA-256 is unavailable"
            _source_file="${_source_dir}/fresh-${_fetch_index}.yaml"
            _cache_file=""
            _identity_file=""
        fi

        if magicnet_singbox_fetch_one_subscription "$_url" "$_source_file" "$_cache_file" "$_identity_file" "$_fingerprint" "#${_fetch_index}"; then
            if ! printf '%s\n' "$_source_file" >>"$_sources_file"; then
                error "Failed to record subscription source #${_fetch_index}"
                _fetch_record_failed=1
                break
            fi
            if [ -n "$_fingerprint" ]; then
                if ! printf '%s|%s|%s|%s\n' "${_source_file##*/}" "$_cache_file" "$_identity_file" "$_fingerprint" >>"$_cache_map"; then
                    error "Failed to record subscription cache metadata #${_fetch_index}"
                    _fetch_record_failed=1
                    break
                fi
            fi
            _ok=$((_ok + 1))
        else
            warn "Skipping subscription #${_fetch_index}"
        fi
    done <"$_url_unique_file"
    rm -f "$_url_unique_file"
    [ "$_fetch_record_failed" -eq 0 ] || return 1
    if [ "$_ok" -ne "$_index" ]; then
        error "Incomplete subscription fetch ($_ok/$_index); keeping the previous configuration"
        return 1
    fi
    MAGICNET_SUB_CONFIGURED_COUNT="$_index"
    MAGICNET_SUB_SOURCE_COUNT="$_ok"
    MAGICNET_SUB_CACHE_MAP_FILE="$_cache_map"
    export MAGICNET_SUB_CONFIGURED_COUNT MAGICNET_SUB_SOURCE_COUNT MAGICNET_SUB_CACHE_MAP_FILE
}

magicnet_singbox_fetch_local_subscription() {
    _local_input="${MAGICNET_SUB_SOURCE_FILE:-${MODDIR}/.config/sing-box/subscription.local}"
    _local_generation_dir=${1%/*}
    _local_source_dir="${_local_generation_dir}/sources"
    _local_source_file="${_local_source_dir}/local-source.txt"
    _local_cache_map="${_local_generation_dir}/cache-map.txt"

    if [ ! -f "$_local_input" ] || [ ! -s "$_local_input" ]; then
        error "Local subscription source is missing or empty"
        return 1
    fi
    _local_size=$(wc -c <"$_local_input" 2>/dev/null | tr -d ' ')
    case "$_local_size" in ''|*[!0-9]*) return 1 ;; esac
    if [ "$_local_size" -gt "$MAGICNET_SUB_MAX_RESPONSE_BYTES" ]; then
        error "Local subscription source exceeds the 8 MiB limit"
        return 1
    fi

    mkdir -p "$_local_source_dir" || return 1
    : >"$1" || return 1
    : >"$_local_cache_map" || return 1
    cp -f "$_local_input" "$_local_source_file" || return 1
    magicnet_singbox_normalize_subscription_file "$_local_source_file" || return 1
    [ -s "$_local_source_file" ] || return 1
    printf '%s\n' "$_local_source_file" >"$1" || return 1
    MAGICNET_SUB_CONFIGURED_COUNT=1
    MAGICNET_SUB_SOURCE_COUNT=1
    MAGICNET_SUB_CACHE_MAP_FILE="$_local_cache_map"
    export MAGICNET_SUB_CONFIGURED_COUNT MAGICNET_SUB_SOURCE_COUNT MAGICNET_SUB_CACHE_MAP_FILE
    unset _local_input _local_generation_dir _local_source_dir _local_source_file
    unset _local_cache_map _local_size
}
