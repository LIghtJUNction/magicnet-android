# Shared by the Android socket boundary and its firewall exemption probe.
# A DNS detour uses the selected outbound's dialer; server dialer fields are
# ignored. Follow only selector/urltest choices, never a proxy's transport.
def mark_number:
  def digits($base):
    reduce explode[] as $c (0;
      (if $c >= 48 and $c <= 57 then $c - 48 else $c - 87 end) as $d
      | if $d >= 0 and $d < $base then . * $base + $d
        else error("invalid routing mark") end);
  (if . == null then 0
   elif type == "number" then .
   elif type == "string" then
     ascii_downcase
     | if test("^0x_?[0-9a-f]+(_[0-9a-f]+)*$") then gsub("_"; "") | .[2:] | digits(16)
       elif test("^0o_?[0-7]+(_[0-7]+)*$") then gsub("_"; "") | .[2:] | digits(8)
       elif test("^0b_?[01]+(_[01]+)*$") then gsub("_"; "") | .[2:] | digits(2)
       elif test("^0[0-7]*(_[0-7]+)*$") then gsub("_"; "") | digits(8)
       elif test("^[1-9][0-9]*(_[0-9]+)*$") then gsub("_"; "") | tonumber
       else error("invalid routing mark") end
   else error("invalid routing mark") end)
  | if . == floor and . >= 0 and . <= 4294967295 then .
    else error("invalid routing mark") end;
def has_dns_mark: mark_number | ((. / $dns_capture_singbox_mark | floor) % 2) == 1;
def effective_mark($default): mark_number | if . == 0 then $default else . end;
def with_dns_mark($default):
  effective_mark($default) | if has_dns_mark then . else . + $dns_capture_singbox_mark end;
def direct_dns_tags($root):
  (($root.outbounds // []) | map(select(.tag | type == "string")) | INDEX(.tag)) as $outbounds
  | {pending:[($root.dns.servers // [])[]? | select(.type == "udp" and (.detour // "") != "") | .detour],
     seen:[], direct:[]}
  | until((.pending | length) == 0;
      .pending[0] as $tag | .pending = .pending[1:]
      | if (.seen | index($tag)) != null then . else
          .seen += [$tag]
          | $outbounds[$tag] as $outbound
          | if $outbound.type == "direct" then .direct += [$tag]
            elif $outbound.type == "selector" or $outbound.type == "urltest"
            then .pending += ($outbound.outbounds // [])
            else . end
        end)
  | .direct | unique;
. as $root | direct_dns_tags($root) as $direct
| ($root.route.default_mark | mark_number) as $default
| if $operation == "apply" then
    (if (.dns.servers | type) == "array" then
       .dns.servers |= map(
         if .type == "udp" and (.detour // "") == ""
         then .routing_mark |= with_dns_mark($default) else . end)
     else . end)
    | if (.outbounds | type) == "array" then
        .outbounds |= map(
          if .type == "direct" and (.tag as $tag | $direct | index($tag)) != null
          then .routing_mark |= with_dns_mark($default) else . end)
      else . end
  elif $operation == "probe" then
    any(($root.dns.servers // [])[]?;
        .type == "udp" and (.detour // "") == "" and (.routing_mark | effective_mark($default) | has_dns_mark))
    or any(($root.outbounds // [])[]?;
        .type == "direct" and (.tag as $tag | $direct | index($tag)) != null
        and (.routing_mark | effective_mark($default) | has_dns_mark))
  else error("invalid DNS socket mark operation") end
