//! Subscription policy ownership. Sources and generated runtime config stay separate.
use std::collections::HashSet;
use std::path::Path;

use serde_json::{json, Value};

use crate::subscriptions::SubscriptionSourceGuard;
use crate::utils::{read_module_text_bounded, write_text_file};
use crate::App;

pub(crate) const SETTING: &str = ".config/magicnet/config-source";
pub(crate) const APPLIED: &str = ".state/sing-box/subscription-work/config-source";
const LIMIT: u64 = 8 * 1024 * 1024;

fn token(value: Option<&str>) -> Result<&'static str, String> {
    match value {
        None | Some("magicnet\n" | "magicnet") => Ok("magicnet"),
        Some("provider\n" | "provider") => Ok("provider"),
        _ => Err("Invalid configuration source; expected magicnet or provider".into()),
    }
}

pub(crate) fn configured(app: &App) -> Result<&'static str, String> {
    token(read_module_text_bounded(app, Path::new(SETTING), 9)?.as_deref())
}

pub(crate) fn active(app: &App) -> Result<&'static str, String> {
    token(read_module_text_bounded(app, Path::new(APPLIED), 9)?.as_deref())
}

pub(crate) fn runtime_source(app: &App) -> Result<&'static str, String> {
    match std::env::var("MAGICNET_SUB_CONFIG_SOURCE") {
        Ok(value) => token(Some(&value)),
        Err(std::env::VarError::NotPresent) => active(app),
        Err(_) => Err("Invalid runtime configuration source".into()),
    }
}

/// A generation marker describes the committed base, never proof of a live core.
/// Legacy generations used the MagicNet template. A pending transaction is unknown.
pub(crate) fn applied(app: &App) -> Result<Option<&'static str>, String> {
    if app
        .moddir
        .join(".state/sing-box/subscription-transaction")
        .try_exists()
        .map_err(|_| "Cannot inspect configuration transaction")?
    {
        return Ok(None);
    }
    active(app).map(Some)
}

pub(crate) fn command(app: &App, args: &[String]) -> Result<(), String> {
    match args {
        [action] if action == "get" => {
            println!("{}", configured(app)?);
            Ok(())
        }
        [action, value] if action == "set" && matches!(value.as_str(), "magicnet" | "provider") => {
            let _guard = SubscriptionSourceGuard::acquire(app)?;
            if app
                .moddir
                .join(".state/sing-box/subscription-transaction")
                .exists()
            {
                return Err("Subscription recovery is pending; retry after recovery".into());
            }
            if value == "provider"
                && crate::subscriptions::observe_source_configuration(app)?.configured_count() > 1
            {
                return Err("Provider configuration requires one subscription source".into());
            }
            write_text_file(app, Path::new(SETTING), &format!("{value}\n"))?;
            println!("Configuration source saved. Update the subscription to apply it.");
            Ok(())
        }
        _ => Err("Usage: cli sub config-source {get|set magicnet|provider}".into()),
    }
}

fn read_input(app: &App, path: &str) -> Result<Value, String> {
    let relative = Path::new(path)
        .strip_prefix(&app.moddir)
        .map_err(|_| "Expected a configuration below the module directory")?;
    let text =
        read_module_text_bounded(app, relative, LIMIT)?.ok_or("Missing configuration input")?;
    serde_json::from_str(&text)
        .map_err(|_| "Provider mode requires a complete sing-box JSON configuration".into())
}

pub(crate) fn prepare_file(app: &App, args: &[String]) -> Result<(), String> {
    let [source, current] = args else {
        return Err("Expected provider source and current configuration paths".into());
    };
    let source = read_input(app, source)?;
    let current = read_input(app, current)?;
    let candidate = prepare(source, &current)?;
    println!("{candidate}");
    Ok(())
}

// Provider inbound tags name its device, while MagicNet owns this Android device.
// Rewrite those references without changing their order or other rule conditions.
fn map_inbounds(value: &mut Value, original: &HashSet<String>) -> Result<(), String> {
    match value {
        Value::Object(fields) => {
            if let Some(inbound) = fields.get_mut("inbound") {
                let names = match inbound {
                    Value::String(name) => vec![name.clone()],
                    Value::Array(names) => names
                        .iter()
                        .map(|name| {
                            name.as_str()
                                .map(str::to_owned)
                                .ok_or_else(|| "Invalid provider inbound reference".to_string())
                        })
                        .collect::<Result<Vec<_>, _>>()?,
                    _ => return Err("Invalid provider inbound reference".into()),
                };
                let mut mapped = Vec::<String>::new();
                for name in names {
                    let replacements: &[&str] = if original.contains(&name) {
                        &["tun-in", "mixed-in"]
                    } else if matches!(
                        name.as_str(),
                        "tun-in" | "mixed-in" | "magicnet-dns-in" | "magicnet-dns6-in"
                    ) {
                        &[&name]
                    } else {
                        return Err("Provider rule references an unknown inbound".into());
                    };
                    for replacement in replacements {
                        if !mapped.iter().any(|name| name == replacement) {
                            mapped.push((*replacement).to_owned());
                        }
                    }
                }
                *inbound = json!(mapped);
            }
            for (key, child) in fields.iter_mut() {
                if key != "inbound" {
                    map_inbounds(child, original)?;
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                map_inbounds(item, original)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn prepare(mut source: Value, current: &Value) -> Result<Value, String> {
    let has_valid_outbounds_shape = source["outbounds"].as_array().is_some_and(|outbounds| {
        !outbounds.is_empty() && outbounds.len() <= 16384 && outbounds.iter().all(Value::is_object)
    });
    let has_proxy_outbound = source["outbounds"].as_array().is_some_and(|outbounds| {
        outbounds.iter().any(|outbound| {
            outbound["server"].as_str().is_some_and(|s| !s.is_empty())
                && outbound["type"].as_str().is_some_and(|kind| {
                    !kind.is_empty()
                        && !matches!(kind, "direct" | "selector" | "urltest" | "block" | "dns")
                })
        })
    });
    let has_valid_endpoint = source["endpoints"].as_array().is_some_and(|endpoints| {
        !endpoints.is_empty()
            && endpoints.len() <= 1024
            && endpoints.iter().all(Value::is_object)
            && endpoints.iter().any(|endpoint| {
                endpoint["type"]
                    .as_str()
                    .is_some_and(|kind| !kind.is_empty())
                    && endpoint["tag"].as_str().is_some_and(|tag| !tag.is_empty())
            })
    });
    if !source.is_object()
        || !source["dns"].is_object()
        || !source["route"].is_object()
        || !has_valid_outbounds_shape
        || (!has_proxy_outbound && !has_valid_endpoint)
    {
        return Err("Provider mode requires one complete sing-box JSON configuration with DNS, routing and nodes. Use MagicNet configuration for node-only or Clash subscriptions.".into());
    }
    let original = match source.get("inbounds") {
        None => HashSet::new(),
        Some(Value::Array(inbounds)) => inbounds
            .iter()
            .map(|inbound| {
                inbound["tag"]
                    .as_str()
                    .filter(|tag| !tag.is_empty())
                    .map(str::to_owned)
                    .ok_or_else(|| "Provider inbounds must have explicit tags".to_string())
            })
            .collect::<Result<HashSet<_>, _>>()?,
        _ => return Err("Invalid provider inbounds".into()),
    };
    map_inbounds(&mut source["route"], &original)?;
    map_inbounds(&mut source["dns"], &original)?;
    let mut managed = current["inbounds"]
        .as_array()
        .ok_or("Missing managed Android inbounds")?
        .iter()
        .filter(|inbound| {
            matches!(
                inbound["tag"].as_str(),
                Some("tun-in" | "mixed-in" | "magicnet-dns-in" | "magicnet-dns6-in")
            )
        })
        .cloned()
        .collect::<Vec<_>>();
    if !managed
        .iter()
        .any(|inbound| matches!(inbound["type"].as_str(), Some("tun" | "ebpf")))
    {
        return Err("Missing managed transparent inbound".into());
    }
    // A provider base must not inherit MagicNet's previous app whitelist or
    // bypass membership. Keep the required root exclusion and device settings;
    // the saved app intent remains available when switching back to MagicNet.
    for inbound in &mut managed {
        let policy = match inbound["type"].as_str() {
            Some("tun") => Some(inbound),
            Some("ebpf") => inbound.get_mut("local"),
            _ => None,
        };
        if let Some(policy) = policy.and_then(Value::as_object_mut) {
            for key in [
                "include_uid",
                "exclude_uid",
                "include_package",
                "exclude_package",
            ] {
                policy.remove(key);
            }
            policy.insert("exclude_uid".into(), json!([0]));
        }
    }
    source["inbounds"] = json!(managed);
    if !source.get("experimental").is_none_or(Value::is_object) {
        return Err("Invalid provider experimental settings".into());
    }
    if source.get("experimental").is_none() {
        source["experimental"] = json!({});
    }
    for key in ["clash_api", "cache_file"] {
        if let Some(value) = current["experimental"].get(key) {
            source["experimental"][key] = value.clone();
        } else {
            source["experimental"].as_object_mut().unwrap().remove(key);
        }
    }
    // Interface binding is an Android lifecycle boundary, not provider policy.
    source["route"]["auto_detect_interface"] = json!(false);
    source["route"]
        .as_object_mut()
        .unwrap()
        .remove("default_interface");
    for outbound in source["outbounds"].as_array_mut().unwrap() {
        if outbound["type"] == "direct" {
            outbound.as_object_mut().unwrap().remove("bind_interface");
        }
    }
    normalize_provider_dns(&mut source)?;
    Ok(source)
}

const DNS_SOCKET_MARK: u32 = 0x4000_0000;

fn routing_mark(value: Option<&Value>) -> Result<u32, String> {
    match value {
        None => Ok(0),
        Some(Value::Number(number)) => number
            .as_u64()
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| "Invalid DNS socket routing mark".to_string()),
        Some(Value::String(text)) => parse_mark(text),
        _ => Err("Invalid DNS socket routing mark".into()),
    }
}

fn marked(value: Option<&Value>, default_mark: u32) -> Result<Value, String> {
    let explicit = routing_mark(value)?;
    // The core inherits route.default_mark only when the concrete mark is 0.
    // An explicit nonzero mark takes precedence; never combine its low bits.
    let mark = if explicit == 0 {
        default_mark
    } else {
        explicit
    };
    Ok(json!(mark | DNS_SOCKET_MARK))
}

// Match sing-box's strconv.ParseUint(text, 0, 32): leading zero is octal,
// and underscores are allowed only between digits or after a base prefix.
fn parse_mark(text: &str) -> Result<u32, String> {
    let (digits, radix, prefix) =
        if let Some(rest) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            (rest, 16, true)
        } else if let Some(rest) = text.strip_prefix("0o").or_else(|| text.strip_prefix("0O")) {
            (rest, 8, true)
        } else if let Some(rest) = text.strip_prefix("0b").or_else(|| text.strip_prefix("0B")) {
            (rest, 2, true)
        } else if text.starts_with('0') && text.len() > 1 {
            (&text[1..], 8, true)
        } else {
            (text, 10, false)
        };
    let chars: Vec<char> = digits.chars().collect();
    for (index, digit) in chars.iter().copied().enumerate() {
        let valid = if digit == '_' {
            (index == 0 && prefix || index > 0 && chars[index - 1].is_digit(radix))
                && chars.get(index + 1).is_some_and(|c| c.is_digit(radix))
        } else {
            digit.is_ascii() && digit.is_digit(radix)
        };
        if !valid {
            return Err("Invalid DNS socket routing mark".into());
        }
    }
    u32::from_str_radix(&digits.replace('_', ""), radix)
        .map_err(|_| "Invalid DNS socket routing mark".into())
}

/// Mark only the real direct UDP DNS socket, including a direct detour selected
/// through a group. The reserved high bit prevents Android DNS capture loops;
/// provider-selected low bits and all DNS/business rules remain unchanged.
pub(crate) fn normalize_provider_dns(config: &mut Value) -> Result<(), String> {
    let default_mark = routing_mark(config.pointer("/route/default_mark"))?;
    let mut pending = Vec::new();
    if let Some(servers) = config
        .pointer_mut("/dns/servers")
        .and_then(Value::as_array_mut)
    {
        for server in servers {
            if server["type"] != "udp" {
                continue;
            }
            let detour = server
                .get("detour")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if detour.is_empty() {
                server["routing_mark"] = marked(server.get("routing_mark"), default_mark)?;
            } else {
                pending.push(detour.to_owned());
            }
        }
    }
    let Some(outbounds) = config["outbounds"].as_array_mut() else {
        return Ok(());
    };
    let mut visited = HashSet::new();
    while let Some(tag) = pending.pop() {
        if !visited.insert(tag.clone()) {
            continue;
        }
        let Some(outbound) = outbounds
            .iter_mut()
            .find(|outbound| outbound["tag"].as_str() == Some(tag.as_str()))
        else {
            continue;
        };
        match outbound["type"].as_str() {
            Some("direct") => {
                outbound["routing_mark"] = marked(outbound.get("routing_mark"), default_mark)?
            }
            Some("selector" | "urltest") => {
                if let Some(members) = outbound["outbounds"].as_array() {
                    pending.extend(members.iter().filter_map(Value::as_str).map(str::to_owned));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn current() -> Value {
        json!({"inbounds":[{"type":"tun","tag":"tun-in","interface_name":"magicnet0"},
            {"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":7892}],
            "experimental":{"clash_api":{"external_controller":"127.0.0.1:9090","secret":"local"},
                "cache_file":{"enabled":true,"path":"cache.db"}}})
    }

    fn provider() -> Value {
        json!({"inbounds":[{"type":"tun","tag":"provider-in"}],
            "dns":{"servers":[{"type":"https","tag":"provider-dns","server":"dns.example.invalid"}],"final":"provider-dns",
                "rules":[{"inbound":["provider-in"],"server":"provider-dns"}]},
            "route":{"rules":[{"domain_suffix":["example.invalid"],"outbound":"Choice"}],"final":"Choice"},
            "outbounds":[{"type":"selector","tag":"Choice","outbounds":["Node"]},
                {"type":"trojan","tag":"Node","server":"node.example.invalid","server_port":443,"password":"private"}],
            "experimental":{"clash_api":{"external_controller":"0.0.0.0:9999","secret":"provider"}}})
    }

    #[test]
    fn provider_does_not_inherit_old_magicnet_application_filters() {
        let source = json!({"dns":{},"route":{},"outbounds":[{"type":"trojan","tag":"p","server":"example.invalid"}]});
        for inbound in [
            json!({"type":"tun","tag":"tun-in","mtu":1400,"include_uid":[10001],"exclude_uid":[0,10002],"include_package":["example.app"]}),
            json!({"type":"ebpf","tag":"tun-in","local":{"include_uid":[10001],"exclude_uid":[0,10002],"exclude_package":["example.app"],"dns_mode":"hijack"}}),
        ] {
            let current = json!({"inbounds":[inbound]});
            let result = prepare(source.clone(), &current).unwrap();
            let inbound = &result["inbounds"][0];
            let policy = if inbound["type"] == "tun" {
                inbound
            } else {
                &inbound["local"]
            };
            assert!(policy.get("include_uid").is_none());
            assert!(policy.get("include_package").is_none());
            assert!(policy.get("exclude_package").is_none());
            assert_eq!(policy["exclude_uid"], json!([0]));
        }
    }

    #[test]
    fn routing_mark_strings_match_sing_box_unsigned_base_zero() {
        for (text, expected) in [
            ("0", 0),
            ("77", 77),
            ("077", 63),
            ("0_77", 63),
            ("0x_22", 34),
            ("0XfF", 255),
            ("0o77", 63),
            ("0O_77", 63),
            ("0b_11", 3),
            ("0B11", 3),
            ("1_024", 1024),
            ("4294967295", u32::MAX),
        ] {
            assert_eq!(parse_mark(text).unwrap(), expected, "{text}");
        }
        for text in [
            "",
            "+1",
            "-1",
            "08",
            "0x",
            "_1",
            "1_",
            "1__2",
            "0x__2",
            "0x_",
            "4294967296",
            " 7",
            "7 ",
        ] {
            assert!(parse_mark(text).is_err(), "{text}");
        }
    }

    #[test]
    fn defaults_and_invalid_source_tokens_are_distinct() {
        assert_eq!(token(None).unwrap(), "magicnet");
        assert_eq!(token(Some("provider\n")).unwrap(), "provider");
        for invalid in [
            "",
            "provider\nmagicnet\n",
            "auto",
            "provider\0",
            " provider",
        ] {
            assert!(token(Some(invalid)).is_err());
        }
    }

    #[test]
    fn dns_socket_marks_inherit_default_only_for_zero_and_remain_idempotent() {
        let mut config = json!({
            "route":{"default_mark":"0x20","rules":[]},
            "dns":{"servers":[
                {"type":"udp","tag":"missing","server":"192.0.2.1"},
                {"type":"udp","tag":"zero","server":"192.0.2.2","routing_mark":0},
                {"type":"udp","tag":"string-zero","server":"192.0.2.3","routing_mark":"0"},
                {"type":"udp","tag":"explicit","server":"192.0.2.4","routing_mark":7},
                {"type":"udp","tag":"detoured","server":"192.0.2.5","detour":"Local"}
            ]},
            "outbounds":[{"type":"direct","tag":"Local","routing_mark":"0"}]
        });
        normalize_provider_dns(&mut config).unwrap();
        for index in 0..3 {
            assert_eq!(
                config["dns"]["servers"][index]["routing_mark"],
                0x4000_0020_u32
            );
        }
        assert_eq!(config["dns"]["servers"][3]["routing_mark"], 0x4000_0007_u32);
        assert!(config["dns"]["servers"][4].get("routing_mark").is_none());
        assert_eq!(config["outbounds"][0]["routing_mark"], 0x4000_0020_u32);
        assert_eq!(config["route"]["default_mark"], "0x20");
        let once = config.clone();
        normalize_provider_dns(&mut config).unwrap();
        assert_eq!(config, once);
    }

    #[test]
    fn dns_socket_marks_follow_direct_detours_and_preserve_low_bits() {
        let mut config = json!({"dns":{"servers":[
            {"tag":"plain","type":"udp","server":"192.0.2.1","routing_mark":7},
            {"tag":"detoured","type":"udp","server":"192.0.2.2","detour":"Choice"},
            {"tag":"encrypted","type":"https","server":"dns.example.invalid","routing_mark":8}
        ],"rules":[{"domain_suffix":["example.invalid"],"server":"plain"}],"final":"plain"},
        "route":{"rules":[]},"outbounds":[
            {"tag":"Choice","type":"selector","outbounds":["Local","Proxy","Choice"]},
            {"tag":"Local","type":"direct","routing_mark":"0x22"},
            {"tag":"Proxy","type":"trojan","server":"proxy.example.invalid","routing_mark":9}
        ]});
        let before = config.clone();
        normalize_provider_dns(&mut config).unwrap();
        assert_eq!(config["dns"]["servers"][0]["routing_mark"], 0x4000_0007_u32);
        assert!(config["dns"]["servers"][1].get("routing_mark").is_none());
        assert_eq!(config["outbounds"][1]["routing_mark"], 0x4000_0022_u32);
        assert_eq!(config["outbounds"][2], before["outbounds"][2]);
        assert_eq!(config["dns"]["servers"][2], before["dns"]["servers"][2]);
        assert_eq!(config["dns"]["rules"], before["dns"]["rules"]);
        assert_eq!(config["route"], before["route"]);
        let once = config.clone();
        normalize_provider_dns(&mut config).unwrap();
        assert_eq!(once, config);
        for invalid in [
            json!(-1),
            json!(4294967296_u64),
            json!("0x100000000"),
            json!(null),
        ] {
            assert!(marked(Some(&invalid), 0).is_err());
        }
    }

    #[test]
    fn keeps_provider_policy_and_uses_local_android_boundaries() {
        let source = provider();
        let result = prepare(source.clone(), &current()).unwrap();
        assert_eq!(result["route"]["rules"], source["route"]["rules"]);
        assert_eq!(result["route"]["final"], "Choice");
        assert_eq!(result["outbounds"], source["outbounds"]);
        assert_eq!(result["dns"]["servers"], source["dns"]["servers"]);
        assert_eq!(result["dns"]["final"], "provider-dns");
        assert_eq!(
            result["dns"]["rules"][0]["inbound"],
            json!(["tun-in", "mixed-in"])
        );
        let mut expected_inbounds = current()["inbounds"].clone();
        expected_inbounds[0]["exclude_uid"] = json!([0]);
        assert_eq!(result["inbounds"], expected_inbounds);
        assert_eq!(result["experimental"], current()["experimental"]);
    }

    #[test]
    fn rejects_node_only_documents_and_unknown_inbound_references() {
        let source = provider();
        for key in ["dns", "route", "outbounds"] {
            let mut incomplete = source.clone();
            incomplete.as_object_mut().unwrap().remove(key);
            assert!(prepare(incomplete, &current()).is_err());
        }
        let mut unknown = source;
        unknown["route"]["rules"][0]["inbound"] = json!(["missing"]);
        assert!(prepare(unknown, &current()).is_err());
        assert!(prepare(json!({"proxies":[],"rules":[]}), &current()).is_err());
    }

    #[test]
    fn maps_nested_inbound_rules_without_changing_other_conditions() {
        let mut source = provider();
        source["route"]["rules"] = json!([{"type":"logical","mode":"and","rules":[
            {"inbound":"provider-in"},{"domain_suffix":["private.invalid"]}],"outbound":"Node"}]);
        let result = prepare(source, &current()).unwrap();
        assert_eq!(
            result["route"]["rules"][0]["rules"][0]["inbound"],
            json!(["tun-in", "mixed-in"])
        );
        assert_eq!(
            result["route"]["rules"][0]["rules"][1]["domain_suffix"],
            json!(["private.invalid"])
        );
    }
}

#[cfg(test)]
mod endpoint_only_tests {
    use super::*;

    #[test]
    fn provider_accepts_endpoint_only_wireguard_config_and_rejects_direct_only() {
        let current = json!({
            "inbounds": [{"type": "tun", "tag": "tun-in"}],
            "experimental": {"clash_api": {"external_controller": "127.0.0.1:9090"}},
            "dns": {"servers": []},
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"final": "direct"}
        });
        let wg_only = json!({
            "dns": {"servers": [{"tag": "local", "type": "local"}], "final": "local"},
            "endpoints": [{
                "type": "wireguard",
                "tag": "wg-home",
                "system": true,
                "name": "wghome",
                "address": ["10.8.0.2/32"],
                "private_key": "fixture-only",
                "peers": [{"address": "2001:db8::1", "port": 51820, "public_key": "fixture-only", "allowed_ips": ["10.8.0.0/24", "192.168.32.0/24"]}]
            }],
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {
                "final": "direct",
                "rules": [{"ip_cidr": ["10.8.0.0/24", "192.168.32.0/24"], "outbound": "wg-home"}]
            }
        });
        let prepared = prepare(wg_only, &current).expect("endpoint-only provider config must pass");
        assert_eq!(prepared["endpoints"][0]["tag"], "wg-home");

        let direct_only = json!({
            "dns": {"servers": [{"tag": "local", "type": "local"}], "final": "local"},
            "outbounds": [{"type": "direct", "tag": "direct"}],
            "route": {"final": "direct"}
        });
        assert!(prepare(direct_only, &current).is_err());
    }
}
