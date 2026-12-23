use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Value};
use std::{
    collections::HashMap, fs::OpenOptions, io::Read, net::IpAddr, os::unix::fs::OpenOptionsExt,
    path::Path,
};

use crate::{service, utils::read_module_text_bounded, write_secret_file, App};

const PROFILE: &str = ".config/magicnet/wireguard-profile.json";
const LIMIT: u64 = 64 * 1024;
const TAG: &str = "wireguard-import";

pub(crate) fn command(app: &App, args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str).unwrap_or("status") {
        "status" if args.len() <= 1 => {
            let profile = read_profile(app)?;
            println!("configured={}", u8::from(profile.is_some()));
            println!(
                "enabled={}",
                u8::from(profile.as_ref().is_some_and(|p| p["enabled"] == true))
            );
            Ok(())
        }
        "import-file" if args.len() == 2 => {
            let _guard = service::config_apply_lock(app)?;
            if read_profile(app)?.is_some_and(|p| p["enabled"] == true) {
                return Err("Disable the existing WireGuard profile before replacing it.".into());
            }
            if crate::subscription_config::applied(app)? != Some("magicnet") {
                return Err("Configuration source is busy or provider-owned.".into());
            }
            let mut text = String::new();
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&args[1])
                .map_err(|_| "Cannot read WireGuard configuration.")?;
            if !file
                .metadata()
                .map_err(|_| "Cannot read WireGuard configuration.")?
                .is_file()
            {
                return Err("WireGuard configuration must be a regular file.".into());
            }
            file.take(LIMIT + 1)
                .read_to_string(&mut text)
                .map_err(|_| "Invalid WireGuard text.")?;
            let profile = parse(&text)?;
            save(app, &profile)?;
            println!("WireGuard profile saved locally; enable to use it.");
            Ok(())
        }
        "enable" | "disable" if args.len() == 1 => {
            let _guard = service::config_apply_lock(app)?;
            let old = read_profile(app)?.ok_or("Import a WireGuard configuration first.")?;
            let enabled = args[0] == "enable";
            if old["enabled"] == enabled {
                return Ok(());
            }
            // Recheck policy ownership after taking the lifecycle lock.
            if crate::subscription_config::applied(app)? != Some("magicnet") {
                return Err("Configuration source is busy or provider-owned.".into());
            }
            let sole = sole_transport(app)?;
            let was_running = !crate::process::owned_singbox_pids(app)?.is_empty();
            let mut profile = old.clone();
            profile["enabled"] = json!(enabled);
            profile["standalone"] = json!(enabled && sole);
            save(app, &profile)?;
            let apply = if !enabled && sole {
                // The sole source has been explicitly disabled. Cleanly stop
                // rather than manufacturing an empty subscription or retrying.
                service::stop_all_direct(app, true).and_then(|()| {
                    crate::process::run_magicnet_function_quiet(
                        app,
                        "magicnet_warp_apply",
                        std::time::Duration::from_secs(20),
                    )
                })
            } else {
                service::restart_current_core_locked(app, &_guard)
            };
            if apply.is_err() {
                save(app, &old).map_err(|_| {
                    "WireGuard activation failed; restoring the profile also failed."
                })?;
                let restore = if was_running {
                    service::restart_current_core_locked(app, &_guard)
                } else {
                    service::stop_all_direct(app, true)
                };
                restore.map_err(|_| {
                    "WireGuard activation failed; previous profile restored, core recovery failed."
                })?;
                return Err("WireGuard activation failed; previous profile restored.".into());
            }
            println!("WireGuard profile updated.");
            Ok(())
        }
        _ => Err("Usage: cli wireguard {status|import-file <path>|enable|disable}".into()),
    }
}

// A standalone import may replace the empty template's block placeholder,
// but never a real subscription, cached proxy, or user's standalone config.
fn sole_transport(app: &App) -> Result<bool, String> {
    if crate::subscriptions::observe_source_configuration(app)?.configured_count() != 0
        || app
            .moddir
            .join(".config/sing-box/standalone-config")
            .try_exists()
            .map_err(|_| "Cannot inspect standalone config.")?
    {
        return Ok(false);
    }
    let text = read_module_text_bounded(
        app,
        Path::new(".config/sing-box/config.json"),
        8 * 1024 * 1024,
    )?
    .ok_or("MagicNet base configuration missing.")?;
    let config: Value =
        serde_json::from_str(&text).map_err(|_| "Invalid MagicNet base configuration.")?;
    let outbounds = config["outbounds"]
        .as_array()
        .ok_or("Invalid base outbounds.")?;
    let proxy = outbounds
        .iter()
        .find(|v| v["tag"] == "proxy" && v["type"] == "selector")
        .ok_or("MagicNet proxy selector is missing.")?;
    let members = proxy["outbounds"]
        .as_array()
        .ok_or("Invalid proxy selector.")?;
    let only_placeholder = members
        .iter()
        .all(|v| matches!(v.as_str(), Some("block" | "wireguard-import")))
        && !members.is_empty();
    let only_controls = outbounds.iter().all(|v| {
        matches!(
            v["type"].as_str(),
            Some("selector" | "urltest" | "direct" | "block" | "dns")
        )
    });
    let no_other_endpoints = config["endpoints"]
        .as_array()
        .is_none_or(|v| v.iter().all(|e| e["tag"] == TAG));
    Ok(only_placeholder && only_controls && no_other_endpoints)
}

fn read_profile(app: &App) -> Result<Option<Value>, String> {
    read_module_text_bounded(app, Path::new(PROFILE), LIMIT)?
        .map(|text| {
            let p: Value =
                serde_json::from_str(&text).map_err(|_| "Invalid saved WireGuard profile.")?;
            if !p["enabled"].is_boolean()
                || p["endpoint"]["tag"] != TAG
                || p["endpoint"]["type"] != "wireguard"
            {
                return Err("Invalid saved WireGuard profile.".into());
            }
            Ok(p)
        })
        .transpose()
}
fn save(app: &App, p: &Value) -> Result<(), String> {
    let text = serde_json::to_string(p).map_err(|_| "Cannot encode WireGuard config.")?;
    if text.len() as u64 > LIMIT {
        return Err("WireGuard profile exceeds storage limit.".into());
    }
    write_secret_file(app, Path::new(PROFILE), &text)
}
fn key(s: &str) -> Result<&str, String> {
    if STANDARD.decode(s).is_ok_and(|v| v.len() == 32) {
        Ok(s)
    } else {
        Err("WireGuard keys must be base64-encoded 32-byte values.".into())
    }
}
fn cidr(s: &str) -> bool {
    s.split_once('/').is_some_and(|(ip, prefix)| {
        ip.parse::<IpAddr>()
            .ok()
            .zip(prefix.parse::<u8>().ok())
            .is_some_and(|(ip, p)| p <= if ip.is_ipv4() { 32 } else { 128 })
    })
}
fn csv(s: &str) -> Vec<&str> {
    s.split(',').map(str::trim).collect()
}
fn required<'a>(map: &'a HashMap<String, String>, field: &str) -> Result<&'a str, String> {
    map.get(field)
        .map(String::as_str)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| format!("Missing WireGuard field: {field}."))
}
fn number(
    map: &HashMap<String, String>,
    field: &str,
    default: u16,
    min: u16,
    max: u16,
) -> Result<u16, String> {
    let n = map
        .get(field)
        .map(|v| v.parse::<u16>().ok())
        .unwrap_or(Some(default));
    n.filter(|v| (min..=max).contains(v))
        .ok_or_else(|| format!("Invalid WireGuard field: {field}."))
}
fn endpoint(raw: &str) -> Result<(&str, u16), String> {
    let invalid = || "Invalid WireGuard Endpoint (host:port or [IPv6]:port).".to_string();
    let (host, port) = if let Some(s) = raw.strip_prefix('[') {
        let (ip, p) = s.split_once("]:").ok_or_else(invalid)?;
        if ip.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(invalid());
        }
        (ip, p)
    } else {
        let (h, p) = raw.rsplit_once(':').ok_or_else(invalid)?;
        if h.is_empty()
            || h.len() > 253
            || !h.split('.').all(|s| {
                !s.is_empty()
                    && s.len() <= 63
                    && !s.starts_with('-')
                    && !s.ends_with('-')
                    && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(invalid());
        }
        (h, p)
    };
    Ok((
        host,
        port.parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(invalid)?,
    ))
}
fn parse(text: &str) -> Result<Value, String> {
    if text.len() as u64 > LIMIT || text.contains('\0') {
        return Err("WireGuard configuration is too large or invalid.".into());
    }
    let mut iface = HashMap::new();
    let mut peer = HashMap::new();
    let mut section = 0;
    for raw in text.trim_start_matches('\u{feff}').lines() {
        let line = raw
            .split('#')
            .next()
            .unwrap_or("")
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            section = match (section, line) {
                (0, "[Interface]") => 1,
                (1, "[Peer]") => 2,
                _ => return Err("Import exactly one [Interface] and one [Peer].".into()),
            };
            continue;
        }
        let (k, v) = line
            .split_once('=')
            .ok_or("Invalid WireGuard configuration line.")?;
        let k = k.trim().to_ascii_lowercase();
        let allowed = match section {
            1 => matches!(k.as_str(), "privatekey" | "address" | "dns" | "mtu"),
            2 => matches!(
                k.as_str(),
                "publickey"
                    | "presharedkey"
                    | "endpoint"
                    | "allowedips"
                    | "persistentkeepalive"
                    | "reserved"
            ),
            _ => false,
        };
        if !allowed {
            return Err("Unsupported WireGuard option; use a client configuration without scripts or routing overrides.".into());
        }
        let map = if section == 1 { &mut iface } else { &mut peer };
        if map.insert(k, v.trim().to_owned()).is_some() {
            return Err("Duplicate WireGuard configuration field.".into());
        }
    }
    if section != 2 {
        return Err("Import exactly one [Interface] and one [Peer].".into());
    }
    let addresses = csv(required(&iface, "address")?);
    let allowed = csv(required(&peer, "allowedips")?);
    if addresses.len() > 16
        || allowed.len() > 2
        || !addresses.iter().chain(allowed.iter()).all(|s| cidr(s))
    {
        return Err("Invalid WireGuard address or allowed IP prefix.".into());
    }
    // A MagicNet outbound is a full proxy, not a wg-quick route table. Reject split-tunnel peer rules rather than silently expanding them.
    if !allowed.contains(&"0.0.0.0/0") || allowed.iter().any(|v| *v != "0.0.0.0/0" && *v != "::/0")
    {
        return Err(
            "This import requires full-tunnel AllowedIPs (0.0.0.0/0, optionally ::/0).".into(),
        );
    }
    if !addresses.iter().any(|s| s.contains('.'))
        || allowed.contains(&"::/0") != addresses.iter().any(|s| s.contains(':'))
    {
        return Err("WireGuard interface addresses must cover each allowed IP family.".into());
    }
    let dns = iface.get("dns").map(|s| csv(s)).unwrap_or_default();
    if dns.len() > 16 || !dns.iter().all(|s| s.parse::<IpAddr>().is_ok()) {
        return Err(
            "DNS entries must be IP addresses; MagicNet DNS policy remains in effect.".into(),
        );
    }
    let (host, port) = endpoint(required(&peer, "endpoint")?)?;
    let mut p = json!({"address":host,"port":port,"public_key":key(required(&peer,"publickey")?)?,"allowed_ips":allowed,"persistent_keepalive_interval":number(&peer,"persistentkeepalive",0,0,u16::MAX)?});
    if let Some(psk) = peer.get("presharedkey") {
        p["pre_shared_key"] = json!(key(psk)?);
    }
    if let Some(r) = peer.get("reserved") {
        let bytes = csv(r)
            .into_iter()
            .map(|s| s.parse::<u8>())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "Invalid WireGuard Reserved.")?;
        if bytes.len() != 3 {
            return Err("WireGuard Reserved must have three bytes.".into());
        }
        p["reserved"] = json!(bytes);
    }
    Ok(
        json!({"enabled":false,"standalone":false,"dns":dns,"endpoint":{"type":"wireguard","tag":TAG,"system":false,"mtu":number(&iface,"mtu",1280,1280,65535)?,"address":addresses,"private_key":key(required(&iface,"privatekey")?)?,"peers":[p]}}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> String {
        let k = STANDARD.encode([7u8; 32]);
        format!("[Interface]\nPrivateKey = {k}\nAddress = 10.1.2.3/32, fd00::2/128\nDNS = 10.1.2.1\nMTU = 1420\n[Peer]\nPublicKey = {k}\nEndpoint = [2001:db8::4]:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n")
    }
    #[test]
    fn save_shape_keeps_peer_and_never_enables() {
        let p = parse(&fixture()).unwrap();
        assert_eq!(p["enabled"], false);
        assert_eq!(p["endpoint"]["tag"], TAG);
        assert_eq!(p["endpoint"]["peers"][0]["address"], "2001:db8::4");
        assert_eq!(p["endpoint"]["peers"][0]["port"], 51820);
        assert_eq!(
            p["endpoint"]["peers"][0]["persistent_keepalive_interval"],
            25
        );
        assert_eq!(p["endpoint"]["mtu"], 1420);
        assert_eq!(p["dns"][0], "10.1.2.1");
        assert_eq!(p["endpoint"]["address"].as_array().unwrap().len(), 2);
    }
    #[test]
    fn import_is_local_atomic_inactive_and_rejects_replacing_enabled() {
        use std::os::unix::fs::PermissionsExt;
        let app = crate::test_support::temp_app();
        let root = app.moddir.join(".config/magicnet");
        std::fs::create_dir_all(root).unwrap();
        let conf = app.moddir.join("fixture.conf");
        std::fs::write(&conf, fixture()).unwrap();
        let args = ["import-file".to_owned(), conf.to_str().unwrap().to_owned()];
        command(&app, &args).unwrap();
        let saved = app.moddir.join(PROFILE);
        assert_eq!(
            std::fs::metadata(&saved).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let mut profile = read_profile(&app).unwrap().unwrap();
        assert_eq!(profile["enabled"], false);
        assert!(!app.moddir.join(".config/sing-box/config.json").exists());
        let before = std::fs::read(&saved).unwrap();
        std::fs::write(&conf, "[Interface]\nPostUp=secret").unwrap();
        assert!(command(&app, &args).is_err());
        assert_eq!(std::fs::read(&saved).unwrap(), before);
        std::fs::write(&conf, fixture()).unwrap();
        profile["enabled"] = json!(true);
        save(&app, &profile).unwrap();
        let before = std::fs::read(&saved).unwrap();
        assert!(command(&app, &args).is_err());
        assert_eq!(std::fs::read(&saved).unwrap(), before);
    }
    #[test]
    fn recognizes_empty_template_but_preserves_real_sources() {
        let app = crate::test_support::temp_app();
        let dir = app.moddir.join(".config/sing-box");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        let mut config = json!({"outbounds":[{"type":"selector","tag":"proxy","outbounds":["block"],"default":"block"},{"tag":"block","type":"block"}]});
        std::fs::write(&path, config.to_string()).unwrap();
        assert!(sole_transport(&app).unwrap());
        std::fs::write(dir.join("subscription.url"), "https://example.invalid/sub").unwrap();
        assert!(!sole_transport(&app).unwrap());
        std::fs::remove_file(dir.join("subscription.url")).unwrap();
        config["outbounds"]
            .as_array_mut()
            .unwrap()
            .push(json!({"type":"vless","tag":"external","server":"example.invalid"}));
        std::fs::write(&path, config.to_string()).unwrap();
        assert!(!sole_transport(&app).unwrap());
    }
    #[test]
    fn rejects_ambiguous_or_unsafe_without_echoing_keys() {
        let good = fixture();
        for bad in [
            good.clone() + "\n[Peer]\n",
            good.replace("MTU = 1420", "PostUp = SECRET"),
            good.replace("MTU = 1420", "MTU = 1420\nMTU = 1420"),
            good.replace("0.0.0.0/0, ::/0", "10.0.0.0/8"),
            good.replace("51820", "0"),
            good.replace("10.1.2.3/32", "10.1.2.3/33"),
            good.replace("DNS = 10.1.2.1", "DNS = SECRET"),
            good.replace("PersistentKeepalive = 25", "PersistentKeepalive = SECRET"),
            good.replace(&STANDARD.encode([7u8; 32]), "SECRET"),
        ] {
            let err = parse(&bad).unwrap_err();
            assert!(!err.contains("SECRET"));
        }
    }
}
