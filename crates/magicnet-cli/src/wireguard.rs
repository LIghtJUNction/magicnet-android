use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::{json, Value};
use std::{
    collections::HashMap, fs::OpenOptions, io::Read, net::IpAddr, os::unix::fs::OpenOptionsExt,
    path::Path,
};

use crate::{service, utils::read_module_text_bounded, write_secret_file, App};

const PROFILE: &str = ".config/magicnet/wireguard-profile.json";
const CONFIG: &str = ".config/sing-box/config.json";
const RECOVERY: &str = ".state/sing-box/last-good-config.json";
const CONFIG_LIMIT: u64 = 8 * 1024 * 1024;
const LIMIT: u64 = 64 * 1024;
const TAG: &str = "wireguard-import";
const RETURN_RULES: &str = ".state/wireguard-return-rules";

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
        "import-file" if args.len() == 2 || args.len() == 3 => {
            let (path, system) = match args {
                [_, path] if path != "--system" => (path.as_str(), false),
                [_, flag, path] if flag == "--system" && path != "--system" => {
                    (path.as_str(), true)
                }
                [_, path, flag] if flag == "--system" && path != "--system" => {
                    (path.as_str(), true)
                }
                _ => {
                    return Err(
                        "Usage: cli wireguard {status|import-file <path> [--system]|enable|disable}"
                            .into(),
                    );
                }
            };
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
                .open(path)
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
            let profile = parse_with_options(&text, system)?;
            // First import (or replacement after disable) requires an unused
            // reserved tag. It may not seize a pre-existing user's endpoint.
            if let Some(config) = read_config(app)? {
                verify_owned_tag(&config, None)?;
            }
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
            let config = read_config(app)?.ok_or("MagicNet base configuration missing.")?;
            verify_owned_tag(&config, Some(&old["endpoint"]))?;
            let sole = sole_transport(app)?;
            let was_running = !crate::process::owned_singbox_pids(app)?.is_empty();
            let mut profile = old.clone();
            profile["enabled"] = json!(enabled);
            profile["standalone"] = json!(enabled && sole);
            apply_profile_change(
                app,
                &old,
                &profile,
                was_running,
                || {
                    if !enabled && sole {
                        // Explicitly disable the only source without trying to
                        // manufacture a subscription or restarting empty config.
                        service::stop_all_direct(app, true).and_then(|()| {
                            crate::process::run_magicnet_function_quiet(
                                app,
                                "magicnet_warp_apply",
                                std::time::Duration::from_secs(20),
                            )
                        })
                    } else {
                        service::restart_current_core_locked(app, &_guard)
                    }
                },
                || service::stop_all_direct(app, true),
                || service::start_service_locked(app, &_guard),
            )?;
            println!("WireGuard profile updated.");
            Ok(())
        }
        _ => {
            Err("Usage: cli wireguard {status|import-file <path> [--system]|enable|disable}".into())
        }
    }
}

fn read_config(app: &App) -> Result<Option<Value>, String> {
    read_module_text_bounded(app, Path::new(CONFIG), CONFIG_LIMIT)?
        .map(|text| {
            serde_json::from_str(&text).map_err(|_| "Invalid MagicNet base configuration.".into())
        })
        .transpose()
}

// A tag reserved by this feature is ownership evidence only if it already
// matches the endpoint from its persisted profile. First import has no owner.
fn verify_owned_tag(config: &Value, own: Option<&Value>) -> Result<bool, String> {
    let conflict =
        || "The reserved WireGuard tag is already used by another configuration.".to_owned();
    let outbounds = config["outbounds"]
        .as_array()
        .ok_or("Invalid base outbounds.")?;
    if outbounds.iter().any(|outbound| outbound["tag"] == TAG) {
        return Err(conflict());
    }
    let matches: Vec<_> = config["endpoints"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|endpoint| endpoint["tag"] == TAG)
        .collect();
    match matches.as_slice() {
        [endpoint] if own == Some(*endpoint) => Ok(true),
        [] if !outbounds.iter().any(|outbound| {
            outbound["type"] == "selector"
                && (outbound["default"] == TAG
                    || outbound["outbounds"]
                        .as_array()
                        .is_some_and(|members| members.iter().any(|member| *member == TAG)))
        }) =>
        {
            Ok(false)
        }
        _ => Err(conflict()),
    }
}

/// Availability of this local profile in one observed, module-owned live
/// core. A matching configured/materialized endpoint alone is not proof that
/// a running core has loaded it. The local API is bounded and loopback-only.
fn observed_availability(app: &App) -> Option<bool> {
    let pids = crate::process::owned_singbox_pids(app).ok()?;
    if pids.is_empty() {
        return Some(false);
    }
    if pids.len() != 1 {
        return None;
    }
    let pid = pids[0].parse().ok()?;
    let identity = crate::process::live_process_identity(pid).ok()??;
    let response = crate::local_http::request_with_timeout(
        &app.api,
        "GET",
        "/proxies",
        "",
        std::time::Duration::from_secs(2),
        8 * 1024 * 1024,
    )
    .ok()?;
    let value: Value = serde_json::from_slice(&response).ok()?;
    let available = value["proxies"].as_object()?.contains_key(TAG);
    // Reject an observation that crosses an owned-core restart.
    (crate::process::owned_singbox_pids(app).ok()? == pids
        && crate::process::live_process_identity(pid).ok()?? == identity)
        .then_some(available)
}

pub(crate) fn status(app: &App) -> Result<Value, String> {
    status_with_observation(app, observed_availability(app))
}

fn status_with_observation(app: &App, observed: Option<bool>) -> Result<Value, String> {
    let profile = read_profile(app)?;
    let enabled = profile.as_ref().is_some_and(|p| p["enabled"] == true);
    let source = crate::subscription_config::applied(app)?;
    let materialized = read_config(app).ok().flatten().and_then(|config| {
        verify_owned_tag(&config, profile.as_ref().map(|p| &p["endpoint"])).ok()
    });
    let effective = match observed {
        Some(false) => Some(false),
        Some(true) if enabled && source == Some("magicnet") && materialized == Some(true) => {
            Some(true)
        }
        // A matching live tag without established ownership, or API/process
        // uncertainty, cannot be reported as this profile being effective.
        _ => None,
    };
    let system = profile
        .as_ref()
        .is_some_and(|p| p["endpoint"]["system"] == true);
    let return_route = observe_return_route(app, observed);
    Ok(json!({
        "configured": profile.is_some(),
        "enabled": enabled,
        "source": source,
        "materialized": materialized,
        "effective": effective,
        "system": system,
        "return_route": return_route,
    }))
}

fn config_has_system_wireguard(config: &Value) -> bool {
    config["endpoints"].as_array().is_some_and(|endpoints| {
        endpoints
            .iter()
            .any(|ep| ep["type"] == "wireguard" && ep["system"] == true)
    })
}

fn ip_rule_contains(family: &str, prio: &str, addr: &str, table: &str) -> Option<bool> {
    let ip_bin = if Path::new("/system/bin/ip").is_file() {
        "/system/bin/ip"
    } else {
        "ip"
    };
    let flag = match family {
        "4" => "-4",
        "6" => "-6",
        _ => return None,
    };
    let out = std::process::Command::new(ip_bin)
        .args([flag, "rule", "show"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let prio_prefix = format!("{prio}:");
    let bare = addr.split('/').next().unwrap_or(addr);
    for line in text.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.first().copied() != Some(prio_prefix.as_str()) {
            continue;
        }
        let mut from_ok = false;
        let mut table_ok = false;
        for pair in tokens.windows(2) {
            if pair[0] == "from" && (pair[1] == addr || pair[1] == bare) {
                from_ok = true;
            }
            if pair[0] == "lookup" && pair[1] == table {
                table_ok = true;
            }
        }
        if from_ok && table_ok {
            return Some(true);
        }
    }
    Some(false)
}

fn observe_return_route(app: &App, observed: Option<bool>) -> &'static str {
    let has_system_wg = read_config(app)
        .ok()
        .flatten()
        .is_some_and(|c| config_has_system_wireguard(&c));
    if !has_system_wg {
        return "not_applicable";
    }
    if matches!(observed, Some(false)) {
        return "not_applicable";
    }
    let Ok(Some(text)) = read_module_text_bounded(app, Path::new(RETURN_RULES), 16 * 1024) else {
        return if observed.is_none() {
            "unknown"
        } else {
            "missing"
        };
    };
    let mut entries = 0usize;
    for line in text.lines() {
        let parts: Vec<&str> = line.split('|').collect();
        if parts.len() != 4 {
            continue;
        }
        entries += 1;
        match ip_rule_contains(parts[0], parts[1], parts[2], parts[3]) {
            Some(true) => {}
            Some(false) => return "missing",
            None => return "unknown",
        }
    }
    if entries > 0 {
        "ready"
    } else {
        "missing"
    }
}

pub(crate) fn reconcile_return_routes_if_needed(app: &App) {
    let has_system_wg = read_config(app)
        .ok()
        .flatten()
        .is_some_and(|c| config_has_system_wireguard(&c));
    let has_state = app.moddir.join(RETURN_RULES).exists();
    if !has_system_wg && !has_state {
        return;
    }
    let _ = crate::process::run_magicnet_function_quiet(
        app,
        "magicnet_wireguard_return_routes_sync",
        std::time::Duration::from_secs(10),
    );
}

// Caller owns config_apply_lock for the complete activation. Snapshot the
// private runtime bytes before publication; a failed start can materialize a
// new endpoint and even publish a recovery checkpoint before a later failure.
fn apply_profile_change(
    app: &App,
    old: &Value,
    next: &Value,
    was_running: bool,
    apply: impl FnOnce() -> Result<(), String>,
    stop: impl FnOnce() -> Result<(), String>,
    start: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    let config = read_module_text_bounded(app, Path::new(CONFIG), CONFIG_LIMIT)?
        .ok_or("MagicNet base configuration missing.")?;
    let recovery = read_module_text_bounded(app, Path::new(RECOVERY), CONFIG_LIMIT * 2)?;
    // Restore the original profile bytes (not a reserialized approximation).
    let original = read_module_text_bounded(app, Path::new(PROFILE), LIMIT)?
        .ok_or("WireGuard profile missing.")?;
    save(app, next)?;
    if apply().is_ok() {
        return Ok(());
    }

    // First recover intent, so a supervisor cannot see newly enabled intent
    // after a failed teardown. Do not overwrite runtime files while the core
    // identity/network cleanup is indeterminate.
    save(app, old)
        .map_err(|_| "WireGuard activation failed; restoring the profile also failed.")?;
    stop()
        .map_err(|_| "WireGuard activation failed; previous profile restored, core stop failed.")?;
    let mut files = vec![
        (Path::new(PROFILE), original.as_str()),
        (Path::new(CONFIG), config.as_str()),
    ];
    if let Some(previous) = recovery.as_deref() {
        files.push((Path::new(RECOVERY), previous));
    }
    crate::utils::replace_module_text_files_transactionally(app, &files)
        .map_err(|_| "WireGuard activation failed; restoring previous runtime files failed.")?;
    if recovery.is_none()
        && read_module_text_bounded(app, Path::new(RECOVERY), CONFIG_LIMIT * 2)?.is_some()
    {
        crate::utils::remove_module_file(app, Path::new(RECOVERY)).map_err(|_| {
            "WireGuard activation failed; removing candidate recovery checkpoint failed."
        })?;
    }
    if was_running {
        start().map_err(|_| {
            "WireGuard activation failed; previous configuration restored, core recovery failed."
        })?;
    }
    Err("WireGuard activation failed; previous profile and runtime restored.".into())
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
    let text = read_module_text_bounded(app, Path::new(CONFIG), CONFIG_LIMIT)?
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
#[cfg(test)]
fn parse(text: &str) -> Result<Value, String> {
    parse_with_options(text, false)
}

fn parse_with_options(text: &str, system: bool) -> Result<Value, String> {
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
    if addresses.is_empty()
        || allowed.is_empty()
        || addresses.len() > 16
        || allowed.len() > 64
        || !addresses.iter().chain(allowed.iter()).all(|s| cidr(s))
    {
        return Err("Invalid WireGuard address or allowed IP prefix.".into());
    }
    let has_v4_allowed = allowed.iter().any(|s| s.contains('.'));
    let has_v6_allowed = allowed.iter().any(|s| s.contains(':'));
    let has_v4_addr = addresses.iter().any(|s| s.contains('.'));
    let has_v6_addr = addresses.iter().any(|s| s.contains(':'));
    if (has_v4_allowed && !has_v4_addr) || (has_v6_allowed && !has_v6_addr) {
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
    let mut ep = json!({
        "type": "wireguard",
        "tag": TAG,
        "system": system,
        "mtu": number(&iface, "mtu", 1280, 1280, 65535)?,
        "address": addresses,
        "private_key": key(required(&iface, "privatekey")?)?,
        "peers": [p],
    });
    if system {
        ep["name"] = json!("wg-magicnet");
    }
    let is_full_tunnel = allowed.iter().any(|v| *v == "0.0.0.0/0" || *v == "::/0");
    let mut profile = json!({
        "enabled": false,
        "standalone": false,
        "dns": dns,
        "endpoint": ep,
    });
    if !is_full_tunnel {
        profile["route_cidrs"] = json!(allowed);
    }
    Ok(profile)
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
    fn import_and_activation_reject_foreign_reserved_tag_without_mutation() {
        use std::fs;
        let app = crate::test_support::temp_app();
        fs::create_dir_all(app.moddir.join(".config/sing-box")).unwrap();
        let foreign = json!({"type":"wireguard","tag":TAG,"private_key":"foreign-fixture"});
        let config = json!({"endpoints":[foreign],"outbounds":[{"type":"selector","tag":"proxy",
            "outbounds":[TAG,"direct"],"default":TAG},{"type":"direct","tag":"direct"}]});
        let before = config.to_string();
        fs::write(app.moddir.join(CONFIG), &before).unwrap();
        let conf = app.moddir.join("fixture.conf");
        fs::write(&conf, fixture()).unwrap();
        let args = ["import-file".to_owned(), conf.to_str().unwrap().to_owned()];
        assert!(command(&app, &args).is_err());
        assert!(!app.moddir.join(PROFILE).exists());
        assert_eq!(fs::read_to_string(app.moddir.join(CONFIG)).unwrap(), before);
        let profile = parse(&fixture()).unwrap();
        save(&app, &profile).unwrap();
        let original_profile = fs::read(app.moddir.join(PROFILE)).unwrap();
        assert!(command(&app, &["enable".to_owned()]).is_err());
        assert_eq!(fs::read_to_string(app.moddir.join(CONFIG)).unwrap(), before);
        assert_eq!(
            fs::read(app.moddir.join(PROFILE)).unwrap(),
            original_profile
        );
    }

    #[test]
    fn machine_availability_distinguishes_saved_intent_and_observed_runtime() {
        use std::fs;
        let app = crate::test_support::temp_app();
        fs::create_dir_all(app.moddir.join(".config/sing-box")).unwrap();
        let mut profile = parse(&fixture()).unwrap();
        profile["enabled"] = json!(true);
        save(&app, &profile).unwrap();
        let config = json!({"outbounds":[{"type":"selector","tag":"proxy","outbounds":[TAG]}],
            "endpoints":[profile["endpoint"]]});
        fs::write(app.moddir.join(CONFIG), config.to_string()).unwrap();
        let pending = status_with_observation(&app, None).unwrap();
        assert_eq!(pending["enabled"], true);
        assert_eq!(pending["materialized"], true);
        assert!(pending["effective"].is_null());
        assert_eq!(
            status_with_observation(&app, Some(false)).unwrap()["effective"],
            false
        );
        assert_eq!(
            status_with_observation(&app, Some(true)).unwrap()["effective"],
            true
        );
        assert!(!pending.to_string().contains(&STANDARD.encode([7u8; 32])));
        // Provider-owned base is independent; matching persisted intent is not
        // a verified live MagicNet node in that configuration generation.
        fs::create_dir_all(app.moddir.join(".state/sing-box/subscription-work")).unwrap();
        fs::write(
            app.moddir.join(crate::subscription_config::APPLIED),
            "provider",
        )
        .unwrap();
        let provider = status_with_observation(&app, Some(true)).unwrap();
        assert_eq!(provider["source"], "provider");
        assert_eq!(provider["enabled"], true);
        assert!(provider["effective"].is_null());
    }

    #[test]
    fn split_tunnel_and_system_mode_parse_and_import() {
        let k = STANDARD.encode([9u8; 32]);
        let split_conf = format!(
            "[Interface]\nPrivateKey = {k}\nAddress = 10.8.0.2/32\nMTU = 1420\n[Peer]\nPublicKey = {k}\nEndpoint = wg.example.com:51820\nAllowedIPs = 10.8.0.0/24, 192.168.32.0/24\nPersistentKeepalive = 25\n"
        );
        let p = parse_with_options(&split_conf, true).unwrap();
        assert_eq!(p["endpoint"]["system"], true);
        assert_eq!(p["endpoint"]["name"], "wg-magicnet");
        assert_eq!(p["route_cidrs"], json!(["10.8.0.0/24", "192.168.32.0/24"]));
        // Full tunnel does not emit route_cidrs
        let full = parse_with_options(&fixture(), false).unwrap();
        assert_eq!(full["endpoint"]["system"], false);
        assert!(full.get("route_cidrs").is_none());
        // Family mismatch (IPv6 AllowedIPs without IPv6 Address) is rejected
        let bad_family = format!(
            "[Interface]\nPrivateKey = {k}\nAddress = 10.8.0.2/32\n[Peer]\nPublicKey = {k}\nEndpoint = wg.example.com:51820\nAllowedIPs = 10.8.0.0/24, fd00::/64\n"
        );
        assert!(parse_with_options(&bad_family, false).is_err());

        // CLI import-file with --system flag
        let app = crate::test_support::temp_app();
        std::fs::create_dir_all(app.moddir.join(".config/magicnet")).unwrap();
        let conf = app.moddir.join("home.conf");
        std::fs::write(&conf, &split_conf).unwrap();
        command(
            &app,
            &[
                "import-file".to_owned(),
                "--system".to_owned(),
                conf.to_str().unwrap().to_owned(),
            ],
        )
        .unwrap();
        let saved = read_profile(&app).unwrap().unwrap();
        assert_eq!(saved["endpoint"]["system"], true);
        assert_eq!(
            saved["route_cidrs"],
            json!(["10.8.0.0/24", "192.168.32.0/24"])
        );
    }

    #[test]
    fn activation_failure_restores_runtime_and_checkpoint_before_recovery() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        use std::{cell::Cell, fs, process::Command};

        // Actual shipped jq materializer; inject the later startup/supervisor
        // failure without launching a real core or touching any network.
        let bootstrap =
            include_str!("../../../src/MagicNet/lib/magicnet/singbox_subscribe/bootstrap.sh");
        let warp = include_str!("../../../src/MagicNet/lib/magicnet/warp.sh");
        let jq = Command::new("sh")
            .args(["-c", "command -v jq"])
            .output()
            .unwrap();
        assert!(jq.status.success(), "jq required for runtime regression");
        let jq = String::from_utf8(jq.stdout).unwrap();
        for was_running in [false, true] {
            let app = crate::test_support::temp_app();
            let _guard = service::config_apply_lock(&app).unwrap();
            for dir in [
                ".config/magicnet",
                ".config/sing-box",
                ".state/sing-box",
                "bin",
            ] {
                fs::create_dir_all(app.moddir.join(dir)).unwrap();
            }
            symlink(jq.trim(), app.moddir.join("bin/jq")).unwrap();
            let old = parse(&fixture()).unwrap();
            // Preserve a user's existing format, not just equivalent JSON.
            let original_profile = format!("{}\n", serde_json::to_string_pretty(&old).unwrap());
            fs::write(app.moddir.join(PROFILE), &original_profile).unwrap();
            let original = if was_running {
                r#"{"outbounds":[{"type":"selector","tag":"proxy","outbounds":["existing"],"default":"existing"},{"type":"vless","tag":"existing","server":"example.invalid"}],"dns":{"final":"custom"}}"#
            } else {
                r#"{"outbounds":[{"type":"selector","tag":"proxy","outbounds":["block"],"default":"block"},{"type":"block","tag":"block"}],"route":{"final":"proxy"}}"#
            };
            fs::write(app.moddir.join(CONFIG), original).unwrap();
            let checkpoint = format!("{{\"schema\":1,\"config\":{original}}}\n");
            if was_running {
                fs::write(app.moddir.join(RECOVERY), &checkpoint).unwrap();
            }
            let mut next = old.clone();
            next["enabled"] = json!(true);
            next["standalone"] = json!(!was_running);
            let stopped = Cell::new(false);
            let started = Cell::new(false);
            let result = apply_profile_change(
                &app,
                &old,
                &next,
                was_running,
                || {
                    let script = format!("{bootstrap}\n{warp}\nmagicnet_wireguard_apply_singbox");
                    let result = Command::new("sh")
                        .args(["-c", &script])
                        .env("MODDIR", &app.moddir)
                        .output()
                        .unwrap();
                    assert!(result.status.success());
                    let candidate = fs::read_to_string(app.moddir.join(CONFIG)).unwrap();
                    assert!(candidate.contains(TAG));
                    assert!(candidate.contains(&STANDARD.encode([7u8; 32])));
                    // Simulate a late startup error after recovery checkpoint publication.
                    fs::write(app.moddir.join(RECOVERY), &candidate).unwrap();
                    Err("injected failure after materialization".into())
                },
                || {
                    assert_eq!(read_profile(&app).unwrap().unwrap(), old);
                    // This is the exact failing invariant of the previous stop-only rollback:
                    // stopping does not undo generated JSON or its candidate key.
                    assert!(fs::read_to_string(app.moddir.join(CONFIG))
                        .unwrap()
                        .contains(TAG));
                    stopped.set(true);
                    Ok(())
                },
                || {
                    assert!(stopped.get());
                    assert_eq!(
                        fs::read_to_string(app.moddir.join(CONFIG)).unwrap(),
                        original
                    );
                    assert_eq!(
                        fs::read_to_string(app.moddir.join(RECOVERY)).unwrap(),
                        checkpoint
                    );
                    started.set(true);
                    Ok(())
                },
            );
            assert!(result.is_err());
            assert!(stopped.get());
            assert_eq!(started.get(), was_running);
            assert_eq!(
                fs::read_to_string(app.moddir.join(CONFIG)).unwrap(),
                original
            );
            assert_eq!(
                fs::read_to_string(app.moddir.join(PROFILE)).unwrap(),
                original_profile
            );
            assert_eq!(
                fs::metadata(app.moddir.join(CONFIG))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            if was_running {
                assert_eq!(
                    fs::read_to_string(app.moddir.join(RECOVERY)).unwrap(),
                    checkpoint
                );
            } else {
                assert!(!app.moddir.join(RECOVERY).exists());
            }
        }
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
            good.replace("0.0.0.0/0, ::/0", "10.0.0.0/33"),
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
