//! App network-policy observations are independent of sing-box dataplane health.
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::process::Command;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{run_bounded_command, App};

pub(crate) mod automatic;
mod miui;
mod recovery;

const BRIDGE: &str = "libexec/network-policy-bridge.jar";
const LIMIT: usize = 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(5);
const USAGE: &str = "cli network-access {status|inspect|automatic [on|off --confirm]|check <candidate>|repair <candidate> --confirm|reapply <candidate> --confirm|rollback <candidate> --confirm}";
const PROVIDERS: [&str; 8] = [
    "android",
    "oplus",
    "huawei",
    "samsung_wifi",
    "samsung_mobile",
    "miui_wifi",
    "miui_mobile_0",
    "miui_mobile_1",
];

thread_local! {
    static POLICY_DEADLINE: Cell<Option<(Instant, bool)>> = const { Cell::new(None) };
}

struct PolicyBudget(Option<(Instant, bool)>);

impl PolicyBudget {
    fn new(automatic: bool) -> Self {
        Self(
            POLICY_DEADLINE.with(|slot| {
                slot.replace(Some((Instant::now() + Duration::from_secs(30), automatic)))
            }),
        )
    }
}

impl Drop for PolicyBudget {
    fn drop(&mut self) {
        POLICY_DEADLINE.with(|slot| slot.set(self.0));
    }
}

// One deadline covers all subprocesses, including multi-command vendor adapters
// and write readback. A timed-out write retains its prepared recovery journal.
fn policy_timeout() -> Result<Duration, &'static str> {
    POLICY_DEADLINE.with(|slot| match slot.get() {
        Some((_, true)) if crate::connectivity::cancelled() => Err("automatic_cancelled"),
        Some((deadline, _)) => deadline
            .checked_duration_since(Instant::now())
            .filter(|remaining| !remaining.is_zero())
            .map(|remaining| remaining.min(TIMEOUT))
            .ok_or("observation_budget"),
        None => Ok(TIMEOUT),
    })
}

fn provider_name(name: &str) -> Option<&'static str> {
    PROVIDERS.into_iter().find(|provider| *provider == name)
}

// Every member of a shared UID must belong to this exact set. Package-name
// prefixes would authorize unrelated applications installed by the user.
fn google_packages(packages: &[String]) -> bool {
    !packages.is_empty()
        && packages.iter().all(|package| {
            matches!(
                package.as_str(),
                "com.android.vending"
                    | "com.google.android.gms"
                    | "com.google.android.gsf"
                    | "com.google.android.gsf.login"
                    | "com.google.android.configupdater"
            )
        })
}

#[derive(Clone, Debug)]
struct Policy {
    provider: &'static str,
    uid: u32,
    value: u32,
    packages: Vec<String>,
    writable: bool,
}

impl Policy {
    fn candidate(&self) -> String {
        let bytes = json!([self.provider, self.uid, self.value, self.packages]).to_string();
        format!("{:x}", Sha256::digest(bytes.as_bytes()))
    }

    fn app_identity(&self) -> bool {
        (10000..20000).contains(&(self.uid % 100000)) && !self.packages.is_empty()
    }

    fn allowed_target(&self) -> Option<u32> {
        if !self.app_identity() {
            return None;
        }
        match (self.provider, self.value) {
            ("oplus", 1 | 2 | 4) => Some(0),
            // Preserve the AOSP allow-background bit, never unknown flags.
            ("android", 1 | 5) => Some(self.value & !1),
            ("huawei", 1..=7) => Some(0),
            (
                "samsung_wifi" | "samsung_mobile" | "miui_wifi" | "miui_mobile_0" | "miui_mobile_1",
                1,
            ) => Some(0),
            _ => None,
        }
    }

    fn known_oem_deny(&self) -> bool {
        self.provider != "android" && self.allowed_target().is_some()
    }

    fn public(&self) -> Value {
        json!({
            "candidate": self.candidate(),
            "provider": self.provider,
            "packages": self.packages,
            "shared_identity": self.packages.len() > 1,
            "configured": match (self.provider, self.value) {
                (_, 0) => "none",
                ("oplus", 1) => "reject_mobile",
                ("oplus", 2) => "reject_wifi",
                ("oplus", 4) => "reject_all",
                ("android", value) if value & 1 != 0 => "reject_metered_background",
                ("huawei", 1..=7) => "vendor_restricted",
                ("samsung_wifi" | "miui_wifi", 1) => "reject_wifi",
                ("samsung_mobile" | "miui_mobile_0" | "miui_mobile_1", 1) => "reject_mobile",
                _ => "unknown_policy",
            },
            "effective": "not_probed",
            "known_oem_deny": self.known_oem_deny(),
            "manual_repair_supported": self.writable && self.allowed_target().is_some(),
        })
    }
}

fn bridge(app: &App, args: &[&str]) -> Result<Value, &'static str> {
    if args
        .get(1)
        .is_some_and(|provider| provider.starts_with("miui_"))
    {
        return miui::bridge(args);
    }
    let path = app.moddir.join(BRIDGE);
    let metadata = fs::symlink_metadata(&path).map_err(|_| "bridge_unavailable")?;
    if !metadata.is_file()
        || metadata.len() > LIMIT as u64
        || metadata.permissions().mode() & 0o022 != 0
        || (metadata.uid() != 0 && metadata.uid() != unsafe { libc::geteuid() })
    {
        return Err("bridge_unsafe");
    }
    let mut command = Command::new("/system/bin/app_process");
    command
        .env("CLASSPATH", &path)
        .args(["/system/bin", "io.github.magicnet.NetworkPolicyBridge"])
        .args(args);
    let output =
        run_bounded_command(command, policy_timeout()?, LIMIT).map_err(|_| "bridge_unavailable")?;
    if output.timed_out || output.truncated || !output.status.is_some_and(|status| status.success())
    {
        return Err("observation_failed");
    }
    let value: Value =
        serde_json::from_slice(&output.stdout).map_err(|_| "invalid_bridge_response")?;
    if value["schema"] != 1 {
        return Err("invalid_bridge_response");
    }
    if value["ok"] != true {
        return Err(match value["error"].as_str() {
            Some("provider_unsupported") => "provider_unsupported",
            Some("policy_conflict") => "policy_conflict",
            Some("identity_conflict") => "identity_conflict",
            Some("permission_denied") => "permission_denied",
            Some("repair_not_effective") => "repair_not_effective",
            Some("repair_unsupported") => "repair_unsupported",
            _ => "observation_failed",
        });
    }
    Ok(value)
}

fn valid_package(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._".contains(&b))
}

fn packages_from_text(text: &str) -> Result<BTreeMap<u32, Vec<String>>, &'static str> {
    let mut result: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let (name, uids) = line
            .strip_prefix("package:")
            .and_then(|line| line.rsplit_once(" uid:"))
            .ok_or("package_inventory_invalid")?;
        if !valid_package(name) {
            return Err("package_inventory_invalid");
        }
        // Newer PackageManager versions merge a package installed for several
        // Android users into one comma-separated UID list. Keep those identities
        // separate; a shared UID's complete package set is still reviewed per user.
        for uid in uids.split(',') {
            if uid.is_empty() || !uid.bytes().all(|b| b.is_ascii_digit()) {
                return Err("package_inventory_invalid");
            }
            let uid = uid
                .parse::<u32>()
                .ok()
                .filter(|uid| *uid <= i32::MAX as u32)
                .ok_or("package_inventory_invalid")?;
            result.entry(uid).or_default().push(name.to_string());
        }
    }
    if result.is_empty() {
        return Err("package_inventory_unavailable");
    }
    for names in result.values_mut() {
        names.sort();
        names.dedup();
    }
    Ok(result)
}

fn package_inventory() -> Result<BTreeMap<u32, Vec<String>>, &'static str> {
    let mut command = Command::new("/system/bin/cmd");
    command.args(["package", "list", "packages", "-U"]);
    let output = run_bounded_command(command, policy_timeout()?, LIMIT)
        .map_err(|_| "package_inventory_unavailable")?;
    if output.timed_out || output.truncated || !output.status.is_some_and(|status| status.success())
    {
        return Err("package_inventory_unavailable");
    }
    packages_from_text(
        std::str::from_utf8(&output.stdout).map_err(|_| "package_inventory_invalid")?,
    )
}

fn parse_policies(
    provider: &'static str,
    value: &Value,
    packages: &BTreeMap<u32, Vec<String>>,
) -> Result<Vec<Policy>, &'static str> {
    if value["provider"] != provider {
        return Err("invalid_bridge_response");
    }
    let entries = value["entries"]
        .as_array()
        .ok_or("invalid_bridge_response")?;
    if entries.len() > 16384 {
        return Err("invalid_bridge_response");
    }
    let mut seen = BTreeSet::new();
    let mut result = Vec::new();
    for item in entries {
        let uid = item["uid"]
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .ok_or("invalid_bridge_response")?;
        let policy = item["policy"]
            .as_u64()
            .and_then(|v| u32::try_from(v).ok())
            .ok_or("invalid_bridge_response")?;
        if !seen.insert(uid) {
            return Err("invalid_bridge_response");
        }
        if policy != 0 {
            result.push(Policy {
                provider,
                uid,
                value: policy,
                packages: packages.get(&uid).cloned().unwrap_or_default(),
                writable: value["repair_supported"] == true,
            });
        }
    }
    Ok(result)
}

fn collect(app: &App) -> (Vec<Value>, Vec<Policy>, Option<&'static str>) {
    let _budget = PolicyBudget::new(false);
    collect_with_cursor(app, 0)
}

fn collect_with_cursor(app: &App, cursor: u64) -> (Vec<Value>, Vec<Policy>, Option<&'static str>) {
    let inventory = package_inventory();
    let empty = BTreeMap::new();
    let packages = inventory.as_ref().unwrap_or(&empty);
    let mut providers = Vec::new();
    let mut policies = Vec::new();
    let started = Instant::now();
    // One read-only package snapshot per scan. MIUI addresses a package by
    // name and cannot safely observe a single member of a shared identity.
    let mut targets = Vec::new();
    let mut singletons = Vec::new();
    for (&uid, names) in packages {
        if (10000..20000).contains(&(uid % 100000)) && google_packages(names) {
            let uid = uid.to_string();
            if names.len() == 1 {
                singletons.push(uid.clone());
            }
            targets.push(uid);
        }
    }
    let target_uids = targets.join(",");
    let single_uids = singletons.join(",");
    for offset in 0..PROVIDERS.len() {
        let provider =
            PROVIDERS[((cursor % PROVIDERS.len() as u64) as usize + offset) % PROVIDERS.len()];
        let targeted = !matches!(provider, "android" | "oplus");
        let request = if started.elapsed() >= Duration::from_secs(20) {
            Err("observation_budget")
        } else if targeted && inventory.is_err() {
            Err("package_inventory_unavailable")
        } else if provider.starts_with("miui_") {
            if singletons.len() > 128 {
                Err("observation_limit")
            } else {
                miui::inspect(provider, &single_uids, packages)
            }
        } else if targeted && targets.is_empty() {
            Err("no_targets")
        } else if targeted && targets.len() > 128 {
            Err("observation_limit")
        } else if targeted {
            bridge(app, &["inspect", provider, &target_uids])
        } else {
            bridge(app, &["inspect", provider])
        };
        match request
            .and_then(|v| parse_policies(provider, &v, packages))
        {
            Ok(entries) => {
                providers.push(json!({"provider":provider,"status":"observed","configured_entry_count":entries.len(),"coverage":if provider == "android" {"metered_background_policy"} else {"vendor_uid_policies"}}));
                policies.extend(entries);
            }
            Err(reason) => providers.push(json!({
                "provider":provider,
                "status":if matches!(reason, "provider_unsupported" | "no_targets") { "unsupported" } else { "unknown" },
                "reason":reason,
                "configured_entry_count":Value::Null,
            })),
        }
    }
    (providers, policies, inventory.err())
}

pub(super) struct AutomaticReport {
    pub(super) phase: &'static str,
    pub(super) checked_provider_count: usize,
    pub(super) restricted_count: usize,
    pub(super) repaired_count: usize,
    pub(super) skipped_count: usize,
}

fn automatic_candidates(policies: &[Policy]) -> impl Iterator<Item = &Policy> {
    policies.iter().filter(|policy| {
        policy.app_identity()
            && google_packages(&policy.packages)
            && !(policy.provider == "android" && policy.value == 4)
    })
}

// The existing minute watchdog calls this only when the persisted deadline is
// due. Every adapter is local; no network request or global firewall reset runs.
pub(super) fn automatic_scan(app: &App, cursor: u64) -> AutomaticReport {
    let _budget = PolicyBudget::new(true);
    let started = Instant::now();
    let (providers, policies, inventory_error) = collect_with_cursor(app, cursor);
    let mut report = AutomaticReport {
        phase: "unknown",
        checked_provider_count: providers
            .iter()
            .filter(|provider| provider["status"] == "observed")
            .count(),
        restricted_count: 0,
        repaired_count: 0,
        skipped_count: 0,
    };
    if inventory_error.is_some() {
        return report;
    }
    let mut unknown = providers
        .iter()
        .any(|provider| provider["status"] == "unknown");
    // Complete an interrupted write only after a fresh identity and policy read.
    // This does not reapply anything and does not disturb explicit rollback.
    if policy_timeout().is_err() || recovery::reconcile_automatic(app, cursor).is_err() {
        unknown = true;
    }
    let mut attempts = 0;
    let mut candidates = automatic_candidates(&policies).collect::<Vec<_>>();
    candidates.sort_by_cached_key(|policy| policy.candidate());
    if !candidates.is_empty() {
        let offset = (cursor % candidates.len() as u64) as usize;
        candidates.rotate_left(offset);
    }
    for policy in candidates {
        if policy.allowed_target().is_none() {
            report.skipped_count += 1;
            unknown = true;
            continue;
        }
        report.restricted_count += 1;
        if !policy.writable
            || attempts >= 8
            || started.elapsed() >= Duration::from_secs(30)
            || crate::connectivity::cancelled()
        {
            report.skipped_count += 1;
            continue;
        }
        match recovery::automatic(app, policy) {
            Ok(()) => {
                attempts += 1;
                report.repaired_count += 1;
            }
            // A user's rollback is not a failed attempt and cannot consume the
            // whole write budget before unrelated Google identities are reached.
            Err("automatic_identity_skipped") => report.skipped_count += 1,
            Err(_) => {
                attempts += 1;
                report.skipped_count += 1;
            }
        }
    }
    report.phase = if report.restricted_count > report.repaired_count {
        "partial"
    } else if unknown || report.checked_provider_count == 0 {
        "unknown"
    } else if report.repaired_count > 0 {
        "repaired"
    } else {
        "clear"
    };
    report
}

pub(crate) fn inspect(app: &App, private: bool) -> Value {
    let (providers, policies, inventory_error) = collect(app);
    let mut result = json!({
        "providers":providers,
        "package_inventory":if inventory_error.is_none() { "observed" } else { "unknown" },
        "package_inventory_error":inventory_error,
        "known_restriction_count":policies.len(),
        "known_oem_deny_count":policies.iter().filter(|p| p.known_oem_deny()).count(),
        "effective_system_dns":"not_probed",
        "coverage":"available_policy_adapters",
        // Manual writes require a reviewed candidate. The separately configured
        // automatic path only accepts the complete Google package allowlist.
        "repair_supported":policies.iter().any(|p| p.writable && p.allowed_target().is_some()),
        "manual_repair_supported":policies.iter().any(|p| p.writable && p.allowed_target().is_some()),
        "recovery":recovery::summary(app, private),
        "automatic":automatic::status(app),
    });
    if private {
        result["entries"] = policies.iter().map(Policy::public).collect();
    }
    result
}

pub(crate) fn command(app: &App, args: &[String]) -> Result<(), String> {
    let arguments = args.iter().map(String::as_str).collect::<Vec<_>>();
    let value = action(app, &arguments).map_err(|code| {
        if code == "invalid_request" {
            USAGE.to_string()
        } else {
            code.to_string()
        }
    })?;
    println!("{value}");
    Ok(())
}

pub(crate) fn action(app: &App, args: &[&str]) -> Result<Value, &'static str> {
    let value = match args {
        [] | ["status"] => inspect(app, false),
        ["inspect"] => inspect(app, true),
        ["automatic"] => automatic::status(app),
        ["automatic", "on", "--confirm"] => return automatic::configure(app, true),
        ["automatic", "off", "--confirm"] => return automatic::configure(app, false),
        ["check", candidate] => return recovery::check(app, candidate),
        ["repair", candidate, "--confirm"] => {
            return recovery::mutate(app, candidate, false, false);
        }
        ["reapply", candidate, "--confirm"] => {
            return recovery::mutate(app, candidate, false, true);
        }
        ["rollback", candidate, "--confirm"] => {
            return recovery::mutate(app, candidate, true, false);
        }
        _ => return Err("invalid_request"),
    };
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_budget_bounds_every_nested_policy_command_and_restores_the_outer_budget() {
        assert_eq!(policy_timeout(), Ok(TIMEOUT));
        let guard = PolicyBudget::new(false);
        POLICY_DEADLINE
            .with(|slot| slot.set(Some((Instant::now() + Duration::from_secs(1), false))));
        assert!(policy_timeout().unwrap() <= Duration::from_secs(1));
        {
            let _inner = PolicyBudget::new(false);
            assert!(policy_timeout().unwrap() <= TIMEOUT);
        }
        assert!(policy_timeout().unwrap() <= Duration::from_secs(1));
        POLICY_DEADLINE
            .with(|slot| slot.set(Some((Instant::now() - Duration::from_secs(1), false))));
        assert_eq!(policy_timeout(), Err("observation_budget"));
        drop(guard);
        assert_eq!(policy_timeout(), Ok(TIMEOUT));
    }

    #[test]
    fn automatic_selection_requires_every_shared_package_and_ignores_allow_bits() {
        let policy = |provider, value, uid, names: &[&str]| Policy {
            provider,
            value,
            uid,
            packages: names.iter().map(|v| v.to_string()).collect(),
            writable: true,
        };
        let entries = vec![
            policy("oplus", 4, 10101, &["com.google.android.gms"]),
            policy(
                "oplus",
                2,
                10102,
                &["com.google.android.gsf", "com.google.android.gsf.login"],
            ),
            policy(
                "oplus",
                4,
                10103,
                &["com.google.android.gms", "com.example.app"],
            ),
            policy("oplus", 4, 10104, &["com.google.android.gms.fake"]),
            policy("oplus", 4, 999, &["com.android.vending"]),
            policy("android", 4, 10105, &["com.android.vending"]),
            policy("oplus", 4, 110106, &["com.google.android.configupdater"]),
        ];
        assert_eq!(
            automatic_candidates(&entries)
                .map(|p| p.uid)
                .collect::<Vec<_>>(),
            vec![10101, 10102, 110106]
        );
        assert!(!google_packages(&[]));
    }

    #[test]
    fn provider_targets_preserve_aosp_allow_bits_and_reject_unknown_vendor_flags() {
        let mut policy = Policy {
            provider: "android",
            uid: 10001,
            value: 5,
            packages: vec!["com.android.vending".into()],
            writable: true,
        };
        assert_eq!(policy.allowed_target(), Some(4));
        for provider in PROVIDERS {
            policy.provider = provider;
            policy.value = 1;
            assert_eq!(policy.allowed_target(), Some(0));
            policy.value = 8;
            assert_eq!(policy.allowed_target(), None);
        }
        policy.provider = "huawei";
        for value in 1..=7 {
            policy.value = value;
            assert_eq!(policy.allowed_target(), Some(0));
        }
    }

    #[test]
    fn package_inventory_preserves_shared_identities_and_rejects_partial_garbage() {
        let map = packages_from_text(
            "package:com.google.android.gms uid:10109\npackage:com.google.android.gsf uid:10109\n",
        )
        .unwrap();
        assert_eq!(map[&10109].len(), 2);
        assert!(packages_from_text("package:app.good uid:10001\npermission denied").is_err());
        assert!(packages_from_text("").is_err());
    }

    #[test]
    fn merged_multiuser_uids_keep_each_complete_shared_identity_separate() {
        let map = packages_from_text(
            "package:app.shared uid:110007,10007\npackage:app.one uid:10007,110007\npackage:app.owner_only uid:10007\n",
        )
        .unwrap();
        assert_eq!(map[&10007], ["app.one", "app.owner_only", "app.shared"]);
        assert_eq!(map[&110007], ["app.one", "app.shared"]);
        let policies = parse_policies(
            "oplus",
            &json!({"provider":"oplus","repair_supported":true,"entries":[{"uid":10007,"policy":4},{"uid":110007,"policy":4}]}),
            &map,
        )
        .unwrap();
        assert!(policies.iter().all(|p| p.allowed_target() == Some(0)));
        assert_ne!(policies[0].candidate(), policies[1].candidate());
        assert_eq!(
            policies[1].public()["packages"],
            json!(["app.one", "app.shared"])
        );
    }

    #[test]
    fn invalid_uid_lists_are_not_accepted_as_partial_package_inventories() {
        for uids in [
            "10007,",
            ",10007",
            "10007,,110007",
            "10007,no_uid",
            "10007,-1",
            "10007,+110007",
            "10007, 110007",
            "10007,2147483648",
            "4294967296",
        ] {
            let text = format!("package:app.valid uid:10001\npackage:app.shared uid:{uids}\n");
            assert_eq!(packages_from_text(&text), Err("package_inventory_invalid"));
        }
    }

    #[test]
    fn candidate_changes_when_scope_or_policy_changes() {
        let mut p = Policy {
            provider: "oplus",
            uid: 10001,
            value: 4,
            packages: vec!["app.one".into()],
            writable: true,
        };
        let old = p.candidate();
        p.packages.push("app.shared".into());
        assert_ne!(old, p.candidate());
        let shared = p.candidate();
        p.value = 1;
        assert_ne!(shared, p.candidate());
    }

    #[test]
    fn repair_rejects_system_sandbox_isolated_and_unknown_policies() {
        let mut p = Policy {
            provider: "oplus",
            uid: 10001,
            value: 4,
            packages: vec!["app.one".into()],
            writable: true,
        };
        assert!(p.known_oem_deny());
        for uid in [1000, 20000, 99001] {
            p.uid = uid;
            assert_eq!(p.allowed_target(), None);
        }
        p.uid = 110001;
        assert!(p.known_oem_deny());
        p.value = 3;
        assert_eq!(p.allowed_target(), None);
        p.provider = "android";
        p.value = 5;
        assert_eq!(p.allowed_target(), Some(4));
        assert!(!p.known_oem_deny());
        p.value = 9;
        assert_eq!(p.allowed_target(), None);
    }

    #[test]
    fn duplicate_uids_and_inconsistent_provider_are_not_accepted() {
        let packages = BTreeMap::new();
        let value = json!({"provider":"oplus","entries":[{"uid":10001,"policy":4},{"uid":10001,"policy":0}]});
        assert!(parse_policies("oplus", &value, &packages).is_err());
        assert!(parse_policies("android", &value, &packages).is_err());
    }

    #[test]
    fn configured_restriction_does_not_claim_effective_dns_failure_or_expose_uid() {
        let p = Policy {
            provider: "oplus",
            uid: 10001,
            value: 4,
            packages: vec!["app.one".into()],
            writable: false,
        };
        let value = p.public();
        assert_eq!(value["configured"], "reject_all");
        assert_eq!(value["effective"], "not_probed");
        assert_eq!(value["manual_repair_supported"], false);
        assert!(value.get("uid").is_none());
    }
}
