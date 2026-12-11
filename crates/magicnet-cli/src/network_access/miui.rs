//! Capability-probed MIUI Network Assistant rules, limited to Google identities.
//!
//! The known MIUI 12 provider has paired query/update paths for its persistent
//! Wi-Fi and per-SIM rules. Do not infer compatibility from the device brand,
//! edit temporary rules, or treat a missing/empty cursor as permission to use
//! the network. Newer firmware is supported only when the same schema works.
//!
//! Provider implementation (MIUI 12):
//! https://github.com/Fklearn/XiaomiFramework/blob/master/mi2s_securitycenter_miui12/src/main/java/com/miui/networkassistant/provider/NetworkAssistantProvider.java
//! AOSP content UpdateCommand calls provider.update without printing its count:
//! https://github.com/aosp-mirror/platform_frameworks_base/blob/main/cmds/content/src/com/android/commands/content/Content.java
use std::collections::{BTreeMap, BTreeSet};
use std::process::Command;

use serde_json::{json, Value};

use super::{google_packages, package_inventory, policy_timeout, Policy, LIMIT};
use crate::run_bounded_command;

const AUTHORITY: &str = "com.miui.networkassistant.provider";
const MAX_UIDS: usize = 128;
type Inventory = BTreeMap<u32, Vec<String>>;
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Provider {
    Wifi,
    Mobile0,
    Mobile1,
}

impl Provider {
    fn parse(value: &str) -> Result<Self> {
        match value {
            "miui_wifi" => Ok(Self::Wifi),
            "miui_mobile_0" => Ok(Self::Mobile0),
            "miui_mobile_1" => Ok(Self::Mobile1),
            _ => Err("invalid_request"),
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Wifi => "miui_wifi",
            Self::Mobile0 => "miui_mobile_0",
            Self::Mobile1 => "miui_mobile_1",
        }
    }

    fn column(self) -> &'static str {
        match self {
            Self::Wifi => "wifi_rule",
            _ => "mobile_rule",
        }
    }

    fn slot(self) -> Option<u32> {
        match self {
            Self::Wifi => None,
            Self::Mobile0 => Some(0),
            Self::Mobile1 => Some(1),
        }
    }

    fn uri(self, package: &str) -> String {
        match self.slot() {
            None => format!("content://{AUTHORITY}/wifi_firewall/{package}"),
            Some(slot) => format!("content://{AUTHORITY}/mobile_firewall/{slot}/{package}"),
        }
    }
}

#[derive(Debug)]
enum Request<'a> {
    Get(Provider, u32),
    Change(Provider, u32, u32, u32, &'a str),
}

fn app_uid(raw: &str) -> Result<u32> {
    if raw.is_empty() || raw.len() > 10 || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("invalid_request");
    }
    raw.parse::<u32>()
        .ok()
        .filter(|uid| *uid <= i32::MAX as u32 && (10000..20000).contains(&(uid % 100000)))
        .ok_or("invalid_request")
}

fn selected_uids(raw: &str) -> Result<Vec<u32>> {
    if raw.is_empty() {
        return Err("no_targets");
    }
    if raw.len() > MAX_UIDS * 11 {
        return Err("invalid_request");
    }
    let mut seen = BTreeSet::new();
    for value in raw.split(',') {
        if !seen.insert(app_uid(value)?) || seen.len() > MAX_UIDS {
            return Err("invalid_request");
        }
    }
    Ok(seen.into_iter().collect())
}

fn parse_request<'a>(args: &[&'a str]) -> Result<Request<'a>> {
    match args {
        ["get", provider, uid] => Ok(Request::Get(Provider::parse(provider)?, app_uid(uid)?)),
        ["change", provider, uid, before, after, package] => {
            let provider = Provider::parse(provider)?;
            let uid = app_uid(uid)?;
            let (before, after) = match (*before, *after) {
                ("1", "0") => (1, 0),
                ("0", "1") => (0, 1), // Explicit rollback of a previously verified rule.
                _ => return Err("repair_unsupported"),
            };
            if package.is_empty()
                || package.len() > 255
                || package.contains(',')
                || !google_packages(&[package.to_string()])
            {
                return Err("repair_unsupported");
            }
            Ok(Request::Change(provider, uid, before, after, package))
        }
        _ => Err("invalid_request"),
    }
}

fn identity(provider: Provider, uid: u32, inventory: &Inventory) -> Result<Policy> {
    let packages = inventory.get(&uid).ok_or("identity_conflict")?;
    // MIUI writes by package name. A shared UID cannot be changed atomically
    // across its packages, so never offer a partial multi-package repair.
    if packages.len() != 1 || !google_packages(packages) {
        return Err("repair_unsupported");
    }
    Ok(Policy {
        provider: provider.name(),
        uid,
        value: 0,
        packages: packages.clone(),
        writable: true,
    })
}

fn same_identity(provider: Provider, expected: &Policy, inventory: &Inventory) -> Result<()> {
    let current = identity(provider, expected.uid, inventory).map_err(|_| "identity_conflict")?;
    if current.packages != expected.packages {
        return Err("identity_conflict");
    }
    Ok(())
}

fn query_command(provider: Provider, policy: &Policy) -> Command {
    let mut command = Command::new("/system/bin/content");
    command.args([
        "query",
        "--uri",
        &provider.uri(&policy.packages[0]),
        "--user",
        &(policy.uid / 100000).to_string(),
        "--projection",
        &format!("package_name:{}", provider.column()),
    ]);
    command
}

fn update_command(provider: Provider, policy: &Policy, value: u32) -> Command {
    let mut command = Command::new("/system/bin/content");
    command.args([
        "update",
        "--uri",
        &provider.uri(&policy.packages[0]),
        "--user",
        &(policy.uid / 100000).to_string(),
        "--bind",
        &format!("{}:b:{}", provider.column(), value == 1),
    ]);
    if let Some(slot) = provider.slot() {
        command.args(["--bind", &format!("mobile_rule_slot:i:{slot}")]);
    }
    command
}

fn parse_row(text: &str, provider: Provider, package: &str) -> Result<u32> {
    let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
    let row = lines
        .next()
        .and_then(|line| line.strip_prefix("Row: 0 "))
        .ok_or("observation_failed")?;
    if lines.next().is_some() {
        return Err("observation_failed");
    }
    let mut found_package = false;
    let mut policy = None;
    for column in row.split(", ") {
        let (key, value) = column.split_once('=').ok_or("observation_failed")?;
        if key == "package_name" && !found_package && value == package {
            found_package = true;
        } else if key == provider.column() && policy.is_none() {
            policy = Some(match value {
                "0" => 0,
                "1" => 1,
                _ => return Err("observation_failed"),
            });
        } else {
            return Err("observation_failed");
        }
    }
    if !found_package {
        return Err("observation_failed");
    }
    policy.ok_or("observation_failed")
}

fn check_update_result(text: &str) -> Result<()> {
    match text.trim() {
        // Stock AOSP content emits nothing even when the provider returns zero.
        // An empty successful response is only permission to perform readback;
        // it never proves the update happened. Some OEM builds report a count.
        "" | "Updated 1 rows." | "Rows updated: 1" => Ok(()),
        _ => Err("observation_failed"),
    }
}

fn command_text(
    success: bool,
    timed_out: bool,
    truncated: bool,
    stdout: &[u8],
    stderr: &[u8],
) -> Result<String> {
    if timed_out || truncated {
        return Err("observation_failed");
    }
    let stdout = std::str::from_utf8(stdout).map_err(|_| "observation_failed")?;
    let stderr = std::str::from_utf8(stderr).map_err(|_| "observation_failed")?;
    for text in [stdout, stderr] {
        if text.contains("java.lang.SecurityException")
            || text.contains("Permission Denial")
            || text.to_ascii_lowercase().contains("permission denied")
        {
            return Err("permission_denied");
        }
    }
    // Only a concrete missing-provider diagnostic means unsupported. Transport
    // failures, empty cursors, exceptions and unknown schemas remain unknown.
    for text in [stdout, stderr] {
        if text.contains(&format!("Could not find provider: {AUTHORITY}")) {
            return Err("provider_unsupported");
        }
    }
    if !success || !stderr.trim().is_empty() {
        return Err("observation_failed");
    }
    Ok(stdout.to_string())
}

trait Backend {
    fn inventory(&mut self) -> Result<Inventory>;
    fn content(&mut self, command: Command) -> Result<String>;
    fn root_authorized(&self) -> bool;
}

struct System;

impl Backend for System {
    fn inventory(&mut self) -> Result<Inventory> {
        package_inventory()
    }

    fn content(&mut self, command: Command) -> Result<String> {
        let output = run_bounded_command(command, policy_timeout()?, LIMIT)
            .map_err(|_| "observation_failed")?;
        command_text(
            output.status.is_some_and(|status| status.success()),
            output.timed_out,
            output.truncated,
            &output.stdout,
            &output.stderr,
        )
    }

    fn root_authorized(&self) -> bool {
        unsafe { libc::geteuid() == 0 }
    }
}

fn read<B: Backend>(backend: &mut B, provider: Provider, policy: &Policy) -> Result<u32> {
    let text = backend.content(query_command(provider, policy))?;
    parse_row(&text, provider, &policy.packages[0])
}

// Only the scan can borrow an inventory. Point reads and mutations cannot
// receive this snapshot and must resolve each live identity independently.
pub(super) fn inspect(provider: &str, uids: &str, inventory: &Inventory) -> Result<Value> {
    inspect_with(Provider::parse(provider)?, uids, inventory, &mut System)
}

fn inspect_with<B: Backend>(
    provider: Provider,
    uids: &str,
    inventory: &Inventory,
    backend: &mut B,
) -> Result<Value> {
    let mut entries = Vec::new();
    for uid in selected_uids(uids)? {
        let policy = identity(provider, uid, inventory)?;
        let value = read(backend, provider, &policy)?;
        if value != 0 {
            entries.push(json!({"uid": policy.uid, "policy": value}));
        }
    }
    Ok(json!({
        "schema": 1, "ok": true, "provider": provider.name(),
        "repair_supported": true, "entries": entries,
    }))
}

fn execute<B: Backend>(request: Request<'_>, backend: &mut B) -> Result<Value> {
    match request {
        Request::Get(provider, uid) => {
            let inventory = backend.inventory()?;
            let mut policy = identity(provider, uid, &inventory)?;
            policy.value = read(backend, provider, &policy)?;
            Ok(json!({
                "schema": 1, "ok": true, "provider": provider.name(),
                "uid": policy.uid, "policy": policy.value, "repair_supported": policy.writable,
            }))
        }
        Request::Change(provider, uid, before, after, package) => {
            if !backend.root_authorized() {
                return Err("permission_denied");
            }
            let inventory = backend.inventory()?;
            let policy = identity(provider, uid, &inventory)?;
            if policy.packages[0] != package {
                return Err("identity_conflict");
            }
            if read(backend, provider, &policy)? != before {
                return Err("policy_conflict");
            }
            // The provider offers no atomic CAS. Recheck both the UID identity
            // and the existing rule immediately before the one-package write.
            same_identity(provider, &policy, &backend.inventory()?)?;
            if read(backend, provider, &policy)? != before {
                return Err("policy_conflict");
            }
            let output = backend.content(update_command(provider, &policy, after))?;
            check_update_result(&output)?;
            same_identity(provider, &policy, &backend.inventory()?)?;
            if read(backend, provider, &policy)? != after {
                return Err("repair_not_effective");
            }
            Ok(json!({
                "schema": 1, "ok": true, "provider": provider.name(),
                "uid": uid, "policy": after, "configured_verified": true,
            }))
        }
    }
}

pub(super) fn bridge(args: &[&str]) -> Result<Value> {
    execute(parse_request(args)?, &mut System)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    const PACKAGE: &str = "com.android.vending";
    const UID: u32 = 110001;

    fn inventory() -> Inventory {
        BTreeMap::from([(UID, vec![PACKAGE.to_string()])])
    }

    fn row(provider: Provider, value: u32) -> String {
        format!(
            "Row: 0 package_name={PACKAGE}, {}={value}\n",
            provider.column()
        )
    }

    fn policy(provider: Provider) -> Policy {
        identity(provider, UID, &inventory()).unwrap()
    }

    fn args(command: &Command) -> Vec<String> {
        assert_eq!(command.get_program(), "/system/bin/content");
        command
            .get_args()
            .map(|v| v.to_str().unwrap().to_string())
            .collect()
    }

    enum Step {
        Inventory(Result<Inventory>),
        Content(Vec<String>, Result<String>),
    }

    struct Fake {
        steps: VecDeque<Step>,
        root: bool,
    }

    impl Fake {
        fn new(steps: Vec<Step>) -> Self {
            Self {
                steps: steps.into(),
                root: true,
            }
        }
    }

    impl Backend for Fake {
        fn inventory(&mut self) -> Result<Inventory> {
            match self.steps.pop_front().expect("unexpected inventory call") {
                Step::Inventory(value) => value,
                _ => panic!("inventory called out of sequence"),
            }
        }

        fn content(&mut self, command: Command) -> Result<String> {
            match self.steps.pop_front().expect("unexpected content command") {
                Step::Content(expected, value) => {
                    assert_eq!(args(&command), expected);
                    value
                }
                _ => panic!("content called out of sequence"),
            }
        }

        fn root_authorized(&self) -> bool {
            self.root
        }
    }

    fn observed(provider: Provider, value: u32) -> Step {
        Step::Content(
            args(&query_command(provider, &policy(provider))),
            Ok(row(provider, value)),
        )
    }

    fn prior_checks(provider: Provider) -> Vec<Step> {
        vec![
            Step::Inventory(Ok(inventory())),
            observed(provider, 1),
            Step::Inventory(Ok(inventory())),
            observed(provider, 1),
        ]
    }

    fn change() -> Request<'static> {
        Request::Change(Provider::Wifi, UID, 1, 0, PACKAGE)
    }

    #[test]
    fn parses_only_one_complete_matching_cursor_row() {
        for p in [Provider::Wifi, Provider::Mobile0, Provider::Mobile1] {
            for value in [0, 1] {
                assert_eq!(parse_row(&row(p, value), p, PACKAGE), Ok(value));
                let reordered =
                    format!("Row: 0 {}={value}, package_name={PACKAGE}\r\n", p.column());
                assert_eq!(parse_row(&reordered, p, PACKAGE), Ok(value));
            }
        }
        for text in [
            "", "No result found.", "Row: 0 package_name=com.android.vending",
            "Row: 0 wifi_rule=0", "Row: 0 package_name=com.other, wifi_rule=0",
            "Row: 0 package_name=com.android.vending, wifi_rule=null",
            "Row: 0 package_name=com.android.vending, wifi_rule=2",
            "Row: 0 package_name=com.android.vending, wifi_rule=-1",
            "Row: 0 package_name=com.android.vending, wifi_rule=true",
            "Row: 0 package_name=com.android.vending, wifi_rule=0, wifi_rule=1",
            "Row: 0 package_name=com.android.vending, wifi_rule=0, other=0",
            "Row: 1 package_name=com.android.vending, wifi_rule=0",
            "Row: 0 package_name=com.android.vending, mobile_rule=0",
            "Row: 0 package_name=com.android.vending, wifi_rule=0\nError: binder died",
            "Row: 0 package_name=com.android.vending, wifi_rule=0\nRow: 1 package_name=com.android.vending, wifi_rule=0",
        ] {
            assert_eq!(parse_row(text, Provider::Wifi, PACKAGE), Err("observation_failed"), "{text}");
        }
    }

    #[test]
    fn rejects_invalid_targets_and_preserves_android_users() {
        assert_eq!(selected_uids(""), Err("no_targets"));
        assert!(matches!(
            inspect("miui_wifi", "", &inventory()),
            Err("no_targets")
        ));
        assert_eq!(selected_uids("110001,10001"), Ok(vec![10001, 110001]));
        let max_uids = (10000..10128)
            .map(|uid| uid.to_string())
            .collect::<Vec<_>>()
            .join(",");
        assert_eq!(selected_uids(&max_uids).unwrap().len(), MAX_UIDS);
        assert_eq!(
            selected_uids(&format!("{max_uids},10128")),
            Err("invalid_request")
        );
        for raw in [
            "1000",
            "20000",
            "99001",
            "110001,110001",
            "10001,",
            "-1",
            "+10001",
            "10001;id",
            "2147483648",
            "100000000000",
        ] {
            assert!(selected_uids(raw).is_err(), "{raw}");
        }
        for input in [
            vec!["inspect", "miui_wifi"],
            vec!["get", "miui_mobile_2", "110001"],
            vec![
                "change",
                "miui_wifi",
                "110001",
                "1",
                "0",
                "com.example.other",
            ],
            vec![
                "change",
                "miui_wifi",
                "110001",
                "1",
                "0",
                "com.android.vending,com.google.android.gms",
            ],
            vec!["change", "miui_wifi", "110001", "2", "0", PACKAGE],
            vec!["change", "miui_wifi", "110001", "1", "1", PACKAGE],
        ] {
            assert!(parse_request(&input).is_err());
        }
        let a = args(&query_command(
            Provider::Mobile1,
            &policy(Provider::Mobile1),
        ));
        assert_eq!(a, ["query", "--uri", "content://com.miui.networkassistant.provider/mobile_firewall/1/com.android.vending", "--user", "1", "--projection", "package_name:mobile_rule"]);
    }

    #[test]
    fn only_normal_scoped_rules_are_written_with_typed_values() {
        let p = policy(Provider::Mobile0);
        assert_eq!(args(&update_command(Provider::Mobile0, &p, 0)), [
            "update", "--uri", "content://com.miui.networkassistant.provider/mobile_firewall/0/com.android.vending",
            "--user", "1", "--bind", "mobile_rule:b:false", "--bind", "mobile_rule_slot:i:0",
        ]);
        assert_eq!(
            args(&update_command(Provider::Wifi, &policy(Provider::Wifi), 1))
                .last()
                .unwrap(),
            "wifi_rule:b:true"
        );
    }

    #[test]
    fn shared_and_non_google_identities_are_never_written() {
        let mut map = inventory();
        map.get_mut(&UID)
            .unwrap()
            .push("com.google.android.gms".into());
        assert!(matches!(
            identity(Provider::Wifi, UID, &map),
            Err("repair_unsupported")
        ));
        map.insert(UID, vec!["com.example.other".into()]);
        assert!(matches!(
            identity(Provider::Wifi, UID, &map),
            Err("repair_unsupported")
        ));
        let mut fake = Fake::new(vec![Step::Inventory(Ok(map))]);
        assert_eq!(execute(change(), &mut fake), Err("repair_unsupported"));
        assert!(fake.steps.is_empty());
    }

    #[test]
    fn rejects_permission_failures_even_when_content_exits_zero() {
        for text in [
            "java.lang.SecurityException: denied",
            "Permission Denial: read",
            "permission denied",
        ] {
            assert_eq!(
                command_text(true, false, false, text.as_bytes(), b""),
                Err("permission_denied")
            );
            assert_eq!(
                command_text(true, false, false, b"", text.as_bytes()),
                Err("permission_denied")
            );
        }
        assert_eq!(
            command_text(
                true,
                false,
                false,
                b"",
                format!("Could not find provider: {AUTHORITY}").as_bytes()
            ),
            Err("provider_unsupported")
        );
        for (success, timeout, truncated) in [
            (false, false, false),
            (true, true, false),
            (true, false, true),
        ] {
            assert_eq!(
                command_text(
                    success,
                    timeout,
                    truncated,
                    row(Provider::Wifi, 0).as_bytes(),
                    b""
                ),
                Err("observation_failed")
            );
        }
        assert_eq!(
            command_text(true, false, false, b"\xff", b""),
            Err("observation_failed")
        );
        assert_eq!(
            command_text(true, false, false, b"", b"binder unavailable"),
            Err("observation_failed")
        );
    }

    #[test]
    fn change_checks_identity_and_policy_before_and_after_the_single_update() {
        let p = Provider::Wifi;
        for output in ["", "Updated 1 rows.\n", "Rows updated: 1\n"] {
            let mut steps = prior_checks(p);
            steps.push(Step::Content(
                args(&update_command(p, &policy(p), 0)),
                Ok(output.into()),
            ));
            steps.extend([Step::Inventory(Ok(inventory())), observed(p, 0)]);
            let mut fake = Fake::new(steps);
            assert_eq!(
                execute(change(), &mut fake).unwrap(),
                json!({
                    "schema":1,"ok":true,"provider":"miui_wifi","uid":UID,"policy":0,"configured_verified":true,
                })
            );
            assert!(fake.steps.is_empty());
        }
    }

    #[test]
    fn observed_identity_or_policy_conflicts_stop_before_update() {
        let mut changed = inventory();
        changed.insert(UID, vec!["com.google.android.gms".into()]);
        let mut fake = Fake::new(vec![
            Step::Inventory(Ok(inventory())),
            observed(Provider::Wifi, 1),
            Step::Inventory(Ok(changed)),
        ]);
        assert_eq!(execute(change(), &mut fake), Err("identity_conflict"));
        assert!(fake.steps.is_empty());
        let mut fake = Fake::new(vec![
            Step::Inventory(Ok(inventory())),
            observed(Provider::Wifi, 0),
        ]);
        assert_eq!(execute(change(), &mut fake), Err("policy_conflict"));
        assert!(fake.steps.is_empty());
        let mut fake = Fake::new(vec![
            Step::Inventory(Ok(inventory())),
            observed(Provider::Wifi, 1),
            Step::Inventory(Ok(inventory())),
            observed(Provider::Wifi, 0),
        ]);
        assert_eq!(execute(change(), &mut fake), Err("policy_conflict"));
        assert!(fake.steps.is_empty());
    }

    #[test]
    fn update_errors_and_wrong_readback_are_not_success() {
        let p = Provider::Wifi;
        for output in [
            Err("permission_denied"),
            Ok("Updated 0 rows.".into()),
            Ok("Updated 2 rows.".into()),
            Ok("Rows updated: 0".into()),
            Ok("unexpected output".into()),
        ] {
            let expected = if output == Err("permission_denied") {
                "permission_denied"
            } else {
                "observation_failed"
            };
            let mut steps = prior_checks(p);
            steps.push(Step::Content(
                args(&update_command(p, &policy(p), 0)),
                output,
            ));
            let mut fake = Fake::new(steps);
            assert_eq!(execute(change(), &mut fake), Err(expected));
            assert!(fake.steps.is_empty());
        }
        for output in ["", "Updated 1 rows."] {
            let mut steps = prior_checks(p);
            steps.push(Step::Content(
                args(&update_command(p, &policy(p), 0)),
                Ok(output.into()),
            ));
            steps.extend([Step::Inventory(Ok(inventory())), observed(p, 1)]);
            let mut fake = Fake::new(steps);
            assert_eq!(execute(change(), &mut fake), Err("repair_not_effective"));
            assert!(fake.steps.is_empty());
        }
    }

    #[test]
    fn post_write_identity_or_observation_failures_do_not_claim_success() {
        let p = Provider::Wifi;
        let mut changed = inventory();
        changed.insert(UID, vec!["com.google.android.gms".into()]);
        let mut steps = prior_checks(p);
        steps.push(Step::Content(
            args(&update_command(p, &policy(p), 0)),
            Ok(String::new()),
        ));
        steps.push(Step::Inventory(Ok(changed)));
        let mut fake = Fake::new(steps);
        assert_eq!(execute(change(), &mut fake), Err("identity_conflict"));
        assert!(fake.steps.is_empty());
        let mut steps = prior_checks(p);
        steps.push(Step::Content(
            args(&update_command(p, &policy(p), 0)),
            Ok(String::new()),
        ));
        steps.extend([
            Step::Inventory(Ok(inventory())),
            Step::Content(
                args(&query_command(p, &policy(p))),
                Err("permission_denied"),
            ),
        ]);
        let mut fake = Fake::new(steps);
        assert_eq!(execute(change(), &mut fake), Err("permission_denied"));
        assert!(fake.steps.is_empty());
    }

    #[test]
    fn mutation_requires_root_before_any_external_observation() {
        let mut fake = Fake {
            root: false,
            steps: VecDeque::new(),
        };
        assert_eq!(execute(change(), &mut fake), Err("permission_denied"));
    }

    #[test]
    fn scan_shares_one_inventory_but_get_resolves_the_identity_again() {
        let snapshot = inventory();
        let mut fake = Fake::new(vec![
            observed(Provider::Wifi, 1),
            observed(Provider::Mobile0, 0),
            observed(Provider::Mobile1, 1),
            Step::Inventory(Ok(Inventory::new())),
        ]);
        for provider in [Provider::Wifi, Provider::Mobile0, Provider::Mobile1] {
            let result = inspect_with(provider, &UID.to_string(), &snapshot, &mut fake).unwrap();
            let count = usize::from(provider != Provider::Mobile0);
            assert_eq!(result["entries"].as_array().unwrap().len(), count);
        }
        assert_eq!(
            execute(Request::Get(Provider::Wifi, UID), &mut fake),
            Err("identity_conflict")
        );
        assert!(fake.steps.is_empty());
    }

    #[test]
    fn inspect_requires_valid_readback_for_every_selected_uid() {
        let p = Provider::Wifi;
        let mut fake = Fake::new(vec![observed(p, 1)]);
        assert_eq!(
            inspect_with(p, &UID.to_string(), &inventory(), &mut fake).unwrap(),
            json!({
                "schema":1,"ok":true,"provider":"miui_wifi","repair_supported":true,"entries":[{"uid":UID,"policy":1}],
            })
        );
        let mut fake = Fake::new(vec![Step::Content(
            args(&query_command(p, &policy(p))),
            Ok("No result found.".into()),
        )]);
        assert_eq!(
            inspect_with(p, &UID.to_string(), &inventory(), &mut fake),
            Err("observation_failed")
        );
    }
}
