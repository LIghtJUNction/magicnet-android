use super::{dispatch, guard_magicnet_policy, needs_state_reconcile};
use crate::subscription_config::{APPLIED, SETTING};
use crate::test_support::{temp_app, TempApp};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

fn args(command: &str) -> Vec<String> {
    command.split_whitespace().map(str::to_string).collect()
}

fn put(app: &TempApp, relative: &str, value: &str) {
    let path = app.moddir.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, value).unwrap();
}

fn fixture() -> TempApp {
    let app = temp_app();
    put(&app, APPLIED, "provider\n");
    // The next update can use MagicNet while the committed base is still provider.
    put(&app, SETTING, "magicnet\n");
    put(
        &app,
        ".config/magicnet/route-proxy-domain-suffix.list",
        "existing.example\n",
    );
    put(
        &app,
        ".config/magicnet/dns.conf",
        "MAGICNET_DNS_PROFILE=cloudflare-dot\n",
    );
    app
}

fn snapshot(root: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    fn collect(root: &Path, path: &Path, result: &mut BTreeMap<PathBuf, Option<Vec<u8>>>) {
        for entry in fs::read_dir(path).unwrap() {
            let path = entry.unwrap().path();
            let metadata = fs::symlink_metadata(&path).unwrap();
            let relative = path.strip_prefix(root).unwrap().to_path_buf();
            if metadata.is_dir() {
                result.insert(relative, None);
                collect(root, &path, result);
            } else {
                assert!(metadata.is_file(), "unexpected fixture entry: {path:?}");
                result.insert(relative, Some(fs::read(path).unwrap()));
            }
        }
    }
    let mut result = BTreeMap::new();
    collect(root, root, &mut result);
    result
}

#[test]
fn provider_policy_edits_are_rejected_before_intent_or_state_changes() {
    let app = fixture();
    let before = snapshot(&app.moddir);
    for command in [
        "wireguard import-file fixture.conf",
        "wireguard enable",
        "wireguard disable",
        "dns set default",
        "dns apply",
        "route add-domain proxy added.example",
        "route remove-domain proxy existing.example",
        "route apply",
        "app mode whitelist",
        "app add example.app proxy",
        "app add-many direct example.app example.other",
        "app remove example.app",
        "app apply",
        "block enable",
        "block disable",
        "block community off",
        "block url https://example.invalid/rules",
        "block update",
        "block add-domain blocked.example",
        "block remove-domain blocked.example",
        "block allow-rule DOMAIN-SUFFIX,example.invalid",
        "block unallow-rule DOMAIN-SUFFIX,example.invalid",
        "block apply",
        "chain enable",
        "chain disable",
        "chain set-upstream fixture",
        "chain set-exit fixture",
        "chain clear-upstream",
        "chain clear-exit",
        "chain mode auto",
        "chain select-upstream fixture",
        "chain select-exit fixture",
        "warp import-file missing-fixture",
        "warp enable",
        "warp disable",
        "warp global",
        "warp rule",
        "warp apply",
        "hotspot enable",
        "api select hotspot proxy",
        "config-editor sync-template sing-box",
        "config-editor sync sing-box",
    ] {
        let args = args(command);
        let error = dispatch(&app, &args).unwrap_err();
        assert!(
            error.contains("configuration overrides"),
            "{command}: {error}"
        );
        assert!(
            error.contains("switch back to MagicNet"),
            "{command}: {error}"
        );
        assert!(
            !needs_state_reconcile(&args),
            "guard rejection must not trigger an outer publication: {command}"
        );
        assert_eq!(snapshot(&app.moddir), before, "{command}");
    }
    // select_proxy trims the group before entering the hotspot writer.
    let alias = vec![
        "api".into(),
        "select".into(),
        " hotspot ".into(),
        "proxy".into(),
    ];
    assert!(guard_magicnet_policy(&app, &alias).is_err());
    assert!(!needs_state_reconcile(&alias));
    assert_eq!(snapshot(&app.moddir), before);
}

#[test]
fn reads_and_independent_controls_remain_available_with_provider_config() {
    let app = fixture();
    let before = snapshot(&app.moddir);
    for command in [
        "dns",
        "dns status",
        "route",
        "block",
        "block diff",
        "wireguard status",
        "warp status",
        "network status",
        "sub config-source get",
        "config-editor path sing-box",
    ] {
        let args = args(command);
        dispatch(&app, &args).unwrap();
        assert!(!needs_state_reconcile(&args), "{command}");
        assert_eq!(snapshot(&app.moddir), before, "{command}");
    }

    // A broken marker must not prevent recovery, device controls, or observations.
    put(&app, APPLIED, "broken\n");
    let before = snapshot(&app.moddir);
    for command in [
        "dns test example.invalid",
        "warp test",
        "chain status",
        "app",
        "app list",
        "app packages example",
        "app recommendations",
        "node list",
        "node current",
        "node use fixture",
        "node test fixture",
        "node test-all fixture",
        "service start",
        "service stop",
        "service restart",
        "supervisor restart",
        "core select sing-box",
        "config apply",
        "transparent set tun",
        "transparent set ebpf",
        "transparent apply",
        "network set prefer_ipv4 1400 3m",
        "network apply",
        "hotspot disable",
        "hotspot reconcile",
        "mode global",
        "api select provider-group fixture",
        "api close-all",
        "sub set sing-box https://example.invalid/subscription",
        "sub config-source get",
        "sub config-source set magicnet",
        "sub config-source set provider",
        "sub update sing-box",
        "sub clear",
        "override apply",
        "config-editor get sing-box",
        "config-editor validate sing-box",
        "config-editor save-file sing-box fixture",
        "wifi enable",
        "tailscale disable revision",
        "network-access repair candidate --confirm",
        "health",
        "topology",
        "sysroute snapshot",
        "pingtest",
        "support bundle",
        "dns typo",
    ] {
        guard_magicnet_policy(&app, &args(command)).unwrap();
        assert_eq!(snapshot(&app.moddir), before, "{command}");
    }
}

#[test]
fn pending_or_invalid_applied_source_cannot_authorize_policy_writes() {
    let app = fixture();
    put(&app, APPLIED, "magicnet\n");
    fs::create_dir(app.moddir.join(".state/sing-box/subscription-transaction")).unwrap();
    let before = snapshot(&app.moddir);
    let command = args("route add-domain proxy added.example");
    let error = dispatch(&app, &command).unwrap_err();
    assert!(error.contains("busy or unknown"), "{error}");
    assert!(!needs_state_reconcile(&command));
    assert_eq!(snapshot(&app.moddir), before);

    fs::remove_dir(app.moddir.join(".state/sing-box/subscription-transaction")).unwrap();
    put(&app, APPLIED, "broken\n");
    let before = snapshot(&app.moddir);
    let error = dispatch(&app, &command).unwrap_err();
    assert!(error.contains("Invalid configuration source"), "{error}");
    assert_eq!(snapshot(&app.moddir), before);
}

#[test]
fn policy_ownership_uses_the_committed_source_and_preserves_legacy_defaults() {
    let app = fixture();
    put(&app, SETTING, "provider\n");
    put(&app, APPLIED, "magicnet\n");
    let before = snapshot(&app.moddir);
    guard_magicnet_policy(&app, &args("dns set default")).unwrap();
    assert_eq!(snapshot(&app.moddir), before);

    // Legacy generations have no source marker and still use MagicNet policy.
    fs::remove_file(app.moddir.join(APPLIED)).unwrap();
    let before = snapshot(&app.moddir);
    guard_magicnet_policy(&app, &args("route apply")).unwrap();
    assert_eq!(snapshot(&app.moddir), before);
}
