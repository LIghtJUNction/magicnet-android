use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "magicnet-config-source-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(root.join(".config/sing-box")).unwrap();
        fs::create_dir_all(root.join(".config/magicnet")).unwrap();
        Self(root)
    }
    fn write(&self, path: &str, text: &str) {
        let path = self.0.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    fn cli(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_magicnet-cli"))
            .args(args)
            .env("MODDIR", &self.0)
            .env_remove("MAGICNET_SUB_CONFIG_SOURCE")
            .env_remove("MAGICNET_OVERRIDE_BASE_GENERATION")
            .output()
            .unwrap()
    }
    fn status(&self) -> Value {
        let out = self.cli(&["--json", "sub", "status"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn legacy_default_is_read_only_and_capability_is_explicit() {
    let f = Fixture::new();
    let data = f.status();
    assert_eq!(data["data"]["configuration"]["config_source"], "magicnet");
    assert_eq!(
        data["data"]["configuration"]["applied_config_source"],
        "magicnet"
    );
    let output = f.cli(&["sub", "config-source", "get"]);
    assert!(output.status.success());
    assert_eq!(output.stdout, b"magicnet\n");
    let output = f.cli(&["--json", "capabilities"]);
    let caps: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        caps["data"]["subscription_config_sources"],
        serde_json::json!(["magicnet", "provider"])
    );
    assert_eq!(caps["data"]["subscription_provider_format"], "sing-box");
    assert!(!f.0.join(".state").exists());
}

#[test]
fn saved_choice_does_not_claim_applied_or_running() {
    let f = Fixture::new();
    let output = f.cli(&["sub", "config-source", "set", "provider"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let data = f.status();
    assert_eq!(data["data"]["configuration"]["config_source"], "provider");
    assert_eq!(
        data["data"]["configuration"]["applied_config_source"],
        "magicnet"
    );
    let canonical = fs::read_to_string(f.0.join(".state/machines/subscription.state")).unwrap();
    assert!(canonical.contains("configured_config_source=provider\n"));
    assert!(canonical.contains("applied_config_source=magicnet\n"));
    f.write(
        ".state/sing-box/subscription-work/config-source",
        "provider\n",
    );
    assert_eq!(
        f.status()["data"]["configuration"]["applied_config_source"],
        "provider"
    );
    fs::create_dir_all(f.0.join(".state/sing-box/subscription-transaction")).unwrap();
    assert!(f.status()["data"]["configuration"]["applied_config_source"].is_null());
    let output = f.cli(&["sub", "config-source", "set", "magicnet"]);
    assert!(!output.status.success());
    assert_eq!(
        fs::read_to_string(f.0.join(".config/magicnet/config-source")).unwrap(),
        "provider\n"
    );
}

#[test]
fn provider_rejects_multiple_sources_without_changing_choice() {
    let f = Fixture::new();
    f.write(
        ".config/sing-box/subscription.url",
        "https://a.example.invalid/sub\nhttps://b.example.invalid/sub\n",
    );
    let output = f.cli(&["sub", "config-source", "set", "provider"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("one subscription source"));
    assert!(!f.0.join(".config/magicnet/config-source").exists());
    let output = f.cli(&["--json", "sub", "config-source", "set", "provider"]);
    assert!(!output.status.success());
    let error: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(error["ok"], false);
    assert!(!f.0.join(".config/magicnet/config-source").exists());
}

#[test]
fn malformed_source_is_unknown_without_disclosing_raw_data() {
    let f = Fixture::new();
    f.write(".config/magicnet/config-source", "secret-invalid\n");
    f.write(
        ".state/sing-box/subscription-work/config-source",
        "broken\n",
    );
    let data = f.status();
    assert!(data["data"]["configuration"]["config_source"].is_null());
    assert!(data["data"]["configuration"]["applied_config_source"].is_null());
    assert!(!data.to_string().contains("secret-invalid"));
    assert!(f.cli(&["state", "reconcile"]).status.success());
    let canonical = fs::read_to_string(f.0.join(".state/machines/subscription.state")).unwrap();
    assert!(canonical.contains("state=unknown\n"));
    assert!(canonical.contains("configured_config_source=unknown\n"));
    assert!(canonical.contains("applied_config_source=unknown\n"));
}

#[test]
fn override_status_tracks_the_current_subscription_base_generation() {
    let f = Fixture::new();
    let config = json!({"log":{"level":"info"}});
    let patch = json!({"log":{"level":"info"}});
    let hash = format!("{:x}", Sha256::digest(patch.to_string().as_bytes()));
    let intent = json!({"schema":1,"revision":1,"patch":patch});
    f.write(".config/sing-box/config.json", &config.to_string());
    f.write(".config/magicnet/config-override.json", &intent.to_string());
    f.write(
        ".config/magicnet/config-override-active.json",
        &intent.to_string(),
    );
    let mut checkpoint = json!({
        "schema":1,"revision":1,"patch_hash":hash,
        "base":{"log":{"level":"error"}},"effective":config,
        "base_generation":"old"
    });
    let checkpoint_path = ".state/override-materialization/checkpoint.json";
    f.write(checkpoint_path, &checkpoint.to_string());
    let status = || {
        let out = f.cli(&["--json", "override", "status"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stdout)
        );
        serde_json::from_slice::<Value>(&out.stdout).unwrap()["data"].clone()
    };
    // Legacy installations without a generation marker keep their old behavior.
    assert_eq!(status()["materialized"], true);
    f.write(
        ".state/sing-box/subscription-work/full-base-generation",
        "old\n",
    );
    assert_eq!(status()["pending"], false);
    // A fresh base can have the same bytes as the previous override output.
    f.write(
        ".state/sing-box/subscription-work/full-base-generation",
        "new\n",
    );
    assert_eq!(status()["materialized"], false);
    assert_eq!(status()["pending"], true);
    checkpoint["failed_revision"] = json!(1);
    checkpoint["failed_patch_hash"] = checkpoint["patch_hash"].clone();
    f.write(checkpoint_path, &checkpoint.to_string());
    assert_eq!(status()["activation_blocked"], false);
    // The hold still applies to the generation in which activation failed.
    f.write(
        ".state/sing-box/subscription-work/full-base-generation",
        "old\n",
    );
    assert_eq!(status()["activation_blocked"], true);
    f.write(
        ".state/sing-box/subscription-work/full-base-generation",
        "invalid generation\n",
    );
    let out = f.cli(&["--json", "override", "status"]);
    assert!(!out.status.success());
    let error: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(error["error"]["code"], "override.invalid_state");
    assert!(!String::from_utf8_lossy(&out.stdout).contains("invalid generation"));
    // Status inspection must not repair or replace the private checkpoint.
    assert_eq!(
        fs::read_to_string(f.0.join(checkpoint_path)).unwrap(),
        checkpoint.to_string()
    );

    // Exercise startup's real materialization entry point with a local validator stub.
    use std::os::unix::fs::PermissionsExt;
    f.write("bin/sing-box", "#!/bin/sh\nexit 0\n");
    fs::set_permissions(f.0.join("bin/sing-box"), fs::Permissions::from_mode(0o700)).unwrap();
    f.write(
        ".state/sing-box/subscription-work/full-base-generation",
        "new\n",
    );
    let out = f.cli(&["__override-materialize"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(status()["materialized"], true);
    assert_eq!(status()["pending"], false);
    assert_eq!(status()["activation_blocked"], false);
    let rebased: Value =
        serde_json::from_str(&fs::read_to_string(f.0.join(checkpoint_path)).unwrap()).unwrap();
    assert_eq!(rebased["base_generation"], "new");
    assert_eq!(rebased["base"], config);
}

#[test]
fn override_status_rejects_an_incomplete_subscription_transaction_without_writing() {
    let f = Fixture::new();
    let journal = f.0.join(".state/sing-box/subscription-transaction");
    fs::create_dir_all(&journal).unwrap();
    let out = f.cli(&["--json", "override", "status"]);
    assert!(!out.status.success());
    let error: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(error["error"]["code"], "override.busy");
    assert_eq!(fs::read_dir(journal).unwrap().count(), 0);
    for path in [
        ".state/config-apply.lock",
        ".state/override.lock",
        ".state/machines",
    ] {
        assert!(!f.0.join(path).exists(), "status created {path}");
    }
}
