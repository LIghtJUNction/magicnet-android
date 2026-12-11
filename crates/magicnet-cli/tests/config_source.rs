use serde_json::Value;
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
