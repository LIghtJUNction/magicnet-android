use std::fs;
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

#[test]
fn retired_capture_command_is_unavailable_without_creating_runtime_state() {
    let root = std::env::temp_dir().join(format!(
        "magicnet-retired-tools-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&root).unwrap();
    let binary = env!("CARGO_BIN_EXE_magicnet-cli");
    let help = Command::new(binary)
        .arg("help")
        .env("MODDIR", &root)
        .output()
        .unwrap();
    assert!(help.status.success());
    assert!(!String::from_utf8_lossy(&help.stdout).contains("ecapture"));
    let output = Command::new(binary)
        .args(["ecapture", "status"])
        .env("MODDIR", &root)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("unknown command: ecapture"));
    assert!(!root.join(".state").exists());
    fs::remove_dir(root).unwrap();
}
