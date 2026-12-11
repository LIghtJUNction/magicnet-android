use super::hotspot_cmd;
use crate::selector_store;
use crate::subscription_config::APPLIED;
use crate::test_support::{temp_app, TempApp};
use crate::App;
use std::fs;

const CONFIG: &str = ".config/sing-box/config.json";
const ORIGINAL_CONFIG: &str = r#"{"outbounds":[{"type":"direct","tag":"provider-default"}],"route":{"final":"provider-default","rules":[{"domain_suffix":["example.invalid"],"outbound":"provider-default"}]}}"#;

fn put(app: &App, path: &str, content: &str) {
    let path = app.moddir.join(path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

fn fixture() -> (TempApp, App) {
    let directory = temp_app();
    let mut app = App::for_test(directory.moddir.clone());
    // Cleanup must not depend on a running provider API or a hotspot selector.
    app.api = "http://127.0.0.1:0".into();
    put(&app, APPLIED, "provider\n");
    put(&app, CONFIG, ORIGINAL_CONFIG);
    put(&app, "lib/kamfw/.kamfwrc", "import() { :; }\n");
    put(
        &app,
        "lib/magicnet.sh",
        r#"
magicnet_hotspot_watchdog_stop() {
    printf 'watchdog\n' >> "$MODDIR/cleanup.calls"
    [ ! -f "$MODDIR/fail-watchdog" ]
}
magicnet_hotspot_offload_restore() {
    printf 'offload\n' >> "$MODDIR/cleanup.calls"
    [ ! -f "$MODDIR/fail-offload" ]
}
magicnet_hotspot_route_cleanup() {
    printf 'routes\n' >> "$MODDIR/cleanup.calls"
}
magicnet_singbox_hotspot_policy_current() {
    printf 'unexpected\n' > "$MODDIR/policy-inspected"
    return 2
}
magicnet_apply_runtime_config() {
    printf 'unexpected\n' > "$MODDIR/policy-materialized"
    return 1
}
"#,
    );
    selector_store::set_checked(&app, "hotspot", Some("proxy")).unwrap();
    selector_store::set_checked(&app, "provider-group", Some("keep-node")).unwrap();
    (directory, app)
}

fn assert_provider_inputs_preserved(app: &App) {
    assert_eq!(
        fs::read_to_string(app.moddir.join(CONFIG)).unwrap(),
        ORIGINAL_CONFIG
    );
    assert_eq!(
        selector_store::selected_checked(app, "provider-group")
            .unwrap()
            .as_deref(),
        Some("keep-node")
    );
    assert!(!app.moddir.join("policy-inspected").exists());
    assert!(!app.moddir.join("policy-materialized").exists());
}

#[test]
fn provider_disable_cleans_owned_resources_without_api_or_policy_rewrites() {
    let (_directory, app) = fixture();
    for attempt in 1..=2 {
        hotspot_cmd(&app, &["disable".into()]).unwrap();
        assert_eq!(
            selector_store::selected_checked(&app, "hotspot").unwrap(),
            None
        );
        assert_eq!(
            fs::read_to_string(app.moddir.join("cleanup.calls")).unwrap(),
            "watchdog\noffload\nroutes\n".repeat(attempt)
        );
        assert_provider_inputs_preserved(&app);
    }
}

#[test]
fn partial_cleanup_keeps_disabled_intent_and_attempts_all_owned_resources() {
    let (_directory, app) = fixture();
    put(&app, "fail-watchdog", "");
    put(&app, "fail-offload", "");
    let error = hotspot_cmd(&app, &["disable".into()]).unwrap_err();
    assert!(error.contains("watchdog-stop"), "{error}");
    assert!(error.contains("offload-restore"), "{error}");
    assert_eq!(
        selector_store::selected_checked(&app, "hotspot").unwrap(),
        None
    );
    assert_eq!(
        fs::read_to_string(app.moddir.join("cleanup.calls")).unwrap(),
        "watchdog\noffload\nroutes\n"
    );
    assert_provider_inputs_preserved(&app);

    fs::remove_file(app.moddir.join("fail-watchdog")).unwrap();
    fs::remove_file(app.moddir.join("fail-offload")).unwrap();
    hotspot_cmd(&app, &["disable".into()]).unwrap();
    assert_eq!(
        selector_store::selected_checked(&app, "hotspot").unwrap(),
        None
    );
    assert_provider_inputs_preserved(&app);
}

#[test]
fn unknown_source_never_falls_through_to_magicnet_hotspot_materialization() {
    let (_directory, app) = fixture();
    fs::create_dir(app.moddir.join(".state/sing-box/subscription-transaction")).unwrap();
    let error = hotspot_cmd(&app, &["disable".into()]).unwrap_err();
    assert!(error.contains("busy or unknown"), "{error}");
    assert_eq!(
        selector_store::selected_checked(&app, "hotspot")
            .unwrap()
            .as_deref(),
        Some("proxy")
    );
    assert!(!app.moddir.join("cleanup.calls").exists());
    assert_provider_inputs_preserved(&app);
}
