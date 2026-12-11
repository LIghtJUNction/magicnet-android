use super::*;
use std::fs;
use std::os::unix::fs::symlink;
use std::panic::{catch_unwind, AssertUnwindSafe};

use crate::test_support::temp_app;

fn clock(uptime: u64, epoch: u64) -> Clock {
    Clock {
        boot: "00000000-0000-0000-0000-000000000001".into(),
        uptime,
        epoch,
    }
}

fn report(phase: &'static str) -> AutomaticReport {
    AutomaticReport {
        phase,
        checked_provider_count: 3,
        restricted_count: usize::from(matches!(phase, "repaired" | "partial")) * 2,
        repaired_count: match phase {
            "repaired" => 2,
            "partial" => 1,
            _ => 0,
        },
        skipped_count: usize::from(phase == "partial"),
    }
}

fn run(app: &App, clock: &Clock, phase: &'static str) {
    tick_with(app, clock, || true, |_| report(phase)).unwrap();
}

fn saved(app: &App) -> State {
    State::read(app).unwrap().unwrap()
}

fn put(app: &App, path: &str, text: &str) {
    utils::write_text_file(app, Path::new(path), text).unwrap();
}

#[test]
fn status_is_read_only_and_has_only_the_public_summary_shape() {
    let app = temp_app();
    let value = status_at(&app, Some(&clock(10, 1000)));
    assert_eq!(
        value,
        json!({
            "enabled":true, "phase":"waiting", "next_check_seconds":0,
            "last_checked_at":null, "checked_provider_count":0,
            "restricted_count":0, "repaired_count":0, "skipped_count":0,
            "schedule_seconds":[60,300,900,3600,21600],
        })
    );
    assert_eq!(status(&app)["phase"], "waiting");
    assert_eq!(fs::read_dir(&app.moddir).unwrap().count(), 0);
    run(&app, &clock(10, 1000), "partial");
    let value = status_at(&app, Some(&clock(11, 9)));
    assert_eq!(value.as_object().unwrap().len(), 9);
    assert_eq!(value["last_checked_at"], 1000);
    assert_eq!(value["next_check_seconds"], 59);
    assert_eq!(value["restricted_count"], 2);
    assert_eq!(value["repaired_count"], 1);
    for private in [
        "boot",
        "uid",
        "packages",
        "candidate",
        "scheduled_uptime",
        "clear_armed",
        "scan_cursor",
    ] {
        assert!(value.get(private).is_none());
    }
}

#[test]
fn startup_is_immediate_then_successes_back_off_without_early_work() {
    let app = temp_app();
    let mut now = clock(10, 1000);
    for interval in [60, 300, 900, 3600, 21600, 21600] {
        run(&app, &now, "clear");
        let state = saved(&app);
        assert_eq!(state.phase, "clear");
        assert_eq!(state.next_uptime, now.uptime + interval);
        assert_eq!(state.last_checked_at, Some(now.epoch));
        let before = fs::read(app.moddir.join(STATE)).unwrap();
        let early = clock(state.next_uptime - 1, u64::MAX);
        tick_with(
            &app,
            &early,
            || panic!("activity checked before due"),
            |_| panic!("policy scanned before due"),
        )
        .unwrap();
        assert_eq!(fs::read(app.moddir.join(STATE)).unwrap(), before);
        now.uptime = state.next_uptime;
        now.epoch += interval;
    }
}

#[test]
fn repeated_restrictions_and_unknown_observations_also_back_off() {
    for phase in ["repaired", "partial", "unknown"] {
        let app = temp_app();
        let mut now = clock(1, 1000);
        for interval in SCHEDULE {
            run(&app, &now, phase);
            let state = saved(&app);
            assert_eq!(state.next_uptime - now.uptime, interval, "{phase}");
            assert!(!state.clear_armed);
            now.uptime = state.next_uptime;
        }
    }
}

#[test]
fn a_new_restriction_consumes_only_one_fast_reset_per_clear_episode() {
    let app = temp_app();
    let mut now = clock(1, 1000);
    for _ in SCHEDULE {
        run(&app, &now, "clear");
        now.uptime = saved(&app).next_uptime;
    }
    run(&app, &now, "unknown");
    assert!(saved(&app).clear_armed);
    assert_eq!(saved(&app).next_uptime - now.uptime, 21600);
    now.uptime = saved(&app).next_uptime;
    for (phase, interval) in [
        ("partial", 60),
        ("partial", 300),
        ("repaired", 900),
        ("clear", 3600),
        ("partial", 60),
    ] {
        run(&app, &now, phase);
        assert_eq!(saved(&app).next_uptime - now.uptime, interval);
        now.uptime = saved(&app).next_uptime;
    }
}

#[test]
fn reboot_restarts_immediately_and_wall_clock_jumps_never_trigger_early_scans() {
    let app = temp_app();
    run(&app, &clock(100, 10000), "clear");
    for epoch in [1, u64::MAX] {
        let early = clock(159, epoch);
        tick_with(
            &app,
            &early,
            || panic!("wall clock affected activity"),
            |_| panic!("wall clock affected scan"),
        )
        .unwrap();
        assert_eq!(status_at(&app, Some(&early))["next_check_seconds"], 1);
    }
    run(&app, &clock(160, 1), "unknown");
    assert_eq!(saved(&app).next_uptime, 460);
    assert_eq!(saved(&app).last_checked_at, Some(1));
    let mut reboot = clock(2, 20000);
    reboot.boot = "00000000-0000-0000-0000-000000000002".into();
    let value = status_at(&app, Some(&reboot));
    assert_eq!(value["phase"], "waiting");
    assert_eq!(value["next_check_seconds"], 0);
    assert!(value["last_checked_at"].is_null());
    run(&app, &reboot, "clear");
    assert_eq!(saved(&app).next_uptime, 62);
    assert_eq!(saved(&app).boot, reboot.boot);
}

#[test]
fn missing_clock_does_not_project_a_previous_boot_success_or_hide_a_disabled_setting() {
    let app = temp_app();
    let now = clock(10, 1000);
    run(&app, &now, "repaired");
    let before = fs::read(app.moddir.join(STATE)).unwrap();
    let value = status_at(&app, None);
    assert_eq!(value["enabled"], true);
    assert_eq!(value["phase"], "unknown");
    assert!(value["last_checked_at"].is_null());
    assert!(value["next_check_seconds"].is_null());
    assert_eq!(value["checked_provider_count"], 0);
    assert_eq!(value["repaired_count"], 0);
    assert_eq!(fs::read(app.moddir.join(STATE)).unwrap(), before);
    assert_eq!(status_at(&app, Some(&now))["phase"], "repaired");
    configure_at(&app, false, &now).unwrap();
    assert_eq!(status_at(&app, None)["phase"], "disabled");
}

#[test]
fn inactive_runtime_does_not_create_scheduler_files_or_scan() {
    let app = temp_app();
    tick_with(&app, &clock(1, 1000), || false, |_| panic!("inactive scan")).unwrap();
    assert_eq!(fs::read_dir(&app.moddir).unwrap().count(), 0);
}

#[test]
fn disabling_is_durable_and_reenabling_only_schedules_work() {
    let app = temp_app();
    let now = clock(10, 1000);
    run(&app, &now, "repaired");
    let value = configure_at(&app, false, &now).unwrap();
    assert_eq!(value["enabled"], false);
    assert_eq!(value["phase"], "disabled");
    assert!(value["next_check_seconds"].is_null());
    assert!(!enabled(&app).unwrap());
    let before = fs::read(app.moddir.join(STATE)).unwrap();
    tick_with(
        &app,
        &clock(100000, 50000),
        || panic!("disabled activity"),
        |_| panic!("disabled scan"),
    )
    .unwrap();
    assert_eq!(fs::read(app.moddir.join(STATE)).unwrap(), before);
    let value = configure_at(&app, true, &clock(20, 2000)).unwrap();
    assert_eq!(value["enabled"], true);
    assert_eq!(value["phase"], "waiting");
    assert_eq!(value["next_check_seconds"], 0);
    assert!(value["last_checked_at"].is_null());
    run(&app, &clock(20, 2000), "clear");
    assert_eq!(saved(&app).next_uptime, 80);
}

#[test]
fn repeated_configuration_is_idempotent_and_explicit_actions_repair_corrupt_config() {
    let app = temp_app();
    run(&app, &clock(10, 1000), "clear");
    run(&app, &clock(70, 1060), "clear");
    let before = fs::read(app.moddir.join(STATE)).unwrap();
    let value = configure_at(&app, true, &clock(80, 1070)).unwrap();
    assert_eq!(value["next_check_seconds"], 290);
    assert_eq!(fs::read(app.moddir.join(STATE)).unwrap(), before);
    for enabled in [false, true] {
        put(&app, CONFIG, "broken configuration\n");
        assert!(status_at(&app, Some(&clock(80, 1070)))["enabled"].is_null());
        let value = configure_at(&app, enabled, &clock(80, 1070)).unwrap();
        assert_eq!(value["enabled"], enabled);
        assert_eq!(self::enabled(&app).unwrap(), enabled);
        let before = fs::read(app.moddir.join(STATE)).unwrap();
        configure_at(&app, enabled, &clock(90, 1080)).unwrap();
        assert_eq!(fs::read(app.moddir.join(STATE)).unwrap(), before);
    }
}

#[test]
fn scan_cursor_advances_only_for_reserved_scans_and_survives_restarts_and_switches() {
    let app = temp_app();
    let mut now = clock(1, 1000);
    for cursor in 0..3 {
        tick_with(
            &app,
            &now,
            || true,
            |observed| {
                assert_eq!(observed, cursor);
                assert_eq!(saved(&app).scan_cursor, cursor + 1);
                report("unknown")
            },
        )
        .unwrap();
        assert_eq!(saved(&app).scan_cursor, cursor + 1);
        now.uptime = saved(&app).next_uptime;
    }
    configure_at(&app, false, &now).unwrap();
    assert_eq!(saved(&app).scan_cursor, 3);
    configure_at(&app, true, &now).unwrap();
    assert_eq!(saved(&app).scan_cursor, 3);
    now.boot = "00000000-0000-0000-0000-000000000002".into();
    now.uptime = 1;
    tick_with(
        &app,
        &now,
        || true,
        |cursor| {
            assert_eq!(cursor, 3);
            report("clear")
        },
    )
    .unwrap();
    assert_eq!(saved(&app).scan_cursor, 4);
    tick_with(
        &app,
        &clock(2, 1),
        || false,
        |_| panic!("inactive rotation"),
    )
    .unwrap();
    assert_eq!(saved(&app).scan_cursor, 4);
}

#[test]
fn invalid_config_never_reaches_activity_or_policy_work() {
    for text in [
        "",
        "schema=2\nenabled=1\n",
        "schema=1\nenabled=yes\n",
        "schema=1\nenabled=1\nenabled=0\n",
        "schema=1\nenabled=1\nuid=10001\n",
    ] {
        let app = temp_app();
        put(&app, CONFIG, text);
        assert_eq!(
            tick_with(
                &app,
                &clock(1, 1000),
                || panic!("invalid config activity"),
                |_| panic!("invalid config scan")
            ),
            Err("automatic_config_invalid")
        );
        let value = status_at(&app, Some(&clock(1, 1000)));
        assert!(value["enabled"].is_null());
        assert_eq!(value["phase"], "unknown");
        assert!(value["next_check_seconds"].is_null());
        assert!(!app.moddir.join(STATE).exists());
    }
}

#[test]
fn corrupt_state_is_unknown_and_does_not_reset_into_an_unbounded_repair_loop() {
    let app = temp_app();
    run(&app, &clock(1, 1000), "clear");
    let original = read(&app, STATE).unwrap().unwrap();
    for invalid in [
        format!("{original}phase=clear\n"),
        original.replace("next_uptime=61", "next_uptime=18446744073709551615"),
        original.replace("repaired_count=0", "repaired_count=1"),
        format!("{original}package=private.example\n"),
    ] {
        put(&app, STATE, &invalid);
        assert_eq!(
            tick_with(
                &app,
                &clock(100, 1000),
                || panic!("corrupt state activity"),
                |_| panic!("corrupt state scan")
            ),
            Err("automatic_state_invalid")
        );
        assert_eq!(status_at(&app, Some(&clock(100, 1000)))["phase"], "unknown");
        assert_eq!(read(&app, STATE).unwrap().unwrap(), invalid);
    }
}

#[test]
fn oversized_and_symlinked_files_are_bounded_failures_without_writes() {
    for path in [CONFIG, STATE] {
        let app = temp_app();
        put(&app, path, &"x".repeat(LIMIT as usize + 1));
        assert_eq!(
            tick_with(
                &app,
                &clock(1, 1000),
                || panic!("oversized file activity"),
                |_| panic!("oversized file scan")
            ),
            Err("automatic_io")
        );
        assert_eq!(status_at(&app, Some(&clock(1, 1000)))["phase"], "unknown");
        assert_eq!(
            fs::metadata(app.moddir.join(path)).unwrap().len(),
            LIMIT + 1
        );
        fs::remove_file(app.moddir.join(path)).unwrap();
        let outside = temp_app();
        let target = outside.moddir.join("untouched");
        fs::write(&target, "private bytes").unwrap();
        symlink(&target, app.moddir.join(path)).unwrap();
        assert_eq!(
            tick_with(
                &app,
                &clock(1, 1000),
                || panic!("symlink activity"),
                |_| panic!("symlink scan")
            ),
            Err("automatic_io")
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), "private bytes");
    }
}

#[test]
fn crash_during_scan_keeps_the_reserved_deadline_and_advances_backoff() {
    let app = temp_app();
    let now = clock(10, 1000);
    let result = catch_unwind(AssertUnwindSafe(|| {
        tick_with(
            &app,
            &now,
            || true,
            |_| {
                let reserved = saved(&app);
                assert_eq!(reserved.phase, "unknown");
                assert_eq!(reserved.next_uptime, 70);
                assert_eq!(reserved.last_checked_at, Some(1000));
                panic!("interrupted framework call");
            },
        )
    }));
    assert!(result.is_err());
    tick_with(
        &app,
        &clock(69, 1),
        || panic!("crash caused early activity"),
        |_| panic!("crash caused early retry"),
    )
    .unwrap();
    run(&app, &clock(70, 2), "unknown");
    assert_eq!(saved(&app).next_uptime, 370);
}

#[test]
fn configure_and_due_scan_share_the_recovery_scheduler_lock() {
    let app = temp_app();
    let guard = recovery::scheduler_lock(&app).unwrap();
    assert_eq!(
        tick_with(
            &app,
            &clock(1, 1000),
            || true,
            |_| panic!("overlapping scan")
        ),
        Err("recovery_busy")
    );
    assert_eq!(
        configure_at(&app, false, &clock(1, 1000)),
        Err("recovery_busy")
    );
    assert!(!app.moddir.join(CONFIG).exists());
    assert!(!app.moddir.join(STATE).exists());
    drop(guard);
    run(&app, &clock(1, 1000), "clear");
}

#[test]
fn public_configuration_requires_root_before_touching_files() {
    let app = temp_app();
    if unsafe { libc::geteuid() } != 0 {
        assert_eq!(configure(&app, true), Err("permission_denied"));
        assert_eq!(fs::read_dir(&app.moddir).unwrap().count(), 0);
    } else {
        assert_eq!(configure(&app, true).unwrap()["enabled"], true);
    }
}

#[test]
fn invalid_scan_reports_leave_an_unknown_reserved_slot() {
    for malformed_phase in [true, false] {
        let app = temp_app();
        assert_eq!(
            tick_with(
                &app,
                &clock(1, 1000),
                || true,
                |_| {
                    let mut value = report("clear");
                    if malformed_phase {
                        value.phase = "unsupported";
                    } else {
                        value.repaired_count = 1;
                    }
                    value
                }
            ),
            Err("automatic_report_invalid")
        );
        assert_eq!(saved(&app).phase, "unknown");
        assert_eq!(saved(&app).next_uptime, 61);
    }
}
