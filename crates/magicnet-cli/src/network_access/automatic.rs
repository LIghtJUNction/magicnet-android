//! An in-process, boot-relative schedule for the explicitly enabled policy repair.
//! Public status only reads bounded local files; policy work happens in due ticks.
use std::collections::BTreeMap;
use std::path::Path;

use serde_json::{json, Value};

use super::{automatic_scan, recovery, AutomaticReport};
use crate::{connectivity::Clock, utils, App};

const CONFIG: &str = ".config/magicnet/network-access-auto.conf";
const STATE: &str = ".state/machines/network-access-auto.state";
const LIMIT: u64 = 4096;
const SCHEDULE: [u64; 5] = [60, 300, 900, 3600, 21600];
type Result<T> = std::result::Result<T, &'static str>;

fn read(app: &App, path: &str) -> Result<Option<String>> {
    utils::read_module_text_bounded(app, Path::new(path), LIMIT).map_err(|_| "automatic_io")
}

fn write(app: &App, path: &str, text: &str) -> Result<()> {
    if text.len() as u64 > LIMIT {
        return Err("automatic_io");
    }
    // Bound an existing file too, before the transactional writer snapshots it.
    read(app, path)?;
    utils::write_text_file(app, Path::new(path), text).map_err(|_| "automatic_io")
}

fn fields<'a>(text: &'a str, keys: &[&str]) -> Option<BTreeMap<&'a str, &'a str>> {
    let mut values = BTreeMap::new();
    for line in text.lines() {
        let (key, value) = line.split_once('=')?;
        if !keys.contains(&key) || values.insert(key, value).is_some() {
            return None;
        }
    }
    (values.len() == keys.len()).then_some(values)
}

fn number(value: &str) -> Option<u64> {
    (!value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| value.parse().ok())
        .flatten()
}

fn flag(value: &str) -> Option<bool> {
    match value {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

fn enabled(app: &App) -> Result<bool> {
    let Some(text) = read(app, CONFIG)? else {
        return Ok(true);
    };
    let values = fields(&text, &["schema", "enabled"]).ok_or("automatic_config_invalid")?;
    if values.get("schema") != Some(&"1") {
        return Err("automatic_config_invalid");
    }
    flag(values["enabled"]).ok_or("automatic_config_invalid")
}

fn phase(value: &str) -> Option<&'static str> {
    match value {
        "waiting" => Some("waiting"),
        "clear" => Some("clear"),
        "repaired" => Some("repaired"),
        "partial" => Some("partial"),
        "unknown" => Some("unknown"),
        "disabled" => Some("disabled"),
        _ => None,
    }
}

#[derive(Clone, Debug)]
struct State {
    boot: String,
    phase: &'static str,
    step: usize,
    scan_cursor: u64,
    clear_armed: bool,
    scheduled_uptime: u64,
    next_uptime: u64,
    last_checked_at: Option<u64>,
    checked_provider_count: usize,
    restricted_count: usize,
    repaired_count: usize,
    skipped_count: usize,
}

impl State {
    fn new(clock: &Clock) -> Self {
        Self {
            boot: clock.boot.clone(),
            phase: "waiting",
            step: 0,
            scan_cursor: 0,
            clear_armed: false,
            scheduled_uptime: clock.uptime,
            next_uptime: clock.uptime,
            last_checked_at: None,
            checked_provider_count: 0,
            restricted_count: 0,
            repaired_count: 0,
            skipped_count: 0,
        }
    }

    fn decode(text: &str) -> Option<Self> {
        let values = fields(
            text,
            &[
                "schema",
                "domain",
                "boot",
                "phase",
                "step",
                "scan_cursor",
                "clear_armed",
                "scheduled_uptime",
                "next_uptime",
                "last_checked_at",
                "checked_provider_count",
                "restricted_count",
                "repaired_count",
                "skipped_count",
            ],
        )?;
        if values["schema"] != "1" || values["domain"] != "network-access-auto" {
            return None;
        }
        let boot = values["boot"];
        if boot.len() != 36
            || !boot
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
        {
            return None;
        }
        let num = |key| number(values.get(key).copied()?);
        let count = |key| usize::try_from(num(key)?).ok();
        let state = Self {
            boot: boot.to_string(),
            phase: phase(values["phase"])?,
            step: count("step")?,
            scan_cursor: num("scan_cursor")?,
            clear_armed: flag(values["clear_armed"])?,
            scheduled_uptime: num("scheduled_uptime")?,
            next_uptime: num("next_uptime")?,
            last_checked_at: match values["last_checked_at"] {
                "none" => None,
                value => Some(number(value)?),
            },
            checked_provider_count: count("checked_provider_count")?,
            restricted_count: count("restricted_count")?,
            repaired_count: count("repaired_count")?,
            skipped_count: count("skipped_count")?,
        };
        if state.step >= SCHEDULE.len() || state.repaired_count > state.restricted_count {
            return None;
        }
        let interval = state.next_uptime.checked_sub(state.scheduled_uptime)?;
        let expected = if matches!(state.phase, "waiting" | "disabled") {
            0
        } else {
            SCHEDULE[state.step]
        };
        (interval == expected).then_some(state)
    }

    fn read(app: &App) -> Result<Option<Self>> {
        read(app, STATE)?
            .map(|text| Self::decode(&text).ok_or("automatic_state_invalid"))
            .transpose()
    }

    fn save(&self, app: &App) -> Result<()> {
        let checked = self
            .last_checked_at
            .map_or_else(|| "none".into(), |value| value.to_string());
        let text = format!(
            concat!(
                "schema=1\ndomain=network-access-auto\nboot={}\nphase={}\nstep={}\nscan_cursor={}\n",
                "clear_armed={}\nscheduled_uptime={}\nnext_uptime={}\nlast_checked_at={}\n",
                "checked_provider_count={}\nrestricted_count={}\nrepaired_count={}\nskipped_count={}\n"
            ),
            self.boot, self.phase, self.step, self.scan_cursor, u8::from(self.clear_armed), self.scheduled_uptime,
            self.next_uptime, checked, self.checked_provider_count, self.restricted_count,
            self.repaired_count, self.skipped_count,
        );
        Self::decode(&text).ok_or("automatic_state_invalid")?;
        write(app, STATE, &text)
    }

    fn current(&self, clock: &Clock) -> bool {
        self.boot == clock.boot && clock.uptime >= self.scheduled_uptime && self.phase != "disabled"
    }
}

fn due(state: Option<&State>, clock: &Clock) -> bool {
    state.is_none_or(|state| !state.current(clock) || clock.uptime >= state.next_uptime)
}

pub(crate) fn tick(app: &App, clock: &Clock, active: impl FnOnce() -> bool) -> Result<()> {
    tick_with(app, clock, active, |cursor| automatic_scan(app, cursor))
}

fn tick_with(
    app: &App,
    clock: &Clock,
    active: impl FnOnce() -> bool,
    scan: impl FnOnce(u64) -> AutomaticReport,
) -> Result<()> {
    if !enabled(app)? || !due(State::read(app)?.as_ref(), clock) {
        return Ok(());
    }
    if !active() {
        return Ok(());
    }
    let _lock = recovery::scheduler_lock(app)?;
    // A configuration change or another tick may have won while we checked activity.
    if !enabled(app)? {
        return Ok(());
    }
    let previous = State::read(app)?;
    if !due(previous.as_ref(), clock) {
        return Ok(());
    }
    let cursor = previous.as_ref().map_or(0, |state| state.scan_cursor);
    let previous = previous.filter(|state| state.current(clock));
    let step = previous
        .as_ref()
        .filter(|state| state.phase != "waiting")
        .map_or(0, |state| (state.step + 1).min(SCHEDULE.len() - 1));
    let mut state = State::new(clock);
    state.step = step;
    // Advance before scanning so an interrupted provider cannot monopolize the
    // first position. Keep this rotation across boot and configuration changes.
    state.scan_cursor = cursor.wrapping_add(1);
    state.clear_armed = previous.as_ref().is_some_and(|state| state.clear_armed);
    state.phase = "unknown";
    state.last_checked_at = Some(clock.epoch);
    state.next_uptime = clock
        .uptime
        .checked_add(SCHEDULE[step])
        .ok_or("automatic_clock_unavailable")?;
    // Reserve the next deadline before any Binder work. Crashes consume this slot
    // too, so a failing framework cannot turn the daemon's ticks into a busy loop.
    state.save(app)?;
    let report = scan(cursor);
    if !matches!(report.phase, "clear" | "repaired" | "partial" | "unknown")
        || report.repaired_count > report.restricted_count
    {
        return Err("automatic_report_invalid");
    }
    if report.restricted_count > 0 {
        // Consume one reset per clear episode, even if the same deny keeps coming
        // back. Unknown observations retain the arm without resetting the timer.
        if state.clear_armed {
            state.step = 0;
            state.next_uptime = clock
                .uptime
                .checked_add(SCHEDULE[0])
                .ok_or("automatic_clock_unavailable")?;
        }
        state.clear_armed = false;
    } else if report.phase == "clear" {
        state.clear_armed = true;
    }
    state.phase = report.phase;
    state.checked_provider_count = report.checked_provider_count;
    state.restricted_count = report.restricted_count;
    state.repaired_count = report.repaired_count;
    state.skipped_count = report.skipped_count;
    state.save(app)
}

fn view(enabled: Option<bool>, phase: &str, next: Option<u64>, state: Option<&State>) -> Value {
    json!({
        "enabled": enabled,
        "phase": phase,
        "next_check_seconds": next,
        "last_checked_at": state.and_then(|state| state.last_checked_at),
        "checked_provider_count": state.map_or(0, |state| state.checked_provider_count),
        "restricted_count": state.map_or(0, |state| state.restricted_count),
        "repaired_count": state.map_or(0, |state| state.repaired_count),
        "skipped_count": state.map_or(0, |state| state.skipped_count),
        "schedule_seconds": SCHEDULE,
    })
}

fn status_at(app: &App, clock: Option<&Clock>) -> Value {
    match enabled(app) {
        Err(_) => view(None, "unknown", None, None),
        Ok(false) => view(Some(false), "disabled", None, None),
        // Without a boot identity, a saved success may belong to a previous boot.
        Ok(true) if clock.is_none() => view(Some(true), "unknown", None, None),
        Ok(true) => match State::read(app) {
            Err(_) => view(Some(true), "unknown", None, None),
            Ok(None) => view(Some(true), "waiting", clock.map(|_| 0), None),
            Ok(Some(state))
                if state.phase == "disabled"
                    || clock.is_some_and(|clock| !state.current(clock)) =>
            {
                view(Some(true), "waiting", clock.map(|_| 0), None)
            }
            Ok(Some(state)) => view(
                Some(true),
                state.phase,
                clock.map(|clock| state.next_uptime.saturating_sub(clock.uptime)),
                Some(&state),
            ),
        },
    }
}

pub(super) fn status(app: &App) -> Value {
    status_at(app, Clock::now().ok().as_ref())
}

fn configure_at(app: &App, enabled: bool, clock: &Clock) -> Result<Value> {
    let _lock = recovery::scheduler_lock(app)?;
    let previous = State::read(app).ok().flatten();
    if self::enabled(app).ok() == Some(enabled)
        && previous
            .as_ref()
            .is_some_and(|state| state.boot == clock.boot && clock.uptime >= state.scheduled_uptime)
    {
        return Ok(status_at(app, Some(clock)));
    }
    let text = format!("schema=1\nenabled={}\n", u8::from(enabled));
    write(app, CONFIG, &text)?;
    if self::enabled(app)? != enabled {
        return Err("automatic_config_invalid");
    }
    let mut state = State::new(clock);
    state.scan_cursor = previous.map_or(0, |state| state.scan_cursor);
    if !enabled {
        state.phase = "disabled";
    }
    state.save(app)?;
    Ok(status_at(app, Some(clock)))
}

pub(super) fn configure(app: &App, enabled: bool) -> Result<Value> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("permission_denied");
    }
    let clock = Clock::now().map_err(|_| "automatic_clock_unavailable")?;
    configure_at(app, enabled, &clock)
}

#[cfg(test)]
mod tests;
