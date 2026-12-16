# Uninstall cleanup and farewell

`src/MagicNet/uninstall.sh` is the root-manager uninstall entry. It is part of
our module source, not an install-time download. Managers may execute it only
when removal is committed on reboot, rather than when the Remove button is
first pressed. Disabling the module or updating it does not invoke this entry.

## Cleanup first

The hook verifies `id=MagicNet`, creates the existing `disable` marker to prevent
restarts, and calls the existing CLI interfaces in this order:

1. `cli mcp stop`
2. `cli supervisor stop all`
3. `cli service stop`
4. `cli state reconcile`

Each step is attempted even if a previous one fails. Runtime cleanup remains
owned by the existing service lifecycle; this hook does not independently flush
iptables, detach arbitrary eBPF programs, or kill every process named sing-box.
BusyBox timeouts bound each CLI call when available. Missing CLI or cleanup
errors produce a warning and nonzero hook status, not a successful-cleanup claim.
The root manager controls whether that status stops removal.

The manager removes the module directory, including its configuration, logs and
caches. The hook does not recursively delete exported files in Download, other
modules, or another VPN's resources. A per-module lock prevents concurrent
teardown; repeated calls can retry cleanup without reopening the farewell page.

## Optional browser page

After cleanup has been attempted, an independent worker prepares a static local
page and uses the existing `launch browser` implementation to select the current
Android user's default browser. Browser failure does not change cleanup status.

The worker copies only its executable and public page assets into a private
`/dev/.magicnet-farewell.XXXXXX` directory before the module is removed. Android's
`/dev` is backed by RAM, so the worker does not leave files under `/data/adb`.
It waits at most 300 seconds for Android boot completion, serves on an ephemeral
`127.0.0.1` port for at most 120 seconds, and has an outer 480-second deadline.
The listener exposes only a random page path, no CGI, configuration or privileged
commands. Normal exits and handled signals remove temporary files and stop the
owned listener. A reboot also clears the temporary files after power loss or an
uncatchable SIGKILL. No persistent boot cleaner is installed. Identifiable, idle
worker files from old releases are covered by the temporary
[storage migration](install-storage.md).

All page CSS and JavaScript are inline, so the loaded tab remains usable after
the listener stops. The page never closes itself or waits for the user before
allowing uninstall to finish. Reloading an old tab after the listener expires is
not supported. Silent/recovery uninstalls skip the page; supported overrides are
`MAGICNET_NONINTERACTIVE=1` and `MAGICNET_UNINSTALL_FAREWELL=0`.

The page supports Chinese, English and Russian, system light/dark appearance,
and narrow mobile viewports. Users can close the page at any time.

- Select one reason, describe the experience in up to 360 UTF-16 units, or do
  both. Nothing is preselected. With no reason, blank, invisible or punctuation-only
  input cannot open GitHub. Examples are placeholders and never enter the issue.
- The page checks for common link, IP and credential patterns locally. This is a
  reminder, not a guarantee of redaction. Users should remove sensitive content.
- Only the explicit draft button opens MagicNet/issues/new in a separate tab.
  The URL contains the version, selected reason and entered text, with empty
  sections omitted. It can appear in browser history and reaches GitHub before
  submission. The user reviews and submits publicly on GitHub. No template file
  or account on the device is required to compose the draft.
- The original tab offers retry and edit, with input preserved across languages.
  Skip clears the local input without navigating. No script means no draft link.

Only a bounded ASCII version string is read from module.prop via a URL fragment.
No device identifier, account, subscription, node or log is added automatically.
No analytics, persistent draft storage or external assets are used.

## Verification

```sh
python3 scripts/test-uninstall.py
python3 -m pip install playwright==1.57.0
python3 -m playwright install chromium
python3 scripts/test-uninstall-page.py
```

The first suite uses actual BusyBox ash/httpd/setsid/timeout with fixture-only
Android and CLI stubs. It checks cleanup ordering, failures, repeated calls,
symlink boundaries, temporary-server survival after module deletion, and metadata
sanitization. It does **not** execute Android's real networking teardown.

The Chromium suite intercepts GitHub navigation rather than submitting issues.
It checks opt-in, draft contents, independent tabs, declining, language changes,
untrusted fragments, and mobile layouts. Set `MAGICNET_TEST_SCREENSHOTS` to an
output directory to capture the Chinese light/dark layouts. On a host whose
browser policy blocks all navigation, `MAGICNET_TEST_OFFLINE=1` enables inline
rendering and explicitly skips the navigation test; CI uses normal mode.

Real Magisk/KernelSU/APatch uninstall timing, locked-user behavior, SELinux,
background-activity limits, and final TUN/eBPF networking recovery still require
physical-device acceptance. Host mocks and screenshots are not proof of those
Android behaviors. The bounded UI worker is best-effort, never a cleanup gate.
