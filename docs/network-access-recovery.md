# Application network-policy recovery

Related: #329, #253 and #305.

## Behavior and scope

MagicNet inspects and repairs supported application network restrictions through
the framework or provider API that owns the policy. Automatic recovery is enabled
by default for a small, exact set of Google packages. The existing manual commands
remain available for reviewing a selected identity, checking a previous operation
and restoring its original policy.

System policy and application connectivity are separate observations. A working
sing-box DNS query or TUN health check does not prove that Android permits Play
Store to use the network. Conversely, `configured_verified=true` means that policy
API readback matched the requested value. Play login, search, downloads and actual
traffic still require application tests.

Compatibility is determined from available APIs and current package identities.
Device names and fixed numeric UIDs are not compatibility tests. Package membership
is resolved again before a write, including every package sharing the same Android
UID. Recovery preserves the selected TUN/eBPF mode.

## Automatic recovery

### Eligible identities

Automatic recovery uses these exact package names:

```text
com.android.vending
com.google.android.gms
com.google.android.gsf
com.google.android.gsf.login
com.google.android.configupdater
```

The complete shared-UID package set must be within this list. A similar package
name, an unrelated package sharing the UID, an incomplete identity or an unknown
policy does not qualify. System, SDK-sandbox and isolated identities are excluded.
The selected provider must expose the supported read and write operations, and
the current restriction must have a known meaning.

An explicit manual rollback takes precedence over automatic recovery. A restored
provider/UID identity is skipped on later automatic checks, and its journal is
retained. Turning automatic recovery off also preserves earlier journals and
repairs. Restore a previous repair with the manual rollback action when needed.

### Check frequency

The first check is immediately due at startup. Later checks progressively move to
the intervals below. Each interval is measured from the preceding attempt, rather
than from startup.

| Stage | Delay before the next check |
| --- | --- |
| Startup | Immediately due |
| First follow-up | 60 seconds |
| Second follow-up | 300 seconds |
| Third follow-up | 900 seconds |
| Fourth follow-up | 3,600 seconds |
| Steady operation | 21,600 seconds, or 6 hours |

This work shares the existing connectivity watchdog, which wakes every 60 seconds.
The watchdog probes network policies only when the automatic recovery deadline is
due. The intervals therefore follow watchdog scheduling rather than an exact
second-by-second timer, and no additional polling process is required.

A newly observed restriction after steady operation resets the schedule once for
that recurrence. Subsequent unsuccessful attempts continue through the increasing
intervals. A persistent restriction therefore does not keep resetting the system
to its fastest retry rate.

### Controls and saved state

In **Tools → Play Store network recovery**, **Automatic network recovery** controls
future automatic attempts. On a running module, the enabled default permits
eligible Google restrictions to be repaired without a separate confirmation for
each identity. Opening the page, checking status or inspecting policies remains
read-only and does not run a repair or reset the schedule.

The CLI exposes the same setting:

```sh
cd /data/adb/modules/MagicNet
./cli --json network-access automatic
./cli --json network-access automatic off --confirm
./cli --json network-access automatic on --confirm
```

The read command has no `on` or `off` argument. Changing the setting requires
`--confirm`. These commands use the schema-1 `network-access.automatic` envelope
and are advertised through `capabilities`.

The preference is stored in `.config/magicnet/network-access-auto.conf` with
`schema=1` and `enabled=1` or `enabled=0`. The public observation is stored separately
in `.state/machines/network-access-auto.state`. Its machine response contains the
enabled state, last result, last check time, next check delay, checked provider
count, restriction/recovery/skip counts and the schedule. The phases are `waiting`,
`clear`, `repaired`, `partial`, `unknown` and `disabled`. A partial or unknown result
does not establish that every network-policy layer is clear.

## Supported policy interfaces

The adapters below are capability probes, not a device compatibility list.
Missing methods, permission failures and unknown policy values remain unverified
and are not guessed into a write.

| Provider | Supported operation | Source basis |
| --- | --- | --- |
| AOSP `android` | Remove `POLICY_REJECT_METERED_BACKGROUND` (1), preserving the known `ALLOW_METERED_BACKGROUND` bit (4). This changes the selected app's metered background preference. | Android network-policy API |
| Oplus `oplus` | Clear a known `reject_mobile` (1), `reject_wifi` (2) or `reject_all` (4) policy through `OplusNetworkingControlManager.setUidPolicy`. | Existing Oplus bridge and PHK110 acceptance record |
| Huawei `huawei` | Clear known combinations of mobile (1), Wi-Fi (2) and roaming-mobile (4) restrictions through `HwNetworkPolicyManager`. | [Huawei policy constants and API][huawei] |
| Samsung `samsung_wifi`, `samsung_mobile` | Read and clear separate Wi-Fi and mobile restrictions through matching Binder getters and setters. | [Binder interface][samsung-api] and [service implementation][samsung-service] |
| MIUI `miui_wifi`, `miui_mobile_0`, `miui_mobile_1` | Read and clear normal Wi-Fi and per-SIM mobile rules through `NetworkAssistantProvider`. Known values are allow (0) and restrict (1). Temporary rules are outside this adapter. | [Provider implementation][miui-provider], [URI/column constants][miui-constants] and [rule values][miui-rules] |
| Vivo / iQOO | Observable AOSP policies only. No private vendor-rule adapter is implemented. | Vendor getter/setter evidence and device validation are still required |

The Huawei, Samsung and MIUI references are historical public framework or
decompiled source mirrors. They establish example API shapes and policy meanings,
not support for every current firmware, HyperOS release or device in those brands.
The installed device must pass runtime capability and readback checks.

For framework writes, the root-started, short-lived Java bridge can change its own
primary group and UID to Android's reserved system identity before connecting to
Binder. This accommodates framework permission checks that reject root's absent
package identity. The parent CLI remains root, and journal, package membership and
policy checks still apply. Starting the bridge as a non-root caller cannot
authorize a write. Permission rejection returns `permission_denied` without the
exception message and retains transaction evidence.

MIUI provider writes require a fresh policy readback. A successful `content update`
process exit alone cannot establish that a rule changed. The [AOSP command
implementation][aosp-content] invokes the provider update without printing its
returned row count, so a missing success string is also insufficient evidence of
failure.

## Manual review and recovery

Open **Tools → Play Store network recovery → Check network restrictions** and
review the complete package list before selecting a repair. A shared UID affects
every package in that identity. Recovery records remain visible after the policy
disappears from the deny list, so the original restriction can still be checked
and restored. **Remove reapplied restriction** provides a separately confirmed
manual action when the exact original restriction returns.

From a root shell on the installed module:

```sh
cd /data/adb/modules/MagicNet
./cli --json network-access inspect
# Use the reviewed entry's opaque candidate, not a numeric UID.
./cli network-access repair '<candidate>' --confirm
./cli network-access check '<candidate>'
# For the exact original restriction returning after a completed repair:
./cli network-access reapply '<candidate>' --confirm
# To restore that entry's original configured policy:
./cli network-access rollback '<candidate>' --confirm
```

The manual path requires confirmation for each selected change. Do not select an
entry solely because its policy is nonzero or bulk-repair an unreviewed inspection.
The device owner should intend the listed applications to use the affected network.
The same commands accept `--json`; invalid or missing confirmation cannot fall
through to an unconfirmed human-command path.

`repair_supported` identifies supported observed candidates.
`manual_repair_supported` identifies candidates available to the reviewed manual
path. The public `recovery` summary exposes counts and status. Explicit inspection
also returns package names, opaque candidate tokens and recorded phases, without
raw UIDs. Status, inspection and existing read-only MCP consumers do not become
automatic repair triggers.

## Transactions, interruption and privacy

Manual and automatic repairs use the same per-identity transaction safeguards.
The candidate is a digest of provider, UID, original policy and the complete sorted
package set. Fresh policy and identity observations precede each write. An
exclusive nonblocking file lock serializes MagicNet writers. The lock file is not
removed to release that lock. Binder setters do not provide atomic compare-and-set,
so another vendor service can still race with the operation. A detected policy or
identity conflict stops the change.

Before invoking a setter, MagicNet persists a private mode-0600 journal in the
mode-0700 `.state/network-access-recovery` directory and syncs the file and directory.
This journal contains the original policy and identity needed for rollback; the
automatic preference is stored separately. The journal is bounded to 128 identities
and 64 KiB per record. Symlinks, hardlinks and unsafe permissions are rejected.
Private journals are exposed only through the network-access command family and
must not be uploaded in issue reports. Public scheduler state contains no package
list, UID or rollback payload.

The durable phases are `prepared → applied` and
`rollback_prepared → rolled_back`. A timeout, partial setter failure or lost response
retains prepared evidence. A repeat call may reconcile an already-applied value
without another setter call. If an interrupted manual operation still shows its original
value, ordinary repair reports `interrupted_change`; explicit rollback remains
available before a fresh manual repair. An eligible automatic attempt instead
requires fresh identity and policy evidence before reusing the prepared journal.

Successful repeated repairs and rollbacks are no-ops. Rollback restores the
original only while the live value still matches the value written by that
operation. A third-party policy is not overwritten. Ordinary manual repair reports
`restriction_reapplied` when a completed repair's original restriction returns.
Explicit manual reapply, or an eligible automatic attempt, may clear that exact
restriction while retaining the original rollback record. The automatic guard may reconcile an interrupted prepared record, or retry the
original restriction after fresh identity and policy checks. It never retries
`rollback_prepared` or `rolled_back` identities.


A scan shares a 30-second deadline across inventory, framework and provider
commands. At most eight real recovery attempts run per scan. A durable cursor
rotates providers and candidates; user-requested rollbacks do not consume this
attempt budget. Up to two prepared journals are reconciled per scan with the same
deadline and rotation, so an obsolete identity cannot block all later records.

Recovery stays within the supported per-identity API transactions. It does not
disable vendor controllers, flush global firewalls, relax SELinux, change netd
`ALLOW_MULTI`, edit raw kernel maps or add an app-direct routing override.

## Verification and remaining scope

Host tests exercise reflection adapters and provider fixtures, journal validation,
identity checks, state transitions, idempotence, conflicts and automatic scheduling.
These tests validate behavior against simulated interfaces. They do not establish
Android firmware compatibility or Play Store acceptance on an untested device.

The existing device acceptance record is limited to PHK110, an Oplus Android 16
device. On 2026-10-01, the installed v1.5.19 bridge initially failed because the
framework setter rejected root's null package identity. The corrected bridge
completed rollback and repair for Play and the shared GMS/GSF identity through the
CLI transactions. Policy readback matched, app-identity system DNS returned answers
for Play and Google account endpoints, and the device owner confirmed working
Play search and downloads. That record supports the manual recovery path on this
device. It does not establish the new adapters' behavior on Huawei, Samsung or
MIUI hardware.

Additional device acceptance must compare app-identity DNS and actual Play
home/search/login/download before and after recovery, then exercise foreground and
background use, IPv4/IPv6, core restart and network switching. Automatic acceptance
must also observe recurrence, increasing retry intervals, the six-hour steady
period, disabling the setting and persistence of an explicit manual rollback.

Automatic retries provide periodic recovery from a supported restriction returning.
They do not prevent the vendor controller from changing policy again. Keep #329
open until the remaining device evidence exists, and do not describe fixture
coverage as a universal or permanent Play Store fix.

[huawei]: https://github.com/dstmath/HWFramework/blob/master/P40_HarmonyOS_2.0.0_Developer_Beta1/src/main/java/android/net/HwNetworkPolicyManager.java
[samsung-api]: https://github.com/488315/samsung_framework/blob/main/framework/sources/android/net/INetworkPolicyManager.java
[samsung-service]: https://github.com/488315/samsung_framework/blob/main/services/sources/com/android/server/net/NetworkPolicyManagerService.java
[miui-provider]: https://github.com/Fklearn/XiaomiFramework/blob/master/mi2s_securitycenter_miui12/src/main/java/com/miui/networkassistant/provider/NetworkAssistantProvider.java
[miui-constants]: https://github.com/Fklearn/XiaomiFramework/blob/master/mi2s_securitycenter_miui12/src/main/java/com/miui/networkassistant/provider/ProviderConstant.java
[miui-rules]: https://github.com/Fklearn/XiaomiFramework/blob/master/mi2s_securitycenter_miui12/src/main/java/com/miui/networkassistant/model/FirewallRule.java
[aosp-content]: https://github.com/aosp-mirror/platform_frameworks_base/blob/main/cmds/content/src/com/android/commands/content/Content.java

## 2026-12-11 automatic-guard validation

The development candidate was exercised on PHK110 / Android 16 with KernelSU root. Android and Oplus adapters returned observations; the six other vendor adapters correctly reported unsupported on this device. The guard found one Google ConfigUpdater reject-all policy, restored it and confirmed the configured policy through a separate live read. An immediate second tick left the canonical scheduler file byte-for-byte unchanged. The next due tick observed no remaining known Google restriction and scheduled the following check for 300 seconds later. These checks establish policy recovery and scheduling, not Play login/download success.

The candidate CLI SHA-256 was `932ab814f518c40444d0306dda54daf2a20c8ae413ab4344e049374786486cdd`; the Android bridge SHA-256 was `4014bb23806c06c8ea36e5dab3b50defca2f7dd306824d75a146d5f662863f16`. They identify this development-device check, separately from a later reproducible release build.

Targeted verification passed 49 network-access Rust tests, one machine-interface test, 11 WebUI parser/scheduling tests, ten Playwright interactions across phone and desktop layouts, 35 Java framework fixtures and three upgrade-contract tests. Vue type checking and an Android arm64 release build passed. Huawei, Samsung and MIUI still require physical-device acceptance.

## Package inventory and status freshness

A read-only scan lists installed packages once. The MIUI Wi-Fi and two mobile
data checks share that inventory for the duration of the scan. Individual
policy reads and changes resolve the package identity again. A change also
checks identity during readback.

If automatic recovery is enabled and the current boot clock is unavailable,
`network-access.automatic` reports `unknown`, returns null for
`last_checked_at` and `next_check_seconds`, and sets the four response counts
to zero. The saved record stays intact. An explicit opt-out still reports `disabled`.
