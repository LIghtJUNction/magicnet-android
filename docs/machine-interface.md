# Machine interface

Low-frequency `connectivity.status` and the explicitly scoped `support.export` file writer follow [connectivity and diagnostic contracts](connectivity-diagnostics.md). `service.status.data.connectivity` carries the same cached observation. Read operations never probe the Internet; exports replace one local diagnostic file and do not change service or configuration state.

The `bounded_tun_auto_route_recovery` capability adds `connectivity.tun_auto_route` for independent cached TUN route observations and bounded recovery attempts. The `strict_selected_proxy_probe` capability changes the top-level path to `selected_proxy`: both HTTPS targets are checked through the currently selected `proxy` outbound, with verified HTTP 204 responses. `mixed_path=mixed_proxy`, `mixed_status`, and `mixed_reason` independently describe the application proxy listener. A working alternate routing group cannot make the selected proxy appear online. Older modules retain `path=mixed_proxy`; consumers negotiate the capability and accept the corresponding schema. Missing observation timestamps are `null`; route status, action status and budgets follow the linked contract. Reads never perform recovery, and public fields omit process identities and raw routes.

Unexpired cached `tun_auto_route.status=present` or `missing` applies only to the single core generation that produced the observation. Status projection checks the already-owned PID's live process start time without probing routes or the network. A different PID, PID reuse, multiple cores, unavailable identity, or missing saved identity projects `unknown` with a warning until the next normal observation. This does not rewrite canonical state or replenish recovery budgets. `not_required` skips core-generation verification but remains subject to existing earlier checks: stopped or disabled state is `paused`, an unavailable clock or process summary is `unknown`, and overdue evidence takes precedence as `stale` without another identity read. The schema and public field set are unchanged.

The top-level `connectivity.warning` includes `tun_auto_route.warning`. A successful
selected/mixed proxy observation can retain `status=online` while the aggregate
warning is true: that status describes the proxy probe, not ordinary UID delivery.
Consumers must preserve the backend warning even when proxy probes succeed.
Missing, unknown or stale TUN evidence must therefore reach the WebUI connection
attention state. Paused and `not_required` TUN observations do not add a warning.

MagicNet keeps two CLI surfaces on purpose:

- Human CLI: concise text intended for Termux, recovery and manual debugging.
- Machine CLI: versioned JSON intended for WebUI, MCP, Android managers and automation.

Status commands are read-only. The separately designed `override` family also supports bounded, versioned mutations (see [configuration overrides](config-overrides.md)). Use either `cli --json <command...>` or `cli <command...> --json`. Clients should query `cli --json capabilities` instead of assuming that every MagicNet version supports the same commands.

The separately designed [module-update family](module-update.md) exposes a
read-only `status` plus explicit asynchronous `check` and `install` mutations.
Clients negotiate all three capabilities, send bounded request IDs and version
preconditions, and recover progress through status. A successful staged install
requires reboot; it does not change the effective version immediately. MCP
adds only the read-only `magicnet_module_update_status` convenience tool. No
MCP convenience update/install writer is introduced.

The `bounded_selector_failover` capability adds `last_action=failover`. Recovery considers at most three concrete proxy candidates already allowed by the current group, verifies them before changing selection, and compensates failed changes without replacing newer external choices. No automatic direct/block fallback is allowed. Existing action and refresh cooldowns remain in force. Action status `conflict` preserves a newer selection; `rollback_failed` reports incomplete compensation. Probe reasons add `probe_unsupported`, `selection_changed`, and `mixed_path_failed`.

During an ongoing outage, the next eligible attempt resumes after the last candidate that completed both probes. The watchdog keeps that numeric position across its restarts on the same boot, wraps at the end of the current member list, and resets it on recovered connectivity. The position is internal to the watchdog state.

The `manual_connectivity_check` capability advertises the human command `cli connectivity check`. It performs a real, serialized check without triggering repair, subscription refresh, or restart. Successful manual selector changes request a fresh check after releasing the configuration lock. There is no corresponding `--json` mutation: ordinary machine status reads remain cached and network-free.

On managed configurations, operators can set `.config/magicnet/proxy-bootstrap-dns.json` before `cli config apply` when a subscription provider specifies a dedicated TCP resolver for its node hostnames. The file accepts one object with `domain_suffix`, `server`, and integer `port` fields, for example `{"domain_suffix":"nodes.example.org","server":"resolver.example.org","port":5353}`. Use the resolver you trust for that provider. Subdomains and the exact suffix use the dedicated resolver during outbound bootstrap. Explicit outbound resolvers take priority. Application DNS and the ordinary bootstrap resolver keep their existing policies. Removing the file and applying again withdraws the managed resolver. Subscription updates and service startup use the same materialization. The privacy-safe DNS status continues to describe the configured application DNS profile.

The read-only `wireguard.status` command reports whether a profile is configured (including optional kernel `system` mode and `return_route` readiness token),
whether activation was requested (`enabled`), the committed configuration
source (`source`, or `null`), whether the exact profile is materialized in the
current config (`materialized`, or `null`), and `effective`: availability of
the managed node in a single observed module-owned live core. It is `false`
when the core is observed stopped or its local proxy catalogue has no matching
tag, `true` only when the exact MagicNet-owned profile and the live catalogue
agree, and `null` for unavailable or indeterminate observations. It does not
claim a handshake, selected traffic path, or VPN health. No private fields are
returned. MCP exposes the corresponding read-only
`magicnet_wireguard_status` tool and `magicnet://status/wireguard` resource.
Older modules without this command must leave the new UI controls unavailable;
no human-output parsing fallback is introduced. Existing human CLI mutations
remain explicit and are not exposed as new machine mutations.

## Envelope

Successful responses use one JSON object on stdout:

```json
{
  "schema": 1,
  "ok": true,
  "command": "service.status",
  "data": {}
}
```

Unsupported or invalid machine requests also keep stdout parseable:

```json
{
  "schema": 1,
  "ok": false,
  "command": "machine.error",
  "error": {
    "code": "machine.unsupported_command",
    "message": "unsupported machine command"
  }
}
```

The process still exits non-zero for an error. Consumers should therefore preserve both the JSON body and exit code. Machine-mode logs and diagnostics belong on stderr; stdout must not contain banners or progress lines around the JSON object.

## Capabilities

```sh
/data/adb/modules/MagicNet/cli --json capabilities
```

The response advertises the schema, supported commands and protocol features. This is the compatibility boundary for separately updated components.

Current schema-1 status commands:

```text
service.status
connectivity.status
support.export
core.status
supervisor.status
transparent.status
dns.status
network.status
network.preflight
network-access.status
network-access.inspect
network-access.automatic
network-access.check
network-access.repair
network-access.reapply
network-access.rollback
sub.status
wifi.status
hotspot.status
wireguard.status
machine.capabilities
module-update.status
module-update.check
module-update.install
```

Examples:

```sh
/data/adb/modules/MagicNet/cli --json service status
/data/adb/modules/MagicNet/cli --json transparent status
/data/adb/modules/MagicNet/cli --json dns status
/data/adb/modules/MagicNet/cli --json network status
/data/adb/modules/MagicNet/cli --json sub status
/data/adb/modules/MagicNet/cli --json wifi status
/data/adb/modules/MagicNet/cli --json hotspot status
```

## Readiness semantics

`network.status.data.effective.stack` is `default` when a TUN inbound omits
the deprecated `stack` field, selecting the native sing-tun stack in the bundled
sing-box 1.15 core. An explicit legacy field retains its configured value;
a missing TUN inbound reports `unavailable`. This field describes the effective
configuration and does not assert network connectivity.
The `native_tun_stack` capability advertises this default-stack interpretation
to WebUI and MCP clients; the schema-1 envelope and commands are unchanged.

A running process is not proof that the proxy is ready.

`service.status` therefore reports three layers independently:

- `core.sing_box.process_state`: whether the owned sing-box process can be proven running, stopped or unknown.
- `api.ready`: whether the local sing-box control API is responding.
- `readiness.dataplane`: whether the selected transparent dataplane is actually present.

`readiness.overall` is true only when both the API and dataplane are ready. Unknown evidence stays `null`; it is never promoted to ready.

The `local_zashboard_readiness` capability adds `api.webui_ready`, a boolean
that checks whether the bundled `.config/sing-box/zashboard/index.html` is a
file. A missing entry, directory or failed metadata read returns `false`.
The human `webui status` field `local_ready` uses the same check. This read
does not start the core, install assets or send a network request.

Dashboard entry points use a fresh `service.status` snapshot: `api.ready`
describes the listener, `api.webui_ready` describes the local assets, and
`api.webui` supplies the loopback setup URL without credentials. A false
dataplane or overall readiness must not block access to an available dashboard,
because users need it to fix their proxy selection. An older response without
`webui_ready` leaves asset availability unconfirmed; clients may retain their
validated loopback navigation without labeling the assets ready.

Transparent `effective_type` and `effective_mode` come from the unique `tun-in`
inbound in the materialized configuration. Missing, unreadable, invalid or
ambiguous input reports `unknown`; configured intent does not fill that gap.
A valid eBPF inbound without `mode` uses the core's `local` default. A present
transition journal without a readable phase reports `transition=unknown`;
`idle` requires the journal to be absent. Canonical state files use the same
mode and phase observations.

The `transparent_plane_readiness` capability adds `transparent.local_ready` and
`transparent.shared_ready` to service/transparent snapshots. These are separate
attachment proofs, with `null` for an inactive or unobserved plane. In hybrid mode,
an empty configured downstream set leaves `shared_tc=pending` and
`shared_ready=false`; it does not block an attached, capable local plane from
making the service ready. Once downstream interfaces are configured, all their
TC attachments are required for dataplane readiness. Shared-only mode always
requires a downstream and verified TC attachments. A requested hotspot with no
downstream therefore remains pending even when the local service is ready.
MCP uses the same machine snapshots. WebUI preserves both plane signals and
uses `readiness.overall` for the local service indicator; older schema-1 servers
without the new capability leave the plane signals unknown.

The service lifecycle is derived from those signals:

```text
stopped
unknown
reconfiguring
ready
not_ready
running_unknown
```

For running TUN, dataplane readiness requires the canonical `magicnet0` interface and, when `auto_route` is enabled, the necessary live policy-rule group and TUN routes covering the required static address ranges in the configured table for each configured family. Health and machine snapshots reuse the same bounded read-only observer. Static coverage follows each family's include ranges (defaulting to the whole family) minus its excludes; connected-subnet residue cannot satisfy a policy requiring wider coverage. Unobserved dynamic ranges in the non-redirect path and excessive route-prefix inputs remain unknown. This necessary-resource check does not prove complete Android per-UID route selection, network-switch recovery or successful application traffic.

FIB coverage considers only routes whose destination ranges intersect the required policy after static exclusions. A conditional route entirely outside that policy cannot turn complete coverage into unknown or conceal known missing coverage. For intersecting routes, nonzero `tos` / `dsfield` selectors restrict packet matching and leave FIB coverage unknown, as do unrecognized or missing selector values. Explicit numeric zero retains wildcard matching. The shared observer reports `route-selectors-unobserved`; with no known missing requirement, machine readiness is `null` and the TUN watchdog records `unknown` without scheduling recovery or replacing independent connectivity evidence. This uses the existing schema and capabilities.

Any known missing requirement makes machine readiness false, even if another observation is unknown. With no known missing requirement, unreadable, timed-out, truncated or unrecognized evidence leaves readiness `null`; human health reports a warning with the corresponding detail. `auto_route=false` does not require automatically generated rules. Machine snapshots keep stopped and unknown process semantics without probing routes; human health may still inspect a remaining TUN interface.

For eBPF, MagicNet refreshes the active-program report and reuses the kernel attachment inspector to verify required cgroup/TC attachments. `transparent.status` exposes the normalized result without returning interface names or other unnecessary network identifiers.

## Privacy boundary

Machine status is intentionally more restrictive than manual diagnostics. Stable status responses must not include subscription URLs or credentials, raw failure reasons that may echo provider data, SSID/BSSID values, tokens, passwords or other unnecessary identifiers.

Where the UI only needs to know whether data exists, return a boolean. Where it needs magnitude, return a count. Return raw values only when the value is itself required to perform the user-visible operation and is safe for a stable control-plane contract.

Examples already enforced in schema 1:

- Subscription status reports source type, configured count, update/transaction state, lifecycle counters and whether a reason exists; it does not expose the URL or reason text.
- Wi-Fi status reports connection/match state and list counts; it does not expose SSID or BSSID text.
- Network status separates `configured` policy from the values materialized in the effective sing-box configuration. `configured` / `effective` include IPv6 mode, MTU, UDP timeout, DNS capture port, and TUN IPv4/IPv6 CIDRs so a conflicting local VPN can be diagnosed without reading `network-policy.conf` or `config.json`.
- Service PID inspection distinguishes `running`, `stopped` and `unknown`; an inspection failure is not treated as a running service.
- Transparent status reports attachment states and interface counts, not shared-interface names.

## Compatibility

Human output remains a compatibility surface for users and old components. New code should not add new regular-expression parsing of human status output when an equivalent JSON command exists.

For components that can be updated independently, the migration pattern is:

1. Probe `--json capabilities`.
2. Use the advertised machine command.
3. Validate `schema`, `ok` and `command` before consuming `data`.
4. Fall back to the old human command only when supporting an older installed MagicNet version is a product requirement.
5. Keep the fallback covered by a regression test, then remove it when the minimum supported module version includes the machine command.

The bundled WebUI and CLI are released together. DNS, network policy and service
status reads therefore use the shared schema-1 decoder without human-text
fallback. They validate the payload before changing UI state; malformed,
unsupported or conflicting responses remain visible failures. Native bridge
diagnostics may surround a single response, but multiple JSON objects or a
failed execution cannot be promoted to success. Refreshes retain foreground
ownership checks so late results cannot overwrite a newer operation.

The overview reads service and transparent state from one `service.status`
response instead of combining separately timed commands. A failed or malformed
refresh clears previous live state to unknown. Process existence remains
separate from readiness, and interface counts respect the machine privacy
boundary. This command-level snapshot is not an atomic observation of every
underlying operating-system probe.

The bundled subscription and Wi-Fi pages now use explicit schema-1 inspectors,
not the human `sub list` / `sub status` / `wifi status` parsers. The existing
`sub.status` and `wifi.status` commands remain redacted for diagnostics and MCP
status resources. Their privacy boundary has not been relaxed.

### Explicit private inspectors

`cli --json sub inspect` and `cli --json wifi inspect` are read-only local
configuration inspections, advertised separately in `capabilities.private_commands`.
They are **not** safe diagnostic payloads. `sub.inspect` includes the configured
subscription URLs, user agent, filters and provider quota metadata. `wifi.inspect`
includes configured SSID/BSSID lists and current network identifiers needed by
the Wi-Fi editor. Generic MCP `magicnet_cli` refuses these inspect commands, human
`sub status` / `wifi` (including omitted, `status`, `list`, `check`, and
`watch`), `sub user-agent` / `sub filter` defaults, and `backup` default export;
use the named private tools or `--json sub status` / `--json wifi status` for
redacted envelopes.
No automatic MCP status resource calls the inspectors.

The WebUI always reads inspectors quietly without command capture or reactive
stdout, validates the complete envelope, and only then updates editor/state
models. Errors show a sanitized machine error code, never raw inspector output.
Generic issue reports continue to request redacted `sub.status`.

`sub.inspect` includes `configuration.preserve_groups` (boolean), the setting
for the next subscription update. Older modules omit it.

`sub.inspect` shares the exact lifecycle projection used by `sub.status`; it
adds `configuration` and `source_usage` only for this explicit request. Each
`source_usage.id` is SHA-256 of the canonical HTTPS request URL: fragment is
removed, scheme/host are lowercase, default port 443 is omitted, empty path is
`/`, and non-ASCII path/query bytes are percent-encoded. Existing ASCII path,
query bytes, parameter order, duplicate keys and percent escapes are preserved.
This identity matches the download cache and is used instead of list position.
Pending transactions suppress uncommitted usage; detected generation, URL or local-source
changes reject the snapshot. This is change detection, not an OS-wide atomic
snapshot.
The cache includes separate source/provenance counts; refresh counters summarize
at most the last 200 lines of the bounded refresh-log tail, not lifetime totals.

Both subscription readers use the same descriptor-verified source observation:
the URL list is limited to 64 KiB and local subscription content to 8 MiB.
Missing files or parent directories mean unconfigured and are never created by
the read. Invalid UTF-8, NUL bytes, links, nonregular files, oversized content or
other read failures return `machine.subscription_observation_failed`, without
echoing configuration or treating the failure as zero sources. `service.status`
keeps its independent service evidence and reports `subscription.source=unknown`
when the source configuration cannot be inspected. The redacted support summary
likewise uses `configured_count=unknown` and `source_mode=unknown`.

Update and schedule ownership are independently verified with PID start time
(and the exact script/owner marker for the scheduler). An empty newly-created
update lock is pending during its five-second initialization grace, not running.
Stale locks and stored `result=running` without a live owner report interrupted
or recovery-pending. Failed process inspection reports unknown. No read deletes
locks or recovers transactions.

`wifi.inspect` uses the same bounded live detection and decision primitives as
the policy watcher. Failure to detect a network is an error, not a confirmed
disconnect. Detected policy/list edits during probing reject the observation.
On failed refresh the WebUI retains editable configuration, clears live identity
and quota displays, and reports unknown rather than keeping an old green state.

### DNS capture preflight

`dns.status` reports the configured DNS profile. The managed `default` profile
uses `primary: "doh-cloudflare"` for unclassified queries, with a proxy detour;
`transport: "default"` continues to denote the split DNS policy. Explicit
direct/domain rules and proxy endpoint bootstrap keep their own resolvers.
A standalone configuration or an explicit configuration override can define a
different effective graph; this profile readback does not attest to live DNS
egress. The health check examines the effective configuration's default DNS
references, neutral matcher values and configured outbound chain; it does not
infer a proxy from its tag alone. The packet regression verifies the managed
proxy path. Applying the managed default rejects a resolver that disables TLS
verification. A failed profile materialization restores the previous saved
profile under the shared configuration lock and reports any rollback failure.

The `dns_capture_preflight` capability adds the explicit read-only
`cli --json network preflight` command (`network.preflight` envelope):
`ipv4_nat` and `ipv6_nat` are `supported`, `unsupported`, `error`, or `unknown`.
`kernel_capture_required` is a nullable boolean describing whether the current
transparent mode uses kernel DNS capture; eBPF and explicitly disabled capture
do not require NAT interception. `strict_ipv6_ready` is nullable and `blocker`
is one of `none`, `ipv4_nat_unavailable`, `ipv6_nat_unavailable`,
`nat_probe_failed`, or `nat_capability_unknown`. Probe errors, permission
failures and observation timeouts are never reported as supported or absent.
The command has a three-second probe deadline and returns only normalized
capability observations. Routine `network.status`, human `network status`, and
canonical state reconciliation do not run NAT probes. The ephemeral observation
is not a second public state file or proof of active DNS rule ownership.

`network set prefer_ipv6` and `network apply` check capability before changing
saved policy or restarting a service. Set holds the shared lifecycle lock across
intent publication, apply and compensation. A later apply failure restores the
previous intent, including an absent file; a restart failure also attempts to
reapply that intent and reports runtime recovery failures explicitly.
The shell startup path also checks strict
capture before network teardown or launching a core. A failed preflight leaves
the existing configuration and network in place and asks for an explicit
`prefer_ipv4` choice or the missing kernel support. There is no automatic
downgrade. WebUI requests this preflight when loading or refreshing the IPv6
policy editor, separately from ordinary status reads. A failed or unsupported
preflight clears the previous observation. MCP exposes the same explicit probe
through `magicnet_network_preflight`; `magicnet_network_status` remains cheap.

### Hotspot status

`hotspot.status` separates intent from reconciled forwarding facts:

```json
{
  "configured": { "enabled": true, "outbound": "proxy", "transparent_mode": "tun" },
  "effective": { "route_state": "waiting", "offload_owned": true, "tun_rule_count": 0 }
}
```

`configured.outbound` is the `hotspot` selector member (`proxy`, `direct` or
`unknown`); `enabled` is `null` when the member cannot be classified.
`effective.route_state` is the same reconcile used for
`.state/machines/hotspot.state`: `disabled`, `waiting` (no downstream hotspot
yet), `pending` (write-ahead record or routing not yet proven), `active` (TUN
policy rules, table 2022, FORWARD access and the internal IPv4 return path
verified), `shared` (eBPF mode; TC
attachment is reported by `transparent.status`) or `unknown`. Interface names,
subnets and client identities are never returned. The bundled WebUI reads this
command instead of parsing human `hotspot status` text.

Hotspot IPv4 FIB coverage uses the same range observer as ordinary TUN health.
It derives the required destinations from the unique effective `tun-in`:
`route_address` (or the full family by default) minus static
`route_exclude_address`. A complete set of fragmented routes is valid; a
literal default route is not required. Nonzero or unrecognized TOS/DS, source
and multipath selectors, or overlapping competing routes retain `unknown`.
Conditions outside the required destinations do not affect coverage. Explicit
zero TOS/DS values retain normal matching, while linkdown routes contribute no
coverage. Known missing required routes, RPDB or FORWARD rules remain
`pending`; full IPv4 exclusion also remains `pending`.

The configuration read is bounded to 4 MiB and rejects nonregular or symlink
sources. Missing, malformed or ambiguous effective configuration, a non-TUN
inbound, another interface/table, or unobserved dynamic route ranges retain
`unknown`. Hotspot ingress still uses `magicnet0` and numeric table 2022.
These are necessary routing observations, not a client connectivity test.
Status remains read-only and performs no public network requests.

For TUN, the return-path observation derives the internal peer from the single
live `magicnet0` IPv4 address, verifies its connected main-table route and owned
destination rule, and queries the actual UID 0 route without forcing an output
interface. An upstream result cannot report `active`; failed or ambiguous
observations report `unknown`. A legacy ingress-only journal stays `pending`
until reconciliation installs and verifies the return path. Each recorded
downstream must have exactly one matching ingress rule; duplicate priorities or
copies keep the state `pending` until reconciliation removes them. `tun_rule_count`
continues to count downstream interception rules, excluding the private return
record. Readiness proves these routing facts, not a completed TCP handshake or
internet reachability.

## Mutation safety

`--json` currently does not make existing mutation commands machine APIs. A request such as `cli --json service start` must fail with a structured `machine.unsupported_command` error and must never fall through to the normal dispatcher.

A future machine mutation API needs its own contract for idempotency, concurrency, validation, rollback and stable error codes before it is added to capabilities.


## Configuration override commands

Capabilities now set `read_only=false` and enumerate `mutation_commands`.
This is not permission to run arbitrary existing CLI writes with `--json`:
only the override family has machine write semantics. Unsupported JSON requests
still cannot fall through to the human dispatcher.

```sh
cli --json override status
cli --json override inspect
cli --json override preview-file "$PRIVATE_PAYLOAD_PATH"
cli --json override set-file "$PRIVATE_PAYLOAD_PATH"
cli --json override reset-file "$PRIVATE_PAYLOAD_PATH"
cli --json override apply-file "$PRIVATE_PAYLOAD_PATH"
```

The payload path must be a private regular file created by `cli webui payload`
under `.cache/webui-payload/`. Preview takes `{ "patch": {} }`; set additionally
requires `expected_revision`; reset and apply take only `expected_revision`.
The manual `cli --json override apply` shorthand explicitly selects the latest
saved draft. MCP and WebUI always use the revision-checked form. Payload
size is bounded to 4 MiB. MCP takes the same JSON properties directly over its
authenticated endpoint and calls the same implementation.

`override.inspect` is private and contains the patch. Other override responses
contain only revision numbers, counts and booleans. `running_revision=null`
means the override interface has no independent process-generation attestation;
clients must check service readiness and must not equate saved with running.
`activation_blocked` identifies a failed revision held after rollback. Background
watchers do not retry that revision; an explicit apply releases the hold.

Mutations publish `.state/machines/overrides.state` after completion or failure.
Readers remain side-effect free. Unlike the old observation-only contract,
`--json` itself is no longer a blanket reason to skip reconciliation: the exact
registered override write commands are recognized.

## Application network-policy observations

`cli --json network-access status` reports capability-detected provider counts.
`cli --json network-access inspect` additionally exposes installed package names
for configured restrictions and their shared package identity. Treat inspection
as private device metadata; do not include it in public support bundles.

The Android provider covers explicitly rejected metered-background policies.
The Oplus provider enumerates the platform networking-control policy list.
Huawei, Samsung Wi-Fi/mobile, and MIUI Wi-Fi/SIM adapters are capability-probed
against the installed framework. Targeted adapters inspect only the known Google
identities; MIUI package-based rules require an unshared UID.
An absent API is `unsupported`; a failed query, missing bridge or malformed
response is `unknown`, with a null provider count. `known_restriction_count`
counts only successfully observed entries, not a complete-device verdict.
`configured` is distinct from `effective=not_probed`: these calls do not prove
application DNS success, actual packet filtering, or website usability.

Status and inspect remain read-only. `repair_supported` reports whether an
observed identity has a supported restriction and framework setter. Capabilities
advertises the separate confirmed write commands; it does not authorize a write.

`cli --json network-access check <candidate>` reads a recorded operation's live
configured policy, without publishing packages or UIDs. `repair`, `reapply` and
`rollback` require exactly `<candidate> --confirm`. Missing confirmation, extra
arguments and malformed tokens are structured errors and never fall through to
the human dispatcher. Success uses `network-access.<action>`; errors use stable
tokens with a generic message. No raw platform output is included.

All write surfaces use the same bounded private journal, exclusive lock, fresh
identity/policy checks, write-ahead persistence, API readback and conflict-safe
rollback described in [network-access-recovery.md](network-access-recovery.md).
Reapply is a separately confirmed action: only an applied record and its exact
original restriction may be reused, retaining the original rollback evidence.
Ordinary repair never automatically reclears a reapplied policy. Interrupted
records require reconciliation/rollback, and changed third-party policies fail
closed. Framework setters cannot eliminate races with other policy writers.

WebUI's Play recovery inspector keeps package identities in page memory and uses
redacted command previews, outside public output/support captures. It negotiates
capabilities and displays the full shared identity before confirmation. MCP's
existing network-access tools remain read-only. The separately configured Google
guard may repair known restrictions from the existing connectivity watchdog.
Configured readback does not prove app DNS, login or download
success; controller reapplication and cross-OEM acceptance remain in
[issue #329](https://github.com/LIghtJUNction/MagicNet/issues/329).

### Automatic Google network recovery

`cli --json network-access automatic` returns saved state without a platform or
network probe. `automatic on --confirm` and `automatic off --confirm` change only
the future scheduling intent and use the same `network-access.automatic`
envelope. Extra arguments or missing confirmation are rejected. Capabilities
lists the command, the `automatic_google_network_recovery` feature and the
`on-or-off-and-confirm-flag` confirmation contract. The command is a possible
mutation only when the explicit configuration arguments are present.

The DTO contains nullable `enabled`, `phase` (`waiting`, `clear`, `repaired`,
`partial`, `unknown`, `disabled`), nullable `next_check_seconds` and
`last_checked_at`, and nonnegative `checked_provider_count`, `restricted_count`,
`repaired_count`, `skipped_count`. Repaired count never exceeds restricted count.
`schedule_seconds` is `[60,300,900,3600,21600]`; these are successive intervals,
not cumulative startup timestamps. Checks begin due on a new boot, are served
by the existing minute watchdog, and settle at six hours. A newly observed
restriction after a clear result gets one faster confirmation sequence;
persistent restrictions and observation failures still back off.

Intent is `.config/magicnet/network-access-auto.conf` (`schema=1`, `enabled=1|0`),
defaulting to on when absent. Public canonical state is
`.state/machines/network-access-auto.state`. Both use bounded, validated files;
the scheduler publishes a deadline before work and serializes configuration
with scans. Boot time drives deadlines, so wall-clock corrections cannot start
a tight loop. Invalid or unreadable intent never permits a policy write.
Turning off does not revert previous repairs or erase rollback evidence.

Automatic eligibility requires every package in the UID to belong to the exact
Google allowlist in [network-access-recovery.md](network-access-recovery.md).
Unknown flags, changed identities and explicit rollback records are skipped.
Only a fresh identity check, matching policy and verified write/readback count
as a repair. Public state contains counts and normalized tokens, never UID or
package lists. `clear` refers only to the policies the available adapters read.

## Tailscale lifecycle observation

`cli --json tailscale status` reports configured `enabled`, `resumable`,
`logout_pending`, nullable `local_identity`, an optimistic `revision`, and observed
`core`. It is read-only and does not imply online authorization. See
[tailscale.md](tailscale.md#disable-resume-and-sign-out) for the separate human CLI
mutations and their concurrency, rollback, and local-logout contract.

## 应用名称与增量分流能力

`--json app inspect`（规范命令 `app.inspect`）是显式私密只读接口，返回 `data.schema=1`、`scope="owner_user"` 和有界 `packages`，每项包含 `packageName`、`appLabel` 和布尔值 `isSystem`。`FLAG_SYSTEM` 或 `FLAG_UPDATED_SYSTEM_APP` 任一置位归为系统应用。旧桥缺少此字段时保留未知类型，只在全部应用中显示。非布尔值拒绝。清单限制为最大 4096 项、总输出 512 KiB、等待 15 秒。标签可回退包名；主用户范围不能冒充全部 Android 用户/工作资料。桥接缺失、不安全、不可用或输出无效分别用 `app.catalog_unsupported|catalog_unsafe|catalog_unavailable|catalog_invalid`，不得把未知当空清单成功。WebUI 只有在明确旧版/桥接不可用错误时回退包名读取，不把坏 JSON 当成功；清单不进入通用输出/诊断。

capabilities 的 commands/private_commands 包含 `app.inspect`；features 增加 `additive_routing_overlay` 和 `app_catalog_system_flag`（客户端仍须逐项检查可选字段）；`routing_overlay_key="$magicnet_routing"`、`routing_overlay_schema=1`，普通 `override_patch_format` 仍为 `json-merge-patch`。新增的结构化扩展与归属/回滚语义见路由配方；原始数组仍具有 Merge Patch 的整段替换语义，不把它冒充增量编辑。

## Subscription recovery and upgrade history

Trusted NAS/local subscription policy is private configuration; see [trusted subscriptions](trusted-subscriptions.md). Human CLI `sub trust set <base64-lines>` and `sub trust clear` are explicit writers. They are not schema-1 write commands: adding `--json` still routes through the machine dispatcher and returns an unsupported-command error without mutation. Public subscription status does not disclose the trust list or gain a second state representation. The authority-only `check-source` and `resolve-source` helpers share the subscription policy without accepting secret URL paths or queries.

Subscription activation and journal recovery restore the configured connectivity, refresh, Wi-Fi-policy and hotspot supervisors after releasing the configuration lock. The previous fswatch activity is preserved independently; disabling fswatch does not disable the other configured maintenance workers. Confirmed-stopped or unknown cores do not acquire a new supervisor generation. The update wrapper keeps its update owner until recovery finishes; failure during its final maintenance restore records the local fixed reason `supervisor_restore_failed`. Initial recovery errors and signal interruption preserve their own reasons. Public `sub.status` continues to expose only `last.has_reason`, not raw reason text.

Standalone startup recovery uses its own configuration-lock and restore scope, reports return codes and logs, and does not acquire a subscription update owner. An inherited configuration lock or deferred-restore scope causes it to return 2 with the journal, configuration and caller's pending state untouched; it does not release the caller's lock or replace an earlier recovery error with a later restore error.

This migration change adds only the recorded private `.state/sing-box/subscription-status` history, preserving its phase/result/time. It adds no PID, owner or lock migration item; the current `.state/sing-box/subscription-update.lock` is not restored with this history. Existing legacy-directory migration is unchanged and has not been proven to exclude every historical runtime lock. Canonical running state is still reconciled from current evidence. An installation without recorded history stays unrecorded; migration does not invent a successful update.

### Stop completion and refresh ordering (#460)

WebUI `service stop` completion requires both a successful task exit and a fresh,
accepted `service.status` snapshot with `process_state=stopped`. A successful
exit with a running process is a failed postcondition (the snapshot alone cannot
distinguish a surviving process from an external restart). Unknown, failed or
superseded reads keep reconciliation pending and cannot reuse an earlier stopped
snapshot. A nonzero task exit remains a failure even if the process is stopped,
because network cleanup may have failed. Newer service-status requests supersede
older responses, including requests sharing the same foreground owner. These are
client consumption rules; no machine fields or commands change.

## Subscription configuration source

The `subscription_config_source` capability advertises `magicnet` and `provider`.
Human CLI `sub config-source get` is read-only; `sub config-source set
magicnet|provider` saves intent under the existing subscription source lock.
Run `sub update-all` to activate that choice. Adding `--json` does not turn these
human commands into machine writes. The WebUI saves, verifies the private readback,
and then updates configured subscriptions using its existing task mechanism.

`sub.status.configuration` exposes only `config_source` and
`applied_config_source`, each `magicnet|provider|null`. The private `sub.inspect`
uses these same fields beside URLs, filters and other private editor data.
`config_source` is the saved choice; `applied_config_source` describes the last
committed configuration base, not a running-core attestation. It is null during
a pending subscription transaction or if observation fails. A missing legacy
choice/marker means MagicNet. Malformed markers never fall back to success.
Older modules omit these fields; the client disables the switch rather than
invent a selection. See [configuration sources](configuration-sources.md).

The canonical subscription record adds `configured_config_source` and
`applied_config_source` with `magicnet|provider|unknown` tokens. Private generation
markers and override checkpoints remain recovery inputs, not new public state.
