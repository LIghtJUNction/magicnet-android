# System certificate disable policy

Root-only script: `./certificate-policy preview|disable|restore|apply|status`.
`preview` lists matching public certificate metadata without changing trust. `disable`
persists enabled intent and applies policy; `restore` persists disabled intent and
restores only owned markers. `apply` obeys intent; boot-completed invokes it. The boot wrapper returns immediately
when intent is absent or false, without touching trust markers or broadcasting changes.
Uninstall invokes restore before other teardown. No CA/private key is installed.

Configuration: `.config/magicnet/certificate-policy/enabled` (`true`/`false`, absent
means false), and `rules`. One literal rule per line; blank lines and `#` comments
ignored. Rules combine with OR:

```
sha256=5cc3d78e4e1d5e45547a04e6873e64f90cf9536d1ccc2ef800f355c4c5fd70fd
subject=CN=CFCA EV ROOT,O=China Financial Certification Authority,C=CN
keyword=china
```

Fingerprints match DER SHA-256 (case insensitive, colons optional); subjects match
full RFC2253 strings exactly. Keywords match case-insensitive literal substrings
of subject only, not issuer (avoids disabling unrelated leaf chains), with no regex.
Defaults match China, BJCA, GDCA, UniTrust and TrustAsia. Hong Kong/Taiwan and the
known local Reqable/HttpCanary roots are outside that default list. Organization
strings are selection criteria, not proof of ownership, interception or coercion.

Uses Android user 0 `cacerts-removed`, never deletes source roots or changes other
users. Existing user-disabled certificates are not adopted. Owned public certificate
copies form a write-ahead recovery journal under `.state/certificate-policy/owned`.
Each marker is atomically published; the operation uses an OS file lock. Partial
operations remain pending and are recoverable by apply/restore, not all-at-once
atomic across files. Changed markers fail safely without deleting someone else's
content. `.state/machines/certificate-policy.state` exposes schema/phase/counts;
config holds intent. The wrapper refreshes SELinux labels and broadcasts trust
store changes; active apps may require restarting. Private app/Go/browser stores
may ignore Android disable markers. A failed restore must be resolved before
allowing the module manager to delete its ownership journal.

Status and safety guarantees:

- `status` reconciles the external trust store against canonical state: it reports
  `configured=` (intent), the recorded `phase`/`owned`, plus `effective_owned=`
  (owned markers still present and byte-identical) and `drift=true|false`. `status`
  is read-only and never rewrites state. A `drift=true` means markers were changed
  or created outside this module, so the recorded phase no longer reflects the
  real trust store.
- `preview` prints the exact match set before any trust-store write. `disable`
  also prints every matched certificate so enabling the policy is an explicit,
  informed action. Broad rules such as `keyword=china` can match far more roots
  than intended; review the preview before enabling.
- To bound accidental mass disabling, `disable` refuses to apply when the number
  of matches exceeds a configurable limit. Default is 64; set
  `.config/magicnet/certificate-policy/max-targets` to a positive integer to
  override. On refusal, no marker is written and canonical state becomes
  `phase=failed` with `error=match_limit`; narrow the rules (or deliberately
  raise the limit) and retry.
- Any failure during `apply`/`disable`/`restore` publishes `phase=failed` with a
  normalized `error=` token (for example `marker_conflict`, `unsafe_path`).
  Raw exception text is never persisted. Re-running `apply`/`restore` after
  resolving the cause returns to `disabled`/`restored`.
- The shell wrapper treats `restorecon` and the `TRUST_STORE_CHANGED` broadcast
  as best-effort post-actions: missing tools, or `am` being unavailable early in
  boot, do not turn a successful trust-store change into a reported failure.
- `status` is defensive by design: malformed rules, an unavailable trust store,
  a tampered owned marker, an external (unmatched) disabled marker, a newly
  matching root, and intent/phase disagreement are all reported as `drift=true`
  (with `rules=invalid` / `store=unavailable` hints) rather than raising an
  error or silently reporting success. An unavailable store is never treated as
  an empty match set — mutating operations abort with `error=store_unavailable`
  and leave existing disabled markers untouched.
- `max-targets` must be a positive integer (zero is rejected). The limit is only
  parsed and enforced for operations that apply an enabled policy, so a malformed
  limit can never block `restore`. Mutating actions publish a transition phase
  before changing the enabled intent, so an interrupt cannot leave an old phase
  looking reconciled with new intent; lock contention also publishes
  `phase=failed` instead of exiting silently.

The ten markers previously created manually on the author's device are pre-existing
user disables. They are deliberately not silently adopted by this implementation.
