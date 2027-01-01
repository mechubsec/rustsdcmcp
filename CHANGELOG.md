# Changelog

`v0.0.1` is the first full release. The `v0.1.0-lab.N` tags that precede it
were published as prereleases; their entries are kept below as the historical
record and are not renumbered.

The upstream blocker that previously appeared here — 59 compatibility ledger
entries awaiting one coherent `mecmcp` release — **is cleared**. The `compat/`
layer was deleted in #36 on the move to mecmcp 0.7.2, and the ledger itself in
`369f9bb` on the move to 0.8.0.

## Unreleased

## `v1.2.0` — 2027-01-01

### Upgrade notes

- **Change sets still pending at upgrade can no longer be approved or applied.**
  Each one holds its owner's pending slot until it is cancelled with
  `cancel_sdc_change_set` or expires; then prepare again.
- **Tokens need `cancel_sdc_change_set` named in their tool scope** to use it.
  It is a write tool, so a wildcard scope does not grant it.
- **Device identifiers used in request paths must be UUIDs**, as the SDC API
  specifies. Any other value is refused before a request is sent.
- **Binary DER certificate files cannot be uploaded.** License and certificate
  installs send files as text (license text or PEM), take only the API spec's
  fields, all strings, and refuse anything else.
- `delete_certificate` must carry `name` and `type` and match exactly one
  certificate of that type.
- `prepare_*` now refuses some requests it used to accept: a body over 1 MiB,
  and for NAT writes an identifier or body that the action does not use
  (including `group_id` on a rule action) or a missing body on create or update.

### Added

- Address, application, service, scheduler, firewall rule and NAT write plans
  now carry `warnings` for the approver, in the `prepare_*` result and in
  `get_sdc_change_set_details`: fields not in the API schema, fields set now
  that the write leaves out or empties, and firewall permit rules with no
  specific source and destination address or no session logging. Warnings do
  not refuse a write or change its digest.
- `cancel_sdc_change_set` withdraws a change set that has not been applied,
  including an approved one. Its owner or approver may call it. It is a write
  tool, so a token must name it explicitly.

### Changed

- The tool surface is now 82: 60 read tools and 22 change-control tools.
- Dependency: junos-catalog v3.2.2 -> v3.4.0. The template path check now accepts
  `set` lines that give a route-distinguisher value, a NAT match address or a
  static NAT prefix, which it could reject as unknown paths before.
- License and certificate change-set views now mask the request fields of an
  install. Only `certificate_id` and `ca_profile_id` are shown. The stored
  request and its digest are unchanged.
- The SSH tunnel examples and unit template use a dedicated forwarding-only
  `rustsdcmcp-tunnel` account and the key `~/.ssh/rustsdcmcp-tunnel`. The
  installer does not create the account.

### Fixed

- Error text in audit records is now redacted the same way as the error
  returned to the caller.
- The streamable-HTTP listener no longer limits the whole server to 4
  concurrent tool calls. The shared per-target limit keys on `tenant`, and
  there is only one; the per-token (16) and global (64) limits still apply.
- A firewall rule, NAT rule or NAT rule-group create with a `position` now
  records the rule ordering at prepare, shows it in the plan, and is refused at
  apply if the ordering changed. One prepared earlier without that record must
  be prepared again.
- License and certificate writes now read the device's whole list, not the first
  100, both at prepare and when rechecking for drift at apply.
  `delete_certificate` must name exactly one certificate of its `type`.
- `prepare_*` now refuses a write body the client would not send (over 1 MiB),
  so it cannot be approved and then fail at apply.
- `prepare_sdc_nat_write` checks each action's shape: only the identifiers that
  action uses, no body on delete, a body on create and update. `position` on a
  rule or rule-group update is dropped from the plan, because SDC ignores it.
- License and certificate installs are now sent as `multipart/form-data`, as the
  API spec requires. The install body takes only the spec's fields, all strings,
  and file fields carry the file's text. A change set prepared earlier with other
  fields is refused before anything is sent.
- License and certificate installs and certificate deletes now read each
  endpoint's own job ID and `SUCCESS` / `FAILURE` / `INPROGRESS` status. Since
  `v1.1.0` they ended indeterminate.
- Approval views (`prepare_*` results, `get_sdc_change_set_details` and
  `get_sdc_preview_device_result`) now show object names, including XML
  `<name>` elements in a preview, even when a name contains a word such as
  `session` or `token`. Secret values stay masked.
- `deployed_config`, `validated_config` and `template` fields now use the same
  Junos-aware redactor as `config_diff`, so they are no longer cut off at the
  first matching keyword.

## `v1.1.1` — 2026-12-26

The tool surface is unchanged at 81. This is a security release.

### Security

- One very long line that repeats a word such as `authentication-key` tens of thousands of times
  no longer overflows the stack, which stopped the whole server.
- A PEM private key in text output is masked wherever it starts on a line. A key opened inside a
  quoted value had only its first line masked, and a key on a single line was not masked at all.
  **If a client read text with such a key, treat the key as seen and replace it.**
- A deeply nested XML reply no longer keeps the server busy for seconds.

### Fixed

- A commit whose outcome is learned later (confirmed, rolled back automatically, or resolved
  offline) now gets its result in the evidence log. Before, its chain ended at the apply intent.

### Changed

- Dependency: mecmcp v0.41.0 -> v0.42.0.
- **Downgrade:** going back to an older version is only possible while no change is waiting for
  its result, because the older version cannot read that state file.

## `v1.1.0` — 2026-12-24

The tool surface is unchanged at 81. This is a security release: upgrade before applying
any policy deploy.

### Added

- SIGHUP reloads the listener's TLS certificate and key, so a renewal no longer needs a
  restart (mechubsec/mecmcp#697). New handshakes get the new pair and open connections
  stay up. If the new pair is unusable the old one keeps serving and an error is logged.

### Changed

- Dependencies: mecmcp v0.39.0 -> v0.41.0, junos-catalog v3.2.1 -> v3.2.2.

### Security

- Policy deploys now go to the devices that were previewed and approved, and no others.
  Apply used to send only the policy ID to the batch deploy endpoint, which deploys a
  policy to every device assigned to it. It now sends the approved deploy and undeploy
  targets to `POST /api/v1/policies/selective_deploy` and polls the selective-deploy job.
  `get_sdc_deploy_status` and `get_sdc_deploy_device_result` read selective-deploy jobs
  too, so look up deploy IDs from earlier versions in SDC itself.
- A change set prepared by an earlier version holds a request with no targets. Apply now
  refuses it with an error telling the operator to prepare the deployment again. Nothing
  is sent.
- Apply now checks a policy deploy for changes made after approval. Just before
  submitting, it previews the same targets again and refuses, sending nothing, if the
  device list, per-device status or per-device configuration diff differs from what was
  approved, or if the second preview cannot be read. Job IDs, names, messages,
  and the spacing and field order of XML diffs are ignored; rule order is not.
  Previously the stored preview was compared with itself. README and
  `docs/operations.md` no longer describe more than this. A deploy refused this way, or
  rejected by SDC with HTTP 400 or 422, is discarded automatically, so it does not block
  the tenant.
- A deploy that was sent is no longer recorded as failed when its outcome is unclear.
  An unreadable reply, a reply without a job ID, a server error, a poll error, a
  timeout, a cancellation, or a job that ended partly done is now recorded as
  indeterminate with the deploy ID, so it cannot be discarded and deployed again by
  mistake. Only a refusal (HTTP 400, 401, 403, 404, 409 or 422) or a job on which every
  device failed is a plain failure.
- Success now needs a completed result for every approved device. A device that failed,
  was skipped or is missing, or a device that was not approved, no longer sits under an
  overall success. Prepare also refuses a preview that shows no completed result for
  a named device.
- A write that was sent is no longer recorded as failed when its outcome is unclear.
  This covers object, NAT, firewall policy, firewall rule, rule layout, IPS, license and
  certificate writes and device inventory sync. A lost connection, a server error, a 429
  reply, a failed poll, a deadline or a cancellation after the request went out is now
  recorded as indeterminate, so it cannot be discarded and repeated by mistake. A refusal
  (HTTP 400, 401, 403, 404, 409 or 422), or an error before anything was sent, is still a
  plain failure. License, certificate and sync reasons now name the job ID, which was
  previously lost.

## `v1.0.0` — 2026-12-20

The tool surface is unchanged at 81.

First stable release. Project maturity moves from beta to stable, and the public MCP tool schemas, bearer-token scopes and tool annotations are now under semver: breaking changes to any of them require a major version bump.

### Changed

- Maturity: beta → stable (README status badge updated).
- No tool behaviour changes from v0.10.1: nothing has merged since that release, so this is a version bump and documentation change only.

## `v0.10.1` — 2026-12-20

The tool surface is unchanged at 81.

### Changed

- Bump `junos-catalog` to v3.2.1 (via v3.2.0), which carries the rustjunosmcp #771 write-check fix: keyword-less `as-number`, `ipaddr`, `pool-name` and `source` values are now accepted. This server reaches the catalog only through `check_template_set_lines` (no tool calls it yet), so no tool behaviour changes (#372, #373).
- Dependabot: cargo-minor-patch group (#371) and distroless `cc-debian13` / `base-nossl-debian13` base image bumps (#369, #370).

## `v0.10.0` — 2026-12-13

The tool surface is unchanged at 81.

### Changed

- Bump mecmcp to 0.39.0 (crates, CI and release workflow pins): russh 0.66, key-rsa, aws-lc-rs.
- TLS crypto provider switched from ring to aws-lc-rs; TLS now offers the X25519MLKEM768 hybrid post-quantum key exchange by default (#360).

### Documentation

- README: fix the release asset name and the token file path (`/var/lib/rustsdcmcp/tokens.json`) (#367).
- README: `Install with your agent` prompt and `guides/agent-install.md` (verified, user-approved install steps for an AI agent).

## `v0.9.4` — 2026-12-11

The tool surface is unchanged at 81.

### Security

- Bump serde past the yanked release; allow the deprecated rustls `ring` provider (rustls 0.23.48).

### Changed

- Dependency updates: Dependabot cargo-minor-patch group (#357), Dockerfile base images.

## `v0.9.3` — 2026-12-07

The tool surface is unchanged at 81.

### Security

- Bump serde_json to 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650). Lockfile-only.

## `v0.9.2` — 2026-12-06

The tool surface is unchanged at 81.

### Changed

- Bump mecmcp to 0.38.3 (crates, CI and release workflow pins). BFD `| display xml` output is no longer masked by the redactor (mecmcp#678).

## `v0.9.1` — 2026-12-06

The tool surface is unchanged at 81.

### Fixed

- `get_sdc_firewall_rule` takes an optional `group_uuid` and reads a rule inside a rule group; before, SDC answered 500 "Rule does not belong to the specified group" (#349).

## `v0.9.0` — 2026-12-05

The tool surface is unchanged at 81.

### Added

- `check_template_set_lines` checks template `set` lines against the Junos API catalog (`junos-catalog` v3.0.0) for the devices a template targets: unknown paths are rejected with nearest suggestions when all targets share one exact family and train, and only warned about otherwise. It is the hook for the template write tools (roadmap item 6); no tool calls it yet. Catalog data loads lazily, about 100 MB per family (#340).

### Changed

- Bump mecmcp to 0.38.2 (from 0.36.0). `ApprovalRecord` gains `plan_digest`; no change needed here. Not adopted: skills feature, `check_tool_descriptions`, cross-server plan approval. The approval state schema becomes 10 only on the first plan-bound approval.

## `v0.8.0` — 2026-11-30

Project status moves from alpha to beta. The tool surface is unchanged at 81.

### Added

- Offline `rustsdcmcp state resolve` clears an Indeterminate operation by
  recording an explicit `committed` or `discarded` disposition, confirmed with
  `RESOLVED <id> AS COMMITTED|DISCARDED`. It needs no config or credentials
  and refuses while a server owns the state file (#313, #330). It now runs on
  `mecmcp-runtime`'s shared `state-cmd`, so `--approval-digest-key-file` works
  for keyed deployments (mecmcp#644) and `state` appears in `--help` (#332).
  `docs/operations.md` documents the procedure.

### Security

- `curve25519-dalek` 5.1.0 for RUSTSEC-2026-0620, an AVX-512 backend
  scalar-multiplication bug patched in 5.1.0 (#331).

### Changed

- `mecmcp` moves to v0.36.0 (#332).
- Dependency, base-image and workflow bumps: `rmcp` 3.12.0, `clap` 4.6.10,
  `anyhow` 1.0.105, `toml` 1.2.3, `rand`, `uuid` and `zeroize` patch releases,
  the `rust` and `distroless/cc-debian13` digests, and the GitHub Actions
  groups (#326, #327, #328, #333, #334, #335).
- Docs: `expected_tenant_id` is the SDC Organization ID, compared with SDC;
  `tenant` is a free-form local alias used for MCP scopes and never compared
  with SDC. The mismatch and validation errors now say so (#329, #315).

## `v0.7.2` — 2026-11-22

### Security

- Both distroless pins (`base-nossl-debian13` runtime, `cc-debian13` source of
  `libgcc_s.so.1`) move to digests carrying glibc `2.41-12+deb13u5`. The
  `v0.7.1` image ships libc6 `2.41-12+deb13u4`, which has 14 fixable CVEs:
  CVE-2026-18374, CVE-2026-19499, CVE-2026-19542, CVE-2026-5435,
  CVE-2026-6238, CVE-2026-6368, CVE-2026-6791, CVE-2026-77117,
  CVE-2026-80489, CVE-2026-8674, CVE-2026-86805, CVE-2026-89092,
  CVE-2026-95818 and CVE-2026-97399. The `v0.7.1` image is affected, and its
  post-release scan failed on them. `v0.7.1` got no GitHub release; use `v0.7.2`.

## `v0.7.1` — 2026-11-22

### Changed

- The image runs on `distroless/base-nossl-debian13` instead of `cc-debian13`, so
  libssl3t64 (CVE-2026-124709, unfixed) is gone rather than suppressed. The
  binary is rustls-only; `libgcc_s.so.1` is staged in from the cc image.
- Container images are published for `linux/amd64` and `linux/arm64`, so Apple
  Silicon pulls a native image instead of failing with `no matching manifest`
  (mechubsec/rustjunosmcp#648). Each platform builds on its own native runner. The post-release
  Trivy scan now covers both platforms.
- The builder image moves to `rust:1.100-slim-trixie`, and `rust-toolchain.toml`
  and the CI toolchain pins move to Rust 1.100.0 with it. MSRV is unchanged.
- Dependency bumps: `rmcp` 3.9.0 to 3.10.0, `axum-server` 0.9.0 to 0.9.2,
  `syn` 3.0.9 to 3.0.10; the `distroless/cc-debian13` digest pin (now only the
  source of `libgcc_s.so.1`); the `mechubsec/mecmcp` reusable workflows and
  conformance action from 0.32.0 to 0.33.1, and `release-image` pinned at
  `v0.33.2` (#317).

### Fixed

- The LXC packaging guide extracts the binary with `--platform linux/amd64`, and
  `scripts/build-package.sh` refuses a binary that is not an x86-64 ELF. With a
  multi-arch image, the unqualified extraction on an arm64 host produced an
  `amd64` package holding an arm64 binary.

### Security

- `url` 2.5.8 to 2.5.9 (and `form_urlencoded` 1.2.2 to 1.2.3) for RUSTSEC-2026-0592,
  a stack overflow in `Url::origin()` on nested `blob:` URLs.
- `RUSTSEC-2026-0543` (chrono unmaintained) is ignored in `deny.toml` and
  `.cargo/audit.toml`: rmcp, oauth2 and mecmcp require chrono and no fix exists.
  Revisit when rmcp drops it. (#322)

## `v0.7.0` — 2026-11-09

### Security

- Bumps `rmcp` to 3.9.0 for RUSTSEC-2026-0462. The advisory is in rmcp's
  Streamable HTTP client, which this server does not use. (#307)
- The image's `distroless/cc-debian13` runtime base moves to `cc66d22`, which
  carries zlib `1.3.1-1+deb13u1` for CVE-2026-76844 and CVE-2026-85091. The
  `v0.6.0` image's zlib is affected. (#302, #308)

### Added

- `prepare_sdc_ips_rule_batch`: plan 1-32 IPS rule and exempt-rule creates,
  updates and deletes inside one profile as a single change set, bound by one
  digest over every write in order, and approved once. It is applied through
  the existing `apply_sdc_ips_write`. Before, building out a profile took one
  prepare → approve → apply round trip per rule. Every write keeps the guards
  and drift check of `prepare_sdc_ips_write`. The writes together may
  reference at most 256 distinct signatures, checked before prepare's first
  read. Apply runs the client's body checks and re-checks every target before
  sending anything, then sends the writes in order and stops at the first
  failure. The new `writes` field gives each write's status (`applied`,
  `rejected`, `unknown`, `not_attempted`). SDC cannot undo earlier writes as a
  unit, so a later write's definitive rejection records the operation
  `Failed`. The owner clears it with `discard_sdc_operation`, which reverts
  nothing and keeps the failure details, then finishes or undoes the
  remainder. A later write with an unknown outcome is
  `Indeterminate`, as for a single write. `get_sdc_change_set_details` returns
  the batch's `plan_digest`. Signatures, profiles, and deletes that need a
  reference scan stay one per change set. Like every write tool, it is
  excluded from a wildcard tool scope, so a token must name it.
- `apply_sdc_ips_write` results gain `writes` (per-write status and any
  created UUID), and `validation` gains `write_count`. A one-write change set's
  plan, digest, and other fields are unchanged.

### Changed

- Refreshed the vendored SDC OpenAPI export and `docs/sdc-api/endpoints.md`
  (368 -> 377 operations). No client or tool change. The changed operations
  are a widened `description` limit (255 -> 999) on a shared schema, plus
  additive `gbp_tags` on firewall rules and `interfaces` on device zones. The 9
  added operations (L2 cluster deployments and a cluster interface status read)
  are not implemented. The new MNHA BFD `session_type` (`multihop`/`singlehop`)
  is exempted from key redaction so it isn't masked as a session secret. (#300)

### Fixed

- `SdcConfig`'s `Debug` output showed the `egress_proxy` URL in full, including any credentials in it. It now shows only the proxy's origin (scheme, host, port). No shipped code path printed the config, so nothing leaked.

### Dependencies

- `rmcp` 3.7.0 -> 3.8.0, `rustix` 1.1.5 -> 1.1.6 (#304); `axum-server`
  0.8.0 -> 0.9.0 (#311); `uuid` 1.29.0 -> 1.29.2, `toml` 1.1.8 -> 1.2.1 (#312)
- `rust` builder image updated (#301)
- Release workflows: mecmcp reusable workflows v0.28.2 -> v0.32.0,
  `docker/login-action` 4.7.0 -> 4.8.0; the package-conformance action
  v0.30.1 -> v0.32.0 (#303, #309)

## `v0.6.0` — 2026-10-29

### Added

- `--tool-mode full|compact` (env `MCP_TOOL_MODE`, default `full`): `compact` lists only `list_sdc_resources`, `get_sdc_resource`, `get_sdc_tenant_scope` and the four change-set tools. Listing only; every tool stays callable within the token's scope. (#285)

### Changed

- Bumped the `mecmcp` dependency pin from v0.27.0 to v0.31.0, together with the
  tag and SBOM guards in CI, packaging, and the installer. This is a pin bump
  only: no new mecmcp feature (OAuth resource mode, device selectors, verified
  proposer, `whoami`) is enabled. (#285)

### Upgrade notes

- Token names starting with `oauth:` are now reserved. A static token file
  containing one fails to load as a whole (every token is refused), so rename
  any such token before upgrading.
- Every per-call audit line gains `oauth_issuer=`, `oauth_subject=` and
  `oauth_client_id=` fields (empty for static-token callers), and an
  `identity_mechanism` field. Parsers must tolerate them.
- Rollback: once an OAuth caller has created a change set, a pre-0.29 binary
  cannot read the change-set state file. This server does not expose the OAuth
  resource-server flags, so it does not apply here unless that is enabled later.

## `v0.5.1` — 2026-10-28

### Fixed

- The shipped `rustsdcmcp.service` passed `--audit-log-file
  $STATE_DIRECTORY/audit.jsonl`. systemd expands a braceless `$VAR` only as a
  whole word, so it dropped the argument and the service crash-looped on
  `a value is required for '--audit-log-file'`. Every release from v0.0.1 was
  affected; deployments whose drop-in replaces `ExecStart=` were not. The unit
  and `ssdf-evidence.conf.example` now name `/var/lib/rustsdcmcp/` literally,
  and `scripts/verify-packaging.sh` rejects a braceless `$VAR` inside a word.
  (#293)

## `v0.5.0` — 2026-10-26

### Security

- Bumps `ctutils` to 0.4.6 for RUSTSEC-2026-0385 (non-constant-time mask
  generation and `u128` comparisons). It reaches the build through
  `digest` → `ed25519-dalek` → `mecmcp-audit`. (#290)

### Added

- Change-controlled IPS exempt-rule writes: `prepare_sdc_ips_write` /
  `apply_sdc_ips_write` accept `family: exempt_rule` (with `profile_uuid`) to
  create, update and delete exempt rules at
  `/api/v1/ips_profiles/{profile_uuid}/exempt_rules`, through the same plan,
  approval and drift-checked apply flow as IPS rules. The body references
  signatures in `ips_signature` and must not carry `then`. (#279)

### Documentation

- `examples/mcp.json.example` and a README section for running the server as
  a local stdio child process. Stdio callers are unauthenticated and get only
  the read tools. (#285)

### Dependencies

- `rmcp` 3.5.1 -> 3.7.0, `tokio` 1.53.3 -> 1.54.1, `uuid` 1.28.0 -> 1.29.0 (#287)
- `distroless/cc-debian13` runtime base updated (#286)
- Release workflows: mecmcp reusable workflows v0.28.1 -> v0.28.2,
  `docker/login-action` 4.6.0 -> 4.7.0 (#288)
- CI: the mecmcp package-conformance action is pinned at mecmcp v0.30.1 (#289)

The `mecmcp` crates stay on 0.27.0. Moving to 0.29+ is a breaking change of its
own (reserved `oauth:*` token names, change-set state that older binaries
cannot read) and is not part of this release.

## `v0.4.1` — 2026-10-22

### Security

- Bumps the `gcr.io/distroless/cc-debian13` runtime base for DSA-6572-1
  (`ca-certificates`). (#282)

## `v0.4.0` — 2026-10-21 (tagged, not released)

The tag exists, but its release image failed the Trivy scan on DSA-6572-1, so
no GitHub release or MCP Registry entry was published. Use `v0.4.1`.

### Security

- Bumps `rustls-webpki` to 0.103.16 and `webpki-root-certs` to 1.0.10 for
  RUSTSEC-2026-0382 and RUSTSEC-2026-0383. (#280)

### Fixed

- IPS signature names are no longer rewritten by the generic redaction.
  Juniper attack names such as `SNMP:COMMUNITY:…` or `HTTP:STC:PASSWORD-…`
  read as `key: value` to the free-text scan and came back as
  `SNMP:COMMUNITY[REDACTED]` or `HTTP:[REDACTED]`. `list_sdc_resources` /
  `get_sdc_resource` for `ips_signatures` now return each signature's `name`
  verbatim. The IPS rule and exempt-rule reads, and IPS write results and
  change-set details, do the same for `ips_signature[].name` references and
  for the name of a signature being written. Descriptions, rule and profile
  names, and every other field are still redacted. (#277)

### Added

- Change-controlled IPS writes: `prepare_sdc_ips_write` / `apply_sdc_ips_write`
  create and update custom IPS signatures and IPS profiles through the same
  plan, approval, and drift-checked apply flow as object writes. They are their
  own grant, so an existing object-write or wildcard token does not gain them.
  Updates to predefined signatures (those carrying a signature-bundle
  `import_id`) are refused, and a body may not set `uuid` or `import_id`.
  A successful create returns the UUID SDC allocated as `created_uuid`.
  A signature is treated as predefined when it carries `import_id` or
  `activation_date`, and an update also needs a known observed
  `signature_type`. IPS write results and IPS change-set details return
  detection patterns verbatim (the generic redaction rewrote patterns such as
  `.*password=.*`), while every other field is still redacted.
  IPS rules inside a profile (`family: rule` with `profile_uuid`) are how
  signatures are added to a profile; prepare confirms the profile and every
  referenced signature exist. Signatures, profiles and rules can also be
  deleted. Prepare refuses to delete a profile still referenced by a firewall
  rule, the firewall global settings or global profile, or a device's global
  settings, or a signature still referenced by an IPS or exempt rule, and names
  the referrers. That reference scan is capped at 500 SDC reads and refuses the
  delete if it cannot finish, including when a list returns fewer items than
  its reported `count`. Predefined signatures are never deleted. Existing IPS
  write grants now cover delete as well; re-scope tokens if that is not wanted.
  Exempt-rule writes are not included yet.
  (#266)

## `v0.3.1` — 2026-10-15

### Added

- Releases are now published to the official MCP Registry
  (`io.github.mechubsec/rustsdcmcp`) from the tag-triggered release workflow,
  using GitHub OIDC. (#251)

### Security

- Hardens write preparation and releases rejected writes. (#261)
- Bumps `rustls` to 0.23.46 for the published RustSec advisories. (#267)

### Changed

- Routine dependency updates (cargo, GitHub Actions, base image, mecmcp
  packaging conformance action). (#262, #263, #264, #265)

## `v0.3.0` — 2026-10-13

### Added

- Change-controlled firewall policy rule writes (create, update, delete),
  through the same plan, approval, and drift-checked apply flow as the other
  policy writes. (#226)
- Change-controlled firewall rule ordering and rule-group creation, bound to
  the observed ordering and refused if it changed before apply. (#229, #230)

### Changed

- CLI validation failures now route through one shared exit helper with pinned
  refusal text. (#255)
- Release workflows reference the mecmcp v0.28.1 reusable workflows; the `mecmcp` library dependency pin remains v0.27.0. (#253)

## `v0.2.0` — 2026-10-11

### Added

- Official MCP Registry metadata: `server.json` for the stdio container
  invocation, and the `io.modelcontextprotocol.server.name` image label. (#234)
- Published releases now attach a checksummed, cosign-signed LXC install
  tarball. (#239)
- Release images are dual-pushed to GHCR and Docker Hub
  (`docker.io/mechub/rustsdcmcp`). (#243)

### Fixed
- Device drift advisories no longer treat a missing upstream report as an in-sync result. (#228)
- Hardens startup and reload signal handling. (#231)
- Hardens startup credential file checks and error reporting. (#242)
- Hardens the LXC installer's file handling. (#237)
- Hardens redaction of preview and deploy output. (#247)

### Changed
- The policy-deploy preview notes that drift detection relies on the upstream report.
- Bumped the `mecmcp` dependency pin to v0.27.0 and adopted its updated
  change-set API. (#250)
- Hardened a gitleaks allowlist entry for a synthetic test fixture to match
  by content instead of commit SHA, so it stays valid across future edits. (#248)

### Documentation
- Fixed stale `v0.0.5` install instructions and tool count in the README. (#244)

## `v0.1.0` — 2026-10-07

### Documentation
- Fixed version/doc drift ahead of v0.1.0 (#183): the README's `mecmcp` pin
  reference was stale (said six crates at an old tag; current `main` pins
  eight crates at `v0.26.0`), the SSDF hash-chained audit transport was
  still described as "specified, not yet implemented" although it shipped
  and is wired into `--ssdf-audit-endpoint`, and the container image's
  `org.opencontainers.image.licenses` label said `MIT OR Apache-2.0` against
  Cargo's `MIT`. The example config's `changeset_state_file` path was
  corrected so `--validate-package` passes against it. The read-path
  security test suite was re-run against current `main` and the README
  records the 2026-10-06 result.

### Changed
- **Every list tool with no upstream SDC pagination is now byte-budget
  paginated, not just `list_sdc_config_versions` (#172).** Each tool's
  arguments gained an optional `continuation_token`; `list_users_and_roles`
  pages its users and roles sub-lists independently against split halves of
  the shared budget, since they are two unrelated arrays rather than one
  `items` list (MEC-982).
- **Wholesale-redaction and denylist key-exemption rules now go through
  `mecmcp-redact`'s `Profile` hooks instead of a local implementation.**
  Behavior is unchanged; this is an internal consolidation onto the shared
  crate's extension mechanism (MEC-1244).
- **The pinned `mecmcp` release moved to `v0.26.0`.** Updates every file
  that pins or asserts the exact tag/commit: `Cargo.toml`/`Cargo.lock`,
  the dependency contract test, `docs/operations.md`, and the packaging
  scripts and CI checks that verify the BUILD-INFO `mecmcp_ref` and the
  shipped SBOM's `mecmcp-*` component versions.
- **The container image now pre-provisions its audit HMAC key.** The
  `rustsdcmcp` binary generates `--audit-hmac-key-file` on first run if it
  is absent or empty (mirroring `packaging/lxc/install.sh`'s own
  key-generation step), and the Dockerfile's `ENTRYPOINT` now always passes
  `--audit-hmac-key-file /var/lib/rustsdcmcp/audit-hmac.key`. Previously the
  container image ran with no HMAC key configured at all, unlike the LXC
  package of the same binary (mecmcp#376 / MEC-978). `--audit-redact`
  itself still defaults to empty — redaction stays opt-in — so this alone
  does not change what is logged; an operator who now turns on `=hmac`
  redaction no longer hits a key-file error on the first restart.

### Added
- `list_users_and_roles` (MEC-224): read-only, metadata-only tenant users and
  roles (`ListUsers`/`ListRoles`), for SOC incident review ("who has
  access") without a portal session. Narrows CLAUDE.md's IAM exclusion
  (decision #34) to these two read operations only; `CreateUser`, `EditUser`,
  `DeleteUser`, `ChangePassword`, and `SendActivateUserEmail` stay excluded.
  Excluded from a wildcard tool scope like a write tool — an existing bearer
  token must name it explicitly.
- `egress_proxy`: optional explicit HTTP(S) forward-proxy setting for
  outbound SDC traffic. Unset by default — the client never autodiscovers a
  proxy from environment variables, and the SDC endpoint stays fixed either
  way. See `docs/operations.md#explicit-egress-proxy`.
- `--enable-metrics`, `--max-requests-per-second-per-ip`,
  `--max-request-burst-per-ip`, `--max-requests-per-second-per-token`, and
  `--max-request-burst-per-token` flags (MEC-347). Metrics and rate limits
  were previously hardcoded (`false`, unbounded) with no way for an operator
  to change them. Rate limits are now on by default without operator
  action; `/metrics` stays off by default and is an explicit opt-in. See
  `docs/operations.md`.

### Fixed
- A `GET` rate-limited or overloaded by SDC (`429`/`503`) is now retried,
  honouring `Retry-After` when SDC sends one, with jitter and a capped
  number of attempts, instead of failing immediately. Writes are unaffected
  and still never retry automatically — a mutation must not be silently
  resent into an unknown state.

### Changed
- **Container images now publish to `ghcr.io/mechubsec/rustsdcmcp`** —
  the repo moved to the mechubsec organization, and images are renamed to
  match. Older tags were copied from the previous name.

### Security
- Bumped `mecmcp` to v0.24.0. `approve_sdc_change_set` now refuses an
  approval unless the approver's actor type is `Human` — an agent-minted
  token or an unattributed stdio caller can no longer stand in as the
  independent second principal on a change set, closing the gap where only
  self-approval (not actor type) was checked. `/healthz` and `/readyz` are
  now mounted, both unauthenticated and returning no device or customer
  data.
  **Upgrade note:** existing approver tokens minted without
  `--actor-type human` will be refused; re-mint them with the flag before
  they are next used to approve a change set.
- ICAP server passwords (`password_ascii`, `password_base64`) are redacted from
  `list_sdc_resources` / `get_sdc_resource`. The spec declares them; the lab
  tenant has not been checked for them.
- Site PSKs (`psk`, `pre_shared_key`) and rendered device-config bodies
  (`site_config`, `cpe_config`) are redacted from `list_sdc_sites` /
  `get_sdc_site`. SDC-generated IPsec config embeds the IKE PSK, so both config
  bodies are withheld as a whole.

### Fixed
- `list_sdc_tunnels` now sends `spec.from`/`spec.size`. The unprefixed
  parameters were ignored, so `size` did not bound the response.
- An explicitly configured `--tokens-file` is now the primary token store, never
  shadowed by a file at the canonical location (#162). The old code treated both
  the canonical `/var/lib/rustsdcmcp/tokens.json` and the legacy
  `/etc/rustsdcmcp/tokens.json` the same way: when either path was configured, it
  called the fallback logic that prefers canonical over legacy. An empty
  canonical file (even `{"version":1,"tokens":[]}`) shadowed an explicitly
  configured legacy store, rejecting all bearer tokens. The configured path is
  now used verbatim unless it is byte-exactly the canonical path, in which case
  the legacy fallback applies. This matches rust-junosmcp's behaviour.

### Added (#156)
- 12 read tools: `list/get_sdc_sites` (PSKs redacted), IPS rule and exempt-rule
  list/get, ECF rule-set and rule lists, three global-settings singletons, and
  `list_sdc_device_global_settings`.
- **Operators:** tokens minted with explicit tool lists do not gain these tools.
  Re-mint or widen scopes to use them. Tokens with a wildcard read scope DO gain
  the new tools, including `list/get_sdc_sites`, whose output is redacted but
  still exposes topology (private_nets, IKE IDs, tunnel peer addresses).

### Added (#155)
- 7 read tools: device config section list and revision read, image definition
  list and job status read, MNHA sync status, and RMA state and reactivation
  status reads. `get_sdc_rma_state` redacts `missing_licenses` values (the count
  is preserved).
- **Operators:** tokens minted with explicit tool lists do not gain these tools.
  Re-mint or widen scopes to use them. Tokens with a wildcard read scope DO gain
  the new tools.

### Changed
- CI: weekly upstream spec-drift check and a per-PR check that every called path exists in the vendored spec (#154).
- Raised MSRV from 1.88 to 1.89.

## `v0.0.5` — 2026-09-16

### Changed

- **`rustls` 0.23.44 -> 0.23.45**, closing **RUSTSEC-2026-0285** (#146). TLS 1.3
  handshake messages accepted across encryption-level boundaries, CVSS 5.3.
  This is the reason this release exists.
- **`rmcp` 3.2.0 -> 3.4.0** (#147), incorporating the `ServerInfo` to
  `ServerConfig` rename. No source change was required; the server does not
  construct or inspect these types.

### Documentation

- **HOW-TO-SETUP-LXC now documents how to build a rustsdcmcp container** (#138),
  and lets the packager use a CI-built binary instead of requiring a local build.

### Dependencies

- `reqwest` 0.13.4 -> 0.13.5 (#143)
- `uuid` 1.26.0 -> 1.26.1 (#144)
- `toml` 1.1.5+spec-1.1.0 -> 1.1.6+spec-1.1.0 (#141)
- `futures` 0.3.33 -> 0.3.34 (#134)
- `distroless/cc-debian13` base image updated (#139)
- `rust` toolchain image updated (#140)

**This release contains no behavior change beyond the dependency updates.**

## `v0.0.4` — 2026-09-06

### Changed

- **Shipped systemd unit now documents the fleet seccomp posture** agreed in
  mecmcp#354. Added a comment explaining why `SystemCallErrorNumber=EPERM` must
  not be removed: without it systemd's default raises SIGSYS and kills the
  process mid-request, which is what happened to rustunifimcp during a
  change-set state write (mecmcp#351). This server was not affected precisely
  because it already sets EPERM, and that is why the line must stay. The comment
  also notes that an EPERM denial is silent at the systemd layer; the only place
  it can become visible is the application, which must stop discarding the errno.

## `v0.0.3` — 2026-09-05

### Changed

- **`mecmcp` 0.23.0 -> 0.23.1** (mecmcp#351), pinned across all eleven files.
  Currency update: removes an unnecessary `chown` syscall from the change-set
  state write path by skipping it entirely when the replacement file's
  ownership already matches the destination's. When the owners genuinely differ
  the call still happens, so the fix is conditional rather than universal.
  
  rustsdcmcp itself was unaffected: the production container runs
  `SystemCallFilter=~@privileged` with `SystemCallErrorNumber=EPERM`, so the
  denied `chown` returns an error the `let _ =` swallows rather than killing
  the process. Verified live: the 0.0.2 production binary (mecmcp v0.23.0) was
  driven through `prepare_sdc_object_write` on a lab test container
  (identical unit) against an already-existing `changeset-state.json` — the
  exact branch that takes the `chown` — and the write landed without restart or
  `status=31/SYS`.

## `v0.0.2` — 2026-09-01

### Changed

- **`mecmcp` 0.21.0 -> 0.23.0** (#124), in every file that pins it exactly,
  plus the pinned upstream commit in the dependency-contract test. 0.23.0 binds
  a change set's preview digest into its approval digest, so an approval
  vouches for the exact preview a reviewer saw, and the coordinator refuses any
  write that swaps or drops a preview once an approval exists. No source change
  was needed here: this repository does not construct `ApprovalRecord` and does
  not call the renamed digest helpers.
- Dependabot weekly workflow no longer attempts to bump the git-pinned `mecmcp`
  crates (#129), which failed every week because a registry crate cannot depend
  on a git source.

### Fixed

- **The operations doc no longer names a specific deployment host** (#123),
  which was decommissioned in the 2026-08-12 VMID renumber. Instructions now
  use `your-deployment-host` as an operator-supplied placeholder.
- **SSH tunnel systemd unit template that fails closed** (#123). The new
  `packaging/systemd/rustsdcmcp-tunnel.service.example` sets start-limit keys
  in the correct `[Unit]` section (not `[Service]`, where they are parsed but
  ignored), uses explicit `ConnectTimeout` and restart counts that actually
  trip the limit instead of retrying forever, binds loopback explicitly,
  disables `~/.ssh/config` inheritance via `-F /dev/null`, and is verified by
  `systemd-analyze verify --user` to prevent silent regressions.

### Dependencies

- `uuid` 1.25.0 -> 1.26.0 (#128)
- `syn` 3.0.3 -> 3.0.4 (#127)
- `distroless/cc-debian13` base image updated (#126)
- `rust` toolchain image updated (#125)

## `v0.0.1` — 2026-08-28

The first release not marked as a prerelease, cut from the surface that
`v0.1.0-lab.10` carried plus the dependency and packaging work below. **The version number moves
down**, from the `0.1.0` the lab archives declared to `0.0.1`, because the
earlier number described a release that was never cut. Nothing in the tool
surface was removed to justify it.

### Changed

- **Version `0.1.0` -> `0.0.1`** across the workspace, the `Cargo.lock`, and
  the packaging chain. The archive is now
  `rustsdcmcp_0.0.1.<date>.<source-commit-12>_amd64.tar.gz`; the `-lab.`
  infix is gone, `BUILD-INFO` carries `version=0.0.1` and
  `release_status=release` instead of `lab-only`, and `packaging/lxc/install.sh`
  asserts both new values. An older archive will **not** install under this
  installer, and vice versa — the assertions are exact-match by design.
- **`scripts/build-lab-package.sh` is now `scripts/build-package.sh`.** Any
  local automation calling the old path breaks; there is no shim.
- **`mecmcp` 0.19.0 -> 0.21.0**, in the ten files that pin it exactly.
- The CI package steps and the uploaded artifact drop their `lab` naming
  (`rustsdcmcp-<sha>`, was `rustsdcmcp-lab-<sha>`).

### Fixed

- **The yanked `chacha20` 0.10.1 is out of the lockfile** (#120). It arrives
  through `rand` -> `rmcp` -> `mecmcp-server`, so nothing here selected it
  directly, and `cargo-deny`'s advisories check fails on a yanked crate. `main`
  looked green only because its last run predated the yank.

### Documentation

- The README describes a release rather than a private prerelease, and its
  stale claims are corrected: **54 tools (40 read, 14 change-control)**, not
  48; the pinned build toolchain is **1.98.0** with MSRV 1.88, not 1.88 for
  both; `mecmcp` is pinned at **v0.21.0**, not v0.8.0. The roadmap no longer
  lists the container image or the shared change-set CLI standard (#54) as
  outstanding — both shipped.

## `v0.1.0-lab.10` — 2026-08-25

Measured against the preceding **`v0.1.0-lab.9`** tag, not against intermediate
untagged commits. The **`v0.1.0-lab.9`** block below is byte-identical to that
tag's own `Unreleased` section and therefore describes surface that tag
already carried — it does not cover anything in this release.

### Added — action required for existing tokens

- **`prepare_sdc_device_inventory_sync` and `apply_sdc_device_inventory_sync`**
  (#21) take `KNOWN_TOOLS` from 52 to 54. Both are **write** tools, gated by a
  change set. They reconcile *inventory*, not configuration.

  **Existing bearer tokens will not see them until re-minted.** Tokens carry
  explicit tool scopes, so a token issued against lab.9 keeps working for the
  52 tools it names and silently omits the two new ones — which presents as a
  broken upgrade rather than as a scoping decision.

- **Templates as a read family** (#33).
- **Three residual read families** that fit the generic resource pair, with the
  four that do not documented rather than forced (#83).
- **SSDF evidence pipeline** (mecmcp#292), flushed even when serving ends in an
  error.

### Fixed

- **`get_sdc_change_set_details` works at all** (#81). It was created keyed by
  tenant and looked up by endpoint, so it could never find a change set.
- **License write-path before-state is projected to callers** (#55), and an
  unprojectable before-state is now withheld rather than failing the call.
  Previously the raw upstream before-state bypassed the read-path allowlist.
- A `2xx` whose body could not be read is treated as the sync having landed,
  and the job id and per-device results survive acceptance (#21).
- The installer `chmod`s only files that actually exist during a legacy
  upgrade.
- The packaging SBOM check rejects duplicate members instead of chasing
  encodings, closing a duplicate-key bypass.

### Security

- **Tier-2 hardening.** `tokens.json` moves to `/var/lib/rustsdcmcp`, the unit
  gains `--audit-log-file $STATE_DIRECTORY/audit.jsonl`, stale secrets are
  scanned for, and the container image is built and checked in CI.

  The systemd unit's *sandboxing* is unchanged: `NoNewPrivileges`,
  `ProtectSystem`, `PrivateDevices`, namespace restrictions and syscall filters
  were already present at lab.9. Named here only so this entry is not read as
  claiming they arrived in lab.10.
- **The legacy token store is no longer shadowed by an empty one.** An upgrade
  that found an empty primary could mask a populated legacy store, which reads
  as "every credential was rejected" rather than as a packaging fault.

### Changed

- **`mecmcp` 0.11.0 -> 0.19.0.** That is the jump from the lab.9 baseline;
  0.17.0 was an intermediate untagged step. This repo pins mecmcp at an exact
  version in **ten** files — `Cargo.toml`, `Cargo.lock`,
  `crates/rustsdcmcp/tests/mecmcp_dependency_contract.rs`,
  `crates/rustsdcmcp/tests/sbom_validation.rs`,
  `crates/rustsdcmcp/src/main.rs`, `.github/workflows/ci.yml`,
  `scripts/verify-packaging.sh`,
  `scripts/build-lab-package.sh`, `packaging/lxc/install.sh`, and
  `packaging/tests/package-smoke.sh` (which hard-codes the BUILD-INFO and SBOM
  versions on top of the package set). The guards are exact, so a partial bump
  fails the build rather than shipping a mixed package.
- `rmcp` 3.1.1 -> 3.1.4.
- Pinned toolchain moved to 1.98.0, with a CI toolchain-pin guard and a PR
  image build. The Docker builder must match the pin rather than drift ahead.
- Dependabot now watches the Dockerfile.

### Documentation

- Recorded what this server is not for (#34), and why the distroless image has
  no `HEALTHCHECK`.

## `v0.1.0-lab.9` — 2026-08-19

### Added

- 24 read-only resource families on the generic `list_sdc_resources` /
  `get_sdc_resource` pair, covering every uniform five-operation collection in
  the pinned spec that was not already exposed: AAMW, anti-spam, anti-virus,
  content-filtering, content-security, enhanced content-filtering, flow-based
  antivirus, ICAP profiles and servers, identity objects, IPS profiles, IPS
  signatures, proxy servers, redirect profiles, rule options, SecIntel profiles
  and groups, SSL initiations, SSL proxy profiles, SWP profiles, URL category
  lists, URL patterns, variable zones, and web-filtering profiles.
- A `fields` projection on `list_sdc_resources`, matching `list_device_groups`.
  Profile families embed rule and pattern lists, so `size` alone does not bound
  the response.

### Changed

- The resource catalog is split by capability. `ResourceKind` is the read
  catalog; the new `WritableResource` is the write catalog and still holds
  exactly four families. The conversion goes one way only, and the gate sits on
  `SdcClient`, so adding a readable family cannot compile into a writable one.

### Notes

- **No token re-mint is required.** No tool was added, removed, or renamed, so
  an existing scoped token still matches the surface. This is unlike the last
  three releases, where new tools were invisible to tokens minted earlier.
- The new families are verified for **authentication and dispatch only**. The
  lab tenant holds no security-profile objects, so no live response payload has
  been observed for any of the 23. Payload shape stays unverified.

## `v0.1.0-lab.7` — 2026-08-13

Phase A of the completion plan: the four change-control defects.

### Changed

- **Previews are now requested as XML, and this changes what a reviewer
  reads.** `GET /api/v1/policies/preview/{id}/devices/{id}` accepts a `format`
  parameter — `CLI` (the default) or `XML` — and this client never passed it.
  The CLI rendering omits parent objects that XML names: the same preview
  rendered 273 bytes naming one deletion in CLI and 570 bytes naming two in
  XML, the second being a `<feed-server operation="delete">`. Since the preview
  digest is computed over that artifact, an approver could be shown less than
  the change (#66).

  SDC was never concealing anything — its XML answer was always complete. This
  client digested the lossy rendering of it. Verified live: the parent object
  now appears in the digest-bound artifact.

### Added

- `discard_sdc_operation`, which clears a terminal-but-unreconciled operation
  (#63). A failed deploy previously refused **every later apply on the tenant**,
  and the only remedy was editing `changeset-state.json` on a running
  deployment. Owner-only, fingerprint-bound, and in `WRITE_TOOLS` so a wildcard
  token scope cannot reach it. The failed operation stays visible: this
  unblocks applies, it does not erase the failure.

  Exposing the upstream call alone would not have worked, and would have made
  things worse. It invokes `transaction.rollback`, which returned an error that
  the caller converts to `Indeterminate` — a state that can never be discarded.
  `SdcTransaction::rollback` now reports truthfully first, since SDC reverts the
  device itself on a failed deploy.

  **The tool surface is now 51.** A token minted against the previous 50 will
  not see this tool until re-minted; tool scopes are explicit allowlists.

### Fixed

- Refuse a `DEVICE_GROUP` deploy target locally instead of sending a request
  SDC rejects (#61). The pinned spec marks the target type "Not supported,
  future support", so the refusal happens before a preview job is spent and
  names the limitation. One guard and one call site, deletable when SDC
  supports it.

## `v0.1.0-lab.6` — 2026-08-12

### Added

- Device group read tools: `list_sdc_device_groups` and `get_sdc_device_group`
  (#34). The tool surface is now 50: 39 reads and 11 change-control tools.

  **Anyone holding a token minted against the previous 48 must re-mint it.** A
  token's tool scope is an explicit allowlist of names, so an upgrade that adds
  tools leaves existing tokens seeing exactly what they saw before. The new
  tools simply do not appear, which looks like a failed deployment and is not.

### Documentation

- Show how to enable `--lab-mode`, which the previous release documented the
  meaning of without ever showing the invocation. `--lab-mode` is CLI-only:
  unlike `--state-file` and `--approval-timeout-secs` it has no `sdc.json`
  fallback, deliberately.
- Record that a policy deploy **deletes template-placed configuration** that no
  imported policy references, confirmed by a committed apply (#33). Template
  origin confers no protection, so the co-management boundary in #23 stands and
  templates are not a remedy for it.
- Record that **a deploy can commit more than its preview disclosed** (#66). In
  the observed case the preview named one object and the commit removed two,
  with the omitted object absent from the digest-bound artifact entirely. The
  change-set binding behaved correctly; what it bound did not describe the whole
  change. Treat a preview as a lower bound until the conditions are understood.
- Record the undocumented custom-template upload schema, and an edge WAF that
  rejects a template body containing `http://` plus an RFC1918 address.
- Record that `DEVICE_GROUP` is not a supported deploy target — the pinned spec
  marks it "not supported, future support" — correcting a claim in #34 (#61).

## `v0.1.0-lab.5` — 2026-08-12

### Added since `v0.1.0-lab.4`

- Certificate and licence tools: six read operations and eight write operations
  under change control (#32).
- IPsec profile and tunnel read tools (#28).
- Firewall and NAT policy rule read tools (#25), NAT pool read tools (#30), and
  NAT policy authoring under change control (#27).
- Firewall policy write tools under change control (#24, partial).
- Object authoring for address, application, service, and scheduler objects
  under change control (#29).
- `get_sdc_change_set_details`, which recovers a preview digest that is
  otherwise returned only once by prepare and cannot be recomputed (#22).
- An allowlist projection over the certificate and licence read tools, applied
  at the MCP boundary so change-control drift detection keeps full-fidelity
  state (#50).

### Changed since `v0.1.0-lab.4`

- Adopt the shared `mecmcp` change-set CLI standard: `--lab-mode`,
  `--state-file`, and `--approval-timeout-secs`, with explicit CLI beating
  product configuration and neither silently relocating an existing
  deployment's state file (#54). Parsing through `parse_with_provenance` also
  repairs `--version`, which previously failed as an unknown argument and is
  how a deployment identifies the build it is running.
- Wire `--lab-mode` through to the change-set coordinator. Setting the flag
  alone was not enough: nothing called the waiver, so a single operator still
  could not move a plan past `Planned`. The waiver is now applied at change-set
  creation, records `approver: null` with `approval_waiver: "lab-mode"`, and
  never fabricates an approver.
- Refuse `--approval-timeout-secs 0`, which expired every change set at
  creation and disabled the entire write surface.

- Adopt mecmcp 0.8.0 and its generic scope preflight; adopt 0.7.2 and delete the
  local compatibility transport copies (#36). This removed the last temporary
  compatibility symbols and the ledger tracking them.

### Fixed since `v0.1.0-lab.4`

- Attribute an `expected_preview_digest` mismatch to that argument by name. The
  error previously blamed the wrong input, sending an operator to inspect a
  value that was correct.

### Documentation since `v0.1.0-lab.4`

- Record live-observed SDC API behaviour verified against a real tenant: the
  certificate and licence field sets and their date-format and sentinel traps,
  device sync direction, and what a template is and can express. Device sync
  **imports** rather than pushes, but reconciles inventory only and does not
  clear `OUT_OF_BAND_CHANGED` (#21, #33, #50).
- Document SDC co-management and destructive deploy behaviour: a policy deploy
  removes device configuration SDC does not model (#23).
- Document response-shape mismatches observed live (#26).
- Correct release claims across README, CHANGELOG, and the operations guide.
  Five places asserted a compatibility blocker that cleared in #36/`369f9bb`,
  and the README denied a live policy deploy that had in fact happened and is
  the reason #23 exists.
- Document `--lab-mode`, what it weakens, and why two tokens are preferable
  where the ceremony has value.

## `v0.1.0-lab.4` — 2026-08-05

- Generate the package README instead of copying the repository one. Every
  archive previously shipped download instructions for the *previous* release,
  because a release is built from a commit predating the docs describing it
  (#15).
- Point the release documentation at `v0.1.0-lab.3` (#14).

## `v0.1.0-lab.3` — 2026-08-05

Released the work recorded below under "Fixed since `v0.1.0-lab.2`" and
"Added".

### Fixed since `v0.1.0-lab.2`

- Refuse `--tokens-file` together with `--allow-no-auth`. The pair previously
  fell through to a catch-all arm that dropped the token store, producing an
  unauthenticated listener on any bind address with no diagnostic.
- Bind tool calls to the per-request cancellation token. Every tool previously
  built a fresh token, so the cancellation plumbing threaded through the client
  was connected to nothing and no client cancellation or shutdown could
  interrupt an SDC call or job poll.
- Abort in-flight SDC work on SIGTERM/SIGINT, and drain both listeners behind a
  single forced deadline. Streamable HTTP sessions end on the process token and
  stdio uses `serve_with_ct`, so a signal during the handshake exits cleanly
  instead of reporting a startup failure.
- Preserve SDC job statuses this build does not recognize instead of failing the
  whole read, keeping the vendor's own string in the audit and preview
  artifacts. Unrecognized states are never terminal and never successful.
- Digest the prepared-change envelope once per apply rather than four times.
- Exclude nested checkouts from the SBOM scan; a git worktree under the repo
  root made local package builds impossible.
- Scope workflow `push` triggers to `main`, halving Actions minutes for
  identical checks.

### Added

- systemd egress policy denying the cloud metadata endpoints, with
  `IPAccounting=yes` and an installer probe reporting whether the filters are
  actually enforced. These directives are defence in depth only: systemd
  implements them with cgroup eBPF and fails open where it cannot attach, which
  includes the recommended unprivileged LXC.
- Per-runtime guidance for enforcing egress where systemd cannot, plus a
  verification command that distinguishes a blocked route from an unprobed one.
- Assertions that the tool registry matches the registered router, that a
  tampered prepared-change envelope is refused at the trust boundary, and that
  an injected credential field is rejected.


- Add the Rust workspace and Security Director Cloud MCP binary.
- Add bounded device, policy, shared-object, and asynchronous-job read tools.
- Add preview-bound two-person policy deployment through `mecmcp-changeset`.
- Add shared `mecmcp` auth, audit, server, transport, runtime, and TLS
  composition.
- Add fixture tests, configuration example, operations guide, and security
  policy.
- Add Rust 1.97/MSRV 1.88, packaging, and security CI gates for the lab-only
  package.
- Document the lab artifact workflow, loopback-only listener, token ownership,
  journald forwarding exception, and the public-release compatibility blocker.
- Bind each lab package, checksum, and CI upload to its exact full source
  commit directory; require a Cargo-derived CycloneDX SBOM.
- Fail closed for staged live-installer tests and harden commit artifact output
  directories, SBOM metadata, and upload allowlists.
