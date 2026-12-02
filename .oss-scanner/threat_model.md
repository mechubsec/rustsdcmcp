# Threat model

## What this project does and where untrusted input enters
- `rustsdcmcp` is an MCP (Model Context Protocol) server for HPE Juniper Security Director Cloud (SDC), a SaaS management plane whose REST API can change policy on many SRX firewalls at once. It exposes a bounded set of read tools and a small set of change-controlled write tools. It is a Rust workspace: `rustsdcmcp-core` (SDC REST client, response models, change adapter, redaction) and `rustsdcmcp` (MCP handler, CLI, runtime composition). Shared auth, audit, transport, change-set and runtime logic comes from the separate `mecmcp` crates, consumed at a pinned tag; bugs inside those crates are out of scope here unless this repo uses them in a way that breaks a guarantee.
- Untrusted input enters at:
  - **MCP clients over streamable HTTP**: HTTP requests (Host/Origin headers, bodies, session handling) and the bearer token. Callers may be malicious or compromised agents, including prompt-injected LLM agents.
  - **Tool arguments**: tenant alias, resource identifiers, filters, paging values, and write payloads (firewall/NAT rules, objects, IPS, licences, device sync) that are turned into SDC REST requests. Treat every argument as attacker-controlled.
  - **SDC API responses**: JSON parsed back into models and returned to the MCP client. A compromised or buggy upstream, or tenant data written by other users, is untrusted. Responses must stay size-bounded and must not carry secrets back out.
  - **Local files**: the JSON configuration (`--device-mapping`), the tokens file, the persisted change-set state file, the audit HMAC key file and the audit log. These are written by the operator, but the server must reject unsafe permissions and malformed content.
  - **Environment**: the SDC credential is read from an environment variable named by the config; it must never be a config field, tool argument or audit value.
  - **stdio transport**: an unauthenticated local caller, read-only by design.

## Components that matter most / least
Most important:
- **Authentication and token scoping**: bearer tokens carry exact tool scopes and tenant (target) scopes. Handlers re-check authorization after the middleware. A wildcard tool scope must grant no write tool and no scoped-read tool. Write tools must refuse unauthenticated (stdio/loopback) callers.
- **Tenant pinning**: every call carries the configured tenant alias, checked against the token's target scope; at startup the server verifies the credential resolves to the configured `expected_tenant_id`. Cross-tenant access must be impossible.
- **Change-control lifecycle**: prepare -> plan digest -> independent approval -> apply -> verify. There is no direct write or deploy tool. The approver must differ from the preparer, only the owner may apply, plans are bound to the preview output digest, drift is detected, and indeterminate or rate-limited (HTTP 429) async outcomes are never retried silently or reported as success. Persisted state integrity matters.
- **Outbound request construction**: the endpoint allowlist, HTTPS-only to the pinned SDC host, no redirects, no environment proxies, path and parameter validation/encoding of every identifier placed into a URL, bounded concurrency, deadlines, and response size limits enforced while streaming. `size=0` ("unbounded") must never be emitted.
- **Secret handling and audit**: redaction of secret-bearing keys in responses, credential-safe audit attribution, HMAC redaction of targets in the audit log, and audit log integrity.

Less important: documentation, packaging scripts, systemd/LXC and Docker deployment files, CI configuration, and example files, except where they ship insecure defaults. `docs/sdc-api/` is a vendored OpenAPI export and generated inventory; do not review it as code.

## How to exercise it
- `cargo test --workspace --locked` runs the whole suite offline with no SDC tenant: unit tests, `crates/rustsdcmcp/tests/http_boundary.rs` (HTTP auth, tenant and scope refusals), `tool_contract.rs` (read/write tool disjointness and scope rules) and the change-set and client tests against fixtures in `crates/*/tests/fixtures/`.
- The server can be run locally against a mock HTTPS endpoint; the real SDC API requires a live tenant and credential, which are not available to the scanner. Reason about those code paths from the code and `docs/sdc-api/README.md`.
- Entry points: `crates/rustsdcmcp/src/main.rs` (CLI), `server.rs` (tool handlers and scope checks), `crates/rustsdcmcp-core/src/client.rs` (outbound requests), `change.rs` (change-set adapter), `redact.rs`.

## How you rate severity
- **Critical**: authentication bypass; a token reaching a tool or tenant outside its scope (including a wildcard scope obtaining a write or scoped-read tool); a write executing without the prepare -> independent approval -> apply flow, or self-approval by the preparing principal when two-person control is on; cross-tenant access; attacker-controlled input altering the path, host, method or query of an SDC API request (request or path injection, SSRF, redirect following) so that it reaches an endpoint outside the allowlist; remote code execution or memory-safety flaws.
- **High**: leakage of the SDC credential or bearer tokens into logs, audit records, error messages or tool responses; leakage of secret material from SDC responses past redaction; tampering with or silent loss of audit records; approval or apply on a stale or altered plan digest; a persisted change-set state flaw that lets an operation be replayed or reapplied.
- **Medium**: denial of service (unbounded memory, response or request size, hang, panic reachable by a remote client, resource exhaustion across sessions); unsafe handling of upstream error or rate-limit responses.
- **Low**: issues that need an already fully privileged token (holding the exact write scopes) to do what that token is allowed to do; hardening gaps and defence-in-depth suggestions.
- **Out of scope** unless they break a documented guarantee: behaviour that is only reachable with documented insecure options. `--lab-mode` intentionally waives the second approver (the change record, digest and drift checks must still hold, and a waived set must record no fabricated approver). `--allow-insecure-bind` intentionally permits a non-loopback plain-HTTP listener. A local attacker who already controls the operator's files, environment or process is out of scope.

## Anything to leave alone
- Vulnerabilities in the pinned `mecmcp-*` crates, `rmcp`, or other third-party dependencies themselves; report advisories for dependencies only when this repo's use makes them exploitable. The `.trivyignore.yaml`, `deny.toml` and `.gitleaks*` files record known, reviewed exceptions.
- Test fixtures and example files contain placeholder values, not real credentials.
- Documented, unverified API behaviours in `docs/sdc-api/README.md` (rate limits, retry headers, polling intervals) are known open questions, not findings.
- Operator-side deployment choices (who can read the config or credential file, network exposure beyond the documented loopback default) are out of scope.
