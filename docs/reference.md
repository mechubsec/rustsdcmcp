# rustsdcmcp reference

Detail behind the [README](../README.md): the tool surface, transports, security design, what has been tested and where the other documents are. The status of this and the other mechub servers is listed in [mecmcp's server list](https://github.com/mechubsec/mecmcp/blob/main/docs/reference.md#servers-built-on-mecmcp).

## Tool surface

`rustsdcmcp` exposes **82 MCP tools**: 60 bounded read tools and 22 change-control tools. The surface covers the part of the SDC API that manages SRX devices and their policy; the rest of the product's API is deliberately out of scope. SDC is the management plane, so this server talks HTTPS REST to the portal, where [`rustjunosmcp`](https://github.com/mechubsec/rustjunosmcp) talks NETCONF to individual SRX devices.

## Transports

**Streamable HTTP** is what the packaged service runs, on `127.0.0.1:30032`, with scoped bearer tokens. Reach it through an authenticated SSH tunnel.

**stdio** (the default when you run the binary) is a child process of the MCP client, with no listening socket and no bearer token. [`examples/mcp.json.example`](../examples/mcp.json.example) is a `.mcp.json` entry for it. Copy [`examples/sdc.example.json`](../examples/sdc.example.json) to the `--device-mapping` path, fill in the tenant and `chmod 0600` it: the server refuses a config file more permissive than `0640`. `--state-file` overrides the config's `/var/lib/rustsdcmcp/changeset-state.json`, which a desktop user cannot normally write.

The credential reaches the server through the variable that `credential_env` names (`SDC_API_TOKEN` in the example). `${SDC_API_TOKEN}` is expanded from the client's environment, so the token stays out of the JSON file. A client that does not expand `${...}` needs the variable exported in the environment it is launched from.

A stdio caller is unauthenticated, so every write tool (prepare, approve, apply, discard) refuses it: stdio is a read-only surface.

### Tool listing mode

`--tool-mode full|compact` (env `MCP_TOOL_MODE`, default `full`) controls what `tools/list` advertises. `compact` lists only `list_sdc_resources`, `get_sdc_resource`, `get_sdc_tenant_scope` and the change-set tools (`get_sdc_change_set`, `get_sdc_change_set_details`, `approve_sdc_change_set`, `cancel_sdc_change_set`, `apply_sdc_change_set`). It is listing only: it never widens token scopes, every tool stays callable, and the token's tool and tenant scopes still authorize each call.

## Security design

- External credentials use restrictive file modes and never belong in JSON.
- Startup verifies the configured identity against `expected_tenant_id`.
- Bearer tokens carry exact tool and tenant scopes.
- Request, response and page sizes are bounded.
- Audit attribution is credential-safe, and the packaged unit HMAC-redacts device names.
- Mutations require two-principal prepare → approve → apply change control.
- There is no direct deploy tool and no unauthenticated write path.
- A wildcard token scope grants **no** write tool; each must be named when the token is minted.

`--lab-mode` waives the second approver. It is off by default and should stay off anywhere the estate matters. See [single-operator lab mode](operations.md#single-operator-lab-mode).

## Audit forwarding

The server follows the family [audit forwarding standard](https://github.com/mechubsec/mecmcp/blob/main/docs/AUDIT-FORWARDING-STANDARD.md). The packaged unit writes JSON audit records to journald and `/var/lib/rustsdcmcp/audit.jsonl`; the server never truncates that file, so [rotate it](operations.md#audit-retention-and-forwarding).

Forwarding to the event store is off until `--ssdf-audit-endpoint` is set (see `rustsdcmcp --help` for the flags it requires). Records are then written into SSDF's `ssdf.audit` as hash-chained rows, so deleting or editing a row is detectable. A syslog path was rejected because its records are unchained; the standard gives the reasoning.

In the records, `token_verified_fields` names the provenance fields the **token** vouched for. `client_name`, `model_id` and `session_id` are otherwise client-asserted and authenticated by nothing. `request_id` correlates the transport event with the handler event.

## What has been tested

Live validation against SDC has gone well beyond read-only. On 2026-08-07 a
full `prepare → approve → apply` policy deploy ran against the lab tenant and
reached a managed vSRX, which is how the co-management behaviour in #23 was
discovered: within hierarchies SDC owns, objects **not reachable from a policy
SDC imported** are deleted on deploy. Interfaces, routing, `system`, and the
management instance were untouched. The full boundary and the observed diff are
in [`docs/operations.md`](operations.md). `JobStatus` and
`DeviceStatusEntry` are validated against live preview and deploy responses.

On 2026-08-12 the certificate and licence readers, `BulkSyncDevices`, and the
template endpoints were exercised live. Device sync **imports** into SDC rather
than pushing to the device, but reconciles inventory only and does not clear
`device_config_state: OUT_OF_BAND_CHANGED`.

Read-path security properties were last verified live on 2026-08-07 against
commit `ea81805d2b4b97df9bdd3f70423e047524896a3d` with `mecmcp` `v0.5.0`. The
transport and scope preflight were replaced afterwards in `e28d0cc` and
`369f9bb`, so that result no longer speaks for current `main`; no lab SDC
tenant was available to repeat it live. On 2026-10-06, against commit
`2036523` with `mecmcp` `v0.26.0`, the automated integration suite was re-run
instead — `cargo test --workspace`, 258 passed, 0 failed — which covers:
requests with a missing bearer are refused
(`crates/rustsdcmcp/tests/http_boundary.rs::router_requires_bearer`),
out-of-scope tenants are refused
(`crates/rustsdcmcp/tests/http_boundary.rs::out_of_scope_tenant_is_refused`),
exact tool and tenant scope enforcement with read/write tool disjointness
(`crates/rustsdcmcp/src/server.rs` scope unit tests,
`crates/rustsdcmcp/tests/tool_contract.rs`), and secret-key redaction of
responses (`crates/rustsdcmcp-core/src/redact.rs` unit tests). The remaining
properties from the 2026-08-07 live audit have not been re-verified on
current `main`; this run is not a substitute for the live-tenant exercise and
does not re-establish one.

### Packaged deployment

The Debian 13 package has been installed and run end to end from the
commit-addressed archive built by CI for
`ea81805d2b4b97df9bdd3f70423e047524896a3d`. It starts under the packaged
`rustsdcmcp.service` unit as a non-root account, binds a loopback-only
endpoint, enforces the bearer boundary, and passes the startup tenant-scope
check against live SDC.

One packaging limit is worth stating plainly: the unit's `IPAddressAllow` and
`IPAddressDeny` lines take effect only where the host lets systemd attach its
cgroup BPF program, which is runtime-dependent. On the validated deployment the
installer probe reported `NOT ENFORCED`, so egress had to be enforced outside
the unit; every other sandbox directive still applied. Follow the probe's
result on your own host rather than assuming either way. Deployment, recovery,
audit-retention, and the per-runtime egress mechanism are in
[operations](operations.md#egress-policy).

Specific hosts, addresses, and container identifiers are deliberately not
published here; each operator supplies their own.

## Relationship to mecmcp

[`mecmcp`](https://github.com/mechubsec/mecmcp) is the vendor-neutral Rust foundation shared by the mechub MCP servers. This repository depends on it rather than forking it; the pinned version of each shared crate is in [`Cargo.toml`](../Cargo.toml).

## Documents

| Document | What it is |
|---|---|
| [`operations.md`](operations.md) | Installed layout, tokens, egress policy, audit retention, change-set workflow, co-management |
| [`HOW-TO-SETUP-LXC.md`](HOW-TO-SETUP-LXC.md) | Building an LXC from scratch |
| [`HOW-TO-SETUP-DOCKER.md`](HOW-TO-SETUP-DOCKER.md) | Running the container image |
| [`../guides/agent-install.md`](../guides/agent-install.md) | Install steps written for an AI agent |
| [`sdc-api/`](sdc-api/README.md) | The vendored OpenAPI export, observed response shapes and [open questions](sdc-api/README.md#still-unverified) |
| [`security-event-logs.md`](security-event-logs.md) | Why there is no security-log tool |
| [`lab-deployment-606.md`](lab-deployment-606.md) | Acceptance record of the first lab deployment |
| [`../ROADMAP.md`](../ROADMAP.md) | Planned coverage and what is blocked upstream |
| [`../CONTRIBUTING.md`](../CONTRIBUTING.md) | Building and testing |
| [`../SECURITY.md`](../SECURITY.md) | Reporting a vulnerability |

Vendor references: [API reference](https://www.juniper.net/documentation/us/en/software/sd-cloud/api/http/getting-started/how-to-get-started), [API security overview](https://www.juniper.net/documentation/us/en/software/sd-cloud/sd-cloud-user-guide/user-guide/topics/concept/about-api-access.html), [documentation portal](https://www.juniper.net/documentation/product/us/en/juniper-security-director-cloud/).
