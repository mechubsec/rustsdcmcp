<p align="center"><img src="docs/assets/mechub-mark.svg" width="64" alt="mechub mark"></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/core-axiom.svg">
    <img src="docs/assets/core-axiom-light.svg" width="604" alt="Core axiom: Deterministic decides. The model explains. A human approves.">
  </picture>
</p>

<h1 align="center">rustsdcmcp</h1>

<p align="center">
  <a href="https://github.com/mechubsec/rustsdcmcp/releases"><img alt="rustsdcmcp version" src="https://img.shields.io/github/v/release/mechubsec/rustsdcmcp?label=rustsdcmcp&color=BA3909"></a>
  <a href="https://github.com/mechubsec/rustsdcmcp/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/mechubsec/rustsdcmcp/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-393834.svg"></a>
</p>

An MCP server for HPE Juniper Security Director Cloud (SDC), the portal that manages an SRX estate. It gives an AI agent 82 tools: 60 that read and 22 for changes, which go through prepare, approval by a second person or token, and apply. One SDC change can affect many firewalls.

## How to install

### Manual

You need Debian 13 on x86-64 (an unprivileged LXC is recommended), root, `curl`, [`cosign`](https://docs.sigstore.dev/cosign/system_config/installation/), outbound HTTPS to `api.sdcloud.juniperclouds.net`, and an SDC API token. As root:

```bash
mkdir rsdc-install && cd rsdc-install
base=https://github.com/mechubsec/rustsdcmcp/releases/download/v1.2.0
tarball=rustsdcmcp_1.2.0.20270101.841b8c6d1f7b_amd64.tar.gz
curl -fsSL --remote-name-all "$base/$tarball{,.sha256,.cosign.bundle}"
sha256sum -c "$tarball.sha256" &&
cosign verify-blob \
  --certificate-identity-regexp '^https://github\.com/mechubsec/mecmcp/\.github/workflows/reusable-sign-release-tarball\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository mechubsec/rustsdcmcp \
  --certificate-github-workflow-trigger release \
  --certificate-github-workflow-ref refs/tags/v1.2.0 \
  --bundle "$tarball.cosign.bundle" "$tarball" &&
tar -xzf "$tarball" &&
"./${tarball%.tar.gz}/packaging/lxc/install.sh"
```

The installer does not start the service. A container image, `ghcr.io/mechubsec/rustsdcmcp:1.2.0`, is also published; see [running in Docker](docs/HOW-TO-SETUP-DOCKER.md). To build from source, see [CONTRIBUTING.md](CONTRIBUTING.md#build-from-approved-source).

### With an AI agent

Paste this into your AI coding agent:

```text
Install rustsdcmcp v1.2.0 from https://github.com/mechubsec/rustsdcmcp.
It needs Debian 13 on x86-64, root, curl, cosign, outbound HTTPS to
api.sdcloud.juniperclouds.net and a Security Director Cloud API token.
Ask me where to install it, and ask before you install curl or cosign.
Follow "How to install, Manual" and "How to use" in the README on the main branch, with exactly those commands. Stop if the checksum or signature check fails.
Show me each command before you run it.
I write sdc.json and credentials.env myself. Never ask me to paste a token,
password or key, and never print one. Never turn off TLS or signature checks.
Give the client the read-only tool list only, and never use --lab-mode.
Stop for my approval before you start the service, connect it to my tenant or
change anything on a running system.
Prove it works: "rustsdcmcp --version" prints 1.2.0, and get_sdc_tenant_scope
answers through the client.
```

A longer guide for agents is in [guides/agent-install.md](guides/agent-install.md).

## How to use

### Configure and start

As root. In `sdc.json`, set `expected_tenant_id` to the Organization ID shown in the SDC portal. `tenant` is your own local name for it. In `credentials.env`, write one line: `SDC_API_TOKEN=` followed by your token.

```bash
install -o root -g rustsdcmcp -m 0640 /etc/rustsdcmcp/sdc.json.example /etc/rustsdcmcp/sdc.json
nano /etc/rustsdcmcp/sdc.json
install -o root -g root -m 0600 /dev/null /etc/rustsdcmcp/credentials.env
nano /etc/rustsdcmcp/credentials.env
```

Create a read-only bearer token for your client, saved to a file only root can read, then start the service:

```bash
tools=get_sdc_tenant_scope,list_sdc_devices,get_sdc_device,list_sdc_firewall_policies,get_sdc_firewall_policy,list_sdc_nat_policies,get_sdc_nat_policy,list_sdc_resources,get_sdc_resource,get_sdc_preview_status,get_sdc_deploy_status,get_sdc_preview_device_result,get_sdc_deploy_device_result,get_sdc_change_set
(umask 077; runuser -u rustsdcmcp -- /usr/local/bin/rustsdcmcp token add \
  --tokens-file /var/lib/rustsdcmcp/tokens.json --device-mapping /etc/rustsdcmcp/sdc.json \
  --name sdc-read --devices production --tools "$tools" --actor-type human > /root/sdc-read.token)
systemctl enable --now rustsdcmcp.service
```

The server checks the credential against your tenant before it serves, and listens only on `127.0.0.1:30032`. From another machine, use an SSH tunnel through a forwarding-only account, which you [create once](docs/operations.md#tunnel-account):

```bash
ssh -N -i ~/.ssh/rustsdcmcp-tunnel -L 30032:127.0.0.1:30032 rustsdcmcp-tunnel@your-deployment-host
```

Point your MCP client at it, with the token in the `SDC_MCP_TOKEN` environment variable. For Claude Code, in `.mcp.json`:

```json
{
  "mcpServers": {
    "sdc": {
      "type": "http",
      "url": "http://127.0.0.1:30032/mcp",
      "headers": { "Authorization": "Bearer ${SDC_MCP_TOKEN}" }
    }
  }
}
```

### Without a service

With `--transport stdio` (the default), your MCP client starts the server itself; [examples/mcp.json.example](examples/mcp.json.example) is a ready entry. It needs no bearer token and can only read. The `sdc.json` file must not be more permissive than `0640`.

### Main flags

| Flag | What it does |
|------|--------------|
| `-f`, `--device-mapping <file>` | The tenant file, `sdc.json`. Default `devices.json` |
| `-t`, `--transport <type>` | `stdio` (default) or `streamable-http` |
| `--tokens-file <file>` | The bearer tokens that may connect over HTTP |
| `--state-file <file>` | Where change sets are kept |
| `--tool-mode compact` | List fewer tools to save the model’s context. Access is unchanged |
| `--lab-mode` | Turn off the second approval. For labs only |

Changes need the HTTP service and a token that names each write tool; `--tools '*'` grants none. A policy deploy can delete objects in SDC-managed parts of a device, so read [co-managing an SRX with SDC](docs/operations.md#co-managing-an-srx-with-sdc) first.

The [reference](docs/reference.md) covers security design, tools, testing and the other documents. Operating the service is covered in [operations](docs/operations.md).

## Version history

Versions and the features added in each one are in [CHANGELOG.md](CHANGELOG.md).

---

> **Unofficial / community project.** This is an independent project. It is not affiliated with, endorsed by, sponsored by or supported by Hewlett Packard Enterprise or Juniper Networks. Product names and trademarks belong to their owners and are used only to say what this software works with. For product support and licensing, contact the vendor.

<p align="center"><sub>a mechub project · <a href="https://github.com/mechubsec">github.com/mechubsec</a></sub></p>
