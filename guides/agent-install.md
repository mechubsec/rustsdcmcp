# Agent-guided install

[Back to the README](../README.md)

These are instructions for an AI agent installing rustsdcmcp from
https://github.com/mechubsec/rustsdcmcp on a user's behalf. Follow the steps
in order and stop for the user's answer where a step says so. Show every command
before you run it.

## Rules that always apply

- **Never print, log or paste a token, API key, password or private key**, in
  chat or in a command line. Refer to secret files by path. Never ask the user
  to paste a secret into the chat; the user writes secret files themselves.
- Credential and token files must be mode `0600`. If one is wider, stop and
  tell the user. Do not continue until it is fixed.
- Keep secrets out of the client's MCP config. Use a file path or an
  environment-variable reference instead.
- Never use `main`, `:latest` or any unpinned tag. Never pipe `curl` into a
  shell.
- Stop on any failed check and tell the user. Do not work around it.
- Test only against Security Director Cloud (SDC) tenants the user names. Never
  run a policy deploy or any write as part of the install, and never enable
  `--lab-mode` against a production tenant.

## Project facts

| | |
|---|---|
| Repository | `mechubsec/rustsdcmcp` |
| Release tag format | `vX.Y.Z` |
| Tarball asset | `rustsdcmcp_<version>.<build-date>.<commit>_amd64.tar.gz` plus `.sha256` and `.cosign.bundle`. The name carries a build suffix, so read it from the release rather than building it from the version |
| Image | `ghcr.io/mechubsec/rustsdcmcp:<version>` (also `docker.io/mechub/rustsdcmcp`) |
| Signing workflow (tarball) | `mechubsec/mecmcp/.github/workflows/reusable-sign-release-tarball.yml`, trigger `release` |
| Signing workflow (image) | `mechubsec/mecmcp/.github/workflows/reusable-release-image.yml`, trigger `push` |
| OIDC issuer | `https://token.actions.githubusercontent.com` |
| Endpoint | `http://127.0.0.1:30032/mcp` (HTTP) or stdio |
| Service user and unit | `rustsdcmcp`, `rustsdcmcp.service` |
| Config and secrets | `/etc/rustsdcmcp/sdc.json` (from `sdc.json.example`), SDC API token in `/etc/rustsdcmcp/credentials.env` (variable named by `credential_env`, `SDC_API_TOKEN` in the example), `/etc/rustsdcmcp/audit-hmac.key`, bearer store `/var/lib/rustsdcmcp/tokens.json` |
| Platform | Linux. The LXC install needs Debian 13 (an unprivileged LXC is recommended) |
| Maturity | Stable. Only stable mechub servers should be pointed at production; see [the server list](https://github.com/mechubsec/mecmcp/blob/main/docs/reference.md#servers-built-on-mecmcp) |

## 1. Detect your environment

Tell the user which agent you are (Claude Code, Codex, Hermes or other), the
host OS, and where the agent's MCP config lives. Check which of `gh`, `cosign`,
`curl`, `sha256sum` and `docker` are present. `cosign` is required; if it is
missing, stop and tell the user to install it. If you cannot run shell
commands, say so and print the commands for the user to run instead.

## 2. Pin and verify the latest release

Resolve the newest release tag at run time. Do not use a version from memory or
from this file:

```sh
tag=$(gh release view --repo mechubsec/rustsdcmcp --json tagName --jq .tagName)
# without gh:
# git ls-remote --tags --refs https://github.com/mechubsec/rustsdcmcp.git 'v*' \
#   | sed 's#.*refs/tags/##' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1
version=${tag#v}
```

Download only that tag's assets into a new, empty directory and verify them.
The checksum proves the download is intact; the signature proves it came from
this project's release workflow.

```sh
mkdir rsdc-install && cd rsdc-install
gh release download "$tag" --repo mechubsec/rustsdcmcp --pattern '*_amd64.tar.gz*'
# without gh: take the three asset URLs from the release page for $tag.
tarball=$(ls rustsdcmcp_*_amd64.tar.gz)   # exactly one file; stop if not

sha256sum -c "$tarball.sha256"
cosign verify-blob \
  --certificate-identity-regexp '^https://github\.com/mechubsec/mecmcp/\.github/workflows/reusable-sign-release-tarball\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository mechubsec/rustsdcmcp \
  --certificate-github-workflow-trigger release \
  --certificate-github-workflow-ref "refs/tags/$tag" \
  --bundle "$tarball.cosign.bundle" "$tarball"
```

Both must pass (`OK`, `Verified OK`).

For Docker, resolve the image digest for that version, then verify the digest
and run it by digest. The digest is the bytes you verified; the tag can move.

```sh
repo=ghcr.io/mechubsec/rustsdcmcp
digest=$(docker buildx imagetools inspect "$repo:$version" | awk '/^Digest:/{print $2}')
image="$repo@$digest"
cosign verify \
  --certificate-identity-regexp '^https://github\.com/mechubsec/mecmcp/\.github/workflows/reusable-release-image\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository mechubsec/rustsdcmcp \
  --certificate-github-workflow-trigger push \
  --certificate-github-workflow-ref "refs/tags/$tag" \
  "$image"
```

If `cosign` or `docker` reports `DENIED` for a public image, a stale registry
login is the usual cause: run `docker logout ghcr.io` or point `DOCKER_CONFIG`
at an empty directory, then retry.

## 3. Security review, reported before anything is installed

Unpack the tarball into its own empty directory (`tar xzf`), without running
anything. Then read and report:

- `packaging/lxc/install.sh` in full. State what it creates. Expected for the
  LXC install (verify against what you read; report any difference):
  - it validates the package layout, `BUILD-INFO` (including that
    `binary_sha256` matches the shipped binary) and the unit before it changes
    anything, and takes no arguments;
  - system user and group `rustsdcmcp` (shell `/usr/sbin/nologin`, home
    `/var/lib/rustsdcmcp`), `/etc/rustsdcmcp` (0750) and `/var/lib/rustsdcmcp`
    (0700);
  - `/usr/local/bin/rustsdcmcp`, `/etc/systemd/system/rustsdcmcp.service` (a
    customized unit is preserved unless `SDCMCP_FORCE_UNIT=1`),
    `/etc/rustsdcmcp/sdc.json.example`, an empty
    `/var/lib/rustsdcmcp/tokens.json` when no token store exists, and a random
    32-byte `/etc/rustsdcmcp/audit-hmac.key`;
  - `apt-get install` of `curl` and `ca-certificates`;
  - it removes a stale `mecmcp.conf` journald drop-in, runs
    `systemctl daemon-reload`, and prints whether the unit's egress filter is
    enforced (it is normally not enforced in an unprivileged LXC);
  - no listening port of its own, and it does not enable or start the service.
    The unit binds `127.0.0.1:30032`.
- `packaging/systemd/rustsdcmcp.service`: the hardening flags, the bind
  address, and that it does not pass `--lab-mode`.
- [`docs/reference.md`](../docs/reference.md), "Security design" and "What has
  been tested", and [`docs/operations.md`](../docs/operations.md). Summarize them.
- The token scope you intend to mint (see step 4).
- That the binary is the one the release built: `BUILD-INFO` carries
  `binary_sha256`; compare it with `sha256sum bin/rustsdcmcp`.

If any check fails or anything looks wrong, stop and tell the user. Do not
install.

## 4. Ask the user

Ask once, with a recommended default for each:

1. **Deployment.**
   - *Local stdio* for one user: no bearer token, no listening port, runs as
     the user. A stdio caller is unauthenticated, so every write tool refuses
     it and stdio is a read-only surface; token scopes do not apply to it.
   - *HTTP service in a Debian 13 LXC* (the release tarball; see
     [`docs/HOW-TO-SETUP-LXC.md`](../docs/HOW-TO-SETUP-LXC.md)).
   - *HTTP service in Docker* (see
     [`docs/HOW-TO-SETUP-DOCKER.md`](../docs/HOW-TO-SETUP-DOCKER.md)).

   Recommend stdio, or HTTP with the read-only grant below.
2. **Where to run it**, and for LXC the VMID, or for stdio the install paths.
   Check that port 30032 is free (`ss -ltn 'sport = :30032'`) and ask before
   reusing it.
3. **Which SDC tenants to add** and where the credential comes from. The user
   writes `sdc.json` (start from `sdc.json.example`: `tenant` is a free-form
   local alias, `expected_tenant_id` is the Organization ID shown in the SDC
   portal, and startup refuses a credential that belongs to another tenant) and
   `credentials.env` themselves, with one `SDC_API_TOKEN=...` assignment (or the
   name in `credential_env`). The credential never goes in the JSON, in chat,
   or on a command line.
4. **Access.** Start with the README's exact 14-tool read-only grant (see
   "How to use"). A wildcard `--tools '*'` also grants no write
   tool. Name write tools explicitly only if the user asks. Never enable
   `--lab-mode` against production.

Safety defaults you must keep and state to the user:

- There is no direct deploy tool. Every write is prepare, independent approval,
  then apply, and the approver must be a different principal.
- A policy deploy can delete objects in SDC-owned hierarchies that no imported
  policy reaches (see `docs/operations.md`). Never run one as part of the
  install.

## 5. Confirm

Show every command and every file you will write, with secrets as placeholders
(`<token>`, `<sdc-api-token>`), and wait for the user's approval. Then check the
modes of the files the user wrote (`stat -c '%a %n'`); `credentials.env` and
`tokens.json` must be `600`. `sdc.json` may be `640`; the server refuses a
config file more permissive than that.

## 6. Install and register

Run the user-approved path.

**LXC (Debian 13).** Run on the Proxmox host; the user supplies `<vmid>`. This
creates the service user and unit and leaves the service stopped:

```sh
pct push <vmid> "$tarball" "/tmp/$tarball"
pct push <vmid> "$tarball.sha256" "/tmp/$tarball.sha256"
pct exec <vmid> -- bash -lc "cd /tmp && sha256sum -c $tarball.sha256 && tar xzf $tarball && ./${tarball%.tar.gz}/packaging/lxc/install.sh"
```

Then create the config and credential file as in the README "Configure and
start" (`install -o root -g rustsdcmcp -m 0640 ... sdc.json`; an empty
`credentials.env` at `0600` that the user fills in).

**Docker.** Follow [`docs/HOW-TO-SETUP-DOCKER.md`](../docs/HOW-TO-SETUP-DOCKER.md)
with `$image` from step 2 (by digest) in place of the tag or digest it shows.
Pass the credential with `--env-file`, never `-e`.

**Stdio.** Copy `bin/rustsdcmcp` from the verified tarball to a user-owned path
with mode 0755. Start from [`examples/mcp.json.example`](../examples/mcp.json.example);
the credential is `"SDC_API_TOKEN": "${SDC_API_TOKEN}"`, expanded from the
client's environment. Check the flags with `rustsdcmcp --help` before
registering.

**Mint the read-only token (HTTP).** Use the exact grant in the README "Configure
and start". Redirect stdout to a `0600` file (`umask 077`) so the secret never
enters your context, do not read that file, and tell the user its path. The
user copies the secret into their client's secret store or an environment
variable.

```sh
(umask 077; pct exec <vmid> -- runuser -u rustsdcmcp -- /usr/local/bin/rustsdcmcp token add \
  --tokens-file /var/lib/rustsdcmcp/tokens.json --device-mapping /etc/rustsdcmcp/sdc.json \
  --name sdc-read --devices <tenant-alias> --tools <the 14 tools from the README> \
  --actor-type human > ./sdc-read.token)
```

Run as the service user and write to `/var/lib/rustsdcmcp/tokens.json`, the
path the unit reads. Then start the service:

```sh
pct exec <vmid> -- systemctl enable --now rustsdcmcp.service   # LXC, first start
pct exec <vmid> -- systemctl kill -s HUP rustsdcmcp.service    # LXC, reload after a later token change
```

**Register with the client**, using an environment-variable reference for the
token (the user exports `SDC_MCP_TOKEN`; you never write its value):

- Claude Code: `.mcp.json` or `claude mcp add`, with
  `"type": "http"`, `"url": "http://127.0.0.1:30032/mcp"` and
  `"headers": {"Authorization": "Bearer ${SDC_MCP_TOKEN}"}`.
- Codex: `~/.codex/config.toml`, section `[mcp_servers.sdc]`, with
  `url = "http://127.0.0.1:30032/mcp"` and `bearer_token_env_var = "SDC_MCP_TOKEN"`.
  Do not set `default_tools_approval_mode = "approve"` unless the user asks.
- Stdio clients: [`examples/mcp.json.example`](../examples/mcp.json.example).

Restart or reload the client. The server is on a loopback address; for a client
on another machine use an authenticated SSH tunnel (the README shows
`ssh -N -L 30032:127.0.0.1:30032`), never a direct exposure.

## 7. Verify and report

- Call `get_sdc_tenant_scope`. Then call one read-only tool such as
  `list_sdc_devices` against **one** tenant the user named.
- Without a client yet, run `curl -s -o /dev/null -w '%{http_code}\n' -X POST
  http://127.0.0.1:30032/mcp -H 'content-type: application/json' -d '{}'` where
  the server's loopback is: on the Docker host, or inside the guest for LXC
  (`pct exec <vmid> -- curl ...`; the installer puts `curl` there). It should print `401` (up, rejecting unauthenticated callers). `000`
  means nothing is listening and `421` means the allowed-host list is wrong.
- Re-check that `credentials.env` and `tokens.json` are mode `600`.
- Report what was installed and where, the version and digest or checksum, the
  token's name and scope (`rustsdcmcp token list ...` shows names and scopes,
  never secrets), the safety mode, and how to uninstall: stop and disable
  `rustsdcmcp.service`, remove `/usr/local/bin/rustsdcmcp`, the unit,
  `/etc/rustsdcmcp` and `/var/lib/rustsdcmcp`, and the `rustsdcmcp` user (LXC);
  remove the container and its state directory (Docker); or delete the client
  config entry and the binary (stdio).

Verify only with the tenant and credential the user authorized for this
install (the server needs a valid credential to start), keep them out of chat,
and run read-only calls only. Never use real customer data or other credentials.
