# weftplane-cli

[![CI](https://github.com/weftplane/weftplane-cli/actions/workflows/ci.yml/badge.svg)](https://github.com/weftplane/weftplane-cli/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/weftplane/weftplane-cli)](https://github.com/weftplane/weftplane-cli/releases/latest)
[![Go](https://img.shields.io/github/go-mod/go-version/weftplane/weftplane-cli?label=go)](https://github.com/weftplane/weftplane-cli/blob/main/go.mod)
[![License](https://img.shields.io/github/license/weftplane/weftplane-cli)](LICENSE)

One CLI for the Weftplane platform: publish and verify artifacts, deploy and
operate releases, administer identity, and render or bootstrap workloads from
the terminal.

The Weftplane command-line interface (`wftctl`): catalog search, inspect, pull,
publish, deployment lifecycle, governance views, IAM/API-token administration,
local rendering, workload-cluster/agent and fleet management, and dashboard
deep links against
[Core](https://github.com/weftplane/weftplane-core) (C1) and the
[Registry](https://github.com/weftplane/weftplane-registry) catalog (C2 via
Core's edge).

Part of the [Weftplane](https://github.com/weftplane/weftplane) platform.
Docs: [command contract](docs/contract.md) · [design](docs/design-cli.md) ·
[latest release](https://github.com/weftplane/weftplane-cli/releases/latest).

## Status

Current release is **v1.0.9**, including the IAM, local `render`/`dev
apply`, `audit --verify`, publish Core/Registry contract alignment, fleet
`status`/`abort`, `dashboard --link`, and Phase 6 release hardening described
in [docs/design-cli.md](docs/design-cli.md). The binary ships:

- Auth/session: `login` (`--browser`, `--print-code`, `--bootstrap-token`,
  `--from-cluster`), `logout`, `whoami`, `sessions list|revoke`
- Catalog: `search`, `inspect`, `pull`, `publish`. `inspect --verify` exits 0
  verified / 1 failed / 2 unsigned; `--show-sbom` and `--sbom-diff` are
  supported. `--offline`, `--roots`, and `--identity` parameterize the
  referrer-bundle verification leg and require `--key`; without `--key`,
  `inspect --verify` reads the recorded metadata verdict
- Deploy lifecycle: `deploy`, `get {agents|deployments}`, `describe`, `logs`
  (SSE, `--follow`), `scale`, `rollback`, `render` (local AgentRelease →
  children + digest-set; `--file`, `--values-file`, `--output-dir`, `--stdout`,
  `--puller-image`, `--runtime-image`, `--harness-name`, `--gateway-endpoint`),
  and the hidden `dev apply` local-only server-side apply (always prints its
  REST-only warning; never use against shared clusters). `deploy --cluster` applies to agent releases and is
  passed through unchanged as `target.cluster`; Core currently rejects a
  non-empty value with `422 validation-failed` until Fleet placement routing
  exists. `deploy mcp --cluster` is refused locally by the CLI.
- Governance: `audit list|get|verify` (`audit --verify` checks the hash chain
  via Core; failed verification exits 1), `approvals list|decide`, `dashboard
  usage|cost|traces|trace|reconciliation`, and `dashboard --link --view VIEW`
  (mints a short-lived Console deep link through Core; prints workspace, view,
  expiry, URL, and opaque token, and opens the URL best-effort on a TTY)
- IAM: `iam workspaces create`, `iam projects create`, `iam bindings
  grant|list|revoke`, `iam service-accounts create`, `iam api-tokens
  list|create|rotate|delete`. `api-tokens create|rotate` display the new
  `wfp_` token exactly once in the interactive terminal — never in
  `--output json`/`yaml`, logs, or files; afterwards it is prefix-only
- Cluster/agent lifecycle: `cluster register|list|delete|rotate-token|
  map-identity|identities|unmap-identity`, `agent install|status`.
  `cluster register` and `agent install` send the resolved workspace
  (`--workspace`, `WEFTPLANE_WORKSPACE`, or the context default) as
  `POST /v1/clusters?workspace=<url-escaped name>` so Core scopes cluster
  quota; the query is omitted when no workspace is resolved, and a
  workspace-scope `400 validation-failed` renders canonically plus a stderr
  suggestion to pass `--workspace <name>`. `cluster register` and `agent
  install` default `--chart-version` to `1.0.6` (the current Agent chart).
- Fleet: `fleet status [name]` (list summary with `total`/`next cursor`
  footer, or detail with per-cluster revisions, conditions, and ack age),
  `fleet abort <name> [--rollback] [--yes]` — both Core-mediated through
  `/v1/workspaces/{workspace}/fleets`; `WAVE` renders `-` because Core's
  Fleet view exposes no wave index. Core currently returns a null
  `nextCursor`, so status is single-page; the footer still reports
  `totalEstimate` and any cursor. Server-derived Fleet strings are sanitized
  against terminal escapes.
- Config/meta: `config view|path|set|fix-permissions`, `context
  list|use|current|set`, `completion`, `version`, `update check`

## Install

Download a release archive from the
[v1.0.9 release page](https://github.com/weftplane/weftplane-cli/releases/tag/v1.0.9)
— `checksums.txt` (SHA-256) plus per-platform archives:

| Archive | Platform |
|---|---|
| `wftctl_1.0.9_Darwin_x86_64.tar.gz` | macOS (Intel) |
| `wftctl_1.0.9_Darwin_arm64.tar.gz` | macOS (Apple silicon) |
| `wftctl_1.0.9_Linux_x86_64.tar.gz` | Linux (amd64) |
| `wftctl_1.0.9_Linux_arm64.tar.gz` | Linux (arm64) |
| `wftctl_1.0.9_Windows_x86_64.zip` | Windows (amd64) |
| `wftctl_1.0.9_Windows_arm64.zip` | Windows (arm64) |

```sh
# example: macOS Apple silicon
curl -LO https://github.com/weftplane/weftplane-cli/releases/download/v1.0.9/wftctl_1.0.9_Darwin_arm64.tar.gz
curl -LO https://github.com/weftplane/weftplane-cli/releases/download/v1.0.9/checksums.txt
grep 'wftctl_1.0.9_Darwin_arm64.tar.gz' checksums.txt | shasum -a 256 -c -
tar xzf wftctl_1.0.9_Darwin_arm64.tar.gz
sudo mv wftctl /usr/local/bin/
```

Or with the Go toolchain version required by `go.mod` (Go 1.27.4):

```sh
go install github.com/weftplane/weftplane-cli/cmd/wftctl@latest
```

Release archives include the `weftplane` alias script (and `weftplane.cmd` on
Windows) so `weftplane` and `wftctl` are interchangeable on PATH.

Tagged releases built by the release pipeline also publish:

- `checksums.txt.sigstore.json` — cosign keyless signature bundle for
  `checksums.txt` (blob bundle)
- `<archive>.spdx.json` — Syft SPDX 2.3 SBOM per archive
- `ghcr.io/weftplane/weftplane-cli:v<version>` and `:latest` — multi-arch
  (linux/amd64, linux/arm64) distroless nonroot image, entrypoint `wftctl`
  (contains only `wftctl`, not the shell alias script):

  ```sh
  docker run --rm ghcr.io/weftplane/weftplane-cli:v1.0.9 version
  ```

- Homebrew cask from the `weftplane/homebrew-tap` tap (`Casks/wftctl.rb`;
  `homebrew_casks` is used because GoReleaser v2.10+ deprecates `brews`
  formulas), installing both `wftctl` and `weftplane`:

  ```sh
  brew install --cask weftplane/tap/wftctl
  ```

- Scoop manifest from `weftplane/scoop-bucket` (`bucket/wftctl.json`):

  ```powershell
  scoop bucket add weftplane https://github.com/weftplane/scoop-bucket
  scoop install wftctl
  ```

Package-manager uploads require the `weftplane/homebrew-tap` and
`weftplane/scoop-bucket` repositories plus the
`HOMEBREW_TAP_GITHUB_TOKEN` and `SCOOP_BUCKET_GITHUB_TOKEN` repository
secrets (`contents: write`). Snapshots skip those uploads.

## Login

`wftctl login` uses the RFC 8628 device flow by default and sends PKCE S256
when the issuer's discovery advertises it. Options:

- `--browser` — authorization-code + PKCE S256 over a loopback redirect
  (falls back to device flow if the loopback bind fails)
- `--print-code` — print the device approval screen immediately for
  SSH/headless use
- `--bootstrap-token` — first-run platform-admin bootstrap; the token is read
  from stdin or a prompt, never argv
- `--from-cluster` — read the one-time bootstrap token from the
  `weftplane-core-bootstrap` Secret via `kubectl` (never printed); cannot be
  combined with `--browser` or `--print-code`
- `--issuer`, `--kubeconfig`, `--namespace` — issuer override and
  `--from-cluster` settings

Use exactly one token source (`--bootstrap-token` or `--from-cluster`).

## Publish

`wftctl publish {agent|mcp|skill|prompt} --file BUNDLE.yaml [--dry-run] [--yes]`
validates the bundle locally against the strict C3 descriptor/layer rules
(name and SemVer, labels, annotations, referral buckets, tool/MCP/skill/prompt
fields, layer allowlist/order/caps) before any network write. The descriptor
JSON bytes are serialized once and reused verbatim as the OCI config blob.

- **Agent instructions digest:** agent bundles must include
  `layers.instructions`. The CLI computes `spec.instructionsDigest` as
  `sha256:<hex>` over the exact uploaded instructions bytes (mediaType
  `application/vnd.weftplane.agent.instructions.v1+markdown`) and rejects a
  missing layer or mismatched digest before creating the publish session.
- **Core-mediated sessions:** all Registry publish-session operations go
  through Core. `POST /v1/workspaces/{ws}/publish/sessions` sends the raw
  `{type,name,version,descriptor,channels?}` body and returns the session,
  validation report, and a **host-ful** `pushPlan.repo` (for example
  `ghcr.io/acme-corp/<ns>/weftplane/agent/<name>`); the CLI validates that
  repo before pushing. The CLI also uses
  `PUT /v1/publish/sessions/{id}/manifest?workspace=<wsName>` to attach the
  pushed digest, `GET /v1/publish/sessions/{id}?workspace=<wsName>` for
  session status, and `DELETE /v1/publish/sessions/{id}?workspace=<wsName>`
  to cancel a session. Session create, manifest, cancel, and commit requests
  carry `Idempotency-Key`; requests with a JSON body send
  `Content-Type: application/json`. After a successful session create the CLI
  defers a best-effort cancel (5 s timeout) that runs when the command exits
  without committing — including `--dry-run` and push/referrer/manifest/
  commit failures — and never after a successful 201 commit; cancel errors
  never mask the original failure. Registry counts publish usage at session
  create and cancellation does not decrement it. No direct Registry session
  calls are made.
- **Direct push:** config blob (exact descriptor bytes), layers, manifest, and
  version tag are pushed directly to the backend in C3 order; signatures and
  SBOM/provenance referrers ride the same push.
- **Synchronous commit:** `POST /v1/workspaces/{ws}/publishes` accepts
  `{type, stagingRef, expectedVersion?}` where `stagingRef` is
  `"<sessionId>#<manifestDigest>"` when a manifest digest is available (Core
  also accepts a plain session id) and returns `201` with
  `{sessionId,artifactId,versionId,version,digest,releaseDigest,
  policyState,policyPending,decisionId,verification,validation}` — including
  when `policyPending` is true (never `202`). The CLI prints and emits
  `releaseDigest` (falling back to `digest`) and warns when `policyPending` is
  true; `--output json|yaml` emits the full publish result object. Human
  output adds `channel tags: channel-<name>, …` when tags are available and
  concise `validation:` and `verification:` summary lines when the response
  carries that metadata.
- **Sanitized human output:** the human renderers strip ANSI CSI/OSC/DCS/
  SOS/PM/APC sequences and C0/C1 controls (including UTF-8 C1) via
  `output.Sanitize` on server-derived strings in tables, problem rendering,
  facet footers, audit verify diagnostics, inspect verification metadata and
  referrer lines, pull resolution/pull output, fleet detail/annotations, and
  publish stages, summaries, and hints; machine JSON/YAML output is verbatim.
- **Errors:** `422 policy-denied` displays `ruleIds`; `422 validation-failed`,
  `409` conflicts, `403` forbidden, and `503 policy-precheck-unavailable`
  versus other `503` failures each carry an actionable hint. Exit code is `0`
  on commit (including policy-pending), `1` on error.

## Quick start

```sh
wftctl context set prod server=https://core.example \
  workspace=default issuer=https://idp.example
wftctl login --context prod             # device flow
# or: wftctl login --context prod --browser
# or: wftctl login --from-cluster --namespace weftplane-system
wftctl whoami
wftctl search agent --label env=kubernetes
wftctl inspect agent/demo --verify      # exit 0 verified / 1 failed / 2 unsigned
wftctl pull agent/demo@1.0.0
wftctl deploy agent/demo@1.0.0 --namespace demo --wait
```

## Documentation

- [docs/contract.md](docs/contract.md) — generated command contract
  (`make contract-page`): every verb, flag, output column set, exit code
- [docs/design-cli.md](docs/design-cli.md) — component design
- [Release workflow](.github/workflows/release.yml) and
  [`.goreleaser.yaml`](.goreleaser.yaml) — archive, signature, SBOM, image,
  Homebrew/Scoop, and GHCR publishing
- [Releases](https://github.com/weftplane/weftplane-cli/releases) — archives,
  checksums, signatures, and SBOMs

## Development

```sh
make build test vet fmt
```

Commits follow [Conventional Commits](https://www.conventionalcommits.org/)
and must be DCO-signed (`git commit -s`) — see
[CONTRIBUTING.md](CONTRIBUTING.md). Regenerate the contract page with
`make contract-page` and golden files with `make update-goldens`.

Validate release packaging with `goreleaser check`; local snapshot builds
(`goreleaser release --snapshot --clean --skip=publish,sign`, with Syft, QEMU,
and Buildx available) exercise archives, SBOMs, package manifests, and the
container image without publishing, while cosign keyless signing runs only in
the GitHub OIDC release workflow. CI's `release-snapshot` job runs the same
snapshot on pushes and pull requests.

## License

[Apache License 2.0](LICENSE).
