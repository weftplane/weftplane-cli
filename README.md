# weftplane-cli

The Weftplane command-line interface (`wftctl`): catalog search, inspect, pull,
publish, deployment lifecycle, governance views, and workload-cluster/agent
management against [Core](https://github.com/weftplane/weftplane-core) (C1) and
the [Registry](https://github.com/weftplane/weftplane-registry) catalog (C2 via
Core's edge).

Part of the [Weftplane](https://github.com/weftplane/weftplane) platform.

## Status

**v1.0.7.** The binary ships:

- Auth/session: `login`, `logout`, `whoami`, `sessions list|revoke`
- Catalog: `search`, `inspect` (`--verify` exits 0 verified / 1 failed /
  2 unsigned; `--show-sbom`, `--sbom-diff`), `pull`, `publish`
- Deploy lifecycle: `deploy`, `get {agents|deployments}`, `describe`, `logs`
  (SSE, `--follow`), `scale`, `rollback`
- Governance: `audit list|get`, `approvals list|decide`, `dashboard
  usage|cost|traces|trace|reconciliation`
- Cluster/agent lifecycle: `cluster register|list|delete|rotate-token|
  map-identity|identities|unmap-identity`, `agent install|status`
- Config/meta: `config view|path|set|fix-permissions`, `context
  list|use|current|set`, `completion`, `version`, `update check`

Not in the binary: `iam` workspace/service-account/API-token administration,
`fleet status|abort`, and the local `render` and `dev apply` verbs specified
in [docs/design-cli.md](docs/design-cli.md). The `publish` verb implements the
CLI side of Core's publish-session flow; Core 1.0.x does not serve that
orchestration, so publish is not usable against Core 1.0.x.

## Install

Download a release archive from the
[v1.0.7 release page](https://github.com/weftplane/weftplane-cli/releases/tag/v1.0.7)
— `checksums.txt` (SHA-256) plus per-platform archives:

| Archive | Platform |
|---|---|
| `wftctl_1.0.7_Darwin_x86_64.tar.gz` | macOS (Intel) |
| `wftctl_1.0.7_Darwin_arm64.tar.gz` | macOS (Apple silicon) |
| `wftctl_1.0.7_Linux_x86_64.tar.gz` | Linux (amd64) |
| `wftctl_1.0.7_Linux_arm64.tar.gz` | Linux (arm64) |
| `wftctl_1.0.7_Windows_x86_64.zip` | Windows (amd64) |
| `wftctl_1.0.7_Windows_arm64.zip` | Windows (arm64) |

```sh
# example: macOS Apple silicon
curl -LO https://github.com/weftplane/weftplane-cli/releases/download/v1.0.7/wftctl_1.0.7_Darwin_arm64.tar.gz
curl -LO https://github.com/weftplane/weftplane-cli/releases/download/v1.0.7/checksums.txt
grep 'wftctl_1.0.7_Darwin_arm64.tar.gz' checksums.txt | shasum -a 256 -c -
tar xzf wftctl_1.0.7_Darwin_arm64.tar.gz
sudo mv wftctl /usr/local/bin/
```

Or with the Go toolchain version required by `go.mod` (Go 1.27.4):

```sh
go install github.com/weftplane/weftplane-cli/cmd/wftctl@latest
```

Release archives include the `weftplane` alias script (and `weftplane.cmd` on
Windows) so `weftplane` and `wftctl` are interchangeable on PATH.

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

## Development

```sh
make build test vet fmt
```

Commits follow [Conventional Commits](https://www.conventionalcommits.org/)
and must be DCO-signed (`git commit -s`) — see
[CONTRIBUTING.md](CONTRIBUTING.md). Regenerate the contract page with
`make contract-page` and golden files with `make update-goldens`.

## License

[Apache License 2.0](LICENSE).
