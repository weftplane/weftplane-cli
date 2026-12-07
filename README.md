# weftplane-cli

The Weftplane command-line interface (`wftctl`): search, inspect, publish, and
verify distributable AI artifacts (agents, MCP servers, skills, prompts)
against [Core](https://github.com/weftplane/weftplane-core) (C1) and the
[Registry](https://github.com/weftplane/weftplane-registry) catalog (C2 via
Core's edge).

Part of the [Weftplane](https://github.com/weftplane/weftplane) platform.

## Status

**v1.0.1.** The binary ships:

- Catalog reads: `search`, `inspect` (`--verify`, exit codes 0/1/2), `pull`
- Publishing: `publish` with `--sign`/`--sbom`/`--provenance` and
  referral-validation reports
- Deploy lifecycle: `deploy`, `get`, `describe`, `logs --follow`, `scale`,
  `rollback`
- Governance views: `audit`, `approvals`, `dashboard`
- Auth: `login` (device flow, or `--browser` PKCE), `logout`, `whoami`,
  `sessions`
- Config: `config`, `context`

Fleet/cluster lifecycle, workspace administration (`iam`), and the local
`render`/`dev apply` verbs are specified in the design but not yet part of
the binary. See [docs/design-cli.md](docs/design-cli.md) for the design.

## Install

Download a release archive from the
[v1.0.1 release page](https://github.com/weftplane/weftplane-cli/releases/tag/v1.0.1)
— `checksums.txt` (SHA-256) plus per-platform archives:

| Archive | Platform |
|---|---|
| `wftctl_1.0.1_Darwin_x86_64.tar.gz` | macOS (Intel) |
| `wftctl_1.0.1_Darwin_arm64.tar.gz` | macOS (Apple silicon) |
| `wftctl_1.0.1_Linux_x86_64.tar.gz` | Linux (amd64) |
| `wftctl_1.0.1_Linux_arm64.tar.gz` | Linux (arm64) |
| `wftctl_1.0.1_Windows_x86_64.zip` | Windows (amd64) |
| `wftctl_1.0.1_Windows_arm64.zip` | Windows (arm64) |

```sh
# example: macOS Apple silicon
curl -LO https://github.com/weftplane/weftplane-cli/releases/download/v1.0.1/wftctl_1.0.1_Darwin_arm64.tar.gz
curl -LO https://github.com/weftplane/weftplane-cli/releases/download/v1.0.1/checksums.txt
grep Darwin_arm64 checksums.txt | shasum -a 256 -c -
tar xzf wftctl_1.0.1_Darwin_arm64.tar.gz
sudo mv wftctl /usr/local/bin/
```

Or with a Go 1.25+ toolchain:

```sh
go install github.com/weftplane/weftplane-cli/cmd/wftctl@latest
```

Release archives ship a `weftplane` alias script so `weftplane` and `wftctl`
are interchangeable on PATH.

## Quick start

```sh
wftctl login                       # device flow (or: wftctl login --browser)
wftctl search agent --label env=kubernetes
wftctl inspect agent/demo --verify # exit 0 verified / 1 failed / 2 unsigned
wftctl pull agent/demo@v1.0.0
wftctl publish agent --file ./demo/BUNDLE.yaml
```

## Documentation

- [docs/design-cli.md](docs/design-cli.md) — component design
- [docs/contract.md](docs/contract.md) — generated command contract
  (`make contract-page`; every verb, flag, output column set, exit code)

## Development

```sh
make build test vet fmt
```

Commits follow [Conventional Commits](https://www.conventionalcommits.org/)
and must be DCO-signed (`git commit -s`) — see
[CONTRIBUTING.md](CONTRIBUTING.md). Golden tests regenerate with
`make update-goldens`.

## License

[Apache License 2.0](LICENSE).
