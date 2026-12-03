# weftplane-cli

The Weftplane command-line interface (`wftctl`): search, inspect, publish, and
verify distributable AI artifacts (agents, MCP servers, skills, prompts)
against [Core](https://github.com/weftplane/weftplane-core) (C1) and the
[Registry](https://github.com/weftplane/weftplane-registry) catalog (C2 via
Core's edge).

Part of the [Weftplane](https://github.com/weftplane/weftplane) platform.

## Status

**v1.0.0.** The binary ships:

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

```sh
go install github.com/weftplane/weftplane-cli/cmd/wftctl@latest
```

Release archives ship a `weftplane` alias script so `weftplane` and `wftctl`
are interchangeable on PATH.

## Quick start

```sh
wftctl login                       # device flow (or: wftctl login --browser)
wftctl search agent --label kubernetes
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
