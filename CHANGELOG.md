# weftplane-cli (wftctl) — changelog

## 1.0.5 (2026-12-12)

- `wftctl login` now requests the `groups` scope when the issuer's
  discovery document advertises it in `scopes_supported`. IdPs that emit
  group memberships only when asked (Dex, and Keycloak configured with a
  `groups` client scope) now produce CLI sessions whose IdP group
  bindings Core's RBAC can apply; both the device flow and the PKCE
  loopback flow request the scope. Issuers that do not advertise it see
  an unchanged request (`openid offline_access`). No other behavior
  changes.

## v1.0.4 (2026-12-11)

Compatibility fixes against Core 1.0.6 (no command-contract changes,
`c10-v1`).

## Fixed

- `cluster list` and `cluster identities` decode the bare JSON arrays
  Core serves for `GET /v1/clusters` and
  `GET /v1/clusters/{name}/identity_mappings`; both previously failed
  with `cannot unmarshal array into Go value of type
  coreclient.ClusterList/IdentityMappingList`.
- `cluster register` (with and without `--install`) and
  `cluster rotate-token` create the agent namespace when it does not
  exist, instead of failing the bootstrap Secret apply with
  `namespaces "<ns>" not found`. The rotate path checks the namespace
  before minting a replacement one-time token, so a kubeconfig failure
  does not discard it. `--print` still writes nothing to the target
  cluster.
- Cluster tables read the `lastSeen` field Core actually returns. The
  phantom `AGENT VERSION` and `CREATED` columns (Core's list rows expose
  neither `agentVersion` nor `createdAt`) are gone, and
  `agent install --wait` reports the last-seen timestamp.
- `context set` now makes a newly created context current even when
  another context was already selected, so the documented `context set`
  → `login` sequence targets the server just configured; the switch is
  announced on stdout. Updating an existing context still leaves the
  current selection unchanged. An empty context name is rejected.

## v1.0.1 (2026-12-05)

Republish of the `wftctl` binaries from the consolidated post-GA `main`,
cut by goreleaser on the `v1.0.1` tag. No command-contract changes
(`c10-v1`). Assets: `checksums.txt` plus archives for Darwin (arm64,
x86_64), Linux (arm64, x86_64), and Windows (arm64, x86_64); the CLI
publishes no container image or chart.

## v1.0.0 (2026-11-27)

Command-line interface for the Weftplane platform. Ships as `wftctl`
(plus a `weftplane` alias script) for linux/darwin/windows on
amd64/arm64, with SHA-256 checksums.

## Added

- Command tree: catalog search/inspect, publish, pull, deploy, scale,
  rollback, approvals inbox + decision verbs, audit list, dashboard
  verbs over the Lens query API, logs, config/context management.
- Verify engine with embedded Sigstore roots; referrer-bundle
  verification on `inspect --verify --key`; sigstore bundle v0.3
  DSSE/PAE signature emission.
- MCP deploy source-block verb surface with image digest resolution and
  agent-only hints; published-existence confirmation.
- Release history merged into the rollback timeline (keys on artifact
  repository).
- GoReleaser packaging: archives per OS/arch, checksums.txt, and the
  `weftplane` / `weftplane.cmd` alias scripts in every archive.

## Fixed

- Version stamping: release builds inject the version into `internal/cli`
  (previously the ldflags targeted a nonexistent `main` variable, so
  binaries reported `dev`). v1.0.0 binaries report their version and
  `wftctl update check` works.
- Windows archives are zip again (the goreleaser format-override key was
  misnamed).
- Truthful message when the hub does not serve logs for a release.
- Pull by reference no longer fails Content-Length validation.
- Login-flow output buffer is guarded against concurrent access;
  bootstrap login works without an OIDC issuer.
- Search facets match the Registry's facet block; SBOM absence renders
  against the artifact identity.
- Secret reads key on stdin device type and fail closed on unresolvable
  `$HOME`; the bootstrap token prompt disables terminal echo.

## Security

- All API clients refuse redirects that would leak credentials.
