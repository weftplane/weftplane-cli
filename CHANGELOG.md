# weftplane-cli (wftctl) — changelog

## 1.0.9 (2026-12-31)

Release train: agent chart default advances to 1.0.6 (matches the Agent chart), docs/contract aligned, and the GoReleaser release exception documented.

### Changed

- `cluster register` and `agent install` now default `--chart-version` to
  `1.0.6` (the current Agent chart), previously `1.0.3`. The empty-value
  error and `--rolebinding-namespaces` help text name `1.0.6`, and
  `docs/contract.md` is regenerated accordingly.
- Documentation: `docs/design-cli.md` availability markers for the IAM,
  render/dev-apply, fleet, and dashboard-link additions now name v1.0.8
  instead of current `main`; README and design doc state the `1.0.6` chart
  default.
- Release workflow: `weftplane-cli` remains the documented exception to the
  shared `component-release.yml` reusable workflow in `weftplane/weftplane`;
  `.github/workflows/release.yml` stays on GoReleaser, which already produces
  archives, keyless cosign signatures, Syft SPDX 2.3 SBOMs, checksums, the
  multi-arch GHCR image, and the GitHub release. The workflow header now states
  this exception.

## 1.0.8 (2026-12-30)

### Added

- IAM and credential administration: `iam workspaces create`, `iam projects
  create`, `iam bindings grant|list|revoke`, `iam service-accounts create`,
  and `iam api-tokens list|create|rotate|delete`. `api-tokens create|rotate`
  display the new `wfp_` token exactly once in the interactive terminal —
  never in `--output json`/`yaml`, logs, or files; thereafter the token is
  prefix-only. `--quiet` suppresses stdout summaries and the one-time reveal
  (printing only a non-secret note). Token list, delete lookup, and rotate
  follow all pagination cursors; `rotate` revokes every old token across pages
  before revealing the replacement, and rolls back the new token without
  displaying its secret if any old-token revocation fails. Role-binding list
  filters while paging and counts only matching rows toward `--limit`.
- Local rendering: `render --file release.yaml` renders an AgentRelease to
  child manifests and the deterministic digest-set with the Operator-compatible
  engine, supporting `kagent` and `custom-agent` adapters, `--values-file`,
  `--output-dir`, `--stdout`, `--puller-image`, `--runtime-image`,
  `--harness-name` (default `weftplane-default`), and `--gateway-endpoint`.
- Hidden `dev apply` verb for local development: renders the same manifests
  and server-side-applies them with `kubectl` (`--kubeconfig`/`--kube-context`
  optional) after printing the unconditional REST-only exception warning.
  Both `render` and `dev apply` run locally without loading CLI config,
  credentials, or a Core client, so malformed config cannot block them.
- Audit chain verification: `audit --verify` and `audit verify` call
  `GET /v1/audit/verify` and render `RESULT`, `VERIFIED ROWS`, `INTERRUPTED`,
  `ANCHORED`, `MODE`, `HEAD ID`, `HEAD HASH`, and `LAST ANCHORED`, plus
  `broken-at`, `error`, and run timestamps when present; machine output
  carries Core's full verify schema (`valid`, `verifiedRows`,
  `interruptedPending`, `anchored`, `headId`, `headHash`, `lastAnchoredAt`,
  `mode`, `brokenAt`, `error`, `startedAt`, `finishedAt`). An invalid chain
  exits 1 with `io.weftplane.audit.verification_failed`.
- Phase 6 release hardening: cosign-keyless signature bundle for
  `checksums.txt` and image digest signatures, Syft SPDX 2.3 SBOMs per
  archive, a multi-arch buildx container image
  (`ghcr.io/weftplane/weftplane-cli:<tag>` and `:latest`) with an SBOM
  attestation, and Homebrew cask (`weftplane/homebrew-tap`) and Scoop
  (`weftplane/scoop-bucket`) manifests; the manifest uploads run only when
  `HOMEBREW_TAP_GITHUB_TOKEN` / `SCOOP_BUCKET_GITHUB_TOKEN` are configured
  (and those repositories exist) — otherwise upload is skipped. The release workflow pins action SHAs,
  requests `id-token: write`/`packages: write`, installs cosign/Syft/QEMU/
  Buildx, and uses `homebrew_casks` because GoReleaser v2.10+ deprecates
  `brews` formulas. CI also runs a non-publishing `release-snapshot` job
  (`goreleaser release --snapshot --clean --skip=publish,sign`) to validate
  archives, SBOM generation, package manifests, and image builds on every
  push and pull request.
- Tests and contract coverage for the new IAM wire methods, local render
  engine, audit verify goldens, fleet/dashboard-link commands, and publish
  wire contracts; `docs/contract.md` regenerated with the new verbs, flags,
  and column sets. The design document, README, and installation docs are
  updated to match the current command surface.
- Fleet commands: `fleet status [name]` and `fleet abort <name> [--rollback]
  [--yes]` against Core's `/v1/workspaces/{workspace}/fleets` routes. Status
  lists Core's `{items, nextCursor, totalEstimate}` envelope with a human
  `total: N · next cursor: <cursor|none>` footer (Core currently returns a
  null `nextCursor`, so the list is single-page) or renders a detail summary
  plus per-cluster table (`CLUSTER, REVISION, WAVE, CONDITION, ACK AGE`).
  Abort prints the cancel/revert plan, confirms (`--yes` skips) and posts
  strict `{"rollback":bool}` with an `Idempotency-Key`; 404/409/503 problems
  render canonically. Core's Fleet view has no wave index, so `WAVE` renders
  `-`; `ACK AGE` is derived from the latest per-cluster condition transition
  time. Server-derived Fleet detail fields, annotations, table cells, and
  abort prompts are sanitized against terminal escape injection.
- Dashboard deep links: `dashboard --link --view VIEW` (or one positional
  view) calls Core `POST /v1/workspaces/{workspace}/dashboard/links` for the
  allowlisted Lens views (`/lens/traces`, `/lens/usage`, `/lens/cost`,
  `/lens/reconciliation`, `/lens/deploy-events`). Prints workspace, view,
  expiry, URL, and the opaque token (or the response object in machine
  output) and opens the URL best-effort on an interactive TTY. The token is
  never parsed or stored; verbose logs redact opaque link tokens in JSON
  `"token"` fields and `slt=` query values.
- Publish Core/Registry contract alignment: all publish-session calls go
  through Core (`POST /v1/workspaces/{ws}/publish/sessions`,
  `GET /v1/publish/sessions/{id}?workspace=<wsName>`,
  `PUT /v1/publish/sessions/{id}/manifest?workspace=<wsName>`, and
  `DELETE /v1/publish/sessions/{id}?workspace=<wsName>`). Session create sends
  the descriptor bytes verbatim with `Content-Type: application/json` and an
  `Idempotency-Key`. After session create, a best-effort deferred DELETE with
  a 5 s timeout cancels any session that exits without a commit (`--dry-run`
  included, plus push/referrer/manifest/commit failures); a successful 201
  commit never cancels, and cancel errors never mask the original error.
  Registry counts publish usage at session create and cancellation does not
  decrement it. The commit request sends `stagingRef` as
  `"<sessionId>#<manifestDigest>"` when a manifest digest is available (Core
  also accepts the plain session ID) with optional `expectedVersion`. The CLI
  validates host-ful `pushPlan.repo` values (including multi-segment paths),
  accepts Core's synchronous `201` `/publishes` response (never `202`), decodes
  and prefers `releaseDigest` (falling back to `digest`), emits the result
  object in `--output json|yaml`, and warns when `policyPending` is true.
  Human post-publish output adds channel tags when available and concise
  validation and verification summaries when the response carries them.
  Publish errors map `422 policy-denied` (`ruleIds`), `422 validation-failed`,
  `409`, `403`, and `503 policy-precheck-unavailable` versus other `503`
  failures to actionable hints. Client cancel tests use Registry's `failed`
  session state.
- Central human-output sanitization: tables, problem rendering, facet footers,
  audit verify diagnostics, inspect verification metadata and referrer lines,
  pull resolution/pull output, fleet detail/annotations, and publish stages,
  summaries, and hints strip ANSI CSI/OSC/DCS/SOS/PM/APC sequences and C0/C1
  controls (including UTF-8 C1); machine JSON/YAML output remains verbatim.
  Publish fixtures and goldens use Registry's `passed`/`failed`
  referral-report statuses.
- Strict C3 validation and digest contract: `registry.LoadBundle` enforces the
  strict descriptor fields, name/SemVer rules, labels/annotations, referral
  buckets, layer allowlist/order/caps, and agent `instructionsDigest`
  verification against the exact uploaded instructions bytes
  (`application/vnd.weftplane.agent.instructions.v1+markdown`). The descriptor
  JSON is serialized once and the exact same bytes are sent in session create
  and pushed as the OCI config blob whose SHA-256 is the manifest config
  digest. Tests assert byte equality and the instruction digest.

### Fixed

- Cluster registration now passes the resolved workspace (`--workspace`,
  `WEFTPLANE_WORKSPACE`, or the context default) to Core as
  `POST /v1/clusters?workspace=<url-escaped name>` for both `cluster register`
  and `agent install`, so Core scopes `maxClusters` to that workspace when
  multiple live workspaces exist. The query is omitted when no workspace is
  resolved for single-workspace compatibility. On Core's `400 validation-failed`
  workspace-scope problem, the canonical problem is rendered and stderr adds a
  suggestion to pass `--workspace <name>`.

### Known limitations

- Fleet `WAVE` renders `-` and `ACK AGE` is derived from the latest
  per-cluster condition transition time because Core's Fleet view exposes no
  wave index or explicit ack timestamp.

## 1.0.7 (2026-12-16)

### Fixed

- `wftctl login` device flow now sends PKCE S256 when the issuer's
  discovery advertises `code_challenge_methods_supported`. The device
  authorization request carries `code_challenge` and
  `code_challenge_method=S256`, and the token poll carries the matching
  `code_verifier`. IdPs that enforce PKCE on the device grant — for
  example Keycloak with `pkce.code.challenge.method=S256` — previously
  rejected the request with `Missing parameter: code_challenge_method`.
  IdPs that do not advertise PKCE receive the request unchanged.
- `wftctl login --print-code` now renders the approval screen immediately,
  before polling, instead of buffering it until login returns, so the
  user code is visible while the flow is pending. No command-contract
  changes (`c10-v1`).

## 1.0.6 (2026-12-12)

### Fixed

- `wftctl login` device flow now honors RFC 8628 §3.5 poll responses.
  The token endpoint reports `authorization_pending`, `slow_down`,
  `expired_token`, and `access_denied` as HTTP 400 with a JSON `error`
  body; the CLI previously treated every non-200 response as a fatal
  transport error, so it aborted on the first `authorization_pending`
  and device-flow login never completed against a compliant IdP (for
  example Dex v2.46). The poll loop now parses HTTP 200 and HTTP 400
  responses through the existing error-code switch, so pending polls
  continue, `slow_down` keeps its 5-second backoff, and expiry/denial
  report their specific errors. Any other status (for example HTTP 500)
  remains a hard error and is never mistaken for a pending poll. The
  PKCE token-exchange path keeps its strict HTTP 200 requirement; no
  command-contract changes (`c10-v1`).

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

## v1.0.3 (2026-12-11)

Feat(cli): simplify bootstrap login and add cluster/agent lifecycle verbs.

### Added

- `login --from-cluster` reads the `weftplane-core-bootstrap` Secret via
  `kubectl` (never printed, never in argv/output), fails with actionable
  guidance when `kubectl` or the Secret is absent, and is mutually exclusive
  with `--bootstrap-token` and incompatible with `--browser`/`--print-code`.
  Bootstrap login 401 responses include guidance, and `--server`/
  `WEFTPLANE_SERVER` auto-creates a context and persists the workspace.
- Cluster lifecycle verbs: `cluster register`, `cluster list`, `cluster
  delete`, `cluster rotate-token`, plus `cluster map-identity|identities|
  unmap-identity` and `agent install|status`. `cluster register` stages the
  one-time bootstrap Secret and platform CA ConfigMap via `kubectl` stdin,
  computes CIDRs and the default StorageClass, prints the helm plan, supports
  `--install` (helm), and writes nothing under `--print`. `rotate-token`
  stages the replacement Secret, and `--chart-version` defaults to `1.0.3`.
  Also adds `--rolebinding-namespaces`, `--platform-kubeconfig`, `--name`/
  `--user` aliases, UUID validation, `shellJoin` hardening, redaction,
  hubPort handling, idempotent installs, and kubeconfig routing.
- Bootstrap login guidance replaces the stale post-login checklist with
  accurate `curl` examples; `docs/contract.md` regenerated.

## v1.0.2 (2026-12-07)

Fix(cli): execute the bootstrap checklist and print the real credentials path.

### Fixed

- Bootstrap login now executes Core's §7.5 checklist instead of printing
  copy-paste steps: it adopts workspace `default` on 409, adopts project
  `default` on 409, and grants the bootstrap admin a workspace-scoped admin
  binding resolved via whoami, all idempotently. It persists the refreshable
  PA session; if the checklist fails it still persists the session, prints
  the error and remaining steps, and exits non-zero. If persistence fails the
  session is revoked best-effort.
- The plaintext-store warning now names the actual credentials path under
  `HOME`/`WEFTPLANE_HOME`. No contract change (`docs/contract.md`
  byte-identical).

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
