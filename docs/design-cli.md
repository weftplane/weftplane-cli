# Weftplane CLI — Design

Status: current — **v1.0.9**, including the additions noted below (IAM, local `render`/`dev apply`, `audit --verify`, publish Core/Registry contract alignment, fleet `status`/`abort`, `dashboard --link`, and Phase 6 release hardening). This document owns contract **C10**, the `wftctl` command contract (§5): command tree, auth, output/exit codes, config, key flows, security, testing, release engineering. Sibling component designs (platform, core, registry, operator, gate, fleet, lens) live in their own repositories.

---

## 1. Purpose

The CLI (`wftctl`, repo `weftplane-cli`) is the platform's primary *human-and-CI* interface: every platform workflow in the platform design (§10) is performable from a terminal with `wftctl` alone. It is a single static Go binary (Go 1.27.4, per `go.mod`) distributed via GoReleaser release archives (per-OS/arch `tar.gz`/zip plus a SHA-256 `checksums.txt`) with a `weftplane` alias script in every archive. The release workflow also publishes cosign-keyless signatures (checksum bundle and image), Syft SPDX 2.3 SBOMs per archive, a multi-arch GHCR image (`ghcr.io/weftplane/weftplane-cli:<tag>` and `:latest`) with a buildx SBOM attestation, and Homebrew/Scoop package metadata (tap `weftplane/homebrew-tap`, bucket `weftplane/scoop-bucket`).

This document owns contract **C10** — the command contract: verb names, flags, output shapes, exit codes, and the client-side behaviors other components rely on (device-flow login per Core §6.1, verification exit codes per Registry §6.2, publish progress per Registry §6.1/Core §6.3). It specifies the device-flow hardening behaviors end to end (anti-phishing notice, ≤ 15-min device-code enforcement, plaintext-store opt-in warning — §6.1), the fleet abort/rollback verbs (§6.6), and deep-link handling (§6.7). The fleet verbs and dashboard link mode are implemented against Core's public contracts.

Positioning rules from the platform design:

- **REST-only consumer:** `wftctl` talks to Core's REST API (C1) and to OCI backends directly only for blob push/pull by digest. Except for the kubeconfig-touching exceptions below, it never receives kubeconfigs, never evaluates policy, and never assembles authorization: Core access JWTs carry `sub`/`typ`/`sid` only (Core §7.1), and workspace context travels via Core. The CLI *renders* authorization outcomes (problem+json, `ruleIds`); it never *decides* them.
- **Standalone operability:** a defined verb subset works with no Core at all (§6.8).
- **Kubeconfig-touching exceptions (two classes):** cluster/agent bootstrap delivery (`login --from-cluster`, `cluster register|rotate-token`, `agent install`) and `dev apply` local development. Each is an isolated, documented code path (with the `dev apply` bypass warning); none is on the deploy critical path.

## 2. Goals and Non-Goals

### 2.1 Goals

| # | Goal |
|---|---|
| G-1 | Every platform workflow performable from `wftctl` alone: the verb set specified in §5.2, delivered release by release (v1.0.0 shipped session, catalog, deploy-lifecycle, governance, config, and meta; v1.0.3 added cluster/agent lifecycle; v1.0.8 added IAM, local `render`/`dev apply`, `audit --verify`, and publish Core/Registry alignment; fleet `status`/`abort` and `dashboard --link` against Core) |
| G-2 | Device-flow login hardened; credentials in the OS keyring by default; token material never logged or passed via argv |
| G-3 | Deterministic output contracts: stable human tables, `--json`/`--yaml`, canonical RFC 9457 problem+json rendering, fixed exit codes (0/1/2) — CI-scriptable and golden-testable |
| G-4 | `inspect --verify` performs *client-side* cosign verification with bundled roots (air-gapped capable) and SBOM diff vs the previous version; the local check is authoritative for the operator at that moment |
| G-5 | Publish UX makes the Core-orchestrated two-phase flow (validating → policy → committed) observable, with referral-validation reports rendered as tables and 409 version-conflicts actionable |
| G-6 | Golden-test harness consumes the Operator (C4) and Gate (C5) fixture packages plus recorded C1/C2 responses; C10 is contract-page-documented |
| G-7 | No telemetry phone-home: update checks are user-initiated only |

### 2.2 Non-Goals

| # | Non-goal | Reason |
|---|---|---|
| NG-1 | Policy evaluation or RBAC decisions client-side | Core resolves authz server-side; the CLI renders decisions |
| NG-2 | Kubernetes access outside the kubeconfig-touching bootstrap/dev exceptions | Core is the sole K8s touchpoint for ordinary verbs |
| NG-3 | Interactive TUI (dashboards, forms) | The Console web UI is the graphical interface; the CLI is a scriptable tool. `dashboard` renders *tables* and mints Console deep links with `--link`, never an embedded UI |
| NG-4 | Self-updating binary | No self-modification (§5.7): `update check` prints instructions; package managers own upgrades |
| NG-5 | A general OCI utility | `pull`/`push` are scoped to Weftplane artifact workflows; use `oras`/`cosign` for anything else |
| NG-6 | Serving as a Go library API | C10 is the CLI contract; the `render` engine is CLI-local in `internal/render` (sharing a library with the Operator is future work) |
| NG-7 | Direct C2/C5/C6/C9 access | Registry §3.7 final access model: CLI reaches C2 *via Core's edge*; spokes are never dialed directly (Core forwards context) |

## 3. Architecture

### 3.1 Process model and transport map

`wftctl` is a single static binary: no daemon, no background processes, no local server. Each invocation is stateless except for the local state in §4. One process per command; long-running modes are explicit (`logs --follow`, `publish` progress).

```
                         ┌──────────────────────────── wftctl (static Go binary) ─────────────────────┐
                         │                                                                            │
   human / CI ──argv────▶│  cmd layer (cobra) ──▶ render layer (tables/json/yaml, problem+json)       │
                         │        │                      ▲                                            │
                         │        ▼                      │                                            │
                         │  client layer:                │                                            │
                         │   ├─ CoreClient   ────────────┤  REST/JSON to Core :8080 (C1; TLS)         │
                         │   │   · Bearer access JWT (15 min, auto-refresh single-flight)             │
                         │   │   · or Bearer wfp_ api token (CI)                                      │
                         │   │   · X-Request-Id echo, traceparent propagation                         │
                         │   ├─ OCIClient    ────────────┤  blob push/pull BY DIGEST to the OCI       │
                         │   │   · platform mode: time-boxed credentials via Core (C2 §3.2)           │
                         │   │   · standalone mode: ambient credential chain (env / docker config)    │
                         │   ├─ VerifyEngine ────────────┤  cosign libgo: bundled Fulcio/Rekor roots,  │
                         │   │   · key path (offline), bundle path (self-contained inclusion proof)   │
                         │   └─ RenderEngine ────────────┤  AgentRelease → children (digest-set),      │
                         │                               │  used by `render` and `dev apply`          │
                         │  store layer: keyring (default) / opt-in plaintext file (§4.2)             │
                         └────────────────────────────────────────────────────────────────────────────┘
                              │                    │                          │
                              ▼                    ▼                          ▼
                    Core REST (C1, :8080)   OCI backend (blobs only)   IdP (Dex / BYO-OIDC)
                    (proxies C2/C5/C6/C9)   (never via Registry)       (device authz / token)
```

Layering rules:

1. **One network dependency per verb.** A verb states which layer it uses (§5.2); verbs never bypass Core to reach Registry/Gate/Lens REST surfaces (NG-7, Registry §3.7).
2. **The `OCIClient` touches only blobs/manifests by digest** (Registry: blob traffic is never proxied through the Registry). Push follows the push plan returned by the publish session (Registry §6.1 step 3–5); pull follows a resolved digest (Registry §3.6: digests are truth).
3. **Token handling is centralized** in the store layer (§4.2): acquisition, refresh single-flight, revocation, redaction. Command code never sees raw token strings in argv or logs (§7).

### 3.2 Component inventory

| Component | Responsibility | Notes |
|---|---|---|
| `cmd/` (cobra) | Verb wiring, flag parsing, completion, TTY detection | One file per verb group; verbs are thin |
| `internal/coreclient` | Generated C1 client + auth middleware (refresh, retry, `Idempotency-Key` on unsafe writes) | Client generated from Core's OpenAPI 3.1 (C1) |
| `internal/registry` | Push-plan execution, digest resolution helpers (via Core-proxied C2 shapes), pull-credential handling | No direct C2 dialing (NG-7) |
| `internal/oci` | OCI 1.1 blob/manifest push+pull by digest; `~/.docker/config.json` + env credential chain for standalone | Reuses oras/crane libraries |
| `internal/verify` | cosign verification (bundle/keyless/key), SBOM fetch+diff, exit-code mapping (§5.4) | Bundled roots from §4.3; `--key` for offline |
| `internal/render` | AgentRelease → child manifests, digest-set; used by `render` and `dev apply` | Implemented port of the Operator C4 renderer (kagent + custom-agent adapters); engine reuse (shared library vs vendored) to be settled with the Operator |
| `internal/store` | Contexts, keyring, plaintext fallback, lockfile, redaction | §4 |
| `internal/output` | Table/json/yaml writers, problem+json renderer, NO_COLOR, terminal-width handling | §5.3 |

### 3.3 Degraded-mode and header handling

The CLI surfaces server-declared degradation explicitly and never silently retries past it:

- `X-Weftplane-Degraded: catalog-only` (Registry §3.7/§6.6, passed through Core's edge): render a one-line banner `warning: registry catalog is degraded (backend unreachable); results are catalog-only and digests are not re-verified against the backend` before results; exit code unchanged.
- `429` with `Retry-After`: non-interactive mode fails with the rendered problem; interactive mode offers a single retry after the headered delay.
- `503 policy-enforcement-absent` (Core §7.9) and `503 policy-precheck-unavailable` (Core §6.3): rendered verbatim with remediation hints; deploy/publish verbs exit 1.
- `Deprecation`/`Sunset` headers: printed once per command run to stderr in interactive mode.

## 4. Data model (local state)

The CLI keeps all state under `~/.weftplane/`, overridable via `WEFTPLANE_CONFIG` (path to `config.yaml`) and `WEFTPLANE_HOME` (state directory root; XDG-style layouts honored via that single knob — no second config tree).

### 4.1 `config.yaml` (contexts and defaults)

```yaml
# ~/.weftplane/config.yaml — the only non-credential local file the CLI reads/writes.
schemaVersion: 1               # bumped on incompatible config changes (§9); CLI refuses newer majors
current-context: dev
defaults:
  output: table                # table | json | yaml (flag --output/-o overrides)
  update-url: https://github.com/weftplane/weftplane-cli/releases/latest  # §5.7; air-gap: set to ""
contexts:
  dev:
    server: https://core.dev.acme.example     # Core REST (C1) base URL
    workspace: acme                           # default workspace for /v1/workspaces/{workspace}/…
    issuer: https://core.dev.acme.example/dex # OIDC issuer used by `login`
    store: keyring                            # keyring | plaintext (plaintext requires §4.2 opt-in)
  prod:
    server: https://core.acme.example
    workspace: acme-prod
    issuer: https://idp.acme.example
    store: keyring
```

Rules: contexts never contain tokens (§4.2); `workspace` is a *default*, overridable per-invocation with `--workspace`; the workspace travels to Core in request paths and Core resolves roles server-side — the CLI stores no role bindings locally and never asserts roles itself. `insecure` TLS skip-verify is **not** a config field: it exists only as the per-invocation flag `--insecure`, which refuses to combine with any verb that sends credentials unless the user also passes `--insecure-ok-i-know` (§7) — misconfigured-TLS exfiltration is a credential-loss vector, not a convenience toggle.

### 4.2 Credentials (keyring-first)

| Item | Where | Keyring entry (`service=wftctl`) | Notes |
|---|---|---|---|
| Refresh token (`wfp_srt_…`) | OS keyring | `refresh/<context>` | **Only** in the OS keychain by default; rotating, 30 d sliding, family-revoked on reuse detection (Core §7.1) |
| Access JWT (15 min) | Memory; cached in keyring (`access/<context>`) to avoid re-login on every invocation | same store | Short-lived; refresh single-flight at ~80% TTL or on 401, under lockfile |
| Api token (`wfp_…`, CI) | **Never persisted by the CLI**; supplied via `WEFTPLANE_TOKEN` env | — | SAs are token-only (no sessions, Core §5.4); prefix-only display |
| Device-flow state | Memory only | — | Nothing about an in-flight login is persisted |

**Plaintext fallback (explicit opt-in):** `store: plaintext` (or `--store plaintext`) writes credentials to `~/.weftplane/credentials` (the `WEFTPLANE_HOME`-resolved location) with mode `0600` (created `0600`; existing files with looser modes are refused and repaired only with `--fix-permissions`). Every invocation that reads or writes the plaintext store prints to stderr, naming the actual credentials path:

```
warning: Weftplane credentials are stored UNENCRYPTED at <WEFTPLANE_HOME>/credentials (opted in via store: plaintext). Consider the OS keyring: wftctl config set store keyring
```

The warning is unconditional — it is not suppressible by `--quiet`, `--output json`, or any flag. CI does not need the plaintext store: CI uses `WEFTPLANE_TOKEN` (§4.2 api-token row). Headless Linux without a Secret Service: the keyring layer is unavailable; the CLI fails with an actionable message pointing at the two supported paths (opt-in plaintext, or api-token env) — it does not silently degrade.

### 4.3 Bundled verification roots and cache

- **Bundled roots:** Fulcio root + Rekor public key (and any custom CA bundle) are embedded in the binary at build time from `weftplane-cli`'s `roots/` directory (mirroring the Registry chart secret `verification-roots`, Registry §9) and overridable per-invocation with `--roots <dir>`. `wftctl version -o json` prints the embedded root fingerprints so operators can audit what their binary trusts.
- **Local cache** (`~/.weftplane/cache/`): pulled manifests/SBOMs keyed by digest (content-addressed, safe to share), completion candidates (§5.6, TTL 60 s), and nothing else. No artifact *content* cache beyond what verify/pull fetched in the same run. Cache is content-addressed by digest so a tampered cache entry cannot masquerade as a different version.

### 4.4 Lockfile

`~/.weftplane/lock` (per-context suffix): a `flock`-style lock held during token refresh so two concurrent `wftctl` processes cannot race the rotating refresh token — the loser of a true race can otherwise trigger the server-side refresh-family revocation. Core's ≤ 30 s reuse-grace window is the backstop, not the design.

## 5. Interfaces and APIs (C10)

### 5.1 Conventions and global flags

These apply to every verb and are part of C10; per-verb sections may add but never contradict them.

| Flag | Values | Effect |
|---|---|---|
| `--context` | context name | Override `current-context` (§4.1) |
| `--workspace` | workspace slug | Override the context's default workspace; travels to Core in the path (roles resolved server-side) |
| `--server` | URL | Override the context's Core base URL (one-shot, e.g. against a test instance) |
| `--output`, `-o` | `table` \| `json` \| `yaml` | Output format (§5.3). `json`/`yaml` imply `--no-color` |
| `--no-color` | — | Disable ANSI styling (auto-off when `NO_COLOR` is set or stdout is not a TTY) |
| `--quiet`, `-q` | — | Errors only on stderr; never suppresses the §4.2 plaintext warning |
| `-v/--verbose` | repeatable | `-v` request/response summaries (redacted, §7); `-vv` adds headers (tokens still redacted to prefix) |
| `--timeout` | duration (default `30s`; `logs --follow`/`--wait` default none) | Per-request client timeout |
| `--insecure` | — | Skip TLS verification — requires companion `--insecure-ok-i-know` and prints a persistent warning (§4.1) |

Identity strings: an artifact reference is `<type>/<name>[@selector]` where `type ∈ {agent,mcp,skill,prompt}` and selector is `@<semver>` (version), `@sha256:…` (digest), or `@<channel>` / `@channel:<name>` (channel). A selector token that parses as SemVer 2.0.0 is a version; anything else is a channel; `@version:`/`@channel:` prefix forms disambiguate explicitly. A release reference is `[namespace/]name` (namespace defaults to the project's namespace or `-n/--namespace`). Channels are resolved **once, at write time** (Registry §3.6); the CLI always prints the resolved digest next to whatever the user typed.

Non-negotiable conventions: errors are RFC 9457 `application/problem+json` rendered per §5.3; unsafe writes send `Idempotency-Key` — the CLI generates a UUIDv7 per logical write and reuses it across interactive retries of the same command; every response's `X-Request-Id` is displayed on failures (`--output json` includes it verbatim) so users can quote it in bug reports; `traceparent` is propagated on outbound calls.

### 5.2 Command tree (full verb list, by availability)

Verb groups are annotated with availability: **v1.0.0** groups shipped in the baseline release; **v1.0.3** added clusters/agent; **v1.0.8** marks additions since v1.0.7; **planned** groups are specified here but are not yet part of the binary. "via" names the contract the verb consumes; CLI verbs **only** appear when the producing doc defines the path — nothing here invents endpoints.

```
wftctl
├─ session — v1.0.0 (auth; server side: Core C1, §6.1)
│  ├─ login                  # device flow (default) | --browser (auth-code+PKCE loopback) (§6.1)
│  │                         #   --bootstrap-token (first-run admin) --issuer --print-code
│  │                         #   --from-cluster (read weftplane-core-bootstrap Secret via kubectl; known exception)
│  ├─ logout [--all]         # DELETE /v1/auth/sessions/{id} + keyring wipe
│  ├─ whoami                 # GET /v1/whoami — principal, bindings, quotas, feature flags
│  └─ sessions list | sessions revoke {<id>|--all}
├─ catalog — v1.0.0 (via Core edge → C2; Registry §3.7, §5.2 #1–4)
│  ├─ search {agent|mcp|skill|prompt} [query]
│  │                         #   --label k=v (repeatable) --curation community|reviewed|verified|featured
│  │                         #   --sig verified --limit N --cursor — table + facet footer
│  ├─ inspect <type>/<name>[@selector] [--verify] [--show-sbom] [--sbom-diff]
│  │                         #   detail: descriptor, README, versions, referrals, verification, curation
│  │                         #   --verify: local cosign (§6.3); --key PATH offline;
│  │                         #   --offline/--roots/--identity require --key; exit codes §5.4
│  ├─ pull <type>/<name>[@selector] [--output-dir DIR]
│  │                         #   resolves to digest (prints it), pulls blobs direct from backend
│  └─ publish {agent|mcp|skill|prompt} --file BUNDLE.yaml
│                            #   --sign --sbom FILE --provenance FILE (Registry §7.6 wiring)
│                            #   --dry-run (validate+referrals only) --yes; progress §6.2
├─ deploy — v1.0.0 (via Core C1: releases/describe/logs; §6.4)
│  ├─ deploy <type>/<name>[@selector] --namespace NS [--project P] [--cluster C]
│  │                         #   --replicas N --values-file F --wait [--timeout 5m]
│  ├─ get agents | get deployments   #   [-n NS] [--all-projects] — C4 printer columns (§6.4)
│  ├─ describe <release> [-n NS]     #   CR + conditions + recent events + AgentDefinition overlay
│  ├─ logs <release> [-n NS] --follow [--since DUR] [--tail N]     #   SSE (Core §5.7) (§6.5)
│  ├─ scale <release> --replicas N [-n NS]                         #   PATCH replicas (Operator §6.2)
│  ├─ rollback <release> [--to-version V | --to-digest D | --revision R] [-n NS] [--dry-run]
│  ├─ render --file release.yaml [--values-file F] [--output-dir DIR | --stdout]  # local render + digest-set
│  │                         #   --puller-image --runtime-image --harness-name --gateway-endpoint
│  └─ dev apply --file … [--kubeconfig K] [--kube-context C]       #   hidden REST-only exception (§6.4)
├─ iam — v1.0.8 (workspace/credential administration; via Core C1)
│  ├─ workspaces create <name> [--display-name S]   # platform-admin scope
│  ├─ projects create <name>                        # active workspace (global --workspace)
│  ├─ bindings grant|list|revoke [<binding-id>] --role R | --custom-role-id ID --subject {user|group|sa}:<id> --scope …
│  ├─ service-accounts create <name> [--description S]
│  └─ api-tokens list | create --sa ID [--name N] [--expires-in DUR] | rotate --sa ID [--token-id ID] | delete <token-id> [--sa ID]
│                            # rotate = CLI-side create+revoke pairing (revokes all existing tokens unless --token-id)
│                            # create|rotate: the new wfp_ token is displayed exactly once in the
│                            #   interactive terminal — never in --output json, logs, or files;
│                            #   thereafter prefix-only (§7)
├─ governance — v1.0.0
│  ├─ audit list [--actor X] [--kind K] [--limit N] [--since T] [--until T] [--cursor C]
│  │                         #   + audit get <event-id>; reads Core C1 /v1/audit — never Lens (Lens §7.6)
│  │                         #   audit verify / audit --verify: GET /v1/audit/verify (PA/AU; §6.7)
│  ├─ approvals list [--status pending|approved|denied|expired|void] [--kind K] [--name N] [--namespace NS] [--page-size N]
│  ├─ approvals decide <approval-id> --approve|--deny [--reason NOTE] [--yes]
│  └─ dashboard [--group-by project|release|day|model] [--limit N] [--since T] [--until T] [--cursor C]
│                            #   + cost|usage|traces|trace <id>|reconciliation subcommands; terminal mode = proxied Lens tables (§6.7)
│                            #   --link --view VIEW mints a short-lived Console deep link via Core (§6.7)
├─ fleet — v1.0.8 (via Core C1 /v1/workspaces/{workspace}/fleets; §6.6)
│  ├─ fleet status [name]    #   list summary, or detail with per-cluster revisions, conditions, ack age
│  └─ fleet abort <name> [--rollback] [--yes]
├─ clusters — v1.0.3 (via Core C1 /v1/clusters; §6.6)
│  ├─ cluster register --name NAME --kubeconfig K [--labels k=v] [--secret-name S] [--install]
│  │                         #   kubectl exception: stages bootstrap Secret + platform CA ConfigMap, prints helm plan;
│  │                         #   --print writes nothing; --install runs helm;
│  │                         #   sends ?workspace=<resolved workspace> when set (quota-scoped registration)
│  ├─ cluster list | cluster delete NAME --yes
│  ├─ cluster rotate-token NAME --namespace NS [--secret-name S] [--kubeconfig K]  # POST /v1/clusters/{name}:rotate-token; stages replacement Secret
│  ├─ cluster map-identity | identities | unmap-identity   # per-cluster k8s principal ↔ platform user mappings
│  └─ agent install --cluster NAME [--wait] | agent status --cluster NAME
│                            #   agent install registers with the same ?workspace= query behavior
├─ config — v1.0.0
│  ├─ context list | context use <name> | context set <name> key=value… | context current
│  └─ config view | config path | config set key=value…
└─ meta — v1.0.0
   ├─ completion {bash|zsh|fish|powershell}
   ├─ version [-o json]                #   global -o/--output; update status is the separate `update check` verb
   └─ update check                     #   user-initiated only (§5.7)
```

Rules binding the tree:

1. **Verb naming is stable C10 surface.** Adding verbs/flags is additive; renaming or changing output shapes of existing verbs requires a C10 minor-version bump and release notes. Exit codes and problem rendering are never verb-specific except where this doc specifies (§5.4).
2. **`deploy` resolves before writing.** The CLI resolves any version/channel selector → digest via Core (C2 #11 `resolve` shape through the edge) and sends the digest-pinned body (Core §5.3 `DeployRequest.artifact.digest`, pattern `^sha256:[a-f0-9]{64}$`); the resolved digest is echoed in the confirmation prompt. `--cluster` applies to agent releases and is passed through unchanged as `target.cluster`; Core currently rejects a non-empty `target.cluster` for agent releases with `422 validation-failed` and writes no AgentRelease because Fleet placement routing is not yet implemented, and the CLI surfaces that problem canonically (Core §5.3). For MCP releases `deploy mcp --cluster` is refused locally by the CLI (unchanged behavior).
3. **`--wait`** polls `describe` (conditions, C4 §4.11) at 2 s backoff to 10 s until `Ready=True` or timeout; renders condition transitions as progress lines; on timeout exit 1 with the last observed conditions. `deploy` without `--wait` prints the release name + digest and exits 0 once Core returns 201.
4. **Destructive verbs require confirmation** (`--yes` skips; skipped in `--output json` non-TTY mode *only* when `--yes` is passed — scripts must be explicit): `deploy` (over an existing release), `rollback`, `cluster delete`, `fleet abort`, `api-tokens delete`. Confirmation prompts show the resolved digest and target namespace/cluster.

### 5.3 Output contract: tables, `--json`/`--yaml`, problem+json rendering

- **Human tables (default on TTY):** stable column sets per verb — `get agents` mirrors the C4 printer columns (`NAME`, `NAMESPACE`, `ARTIFACT` (repo@short-digest), `VERSION`, `ADAPTER`, `READY`, `AGE`, Operator §4.2); `search` ends with a facet footer (counts per curation/type/label). Column widths respect terminal width; over-long cells truncate with `…` and the full value is in `--output json`. Tables never truncate digests below 12 hex chars (`sha256:abcd…` style with the full digest one line below in interactive mode). Reference shapes:

```
$ wftctl get agents
NAME                NAMESPACE   ARTIFACT                       VERSION   ADAPTER   READY   AGE
sre-assistant-prod  ai-agents   ghcr.io/acme/…/sre-assistant@9f2c…   1.2.0     kagent    True    3d
  digest sha256:9f2c88…full
triage-bot-prod     ai-agents   ghcr.io/acme/…/triage-bot@01ab…      0.3.1     custom    False   5m

$ wftctl search agent "sre" --label kubernetes
NAME            TYPE    CURATION   SIG        VERSION   WORKSPACE
sre-assistant   agent   verified   verified   1.2.0     acme
sre-playbook    agent   community  unsigned   0.9.0     (shared)

facets: curation community=4 reviewed=2 verified=1 · label kubernetes=7 · type agent=7
```

`READY` renders the `Ready` condition truth (C4 §4.11) with `Unknown` for absent conditions — never a blank. `WORKSPACE` shows `(shared)` for platform-shared artifacts and is omitted in `--output json` unless set.
- **`--output json|yaml`:** the verb's *result object* (not a wrapped envelope), UTF-8, sorted keys, `requestId` included when the response carried one. Streaming verbs (`logs --follow`) emit newline-delimited JSON events in the SSE payload shape (Core §5.7: `{"offset":…,"ts":…,"line":…}`) plus `status`/`error` events verbatim. Machine output must be stable for golden tests: no timestamps the server did not send, no ANSI, no width truncation.
- **Human-output sanitization (central):** server-derived strings rendered in human output pass through `output.Sanitize` before display, stripping ANSI CSI/OSC/DCS/SOS/PM/APC sequences and C0/C1 control characters (including UTF-8-encoded C1 controls); tables, problem renderers, facet footers, audit verify diagnostics, inspect verification metadata/referrer lines, pull resolution/pull output, fleet detail/annotations, and publish stages/summaries/hints all use it. Machine JSON/YAML output is emitted verbatim.
- **problem+json rendering (canonical):** RFC 9457 bodies render as

```
error: Policy pre-check denied [policy-denied]
  deploy blocked by policy 'require-signed-artifacts'
  ruleIds: gate.signing.require-cosign, gate.sbom.required
  requestId: req_01HV8…
```

— `title` (+ `type` slug in brackets) on line 1, `detail` next, extension members (`ruleIds` as a list, `details`) indented, `requestId` last. With `--output json`, the problem body is emitted **verbatim** on stdout and the exit code still applies (§5.4) so CI can parse `type` URIs directly. Unknown/`text/plain` error bodies render with the status code and body text plus the request id — never swallowed.

- **Referral-validation report** (`weftplane.referral-report.v1`, Registry §5.1): rendered as a table (`#`, `KIND`, `NAME`, `REQUESTED`, `STATUS`, `RESOLVED DIGEST` or `DETAIL`); statuses colored `resolved`=ok, `missing`/`missing-version`/`digest-mismatch`/`tombstoned`=red, `external`=dim. This rendering is golden-tested (Registry §8 "machine-parsed by `wftctl` goldens").

### 5.4 Exit-code contract

Generalized from Registry §6.2 (which fixes `inspect --verify`: 0 verified / 1 verification failed / 2 unsigned) and applied uniformly across C10:

| Code | Meaning | Examples |
|---|---|---|
| **0** | Success — the command completed and the outcome is positive | any verb; `inspect --verify` with a valid signature |
| **1** | Failure — an error occurred | auth failure, 4xx/5xx problem (incl. `422 policy-denied`, `deploy` `422 policy-pending`, `409 version-conflict`, `503` degraded-refusals), network/TLS error, invalid input, **signature invalid / tampered artifact** (Registry §6.2 "verification failed") |
| **2** | Completed, negative trust outcome that is not an error — reserved for verification | `inspect --verify` on an **unsigned** artifact (Registry §6.2: actionable message pointing at the artifact's verification endpoint); a `--verify`-bearing verb whose subject has no signature |

Rules: exactly one process exit code per run; `--json` output does not change exit codes (the problem body / verification-result object is printed, code unchanged); exit 2 always comes with actionable stderr (`this artifact is unsigned — verification metadata: <verification endpoint>`); any *unexpected* internal panic exits 1 with a redaction-safe message (§7) and prints the request id if one exists. This table is the C10 normative exit-code contract; Registry §6.2 remains the source for the verify triple (0/1/2 as cited above).

### 5.5 Config file, environment variables, precedence

| Source | Order (lowest→highest) |
|---|---|
| `config.yaml` defaults + current context (§4.1) | 1 |
| Context fields of the selected context | 2 |
| Environment variables | 3 |
| Command-line flags | 4 |

| Variable | Replaces |
|---|---|
| `WEFTPLANE_HOME` | `~/.weftplane` state root |
| `WEFTPLANE_CONFIG` | path to `config.yaml` (default `$WEFTPLANE_HOME/config.yaml`) |
| `WEFTPLANE_CONTEXT` | `current-context` |
| `WEFTPLANE_SERVER` | context `server` |
| `WEFTPLANE_WORKSPACE` | context `workspace` |
| `WEFTPLANE_TOKEN` | credentials entirely — `wfp_` api token for CI (§4.2); **the only sanctioned non-interactive path** |
| `WEFTPLANE_LENS_TOKEN` | Lens query credentials (used by `dashboard`) |
| `WEFTPLANE_LENS_URL` | `lens-url` on the context (Lens query endpoint used by `dashboard`) |
| `WEFTPLANE_OUTPUT` | `defaults.output` |
| `WEFTPLANE_UPDATE_URL` | `defaults.update-url` (set `""` to disable, air-gap) |
| `NO_COLOR` | color |

`wftctl config view` prints the *effective* configuration (all sources merged, credentials never included — only their store type and, for api tokens, the prefix). Precedence conflicts are debuggable via `-vv` which logs which source supplied each setting (values of credential-bearing variables never logged).

### 5.6 Shell completion

- `wftctl completion bash|zsh|fish|powershell` emits cobra-generated scripts; install instructions per shell in the docs site.
- **Dynamic completion** (cobra `ValidArgsFunction`): context names (local, instant), verb-specific nouns — artifact `type/name` via `search` (limited to 50, `--limit` respected), release names via `get agents` projection, workspace/project names, cluster names, approval ids. Dynamic completion runs **read-only verbs only**, with a 2 s hard timeout, results cached in `~/.weftplane/cache/` (TTL 60 s, §4.3); on any error it fails **silently** (empty candidates), never blocking the shell, never leaking an error modal. Completion requests are skipped when no credentials are configured — a check that reads store-type metadata only and never opens a credential store.
- Completion processes never read credential stores: candidates come from the §4.3 cache; the "credentials configured" check reads store-type metadata only; the plaintext file is never opened by `__complete` — no §4.2 warning is generated for it to discard. The §4.2 plaintext warning is unconditional on any plaintext-store READ (§4.2); completion processes perform none. Test: `__complete` against a plaintext-configured context performs zero plaintext-file reads.

### 5.7 `wftctl version`, compatibility matrix, update check

- `wftctl version` prints: binary version (SemVer, from GoReleaser ldflags), git commit, Go toolchain version, OS/arch, embedded verification-root fingerprints (§4.3). `-o json` emits the same as a stable object:

```json
{
  "version": "1.0.0",
  "commit": "9f2c88e3",
  "go": "go1.25.4",
  "platform": "darwin/arm64",
  "expectsCore": { "minMinor": 3, "maxMinor": 5 },
  "verificationRoots": { "fulcio": "sha256:309a…", "rekor": "sha256:77be…" },
  "contractVersion": "c10-v1"
}
```

`contractVersion` is the C10 minor the binary implements (§5.2 rule 1); scripts may pin against it.
- **Compatibility matrix reporting:** the binary embeds a static `maxSupportedCoreMinor`/`minSupportedCoreMinor` pair (the N-2 window) and a kagent/protocol pin table where relevant. The CLI compares against server build info when available — server-side version introspection is not yet part of Core's API; until it lands, `version` prints the CLI's expectations only. On detected mismatch (once available), every command prints one warning line: `warning: wftctl 0.x expects Core 0.y–0.z; server reports 0.w — see the compatibility matrix`, never fails the command.
- **Update check — no phone-home:** `wftctl update check` performs a single user-initiated HTTPS GET to `defaults.update-url` (GitHub releases latest); nothing is sent except the request itself (no telemetry, no machine id); **no automatic/background checks ever run**. It prints the outcome (up to date, or the newer release to download from the GitHub releases page) — it never self-modifies the binary (NG-4). Air-gapped installs set `update-url: ""` (`wftctl config set defaults.update-url=""`, or `WEFTPLANE_UPDATE_URL=""`) and the verb exits 0 with `update checks disabled`.

### 5.8 The C10 contract page

`make contract-page` generates `docs/contract.md` in `weftplane-cli` from the cobra command tree: every verb, flag, output column set, and exit code, as a static page. This page is the C10 artifact other docs may cite (Registry §8 golden-tests against it). Regenerated in CI on every docs change; a PR that changes command behavior without regenerating it fails CI.

## 6. Key flows

### 6.1 — Login: device flow, browser+PKCE, bootstrap token

The device-flow hardening behaviors are specified here as binding requirements: the anti-phishing notice, the ≤ 15-min device-code lifetime, and the plaintext-store opt-in warning.

```
wftctl                        IdP (Dex / BYO-OIDC)              Core (C1)
  │ POST /device_authorization │                                │
  │  + PKCE S256 when the IdP  │                                │
  │  advertises it             │                                │
  ├───────────────────────────▶│ device_code, user_code,        │
  │  check expires_in ≤ 900 s  │ verification_uri(+complete),   │
  │  (refuse otherwise)        │ interval                       │
  │◀───────────────────────────┤                                │
  │ render approval screen (§ below)                            │
  │ open browser to verification_uri_complete (TTY) or print it │
  │ poll token endpoint per interval (exponential on slow_down) │
  ├───────────────────────────▶│ id_token (JWT)                 │
  │ POST /v1/auth/sessions {id_token} ─────────────────────────▶│ verify via JWKS, JIT-provision,
  │                                                             │ group sync, mint session
  │◀─ access JWT (15 min) + wfp_srt_ refresh ───────────────────│ (Core §6.1 steps 1–4)
  │ store per §4.2 (keyring default); print session summary     │
```

**Approval screen (the anti-phishing surface):** `wftctl login` renders, verbatim and unstyled:

```
Weftplane login — context 'prod' → https://core.acme.example
Open:  https://idp.acme.example/device (code: BXYZ-TQPK)
This code expires in 14 minutes.

SECURITY NOTICE: Weftplane will never ask you to approve a login you did not start.
If you did not run 'wftctl login' yourself, do not approve this request — close this page.
```

The notice text is fixed — it is not translatable or localizable — so it stays greppable in security training. The `verification_uri` is used **exactly** as returned by the IdP (never reconstructed from parts — RFC 8628 §3.2 and anti-phishing: a malicious `verification_uri` from the IdP response is the IdP's responsibility, but the CLI must not "helpfully" normalize it). `--print-code` renders the same block immediately, before polling starts, without attempting to open a browser (SSH/headless), so the user code is visible while the flow is pending.

**Device-flow PKCE:** when discovery advertises `code_challenge_methods_supported` containing `S256`, the device authorization request carries `code_challenge` and `code_challenge_method=S256`, and the token poll carries the matching `code_verifier`. This is required by IdPs that enforce PKCE on the device grant (for example Keycloak with `pkce.code.challenge.method=S256`); against such a client, omitting PKCE fails with `Missing parameter: code_challenge_method`. IdPs that do not advertise PKCE receive the request unchanged.

**Device-code lifetime:** the CLI reads `expires_in` from the device-authorization response and **refuses to proceed if `expires_in` > 900 s**, printing the offending value and the issuer — an IdP configured with longer-lived device codes violates the platform's device-flow requirements and the login cannot paper over it. Polling stops at expiry with exit 1 and a message pointing at re-running `login`; `interval` is honored with exponential backoff on `slow_down`/`authorization_pending` per RFC 8628 §3.5.

**Browser alternative — `--browser` (authorization-code + PKCE, loopback):** for same-machine logins where device flow's copy-the-code UX is friction:

1. The CLI binds a listener to `127.0.0.1` (or `[::1]`) on an **ephemeral port**, loopback interface only, single connection.
2. It sends `authorization_code` + `code_challenge` (**PKCE S256**), `state` (random 128-bit), `nonce`, and `redirect_uri=http://127.0.0.1:<port>/callback`.
3. **Loopback-redirect binding:** the exact registered loopback URI pattern is used; the CLI verifies the OAuth `error`/`code` parameters arrive on its own listener, that `state` matches (CSRF), and rejects any redirect mismatch, wildcard host, or non-loopback address.
4. **Code-interception defense:** PKCE S256 means a stolen authorization code is useless without the verifier, which never leaves the process; the verifier has ≥ 128 bits of entropy; the authorization response is exchanged server-to-IdP directly (no fragment tokens — implicit flow is never used).
5. **Session fixation:** a fresh `nonce` per login is included in the request and checked in the returned ID token before it is exchanged at Core (`/v1/auth/sessions`); tokens are never accepted from URL fragments; the listener serves exactly one response and exits.
6. If the loopback bind fails (no browser context), the CLI falls back to device flow with a notice — it never downgrades to anything weaker than device flow.

**Session lifecycle after login:** the CLI holds the Core session (access JWT 15 min, `wfp_srt_` refresh rotating) per Core §7.1, refreshes single-flight under the §4.4 lockfile, and treats a refresh `401` indicating reuse-detection as an event to surface loudly: `your session was revoked (refresh token reuse detected) — all sessions in this family were logged out; re-run wftctl login`. `logout` revokes via `DELETE /v1/auth/sessions/{id}` then wipes the keyring entries; `--all` iterates the session list (Core §5.2).

**Bootstrap login (`--bootstrap-token`):** `wftctl login --bootstrap-token …` accepts the token via **stdin or prompt only** (never argv — §7 argv hygiene) and exchanges it at `POST /v1/auth/bootstrap/session`; the resulting platform-admin session is used to **execute** the first-run checklist (Core §7.5): create workspace `default` (adopting it if it exists), create project `default` in that workspace (same adopt-if-exists), and grant the workspace-scoped admin role to the bootstrap admin (`user:bootstrap-admin`, idempotent); the CLI refuses nothing beyond what Core enforces. The platform-admin session is a full refreshable session (Core mints a refresh token) and is **persisted like any login** (§4.2) — it is the working admin credential in clusters without an IdP; `wftctl logout` revokes it. On success the CLI prints the created resources and `bootstrap complete; admin session stored — wftctl whoami to verify, wftctl logout to end it`. On a checklist step failure the CLI persists the session, prints the error and the remaining checklist steps, and exits non-zero so the run can be completed manually. If persistence itself fails, the session is revoked best-effort — it would otherwise dangle with no local handle. The bootstrap token remains single-use (Core §7.5); a re-run requires a fresh token.

**Group-derived access caveat (surfaced by the CLI):** `login` output includes `IdP-group membership takes effect at your next login — access changes mid-session do not apply until re-login` — group claims are evaluated at session creation only.

### 6.2 — Publish: two-phase orchestration UX

`wftctl publish` drives the Core-orchestrated flow (Registry §6.1, Core §6.3) and renders its observable stages. The CLI calls **Core only** (never Gate, never Registry directly — Registry §6.1 step 1: "calls **Core** (never Gate directly — §3.7)"):

```
wftctl publish agent --file agent.yaml --sign-key cosign.key --sbom sbom.spdx.json --provenance provenance.json
  * bundle built descriptor 4194 B, 3 layers, 65536 B total
  * validating   shape ok, referrals resolved
  * pushed       ghcr.io/acme-corp/agents/weftplane/agent/sre-assistant:v1.2.0 (staged)
  * signed       cosign simple-signing envelope (.sig referrer)
  * pushed       sbom attached as referrer
  * pushed       provenance attached as referrer
  * validated    manifest reconciled, session validated
  * committed    sha256:9f2c…
published sre-assistant@1.2.0 (digest sha256:9f2c…)
channel tags: channel-stable
validation: referrals passed · labels kubernetes
verification: cosign verified · sbom present · provenance verified · scan: 0 critical, 0 high · verifiedAt 2026-11-17T00:00:00Z
policy state: wftctl inspect agent/sre-assistant@1.2.0
```

Stage mapping (each stage maps to a defined server step — no invented endpoints). Implementation status: the CLI implements local strict C3 bundle build, Core-mediated session create (`POST /v1/workspaces/{ws}/publish/sessions`), direct OCI push to the host-ful `pushPlan.repo`, manifest reconciliation through Core (`PUT /v1/publish/sessions/{id}/manifest?workspace=<wsName>`), session cancellation through Core (`DELETE /v1/publish/sessions/{id}?workspace=<wsName>`), and Core's synchronous `POST /v1/workspaces/{ws}/publishes` (201 including `policyPending: true`). After a successful session create, the CLI tracks whether the session was committed and defers a best-effort cancel with a short timeout whenever the command exits without a commit — covering `--dry-run`, push/referrer/manifest/validation failures, and `/publishes` errors. A successful 201 commit never triggers cancel, and a cancel error is ignored so the original failure is never masked. Registry counts publish usage at session create and cancellation does not decrement it; no CLI-side adjustment is possible. Session status reads, when used, go through Core via `GET /v1/publish/sessions/{id}?workspace=<wsName>`; session create requests carry an `Idempotency-Key` and JSON `Content-Type` with the descriptor body sent verbatim, and manifest/cancel/commit requests carry an `Idempotency-Key`. The CLI never calls Registry publish-session routes directly (Registry accepts session writes only from its `core`/`gate` service identities, enforced server-side).

1. **Build (local):** assemble descriptor + layers per strict C3 (Registry §3.4/§3.5: name/SemVer, labels, annotations, referral buckets, tool/MCP/skill/prompt fields, layer allowlist/order/caps). Agent bundles require `layers.instructions`; the CLI computes `spec.instructionsDigest` as `sha256:<hex>` over the exact uploaded instructions bytes (`application/vnd.weftplane.agent.instructions.v1+markdown`) and rejects a missing layer or mismatched digest before creating a session. The descriptor JSON is serialized once; those exact bytes are sent in session create and pushed as the OCI config blob whose SHA-256 is the manifest config digest. Local pre-checks also refuse secret-shaped descriptor keys (§7.3).
2. **Session create → `validating`:** the CLI calls Core `POST /v1/workspaces/{ws}/publish/sessions` with a raw body `{type, name, version, descriptor, channels?}` (Core proxies it without re-marshaling), which returns the Registry session + validation report + **push plan**. `pushPlan.repo` is host-ful (for example `ghcr.io/acme-corp/<ns>/weftplane/<type>/<name>`) and may contain multiple path segments; `pushPlan.versionTag` is `v<version>`. The CLI validates that `pushPlan.repo` is host-ful before pushing. `--dry-run` stops here: render the report and exit (exit 0 if validation passed, 1 with the failure table otherwise); the uncommitted session is cancelled best-effort by the deferred DELETE.
3. **Push (direct to backend):** push config (the exact descriptor bytes) → layers → manifest in the C3 push order (Registry §3.4), then tag; the CLI prints byte progress for layers > 1 MiB. Blobs are pushed **directly to the backend** — never through Core or Registry. `--sign`/`--sbom`/`--provenance` push referrers before reconciliation.
4. **Validate → policy → committed:** after push/referrers, the CLI calls Core `PUT /v1/publish/sessions/{id}/manifest?workspace=<wsName>` with `{"manifestDigest":"sha256:..."}` and expects the session to return `state: validated` (session status reads use `GET /v1/publish/sessions/{id}?workspace=<wsName>`). It then calls Core's orchestration `POST /v1/workspaces/{ws}/publishes` with `{type, stagingRef}` — `stagingRef` is `"<sessionId>#<manifestDigest>"` when a manifest digest is available (Core also accepts the plain `<sessionId>`; the digest-qualified form commits reliably) — plus `expectedVersion` when set. Core runs Gate's publish pre-check in parallel, commits through Registry, and synchronously returns `201 PublishResponse` (`sessionId`, `artifactId`, `versionId`, `version`, `digest`, `releaseDigest`, `policyState`, `policyPending`, optional `decisionId`/`verification`/`validation`); it never returns `202` for pending policy. The CLI prints/emits `releaseDigest` (falling back to `digest`, then the local manifest digest) and warns when `policyPending` is true: `warning: policyPending=true — committed while the Gate pre-check was unavailable; deploy and curation are blocked until a publish decision exists` — exit 0 (the publish succeeded). Deny → render `422 policy-denied` with `ruleIds` and the policy report, exit 1 (Core §6.3: "the publisher receives the policy report, not an internal error"). Gate unreachable with fail-closed settings → `503 policy-precheck-unavailable`, exit 1; mapped errors also include 422 validation-failed, 409 conflict, 403 forbidden, and other 503 dependency failures, each with a CLI hint.
5. **Post-publish:** human output prints the preferred digest, then `channel tags: channel-<name>, …` when channel tags are available (from the response's validation/report/push plan, falling back to the bundle's channels), then concise `validation:` (referrals status/failures, labels) and `verification:` (cosign, SBOM present/absent, provenance, scan counts, verifiedAt) summary lines whenever the response carries that metadata (Registry §5.1). `--output json|yaml` emits the publish result object (`sessionId`, `artifactId`, `versionId`, `version`, `digest`, `releaseDigest`, `policyState`, `policyPending`, `decisionId`, `verification`, `validation`) verbatim without the human summary lines. Asynchronous hooks (cosign/SBOM/scan, Registry §6.1) are *not* awaited — `inspect --verify` is the way to check locally (§6.3).

**409 `version-conflict` handling:** the problem body carries the existing digest (Registry §5.2 error model); the CLI renders:

```
error: version-conflict [registry/version-conflict]
  agent/sre-assistant 1.2.0 already exists with digest sha256:7aa1…; versions are immutable
  → bump version in agent.yaml, or pull the existing artifact: wftctl pull agent/sre-assistant@1.2.0
  requestId: req_01HV9…
```

exit 1. The CLI never suggests `--force` (immutability is not configurable).

**`--sign`/`--sbom`/`--provenance` (Registry §7.6):** `--sign` invokes cosign (keyless with bundled roots, or `--sign-key PATH` for air-gapped key-based signing) over the manifest before the push stage; `--sbom`/`--provenance` attach attestation layers per C3. These are convenience wiring of the publisher supply-chain steps — signature *requirements* remain Gate policy, not CLI validation.

### 6.3 — Discover and inspect (`inspect --verify`, `pull`)

```
wftctl inspect agent/sre-assistant --verify
  sre-assistant 1.2.0 (sha256:9f2c…) · curation: verified · publisher: acme
  verification (recorded): cosign verified · SBOM present · scan: 0 critical, 0 high (2 d old)
  local cosign verify … ✓ bundle path, Fulcio chain OK, Rekor inclusion OK (offline-capable)
  SBOM diff vs 1.1.4: +3 packages added, −1 removed, 0 versions changed
```

- **Metadata leg (via Core edge → C2 #2/#4):** descriptor, versions, referrals, verification row, curation history. `X-Weftplane-Degraded` banner applies (§3.3).
- **Local verify leg (authoritative for the operator at that moment — Registry §6.2):** pull manifest (+signature bundle) **by digest** direct from the backend with time-boxed pull credentials (C2 #12 via Core); run cosign **in-process** (Go cosign libraries — no shelling to a `cosign` binary): bundle path (self-contained inclusion proof) preferred; keyless path verifies against the **bundled** Fulcio/Rekor roots (§4.3) — air-gapped verification works with zero network beyond the backend; `--key PATH` verifies against an operator-supplied public key with no network at all (Registry §7.1 path 4). Identity SAN checks follow Registry §7.1 step 3 (declared authors / workspace identity regex) and are printed on success.
- **`--sbom-diff`:** fetch the SPDX 2.3 SBOM attestation for the target digest and the previous version's, and render an added/removed/changed package table (Registry §6.2 "SBOM diff vs the previously pinned version"). The "previous version" is the highest version below the target (C2 #3 version list); `--sbom-diff-from <ver>` overrides. If either SBOM is absent: print `sbom: not present for <ref>` and continue (absence is a *recorded fact* — Registry §7.1; whether it matters is policy, not CLI).
- **Exit codes (Registry §6.2, §5.4):** `0` verified; `1` verification failed (invalid signature, chain/Rekor/identity failure, digest mismatch between fetched and requested — a pulled-but-tampered layer is a hard 1 with the offending digest); `2` unsigned, with the actionable message pointing at the artifact's verification endpoint. Without `--verify`, `inspect` is a metadata read: exit 0/1 only.
- **`pull`**: resolves any selector → digest (printing the resolution), pulls manifest+layers by digest to `--output-dir` (default `./<type>/<name>/<version>`), verifies each blob's digest against the manifest (tamper → exit 1), refuses tombstoned content with the `410` reason rendered (Registry §5.2). In standalone mode (§6.8) credentials come from the ambient OCI chain.

### 6.4 — Deploy, scale, rollback

All three verbs are thin clients over Core C1 (Core §6.4); the CLI renders decisions and conditions, decides nothing (§2.2).

- **`deploy`** → `POST /v1/workspaces/{ws}/releases` with the Core §5.3 `DeployRequest` shape: `project`, `artifact {type, name, digest, version?}`, `target {cluster?, replicas}`, `values` (plain data or `secretKeyRef`; the CLI passes the values file through unmodified and Core/CEL reject secret-shaped fields with `422`). Resolution rule: any `@version`/`@channel` selector is resolved → digest **before** the POST (via Core); the confirmation prompt shows `sre-assistant@1.2.0 → sha256:9f2c… (channel stable resolved 2026-11-17T10:00:00Z)`. The digest body field is the only identity sent (umbrella §5.1 rule 1). Deny at Core's pre-check → `422 policy-denied` + `ruleIds` rendered, exit 1; `422 policy-pending` (Core §6.4) rendered with the publish-pending explanation and exit 1; `503 policy-enforcement-absent` (Core §7.9) rendered with the operator-action hint. Success output:

```
$ wftctl deploy agent sre-assistant:1.2.0 --namespace ai-agents
resolve  sre-assistant:1.2.0 → sha256:9f2c… (version pin)
create   release sre-assistant-prod in acme/ai-agents … accepted
policy   allowed — decision gate-dec-01HB… (pre-check; admission is authoritative)
ready in 4.2s — kagent adapter, 1/1 replicas
release: sre-assistant-prod · digest sha256:9f2c… (full above)
```

The `policy` line renders the pre-check decision id when Core returns one and always carries the parenthetical that admission is authoritative (Core §6.4) — the CLI never lets a user mistake the pre-check for the enforcement point.
- **`get agents`** lists releases via Core (`GET …/releases`) rendering the C4 printer columns (§5.3); **`get deployments`** lists rendered child workloads by projecting each release's `status.children[]` + `endpoint` (C4 §4.2 status) client-side — **no new C1 endpoint is required**; a server-side aggregated view is future work, only if the Console needs parity.
- **`describe <release>`** → `GET …/releases/{ns}/{name}/describe` (Core §5.2): renders the CR spec, `conditions[]` (with `observedGeneration` sanity — a stale generation is flagged `status: stale (observedGeneration 3 < generation 4)`), recent events, the related `AgentDefinition`, and the `agents.weftplane.io/decision-id` annotation when Gate wrote one (C4 §4.0; written post-admission by Gate's controller). `-o json` emits the describe payload verbatim.
- **`scale`** → `PATCH …/releases/{ns}/{name}` `replicas` (Core §5.2; Operator §6.2: no new release object); `--wait` reuses the deploy poll loop.
- **`rollback`** — **the CLI keeps no local history**. Rollback resolves the target digest from Core's release timeline (`GET …/releases`, prior revisions per Core §6.4) and issues a **new** `POST /releases` with the previous digest — never an in-place mutation (Operator §6.3). `--to-version`/`--to-digest` select explicitly; `--revision N` selects the Nth prior release revision from the timeline; bare `rollback` targets the immediately previous *ready* revision and prints which one it chose. `--dry-run` prints the would-be new release. Both old and new releases coexist until the caller deletes one (Operator §6.3) — the CLI prints that fact.
- **`render`:** renders a release file to child manifests plus the deterministic digest-set (§3.2) using the local Operator-compatible engine (`kagent` default and `custom-agent` adapters). Inputs may include the AgentRelease, its AgentDefinition, SubAgent/AgentSkill/AgentPrompt/MCPArtifact objects, and ConfigMaps; `--values-file` overlays `spec.values`; `--output-dir DIR` writes one YAML manifest per child plus a digest-set file, `--stdout` emits the multi-document stream, and JSON/YAML machine output carries the result without embedded objects. `render` and `dev apply` are pure local and do not load CLI config, credentials, or a Core client, so malformed config cannot block them.
- **`dev apply`:** renders local CR YAML through the same engine as `render` and server-side-applies the children with `kubectl apply --server-side --field-manager=weftplane-operator --force-conflicts` (optional `--kubeconfig`/`--kube-context`) — for local development only. Every run prints `warning: dev apply bypasses Core — no RBAC, no policy, no audit (REST-only exception); never use against shared clusters`. It is one of the kubeconfig-touching exception paths, lives behind the hidden `dev` noun, and is excluded from `wftctl --help` one-liners' first screen.

### 6.5 — `logs --follow`

Per Core §5.7, the CLI is the **SSE-over-HTTP/2** consumer:

1. `GET /v1/workspaces/{ws}/releases/{ns}/{name}/logs` with `Accept: text/event-stream` (+ `?follow=true&since=<RFC3339|duration>` mapping from `--follow`/`--since`). Auth is the normal `Authorization: Bearer` (no ticket needed — that is the WebSocket/Console path).
2. Framing: `event: log` → `data: {"offset":…,"ts":…,"line":…}` rendered as `<ts> <line>`; `event: status` → progress-line (agent connection state); `event: error` → problem+json rendered per §5.3, stream ends exit 1.
3. **Reconnect:** on stream drop, reconnect with `Last-Event-ID: <last offset>`; Core replays from the 256 KiB resume buffer (Core §5.7) — gaps beyond the buffer print `warning: log gap between offset X and Y (buffer exhausted)` and continue live. Reconnects backoff 1 s→10 s, 5 attempts, then exit 1.
4. **`--tail N`:** best-effort within Core's resume buffer — the CLI connects, reads the buffer replay, prints the last N lines, then (with `--follow`) continues live; if the buffer holds fewer than N lines it prints all available plus the gap warning. Deeper tailing requires server-side support; CLI-side behavior is fixed as best-effort-with-notice.
5. Without `--follow`: print available lines and exit 0. Log requests are audited server-side — nothing for the CLI to do, but `--verbose` surfaces the request id so users can correlate with `wftctl audit`.

### 6.6 — Fleet and cluster lifecycle

The `clusters` and `agent` groups shipped in v1.0.3; `fleet` ships in v1.0.8 against Core's C1 routes: `GET /v1/workspaces/{workspace}/fleets`, `GET /v1/workspaces/{workspace}/fleets/{name}`, and `POST /v1/workspaces/{workspace}/fleets/{name}:abort`.

- **`cluster register`** (a kubeconfig-touching exception): the operator runs `wftctl cluster register --name prod-west --kubeconfig ~/.kube/config` after `POST /v1/clusters` returned the **one-time** bootstrap token (Core §6.6: token shown once, hashed server-side). Registration is quota-scoped by the resolved workspace — global `--workspace`, `WEFTPLANE_WORKSPACE`, or the context default — which the CLI sends as `POST /v1/clusters?workspace=<url-escaped name>` when non-empty (the query is omitted when no workspace is resolved, preserving single-workspace behavior) so Core scopes `maxClusters`. If Core returns `400 validation-failed` for missing workspace scope on a multi-workspace server, the canonical problem is rendered and stderr adds `suggestion: workspace scope is required for cluster registration — pass --workspace <name> (or set WEFTPLANE_WORKSPACE)`. The CLI stages the token as a Secret — default name `weftplane-bootstrap` (key `token`), `--secret-name` override — in the agent's install namespace via `kubectl` stdin, copies the pinned platform CA into a ConfigMap, computes the apiserver/hub CIDRs and default StorageClass when omitted, and prints the helm plan. `--install` runs `helm upgrade --install` (forwarding `--kubeconfig` and `--platform-kubeconfig`); `--print` writes nothing. The token is **never echoed** (prefix only). The Secret name must agree with the agent chart's `clusterName (or read from the bootstrap Secret)` value (agreed in the Fleet design).
- **`cluster list|delete|rotate-token` and identity mappings:** map 1:1 to Core §5.2 (`GET/DELETE /v1/clusters…`; `POST /v1/clusters/{name}:rotate-token`). `rotate-token NAME --namespace NS` stages the replacement one-time token into the cluster Secret via `kubectl` stdin (never printed) so the agent picks it up. `delete NAME --yes` confirms with the revocation consequence: `revokes the agent cert + all bootstrap tokens within 60 s`. `map-identity` validates the platform user UUID, while `identities` and `unmap-identity` list/remove per-cluster mappings.
- **`agent install|status`:** `agent install --cluster NAME` registers the cluster when needed (idempotent; rotates the token on an existing registration) using the same workspace-scoped `POST /v1/clusters?workspace=<name>` behavior and `400 validation-failed` suggestion as `cluster register`, stages bootstrap material, and runs the agent chart; `--wait` polls until connected. `--chart-version` defaults to `1.0.6` (the current Agent chart). `agent status --cluster NAME` reports the Core cluster/agent state.
- **`fleet status` / `fleet abort`:** both are **Core-mediated**. `fleet status` with no name calls `GET /v1/workspaces/{workspace}/fleets` and renders Core's `{items, nextCursor, totalEstimate}` envelope as `NAME, NAMESPACE, RELEASE, GENERATION, OBSERVED, PLACED, ROLLOUT`, followed by a human footer `total: <totalEstimate> · next cursor: <cursor|none>`. The CLI renders only the page Core returns; it does not accept a cursor flag. Core currently returns a null `nextCursor` (single-page list), and the footer exposes both the total and any cursor for forward compatibility. `fleet status <name>` calls `GET .../fleets/{name}` and renders a summary (`namespace`, `release`, `generation`/observed, optional `decision`, `placed`, `rollout`, annotations) plus the per-cluster table `CLUSTER, REVISION, WAVE, CONDITION, ACK AGE`. Core's Fleet view exposes no wave index and no explicit ack timestamp: `WAVE` renders `-` and `ACK AGE` is derived from the latest per-cluster condition transition time. Server-derived Fleet strings — names, namespaces, releases, decisions, placed/rollout/condition strings, annotations, list table cells, and abort prompts — are sanitized centrally (§5.3) so terminal escape sequences cannot be injected from AgentFleet metadata. `fleet abort <name> [--rollback]` calls `POST .../fleets/{name}:abort` with strict JSON `{"rollback":bool}` and an `Idempotency-Key`; Core patches the `AgentFleet` annotation `agents.weftplane.io/fleet-abort` and records audit `fleet.abort`. The CLI **never patches Fleet CRs from the GitOps side** — that would bypass Core authz/audit and violates the REST-only rule. Abort prints the cancel/revert plan before asking for confirmation (`--yes` skips; machine output requires `--yes`), then prints the updated Fleet (or emits the Fleet object in `--output json|yaml`). 404 (not found / not owned), 409 (conflict), and 503 (Kubernetes unavailable) problem responses render canonically with exit 1; `--rollback` sends the revert request and the server's denial/refusal is rendered verbatim.

### 6.7 — Audit, approvals, dashboard

- **`audit`** reads **Core's** `/v1/audit` (C1) — *not* Lens (Lens §7.6: "wftctl audit reads Core's audit API… never Lens"). Renders the hash-chained rows as a table (time, actor, action, resource, outcome, decision-id, request-id). `audit --verify` and `audit verify` call `GET /v1/audit/verify` (PA/AU roles) and render pass/fail plus the verified/anchor state (`RESULT, VERIFIED ROWS, INTERRUPTED, ANCHORED, MODE, HEAD ID, HEAD HASH, LAST ANCHORED`), with `broken-at`, `error`, and run start/finish diagnostics appended when present; `-o json|yaml` carries the full Core schema (`valid`, `verifiedRows`, `interruptedPending`, `anchored`, nullable `headId`/`headHash`/`lastAnchoredAt`/`brokenAt`, `mode`, `error`, `startedAt`, `finishedAt`). An invalid chain exits 1 with `io.weftplane.audit.verification_failed`. Gate decision *reads* ride the same C1 audit surface.
- **`approvals list|decide`** (Gate design §5.6: approver UX traverses Core's C6 proxy; Gate never accepts end-user REST): `list --status pending` renders the approval inbox (decision, requested changes digest, requester, expiry countdown); `decide <approval-id> --approve|--deny [--reason NOTE]` POSTs via Core. **Self-approval is server-enforced** ("the change author cannot satisfy their own approval") — the CLI renders the resulting deny with its reason verbatim and exit 1; it does not pre-filter (client-side filtering would mislead about what the server will accept). Approvals expire — expired decisions render from the list with their expiry.
- **`dashboard`** (Lens §"CLI views boundary"): **terminal mode** (default) renders cost/usage tables from the Core-proxied Lens endpoints (C9 §5.5 proxy routes — Core-owned; the CLI consumes the C1 proxy shapes): token spend by project/release/day/model, error rates, deploy-event timeline. **Link mode** (`dashboard --link --view <view>`, or a single positional view) calls Core `POST /v1/workspaces/{workspace}/dashboard/links` with `{"view":"<view>"}`; Core accepts only the allowlisted views `/lens/traces`, `/lens/usage`, `/lens/cost`, `/lens/reconciliation`, and `/lens/deploy-events` and returns `201 {token, expiresAt, workspace, view, url?}`. The CLI does not prevalidate the view (Core's 400 is canonical), prints `WORKSPACE, VIEW, EXPIRES, URL, TOKEN` (or the response object in `--output json|yaml`, with `URL` rendered `-` in tables when Core omits it), and best-effort opens `url` in the browser only for a TTY table run. The token is treated as **opaque**: no parsing, no storage, no logging (prefix-only in `-vv`, covering both JWT-shaped and arbitrary opaque link tokens in JSON fields and `slt=` query values); format/lifetime are owned by the Console design. 400/401/403/503 problem responses render canonically with exit 1. **No telemetry data flows through the CLI in link mode**.

### 6.8 — Standalone and air-gapped operation

Registry §3.7 fixes the access model: **`wftctl` reaches C2 read paths via Core's edge**; there is no direct-to-Registry C2 path for the CLI. Standalone operation therefore means *no Core* — and the verb set is:

| Works with no Core | Mechanism |
|---|---|
| `pull` | Direct to the OCI backend **by digest** (selector must be a digest, or resolvable only if the user supplies it — no catalog without Core); credentials from the ambient OCI chain (`~/.docker/config.json`, env); `--output-dir` |
| `inspect --verify` (on a local ref) | `inspect --verify --offline` verifies a digest/path against `--key` **with zero network** (bundle path carries its own inclusion proof; Registry §7.1 path 4); `--offline`, `--roots`, and `--identity` require `--key` — without `--key` the metadata verdict path applies |
| `render` | Pure local (C4 schemas compiled in; digest-set determinism) |
| `dev apply` | kubeconfig (local development only; hidden `dev` noun) |
| `version`, `completion`, `config`, `update check` (disabled in air-gap) | Local |

Everything else (login, search, publish, deploy, logs, audit, approvals, dashboard --link, fleet, clusters, agent, iam, api-tokens) requires a Core context; without one they exit 1 with `no context configured — run wftctl login or set WEFTPLANE_SERVER` (never a hang). **Air-gapped checklist** the CLI honors: bundled roots (§4.3) or `--key`; `update-url: ""`; no telemetry or phone-home anywhere; `publish --sign --sign-key` + `--sbom` work fully offline against a mirrored backend; `X-Weftplane-Degraded` handled (§3.3). The golden suite includes an offline-verify fixture set (§8).

## 7. Security considerations

The CLI is untrusted-adjacent: it holds the user's *own* credentials and operates on untrusted publisher content. Threats and controls, auditable against the platform trust model:

| Threat | Vector | Control |
|---|---|---|
| Credential theft (local) | Keyring malware, plaintext store, memory dumps | Keyring default; plaintext **opt-in only**, `0600`, per-run warning (§4.2); access JWTs are 15-min (Core §7.1) so a stolen access token window is small; refresh tokens rotate with family revocation on reuse |
| Credential leakage via process listing | Tokens in argv | **argv hygiene (binding):** no verb accepts a token/secret as a CLI argument except `--bootstrap-token` *reading stdin/prompt only*; api tokens via `WEFTPLANE_TOKEN`; `--sign-key` takes a path, never a key body; CI examples never `echo` tokens into args |
| Credential leakage via logs/output | Verbose logging, error bodies, shell history | Token **prefix-only** logging (Core §7.6); `-vv` redacts `Authorization`, `Set-Cookie`, any `wfp_`/`wfp_srt_` substring to its 12-char prefix; request bodies of auth calls never logged; the §5.3 problem renderer redacts any credential-shaped string before display |
| Device-flow phishing | Fake login pages, code relay | Anti-phishing notice verbatim on the approval screen (§6.1); `verification_uri` used as returned; code TTL ≤ 15 min enforced client-side; the notice is on the *user's* terminal, which a phishing site cannot reproduce |
| Redirect/code interception | Malicious handlers on loopback | `--browser` path: PKCE S256 (verifier never leaves process), exact-loopback `redirect_uri` on an ephemeral port bound to loopback only, `state` CSRF check, single-shot listener, no implicit flow (§6.1) |
| Session fixation | Pre-seeded session, token-in-URL | Fresh `nonce` validated in the ID token before exchange; fragments never accepted; exchange happens directly with the IdP (§6.1) |
| TLS downgrade / MITM | Corporate proxies, misconfig | TLS always on; `--insecure` requires `--insecure-ok-i-know`, prints a persistent warning, and refuses on verbs that send credentials unless re-confirmed (§4.1); cert-pinned CA verification is the *agent's* job, but the CLI reports server cert errors verbatim |
| Malicious artifact content | Bundle layers, tar paths, descriptor | The CLI treats artifact content as data: skill-asset tars are extracted with the Registry §7.3 traversal validator before any local use; descriptors are parsed strictly (unknown fields rejected); `inspect`/`verify` never execute anything from a bundle |
| Tampered local cache | `~/.weftplane/cache` poisoning | Cache is content-addressed by digest; fetched bytes are digest-verified before caching (mirroring the Operator's cache discipline); cache misses fall back to re-fetch |
| Malicious update feed | Compromised release channel | `update check` is read-only and user-initiated (§5.7); it never executes or downloads a binary; it points at the GitHub releases page; release artifacts are checksummed and cosign-keyless signatures plus SBOMs are configured in §9 |
| Prompt injection via artifact metadata | README/description rendering | Artifact metadata renders as **plain text** (tables), never markdown/HTML; no terminal escape sequences pass through from server data — human renderers strip ANSI CSI/OSC/DCS/SOS/PM/APC sequences and C0/C1 controls (including UTF-8 C1) via centralized `output.Sanitize` (§5.3), including Fleet detail/annotations and publish/validation summaries; URLs in output are printed, not auto-opened, except the user-initiated `verification_uri`/dashboard link |
| Secrets in values files | `deploy --values-file` | The CLI does not validate or transform values (Core/Gate own secret-values enforcement); it warns once when a values file key matches the published secret-shape predicate (Operator §4.1 constants) — best-effort defense-in-depth, never a blocker |

**Redaction is centralized:** one scrubber (store layer §3.1) covers logs, output, and error paths; it is unit-tested with a fuzz corpus of token shapes (`wfp_…`, `wfp_srt_…`, JWTs, `Authorization:` headers, and opaque link tokens in JSON `"token"` fields or `slt=` query values). The single exception is an explicit **reveal-once writer**: `api-tokens create|rotate` display the new `wfp_` token exactly once in the interactive terminal — never in `--output json`, logs, or files; thereafter prefix-only, mirroring `cluster rotate-token`'s never-echoed staging (§6.6). The scrubber exempts that single write and keeps its default everywhere else — redact token-shaped strings on all output paths; a golden test asserts the token appears once and is scrubbed everywhere else. **No shell-outs to `cosign`/`oras`**: verification and OCI are Go libraries — a PATH-planted `cosign` cannot hijack verification (an untrusted-download defense; also makes Windows behavior deterministic).

The device-flow hardening behaviors are all specified — and implemented — here (§6.1). Anything IdP-side beyond `expires_in` (e.g., IdP-side code replay windows) remains the IdP's contract with Core (Core §7.1/§7.2), not the CLI's.

## 8. Testing strategy

| Suite | Covers | Detail |
|---|---|---|
| **Golden tests** | Every verb's human table, `--json`, `--yaml`, problem rendering, exit codes | Recorded-response driven: C1/C2 interactions captured as fixtures; golden files in `tests/golden/`; any intentional output change updates goldens **in the same PR** as the C10 change (§5.8 regen is the CI tripwire). Golden set includes: referral-report table (Registry §5.1 fixtures: `resolved`/`missing`/`digest-mismatch`/`tombstoned`), 409 version-conflict, `422 policy-denied` with `ruleIds`, `422 policy-pending`, `503 policy-enforcement-absent`, degraded-mode banner, approval-deny, verify triple (0/1/2) |
| **C4 fixture consumption** | `get`/`describe`/`render` against real CRD shapes | Consumes the Operator's published contract-test package ("fixtures importable; Core/CLI CI consumes them") — release/name/condition/children fixtures drive table and describe rendering; schema drift in C4 fails CLI CI |
| **C5 fixture consumption** | Decision/approval shapes | Consumes Gate's fixture package (Gate §8: "fixtures package consumed by Core/Operator/CLI CI") for decision-id annotation, `PolicyCompliant`/`Verified` conditions, approval bodies |
| **C1 contract tests (client side)** | Generated-client correctness against Core | OpenAPI 3.1 generated client; nightly cross-repo contract matrix — **a CLI release may not cut if C1 contract tests fail against a new Core** (and Core's release gate runs CLI-side consumer tests) |
| **Verify engine tests** | cosign paths + exit codes | Fixture signatures per Registry §8 ("valid bundle, expired chain, wrong identity, no Rekor entry") → expected exit 0/1/2; **offline fixture set**: bundle-path verify with no network (air-gap); `--key` path; SBOM diff fixtures |
| **Publish flow tests** | Two-phase UX against a stubbed Core + real local `distribution` backend | Stage rendering, push-order correctness (C3), 409 race, quota 429, push-credential expiry retry |
| **Log stream tests** | SSE framing, reconnect | Mock SSE server: `Last-Event-ID` resume, buffer-gap warning, `slow_down`-style backoff, mid-stream kill |
| **Auth tests** | Device flow + PKCE per §6.1 | Stub IdP: `expires_in > 900` refusal, `slow_down` backoff, PKCE S256 round-trip, `state` mismatch rejection, loopback bind failure fallback, plaintext-store warning assertion (must appear with every store access), family-kill message rendering |
| **Cross-platform CI matrix** | linux amd64/arm64, macOS amd64/arm64, windows amd64 | GoReleaser targets; keyring availability per OS (Secret Service absent → actionable-failure assertion, not silent fallback); terminal-width rendering at 80/120/∞; `NO_COLOR`; Windows console UTF-8 |
| **Redaction fuzz** | §7 scrubber | Fuzz corpus of token shapes through every output path; a leaked `wfp_srt_` substring in any golden/verbose output fails CI |
| **Exit-code audit** | §5.4 uniformity | Table-driven: every verb × (ok, problem, network-error, verify-negative) → expected code |

Test data is synthetic (no real artifacts, no real IdP); the nightly cross-repo matrix runs against the demo topology. Cross-repo contract gate, both directions: CLI breaks if C1/C2 change; Core/Registry releases break if CLI consumer tests fail.

Golden layout (one directory per verb, fixtures + goldens co-located so a contract change touches one PR):

```
tests/
  golden/
    get-agents/        { 001-basic.{req,golden.txt,golden.json}, 002-empty… }
    publish/           { 010-report-missing/ , 011-conflict-409/, 012-policy-denied/ … }
    inspect-verify/    { 020-verified-exit0/, 021-tampered-exit1/, 022-unsigned-exit2/, 023-offline-key/ }
    logs-follow/       { 030-resume/, 031-gap-warning/ }
    …
  fixtures/
    c4/                # vendored from the weftplane-operator contract-test package
    c5/                # vendored from the weftplane-gate fixture package
    recorded/          # C1/C2 HTTP exchanges (sanitized, token-free)
```

## 9. Deployment and operations

- **Build/release:** Go 1.27.4 (`go.mod`); GoReleaser v2 — multi-platform archives (linux/macOS/windows × amd64/arm64) with a **SHA-256 `checksums.txt`** published per release and reproducible ldflags (`-X` version/commit). Archives include the **`weftplane` alias script** (a 3-line `exec wftctl "$@"` shim, `#!/bin/sh`, for Unix; `weftplane.cmd` for Windows) so `weftplane` and `wftctl` are interchangeable on PATH. `.github/workflows/release.yml` runs on `v*` tags with pinned action SHAs and `id-token: write` plus `packages: write`: it installs cosign, Syft, QEMU and Buildx, logs in to GHCR, and runs `goreleaser release --clean`. `goreleaser check` validates the config; local snapshots (`goreleaser release --snapshot --clean --skip=publish,sign`, with Syft/QEMU/Buildx available) build archives, SBOMs, package manifests and images without publishing, while keyless cosign signing is exercised only in the GitHub OIDC release workflow. `.github/workflows/ci.yml`'s `release-snapshot` job runs the same non-publishing snapshot on pushes and pull requests. Abridged shipped config:

```yaml
# .goreleaser.yaml (abridged; the shipped file is normative)
builds:
  - id: wftctl
    main: ./cmd/wftctl
    binary: wftctl
    env: [CGO_ENABLED=0]
    goos: [linux, darwin, windows]
    goarch: [amd64, arm64]
    ldflags:
      - -s -w
      - -X github.com/weftplane/weftplane-cli/internal/cli.Version={{.Version}} -X github.com/weftplane/weftplane-cli/internal/cli.Commit={{.FullCommit}}
archives:
  - id: wftctl
    formats: [tar.gz]                 # windows overrides to zip
    name_template: >-
      wftctl_{{ .Version }}_{{ title .Os }}_{{ if eq .Arch "amd64" }}x86_64{{ else }}{{ .Arch }}{{ end }}
    files: [weftplane, weftplane.cmd, README.md, LICENSE]
checksum:
  name_template: checksums.txt        # SHA-256, published per release
signs:
  - id: checksums
    cmd: cosign
    signature: "${artifact}.sigstore.json"
    args: [sign-blob, "--bundle=${signature}", "${artifact}", "--yes"]
    artifacts: checksum
sboms:
  - id: archives
    cmd: syft
    artifacts: archive
    documents: ["${artifact}.spdx.json"]
dockers_v2:
  - id: wftctl
    ids: [wftctl]
    images: [ghcr.io/weftplane/weftplane-cli]
    tags: ["{{ .Tag }}", latest]
    dockerfile: Dockerfile
    platforms: [linux/amd64, linux/arm64]
    sbom: "true"
docker_signs:
  - id: images
    cmd: cosign
    artifacts: all
    args: [sign, "${artifact}@${digest}", "--yes"]
homebrew_casks:
  - name: wftctl
    ids: [wftctl]
    binaries: [wftctl, weftplane]
    repository: { owner: weftplane, name: homebrew-tap, branch: main, token: "{{ .Env.HOMEBREW_TAP_GITHUB_TOKEN }}" }
    directory: Casks
    license: Apache-2.0
    skip_upload: auto
scoops:
  - name: wftctl
    ids: [wftctl]
    repository: { owner: weftplane, name: scoop-bucket, branch: main, token: "{{ .Env.SCOOP_BUCKET_GITHUB_TOKEN }}" }
    directory: bucket
    license: Apache-2.0
    skip_upload: auto
```
- **Supply chain:** `checksums.txt` is signed keylessly with cosign (`checksums.txt.sigstore.json`, blob bundle); every archive gets a Syft SPDX 2.3 SBOM (`<archive>.spdx.json`); the multi-arch image is built through buildx with `sbom: "true"` and each image digest is cosign-keyless signed (`docker_signs`).
- **Image:** `ghcr.io/weftplane/weftplane-cli:{{ .Tag }}` and `:latest` (linux/amd64 + linux/arm64), built from `Dockerfile` on pinned `gcr.io/distroless/static-debian12:nonroot`, entrypoint `/usr/local/bin/wftctl`. The distroless image contains only the `wftctl` binary (no shell, so the `weftplane` shim is archive/package-manager only): `docker run --rm ghcr.io/weftplane/weftplane-cli:v1.0.9 version`.
- **Package managers:** Homebrew cask tap `weftplane/homebrew-tap` at `Casks/wftctl.rb` (`brew install --cask weftplane/tap/wftctl`; `homebrew_casks` is required because GoReleaser v2.10+ deprecates `brews` formulas and `goreleaser check` rejects them), providing both `wftctl` and `weftplane`; Scoop bucket `weftplane/scoop-bucket` at `bucket/wftctl.json` (`scoop bucket add weftplane https://github.com/weftplane/scoop-bucket`; `scoop install wftctl`). Both use `skip_upload: auto`, so snapshots do not publish. Tagged releases require repository secrets `HOMEBREW_TAP_GITHUB_TOKEN` and `SCOOP_BUCKET_GITHUB_TOKEN` with `contents: write` on those repositories, plus the tap/bucket repositories themselves.
- **CI:** GitHub Actions in `weftplane-cli` (lint → unit → goldens → contract → matrix build); path-filtered triggers; nightly cross-repo contract matrix (§8); release checklist requires: goldens green, C10 contract page regenerated, checksums, signatures, SBOMs and image published, compatibility-matrix entry added to the umbrella repository.
- **Support surface:** `wftctl version -o json` is the first diagnostic; `X-Request-Id` quoting is the bug-report convention; the CLI ships no config-migration tooling — config schema changes bump the `config.yaml` `schemaVersion` field with a clear migration note.

## 10. Risks

| # | Risk | Impact | Mitigation |
|---|---|---|---|
| 1 | Upstream C1/C2 API evolution forces client rework | Client code and golden churn | Generated clients from OpenAPI (C1); recorded-stub goldens isolate rendering from wire changes; nightly cross-repo matrix (§8) surfaces drift early |
| 2 | IdP variance in device flow (Dex vs BYO: `expires_in`, `verification_uri_complete`, `slow_down` behavior) | Login failures on enterprise IdPs | §6.1 conformance rules are strict-refuse (≤ 900 s), not best-effort; §8 auth tests per stub-IdP profile; conformance doc for BYO IdPs |
| 3 | Keyring fragmentation (headless Linux, Windows prompts) | Blocked non-interactive use | Actionable failure + two sanctioned paths (opt-in plaintext, `WEFTPLANE_TOKEN`); CI never needs a keyring |
| 4 | SSE through corporate proxies (HTTP/1.1 buffering intermediaries) | Broken `logs --follow` | HTTP/2 preference per Core §5.7 rationale; reconnect/backoff; documented proxy requirements; HTTP/1.1 fallback kept |
| 5 | The two REST-only exception paths accrete into a general kube client | Contract erosion | Exceptions isolated (§3.1), feature-named, warned per run; PR review asks "does this touch a kubeconfig?" |
| 6 | Embedded cosign/OCI libraries bloat the binary | Distribution size | Measured in CI (budget ~40 MiB compressed); acceptable trade vs shelling out (§7 PATH-hijack defense) |

## 11. Limitations and future work

| Area | Current behavior | Direction |
|---|---|---|
| Compatibility matrix | The CLI embeds its supported Core minor window and prints expectations via `wftctl version` (§5.7); server-side build introspection does not exist yet, so no cross-check is performed | Server build/version introspection in Core's API (e.g., a `/v1/meta` endpoint or a `healthz` extension) would let the CLI warn on mismatch (and enable server-side `--tail` for logs, §6.5) |
| Multi-issuer login | `login --issuer` targets a specific issuer, but Core's trust of a second issuer is not settled (§6.1) | Define second-issuer trust in Core |
| `render` engine reuse | The CLI renders locally in `internal/render` (Operator-compatible canonical JSON hashing and digest-set); whether the Operator shares the same engine as a library is unsettled (§3.2) | Shared library vs vendored copy, decided with the Operator owners |
| Aggregated workload view | `get deployments` projects each release's `status.children[]` client-side (§6.4); no aggregated C1 endpoint exists | Add an aggregated view only if the Console needs parity |
| Publish descriptor validation | The CLI mirrors the strict C3 descriptor/layer/digest rules locally and Registry re-validates server-side; Core mediates session create/status/manifest and synchronous `/publishes` (201 including `policyPending`), and push-plan repos are host-ful | Keep the CLI validator synchronized with Registry's C3 spec, or share a schema/generated validator |
| Fleet wave/ack fidelity | Core's Fleet view exposes no wave index or explicit ack timestamp; the CLI renders `WAVE` as `-` and derives `ACK AGE` from the latest per-cluster condition transition time (§6.6) | Extend Core/Fleet's Fleet view if per-wave indexes or explicit ack timestamps become part of C1 |
| Log tailing depth | `--tail` is best-effort within Core's resume buffer (§6.5) | Deeper tailing requires server-side support |
