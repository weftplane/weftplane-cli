# wftctl command contract (C10)

Generated from the cobra command tree — do not edit by hand.
Regenerate with `make contract-page` (design-cli §5.8).

## Global flags

Persistent on every verb.

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --context | - | string |  | override current-context |
| --insecure | - | bool | false | skip TLS verification (requires --insecure-ok-i-know) |
| --insecure-ok-i-know | - | bool | false | companion confirmation for --insecure |
| --no-color | - | bool | false | disable ANSI styling |
| --output | -o | string |  | output format: table\|json\|yaml |
| --quiet | -q | bool | false | errors only on stderr (never suppresses the plaintext-store warning) |
| --server | - | string |  | override the context's Core base URL |
| --timeout | - | duration | 30s | per-request client timeout |
| --verbose | -v | count | 0 | verbose output (-vv adds redacted headers) |
| --workspace | - | string |  | override the context's default workspace |


## Verbs

### `wftctl agent`

Install or inspect the workload-cluster agent

### `wftctl agent install`

Register the cluster (if needed) and install the agent

Usage: `wftctl agent install --cluster NAME`

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --apiserver-cidr | - | string |  | kube-apiserver CIDR (computed from the control-plane node InternalIP when empty) |
| --apiserver-port | - | int | 6443 | kube-apiserver port |
| --chart-version | - | string | 1.0.3 | agent chart version |
| --cluster | - | string |  | cluster name (required) |
| --hub-cidr | - | string |  | hub egress CIDR (computed from the platform nodes hosting Core pods when empty) |
| --hub-endpoint | - | string |  | Core hub endpoint host:port (default weftplane-core.<platform-namespace>.svc:9443) |
| --kubeconfig | - | string |  | kubeconfig path for the target cluster (kubectl default otherwise); also passed to helm |
| --labels | - | stringArray | [] | cluster label k=v (repeatable) |
| --name | - | string |  | alias for --cluster |
| --namespace | - | string | wp-demo | agent install namespace |
| --platform-kubeconfig | - | string |  | kubeconfig for the platform cluster (default: same as --kubeconfig); set it for remote hubs |
| --platform-namespace | - | string | weftplane-system | namespace holding the platform CA Secret |
| --print | - | bool | false | print the install plan without writing the Secret/ConfigMap or running helm |
| --rolebinding-namespaces | - | stringSlice | [] | namespaces the agent may write rolebindings in (comma-separated or repeatable); empty = auto-detect wp-* (agent chart 1.0.3) |
| --secret-name | - | string | weftplane-bootstrap | bootstrap Secret name |
| --storage-class | - | string |  | credential PVC StorageClass (computed from the default StorageClass when empty) |
| --wait | - | bool | false | poll until the cluster reports connected |
| --wait-timeout | - | duration | 5m0s | timeout for --wait |

### `wftctl agent status`

Show one cluster's agent status

Usage: `wftctl agent status --cluster NAME`

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --cluster | - | string |  | cluster name (required) |

### `wftctl approvals`

Approval inbox and decisions

### `wftctl approvals decide`

Approve or deny a pending approval request

Usage: `wftctl approvals decide <approval-id> --approve | --deny [--reason NOTE]`

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --approve | - | bool | false | approve the request |
| --deny | - | bool | false | deny the request |
| --reason | - | string |  | decision note (recorded verbatim) |
| --yes | - | bool | false | skip the confirmation prompt |

### `wftctl approvals list`

List the workspace approval inbox

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --kind | - | string |  | subject kind filter (e.g. deployment) |
| --name | - | string |  | subject name filter |
| --namespace | - | string |  | subject namespace filter |
| --page-size | - | int | 0 | page size (1..100) |
| --status | - | string |  | filter by status: pending\|approved\|denied\|expired\|void |

### `wftctl audit`

Audit views over Core's hash-chained log

### `wftctl audit get`

Show one audit event

Usage: `wftctl audit get <event-id>`

### `wftctl audit list`

List the workspace audit log

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --actor | - | string |  | filter by acting principal (client-side) |
| --cursor | - | string |  | resume from a previous page's nextCursor |
| --kind | - | string |  | filter by event kind (core action, e.g. release.create) |
| --limit | - | int | 0 | maximum events to return |
| --since | - | string |  | events after this RFC3339 time |
| --until | - | string |  | events before this RFC3339 time (client-side) |

### `wftctl cluster`

Register and manage workload clusters

### `wftctl cluster delete`

Delete a cluster (revokes its agent cert and bootstrap tokens)

Usage: `wftctl cluster delete NAME --yes`

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --yes | - | bool | false | skip the confirmation prompt |

### `wftctl cluster identities`

List a cluster's identity mappings

Usage: `wftctl cluster identities --cluster NAME`

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --cluster | - | string |  | cluster name (required) |

### `wftctl cluster list`

List registered clusters

### `wftctl cluster map-identity`

Map a k8s principal to a platform user on a cluster

Usage: `wftctl cluster map-identity --cluster NAME --principal P --user-id UUID`

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --cluster | - | string |  | cluster name (required) |
| --principal | - | string |  | raw k8s principal (required) |
| --user | - | string |  | alias for --user-id |
| --user-id | - | string |  | platform user UUID from wftctl whoami or the Console (required) |

### `wftctl cluster register`

Register a workload cluster and stage the agent bootstrap material

Usage: `wftctl cluster register --name NAME`

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --apiserver-cidr | - | string |  | kube-apiserver CIDR (computed from the control-plane node InternalIP when empty) |
| --apiserver-port | - | int | 6443 | kube-apiserver port |
| --chart-version | - | string | 1.0.3 | agent chart version |
| --hub-cidr | - | string |  | hub egress CIDR (computed from the platform nodes hosting Core pods when empty) |
| --hub-endpoint | - | string |  | Core hub endpoint host:port (default weftplane-core.<platform-namespace>.svc:9443) |
| --install | - | bool | false | run helm upgrade --install after staging the bootstrap material |
| --kubeconfig | - | string |  | kubeconfig path for the target cluster (kubectl default otherwise); also passed to helm |
| --labels | - | stringArray | [] | cluster label k=v (repeatable) |
| --name | - | string |  | cluster name (required) |
| --namespace | - | string | wp-demo | agent install namespace |
| --platform-kubeconfig | - | string |  | kubeconfig for the platform cluster (default: same as --kubeconfig); set it for remote hubs |
| --platform-namespace | - | string | weftplane-system | namespace holding the platform CA Secret |
| --print | - | bool | false | print the install plan without writing the Secret/ConfigMap or running helm |
| --rolebinding-namespaces | - | stringSlice | [] | namespaces the agent may write rolebindings in (comma-separated or repeatable); empty = auto-detect wp-* (agent chart 1.0.3) |
| --secret-name | - | string | weftplane-bootstrap | bootstrap Secret name |
| --storage-class | - | string |  | credential PVC StorageClass (computed from the default StorageClass when empty) |

### `wftctl cluster rotate-token`

Rotate a cluster's one-time bootstrap token and stage it

Usage: `wftctl cluster rotate-token NAME --namespace NS [--secret-name S] [--kubeconfig K]`

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --kubeconfig | - | string |  | kubeconfig path for the target cluster |
| --namespace | - | string |  | agent install namespace (required) |
| --secret-name | - | string | weftplane-bootstrap | bootstrap Secret name |

### `wftctl cluster unmap-identity`

Remove a cluster's identity mapping

Usage: `wftctl cluster unmap-identity --cluster NAME --principal P`

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --cluster | - | string |  | cluster name (required) |
| --principal | - | string |  | raw k8s principal (required) |

### `wftctl completion`

Generate shell completion

Usage: `wftctl completion {bash|zsh|fish|powershell}`

### `wftctl config`

View or edit the effective configuration

### `wftctl config fix-permissions`

Repair a too-open plaintext credentials file to 0600

### `wftctl config path`

Print the config file path

### `wftctl config set`

Set config values (defaults.output, defaults.update-url, current-context, store)

Usage: `wftctl config set key=value…`

### `wftctl config view`

Print the effective configuration (never credentials — token prefix only)

Table columns (human output): KEY, VALUE

### `wftctl context`

Manage contexts

### `wftctl context current`

Print the current context name

### `wftctl context list`

List configured contexts

Table columns (human output): NAME, SERVER, WORKSPACE, STORE, CURRENT

### `wftctl context set`

Create or update a context (server, workspace, issuer, store, lens-url)

Usage: `wftctl context set <name> key=value…`

### `wftctl context use`

Set the current context

Usage: `wftctl context use <name>`

### `wftctl dashboard`

Token usage, cost, trace and reconciliation views over the Lens query API

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --cursor | - | string |  | resume from a previous page's nextPageToken (one page) |
| --group-by | - | stringSlice | [] | rollup dimension: project\|release\|day\|model (repeatable; the cost route ignores model) |
| --limit | - | int32 | 0 | maximum rows (server page size when 0) |
| --since | - | string |  | window start, RFC3339 (ts >= start) |
| --until | - | string |  | window end, RFC3339 (ts < end) |

### `wftctl dashboard cost`

Cost-attribution rollups (unpriced rows are excluded, never zeroed)

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --cursor | - | string |  | resume from a previous page's nextPageToken (one page) |
| --group-by | - | stringSlice | [] | rollup dimension: project\|release\|day (repeatable; model is dropped server-side) |
| --limit | - | int32 | 0 | maximum rows (server page size when 0) |
| --project | - | string |  | filter by project id |
| --since | - | string |  | window start, RFC3339 (ts >= start) |
| --until | - | string |  | window end, RFC3339 (ts < end) |

### `wftctl dashboard reconciliation`

Per-release estimated vs provider-reported token deltas

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --cursor | - | string |  | resume from a previous page's nextPageToken (one page) |
| --limit | - | int32 | 0 | maximum rows (server page size when 0) |
| --release-digest | - | string |  | filter by release digest |
| --since | - | string |  | window start, RFC3339 (ts >= start) |
| --until | - | string |  | window end, RFC3339 (ts < end) |

### `wftctl dashboard trace`

Full span tree for one trace, ordered by (ts, span id)

Usage: `wftctl dashboard trace <trace-id>`

### `wftctl dashboard traces`

Filter spans by time range, release, name, status or model

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --cursor | - | string |  | resume from a previous page's nextPageToken (one page) |
| --limit | - | int32 | 0 | maximum rows (server page size when 0) |
| --name | - | string |  | filter by span name |
| --project | - | string |  | filter by project id |
| --release-digest | - | string |  | filter by release digest |
| --release-ref | - | string |  | filter by release ref |
| --since | - | string |  | window start, RFC3339 (ts >= start) |
| --status-code | - | int32 | 0 | filter by OTLP status code (1 ok, 2 error) |
| --until | - | string |  | window end, RFC3339 (ts < end) |

### `wftctl dashboard usage`

Deduped token usage records or rollups (precedence view)

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --cursor | - | string |  | resume from a previous page's nextPageToken (one page) |
| --group-by | - | stringSlice | [] | rollup dimension: project\|release\|day\|model (repeatable) |
| --limit | - | int32 | 0 | maximum rows (server page size when 0) |
| --project | - | string |  | filter by project id |
| --release-digest | - | string |  | filter by release digest |
| --since | - | string |  | window start, RFC3339 (ts >= start) |
| --until | - | string |  | window end, RFC3339 (ts < end) |

### `wftctl deploy`

Deploy an artifact via Core — Core resolves the selector to a digest; type=mcp carries a --image/--remote/--stdio source block

Usage: `wftctl deploy <type>/<name>[@selector] --namespace NS`

Table columns (human output): (resolve → create stages; release line or problem+json)

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --arg | - | stringArray | [] | mcp: args for --image/--stdio (repeatable) |
| --capability | - | stringSlice | [] | mcp: capabilities from tools\|resources\|prompts\|sampling\|roots (repeatable) |
| --cluster | - | string |  | target cluster (Core routes; the CLI never interprets it) |
| --command | - | stringArray | [] | mcp: entrypoint override for --image (repeatable) |
| --description | - | string |  | mcp: description override |
| --image | - | string |  | mcp: container image <host>/path:tag (the CLI resolves the digest from the tag) |
| --name | - | string |  | release name (defaults to the artifact name) |
| --namespace | -n | string |  | target namespace for confirmation and addressing |
| --port | - | int | 0 | mcp: container port for --image (absent = CRD default 8080) |
| --project | -p | string |  | project (defaults to the namespace) |
| --remote | - | string |  | mcp: remote HTTPS endpoint (referenced, never deployed) |
| --replicas | - | int | -1 | replicas 0..99 (spec bounds) |
| --stdio | - | string |  | mcp: stdio command resolved inside the agent's pod |
| --transport | - | string |  | mcp: transport stdio\|sse\|streamable-http (defaults from the descriptor) |
| --values-file | - | string |  | values file (secretKeyRef passthrough; secret-shaped literal keys warn) |
| --wait | - | bool | false | poll describe until Ready=True or timeout |
| --yes | - | bool | false | skip the confirmation prompt |

### `wftctl describe`

Show a release's conditions, events, and AgentDefinition

Usage: `wftctl describe <release>`

Table columns (human output): (CR summary, conditions, events, agentdefinition)

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --namespace | -n | string |  | release namespace |

### `wftctl get`

List releases or their deployment facts

Usage: `wftctl get {agents|deployments}`

Table columns (human output): agents: NAME, NAMESPACE, ARTIFACT, VERSION, ADAPTER, READY, AGE — deployments: RELEASE, NAMESPACE, ARTIFACT, DIGEST, ADAPTER, REVISION

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --all-projects | - | bool | false | list across all namespaces |
| --namespace | -n | string |  | narrow to one namespace (client-side) |

### `wftctl inspect`

Artifact detail; --verify checks the catalog's cosign verdict (exit 0/1/2)

Usage: `wftctl inspect <type>/<name>[@selector]`

Table columns (human output): FIELD, VALUE

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --identity | - | stringArray | [] | SAN/issuer matcher: san=<regex> or issuer=<regex> (repeatable) |
| --key | - | string |  | PEM public key for offline verification |
| --offline | - | bool | false | verify with no network beyond the backend |
| --roots | - | string |  | override directory for Fulcio/Rekor roots |
| --sbom-diff | - | bool | false | diff the SBOM against the previous version (or --sbom-diff-from) |
| --sbom-diff-from | - | string |  | override the diff baseline version |
| --show-sbom | - | bool | false | print the SPDX 2.3 SBOM for the target version |
| --verify | - | bool | false | check the catalog's cosign verdict (0 verified / 1 failed / 2 unsigned) |

### `wftctl login`

Log in to a Core context (device flow by default)

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --bootstrap-token | - | bool | false | first-run admin bootstrap; the token is read from stdin or prompt (never argv) |
| --browser | - | bool | false | authorize via browser + PKCE loopback instead of device flow |
| --from-cluster | - | bool | false | read the bootstrap token from the weftplane-core-bootstrap Secret via kubectl (never printed) |
| --issuer | - | string |  | override the context's OIDC issuer |
| --kubeconfig | - | string |  | kubeconfig path for kubectl (--from-cluster) |
| --namespace | - | string | weftplane-system | namespace holding the weftplane-core-bootstrap Secret (--from-cluster) |
| --print-code | - | bool | false | print the device approval screen without opening a browser (SSH/headless) |

### `wftctl logout`

Revoke the current session (or all sessions) and wipe stored credentials

Usage: `wftctl logout [--all]`

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --all | - | bool | false | revoke every session of the principal |

### `wftctl logs`

Stream release logs (SSE)

Usage: `wftctl logs <release> [--follow]`

Table columns (human output): (log lines `<ts> <line>`; NDJSON verbatim in --output json; problem+json on event:error)

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --follow | - | bool | false | keep the stream open (reconnect with Last-Event-ID) |
| --namespace | -n | string |  | release namespace |
| --since | - | string |  | only lines newer than this duration or RFC3339 time |
| --tail | - | int | 0 | best-effort last N lines within Core's replay buffer |

### `wftctl publish`

Publish a bundle through the Core-orchestrated two-phase flow

Usage: `wftctl publish {agent|mcp|skill|prompt} --file BUNDLE.yaml`

Table columns (human output): (progress stages on stderr; final state table or problem+json)

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --dry-run | - | bool | false | validate and resolve referrals only; render the report and exit |
| --file | -f | string |  | bundle YAML (descriptor + layer file refs) |
| --provenance | - | string |  | SLSA v1.0 provenance file to attach as an attestation |
| --sbom | - | string |  | SPDX 2.3 SBOM file to attach as an attestation |
| --sign | - | bool | false | sign the manifest with cosign (--sign-key PATH for offline signing; keyless is an interactive flow) |
| --sign-key | - | string |  | cosign private key PATH (never a body); passphrase via COSIGN_PASSWORD |
| --yes | - | bool | false | skip the confirmation prompt |

### `wftctl pull`

Resolve to a digest and pull manifest+layers direct from the backend

Usage: `wftctl pull <type>/<name>[@selector]`

Table columns (human output): (digest line, then files written)

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --output-dir | - | string |  | target directory (default ./<type>/<name>) |

### `wftctl rollback`

New revision from a previous digest (never in-place; agent releases — MCP rolls back by re-deploying the source block)

Usage: `wftctl rollback <release> [--to-version V | --to-digest D | --revision R]`

Table columns (human output): (rollback → create stages; release line or problem+json)

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --dry-run | - | bool | false | print the would-be release and exit |
| --namespace | -n | string |  | release namespace |
| --project | -p | string |  | project (defaults to the namespace) |
| --revision | - | int | 0 | Nth prior release revision from the timeline |
| --to-digest | - | string |  | target digest |
| --to-version | - | string |  | target version from the timeline |
| --yes | - | bool | false | skip the confirmation prompt |

### `wftctl scale`

Scale a release (PATCH replicas; new revision, digest pin immutable) — agent releases only, MCP has no runtime

Usage: `wftctl scale <release> --replicas N`

Table columns (human output): (scaled line, or release object; problem+json on failure)

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --namespace | -n | string |  | release namespace |
| --replicas | - | int | -1 | replicas 0..99 (required) |
| --wait | - | bool | false | poll describe until Ready=True or timeout |

### `wftctl search`

Workspace-scoped catalog search with facet footer

Usage: `wftctl search {agent|mcp|skill|prompt} [query]`

Table columns (human output): NAME, TYPE, CURATION, SIG, VERSION, WORKSPACE

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --curation | - | string |  | community\|reviewed\|verified\|featured |
| --cursor | - | string |  | opaque pagination cursor |
| --label | - | stringArray | [] | label filter k=v (repeatable) |
| --limit | - | int | 0 | page size (max 100) |
| --sig | - | string |  | verified — only artifacts with verified signatures |

### `wftctl sessions`

List or revoke your sessions

### `wftctl sessions list`

List your active sessions

Table columns (human output): ID, CREATED, LAST SEEN, AGENT

### `wftctl sessions revoke`

Revoke a session by id, or all of them

Usage: `wftctl sessions revoke {<id>|--all}`

| Flag | Shorthand | Type | Default | Description |
|---|---|---|---|---|
| --all | - | bool | false | revoke every session |

### `wftctl update`

Check for a newer wftctl release (user-initiated only — no phone-home)

### `wftctl update check`

Check the release feed for a newer version

### `wftctl version`

Print version, commit, contract version, and embedded root fingerprints

Table columns (human output): (VersionInfo JSON; table shows one row)

### `wftctl whoami`

Show the current principal, bindings, quotas, and feature flags

Table columns (human output): PRINCIPAL, TYPE

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success (including `422 policy-pending` publish, which exits 0 with a warning) |
| 1 | Error: RFC 9457 problem (canonical rendering), verification failed, transport failure |
| 2 | `inspect --verify` result is **unsigned** (exit 2 is never used for anything else) |

Machine output (`--output json|yaml`) never changes exit codes; `--output json`
implies `--no-color`. Problems render canonically per design-cli §5.3.
