package cli

// Golden cases for the C-3 mcp deploy surface: the caller-supplied source
// block rides the deploy body, defaults derive from the registry descriptor,
// image digests resolve from the OCI backend (verified content), and 202 is
// the §6.4 park seam. Route order matters: stubCore matches by method+prefix.

import (
	"crypto/sha256"
	"fmt"
	"testing"
)

const mcpArtifactID = "0190cccc-5555-7555-8555-00000000000c"

// seedManifest seeds one manifest for repo:tag and returns its sha256 (the
// content is fixed, so the digest is deterministic). The stub keys manifests
// by reference only — everything after the first /manifests/ path segment —
// so the tag is seeded bare.
func (o *ociStub) seedManifest(tag string, content []byte) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.manifests[tag] = content
	return "sha256:" + fmt.Sprintf("%x", sha256.Sum256(content))
}

// mcpDescriptorFixture is the descriptor block the CLI derives defaults from:
// container is repo:tag free text (no digest — the CLI resolves it), the
// transport endpoint backs the remote default.
const mcpDescriptorFixture = `{"id":"` + mcpArtifactID + `","type":"mcp","name":"weather",` +
	`"descriptor":{"transport":{"type":"streamable-http","endpoint":"http://weather.internal:9000/mcp"},` +
	`"capabilities":["tools"],"tools":[{"name":"get_forecast","description":"Forecast lookup"}],` +
	`"container":"weftplane/mcp/weather:1.0.0","description":"Weather MCP server"}}`

func mcpResolveRoute(ociHost string) route {
	return route{method: "GET", prefix: "/v1/resolve", status: 200, body: fmt.Sprintf(
		`{"artifactId":%q,"versionId":"0190cccc-5555-7555-8555-00000000000d","version":"1.0.0",`+
			`"digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",`+
			`"repo":"%s/weftplane/mcp/weather","manifestMediaType":"application/vnd.oci.image.manifest.v1+json","policyState":"ok"}`,
		mcpArtifactID, ociHost)}
}

func artifactDetailRoute() route {
	return route{method: "GET", prefix: "/v1/artifacts/" + mcpArtifactID, status: 200, body: mcpDescriptorFixture}
}

// mcpSearchRoute is the catalog list the §5.2-rule-4 exists-confirm and the
// 404 hints ride; list it AFTER the artifact detail route (shared prefix).
// body `{"results":[]}` = nothing published under the query name.
func mcpSearchRoute(body string) route {
	return route{method: "GET", prefix: "/v1/artifacts", status: 200, body: body}
}

// mcpRelease201 is the renderMCPArtifact shape: pin digests ride artifact,
// the stored spec rides mcp verbatim (admission defaults included).
const mcpRelease201 = `{"id":"0190cccc-3333-7333-8333-00000000000a","name":"weather",` +
	`"namespace":"nsa","workspace":"ws-a","project":"nsa",` +
	`"artifact":{"type":"mcp","name":"weather","digest":"sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",` +
	`"descriptorDigest":"sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",` +
	`"descriptorRepository":"weftplane-oci.weftplane.svc.cluster.local/weftplane/mcp/weather",` +
	`"verification":{"policyState":"allowed","decisionId":"0190cccc-4444-7444-8444-00000000000b"}},` +
	`"mcp":{"source":{"image":{"repository":"weftplane/mcp/weather","digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","port":8080}},` +
	`"transport":"streamable-http","capabilities":["tools"],"expose":"cluster"},` +
	`"resourceVersion":"1","conditions":[],"createdAt":"2026-11-22T00:00:00Z"}`

func TestGoldenDeployMCPImage201(t *testing.T) {
	dir := t.TempDir()
	ociStub := newOCIStub(t)
	img := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[]}`)
	_ = ociStub.seedManifest("1.0.0", img)
	core := stubCore(t,
		mcpResolveRoute(hostOf(ociStub.srv.URL)),
		artifactDetailRoute(),
		mcpSearchRoute(`{"results":[]}`),
		route{method: "POST", prefix: "/v1/workspaces/ws-a/releases", status: 201, body: mcpRelease201},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "deploy/mcp-image-201", []string{"deploy", "mcp/weather@1.0.0", "-n", "nsa", "--yes"}, dir)
}

func TestGoldenDeployMCPImageJSON(t *testing.T) {
	dir := t.TempDir()
	ociStub := newOCIStub(t)
	img := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[]}`)
	_ = ociStub.seedManifest("1.0.0", img)
	core := stubCore(t,
		mcpResolveRoute(hostOf(ociStub.srv.URL)),
		artifactDetailRoute(),
		mcpSearchRoute(`{"results":[]}`),
		route{method: "POST", prefix: "/v1/workspaces/ws-a/releases", status: 201, body: mcpRelease201},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "deploy/mcp-image-json", []string{"-o", "json", "deploy", "mcp/weather@1.0.0", "-n", "nsa", "--yes"}, dir)
}

// The --image flag overrides the descriptor's container; the digest still
// resolves from the OCI backend before the deploy body is built.
func TestGoldenDeployMCPImageFlagOverride(t *testing.T) {
	dir := t.TempDir()
	ociStub := newOCIStub(t)
	img := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[]}`)
	_ = ociStub.seedManifest("2.0.0", img)
	core := stubCore(t,
		mcpResolveRoute(hostOf(ociStub.srv.URL)),
		artifactDetailRoute(),
		mcpSearchRoute(`{"results":[]}`),
		route{method: "POST", prefix: "/v1/workspaces/ws-a/releases", status: 201, body: mcpRelease201},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "deploy/mcp-image-override", []string{
		"deploy", "mcp/weather@1.0.0", "-n", "nsa", "--yes",
		"--image", hostOf(ociStub.srv.URL) + "/weftplane/mcp/weather:2.0.0",
	}, dir)
}

// Remote sources ride the descriptor endpoint with no OCI round-trip.
func TestGoldenDeployMCPRemote201(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t,
		mcpResolveRoute("weftplane-oci.weftplane.svc.cluster.local"),
		artifactDetailRoute(),
		mcpSearchRoute(`{"results":[]}`),
		route{method: "POST", prefix: "/v1/workspaces/ws-a/releases", status: 201, body: mcpRelease201},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "deploy/mcp-remote-201", []string{"deploy", "mcp/weather@1.0.0", "-n", "nsa", "--yes", "--remote", "https://mcp.example.net/mcp"}, dir)
}

// 202 is the §6.4 park seam: the write landed, the named decision gates
// resume — exit 0, output points at `wftctl approvals`.
func TestGoldenDeployMCPParked(t *testing.T) {
	dir := t.TempDir()
	parked := `{"state":"awaiting_approval","decisionId":"0190cccc-4444-7444-8444-00000000000b","ruleIds":["mcp.exposure.remote"]}`
	core := stubCore(t,
		mcpResolveRoute("weftplane-oci.weftplane.svc.cluster.local"),
		artifactDetailRoute(),
		mcpSearchRoute(`{"results":[]}`),
		route{method: "POST", prefix: "/v1/workspaces/ws-a/releases", status: 202, body: parked},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "deploy/mcp-parked", []string{"deploy", "mcp/weather@1.0.0", "-n", "nsa", "--yes", "--remote", "https://mcp.example.net/mcp"}, dir)
}

func TestGoldenDeployMCPParkedJSON(t *testing.T) {
	dir := t.TempDir()
	parked := `{"state":"awaiting_approval","decisionId":"0190cccc-4444-7444-8444-00000000000b","ruleIds":["mcp.exposure.remote"]}`
	core := stubCore(t,
		mcpResolveRoute("weftplane-oci.weftplane.svc.cluster.local"),
		artifactDetailRoute(),
		mcpSearchRoute(`{"results":[]}`),
		route{method: "POST", prefix: "/v1/workspaces/ws-a/releases", status: 202, body: parked},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "deploy/mcp-parked-json", []string{"-o", "json", "deploy", "mcp/weather@1.0.0", "-n", "nsa", "--yes", "--remote", "https://mcp.example.net/mcp"}, dir)
}

// stdio sources take the command from --stdio with --arg additions.
func TestGoldenDeployMCPStdio(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t,
		mcpResolveRoute("weftplane-oci.weftplane.svc.cluster.local"),
		artifactDetailRoute(),
		mcpSearchRoute(`{"results":[]}`),
		route{method: "POST", prefix: "/v1/workspaces/ws-a/releases", status: 201, body: mcpRelease201},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "deploy/mcp-stdio", []string{"deploy", "mcp/weather@1.0.0", "-n", "nsa", "--yes", "--stdio", "npx", "--arg", "-y"}, dir)
}

// Agent-release knobs are refused up front on type=mcp deploys.
func TestGoldenDeployMCPRefusedReplicas(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "deploy/mcp-refused-replicas", []string{"deploy", "mcp/weather@1.0.0", "-n", "nsa", "--yes", "--replicas", "2"}, dir)
}

func TestGoldenDeployMCPRefusedValues(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "deploy/mcp-refused-values", []string{"deploy", "mcp/weather@1.0.0", "-n", "nsa", "--yes", "--values-file", "x.yaml"}, dir)
}

func TestGoldenDeployMCPRefusedWait(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "deploy/mcp-refused-wait", []string{"deploy", "mcp/weather@1.0.0", "-n", "nsa", "--yes", "--wait"}, dir)
}

// scale/rollback on an mcp name 404 (agent-release-only routes) — the note
// explains why instead of a bare not-found.
func TestGoldenScaleMCPHint(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t,
		route{method: "GET", prefix: "/v1/artifacts", status: 200,
			body: `{"results":[{"id":"` + mcpArtifactID + `","type":"mcp","name":"weather"}]}`},
		route{method: "PATCH", prefix: "/v1/workspaces/ws-a/releases/nsa/weather", status: 404,
			body: `{"type":"https://weftplane.io/problems/not-found","title":"Not Found","status":404,"detail":"release nsa/weather not found","requestId":"req-golden-1"}`},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "scale/mcp-hint", []string{"scale", "nsa/weather", "--replicas", "2"}, dir)
}

func TestGoldenRollbackMCPHint(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t,
		route{method: "GET", prefix: "/v1/artifacts", status: 200,
			body: `{"results":[{"id":"` + mcpArtifactID + `","type":"mcp","name":"weather"}]}`},
		route{method: "GET", prefix: "/v1/workspaces/ws-a/releases/nsa/weather", status: 404,
			body: `{"type":"https://weftplane.io/problems/not-found","title":"Not Found","status":404,"detail":"release nsa/weather not found","requestId":"req-golden-1"}`},
		// Contract pin drift tripwire: if a refactor ever makes
		// rollback POST an mcp name, this distinctive 500 replaces the 404
		// problem in the golden and CI fails.
		route{method: "POST", prefix: "/v1/workspaces/ws-a/releases", status: 500,
			body: `{"type":"https://weftplane.io/problems/internal","title":"Internal","status":500,"detail":"rollback must never POST an mcp name (contract pin)","requestId":"req-golden-1"}`},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "rollback/mcp-hint", []string{"rollback", "nsa/weather", "--yes"}, dir)
}

// §5.2 rule 4 best-effort confirm: a published mcp artifact
// under the deploy name prompts; non-interactive stdin without --yes
// refuses. No resolve/OCI routes — the confirm fires before any of that.
func TestGoldenDeployMCPConfirmPublishedRefusal(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, mcpSearchRoute(`{"results":[{"id":"`+mcpArtifactID+`","type":"mcp","name":"weather"}]}`))
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	stubStdinTTY(t, false)
	runGolden(t, "deploy/mcp-confirm-refusal", []string{"deploy", "mcp/weather@1.0.0", "-n", "nsa"}, dir)
}

// The --yes path proceeds through the confirm to a full deploy.
func TestGoldenDeployMCPConfirmPublishedYes(t *testing.T) {
	dir := t.TempDir()
	ociStub := newOCIStub(t)
	img := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[]}`)
	_ = ociStub.seedManifest("1.0.0", img)
	core := stubCore(t,
		mcpResolveRoute(hostOf(ociStub.srv.URL)),
		artifactDetailRoute(),
		mcpSearchRoute(`{"results":[{"id":"`+mcpArtifactID+`","type":"mcp","name":"weather"}]}`),
		route{method: "POST", prefix: "/v1/workspaces/ws-a/releases", status: 201, body: mcpRelease201},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "deploy/mcp-confirm-yes", []string{"deploy", "mcp/weather@1.0.0", "-n", "nsa", "--yes"}, dir)
}
