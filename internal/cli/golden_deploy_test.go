package cli

// Golden cases for the deploy verbs (design-cli §6.4), bound to
// Core's C1 spec (weftplane-core): stub responses mirror
// tests/fixtures/recorded/*.json, which mirror api/openapi.yaml schemas.
// Route order matters: stubCore matches by method+prefix, so specific GET
// release paths precede the release-list prefix.

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"
)

// D1/D2 are the fixture digests (tests/fixtures/recorded/releases_list.json).
const (
	digestV1 = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	digestV2 = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
)

const (
	repoDemo = "registry.example/weftplane/agent/demo"
	logsPath = "/v1/workspaces/ws-a/releases/nsa/demo-b/logs"
)

// freezeCLIClock pins the cli nowFunc seam (ageOf, waitForReady) to the
// fixture epoch; ages render deterministically (demo-b 0s, demo-a 1d).
func freezeCLIClock(t *testing.T) {
	t.Helper()
	old := nowFunc
	nowFunc = func() time.Time { return time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { nowFunc = old })
}

// seqCore serves bodies[i] for the i-th request (the last body repeats) and
// records request headers — enough for SSE reconnect sequences and
// Last-Event-ID assertions.
func seqCore(t *testing.T, status int, bodies ...string) (*httptest.Server, *[]http.Header) {
	t.Helper()
	var mu sync.Mutex
	var seen []http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		i := len(seen)
		seen = append(seen, r.Header.Clone())
		mu.Unlock()
		if i >= len(bodies) {
			i = len(bodies) - 1
		}
		w.Header().Set("X-Request-Id", "req-golden-1")
		w.WriteHeader(status)
		_, _ = io.WriteString(w, bodies[i])
	}))
	t.Cleanup(srv.Close)
	return srv, &seen
}

// --- deploy ---

func TestGoldenDeploySuccess(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t,
		route{method: "POST", prefix: "/v1/workspaces/ws-a/releases", status: 201, body: fixture("release_created.json")},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "deploy/success", []string{"deploy", "agent/demo@1.0.0", "-n", "nsa", "--yes"}, dir)
}

func TestGoldenDeployDigestPin(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t,
		route{method: "POST", prefix: "/v1/workspaces/ws-a/releases", status: 201, body: fixture("release_created.json")},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "deploy/digest-pin", []string{"deploy", "agent/demo@" + digestV2, "-n", "nsa", "--yes"}, dir)
}

func TestGoldenDeployJSON(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t,
		route{method: "POST", prefix: "/v1/workspaces/ws-a/releases", status: 201, body: fixture("release_created.json")},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "deploy/json", []string{"-o", "json", "deploy", "agent/demo@1.0.0", "-n", "nsa", "--yes"}, dir)
}

func TestGoldenDeployUnpinned(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t,
		route{method: "POST", prefix: "/v1/workspaces/ws-a/releases", status: 422,
			body: `{"type":"https://weftplane.io/problems/unpinned","title":"Unpinned","status":422,"detail":"no resolvable artifact reference for agent/missing","requestId":"req-golden-1"}`},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "deploy/unpinned", []string{"deploy", "agent/missing@1.0.0", "-n", "nsa", "--yes"}, dir)
}

func TestGoldenDeployPolicyDenied(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t,
		route{method: "POST", prefix: "/v1/workspaces/ws-a/releases", status: 422, body: fixture("problem_422_policy_denied.json")},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "deploy/policy-denied", []string{"deploy", "agent/demo@1.0.0", "-n", "nsa", "--yes"}, dir)
}

func TestGoldenDeployPolicyPending(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t,
		route{method: "POST", prefix: "/v1/workspaces/ws-a/releases", status: 422, body: fixture("problem_422_policy_pending.json")},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "deploy/policy-pending", []string{"deploy", "agent/demo@1.0.0", "-n", "nsa", "--yes"}, dir)
}

func TestGoldenDeployEnforcementAbsent(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t,
		route{method: "POST", prefix: "/v1/workspaces/ws-a/releases", status: 503, body: fixture("problem_503_enforcement_absent.json")},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "deploy/enforcement-absent", []string{"deploy", "agent/demo@1.0.0", "-n", "nsa", "--yes"}, dir)
}

func TestGoldenDeployWaitReady(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t,
		route{method: "GET", prefix: "/v1/workspaces/ws-a/releases/nsa/demo/describe", status: 200, body: fixture("describe_ready.json")},
		route{method: "POST", prefix: "/v1/workspaces/ws-a/releases", status: 201, body: fixture("release_created.json")},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	freezeCLIClock(t)
	oldSleep := sleepFunc
	sleepFunc = func(time.Duration) {}
	defer func() { sleepFunc = oldSleep }()
	runGolden(t, "deploy/wait-ready", []string{"deploy", "agent/demo@1.0.0", "-n", "nsa", "--yes", "--wait"}, dir)
}

func TestGoldenDeployConfirmExistingRefusal(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t,
		// demo-b already exists in nsa → confirmation required; stdin is
		// pinned non-TTY → refusal (§5.2 rule 4).
		route{method: "GET", prefix: "/v1/workspaces/ws-a/releases", status: 200, body: fixture("releases_list.json")},
		route{method: "POST", prefix: "/v1/workspaces/ws-a/releases", status: 201, body: fixture("release_created.json")},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	stubStdinTTY(t, false)
	runGolden(t, "deploy/confirm-existing-refusal", []string{"deploy", "agent/demo@1.0.0", "-n", "nsa", "--name", "demo-b"}, dir)
}

func TestGoldenDeployValuesWarning(t *testing.T) {
	dir := t.TempDir()
	valuesFile := dir + "/values.yaml"
	mustWrite(t, valuesFile, "temperature: \"0.2\"\napi_key: hunter2\n")
	core := stubCore(t,
		route{method: "POST", prefix: "/v1/workspaces/ws-a/releases", status: 201, body: fixture("release_created.json")},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "deploy/values-warning", []string{"deploy", "agent/demo@1.0.0", "-n", "nsa", "--yes", "--values-file", valuesFile}, dir)
}

// --- get agents|deployments ---

func TestGoldenGetAgentsBasic(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, route{method: "GET", prefix: "/v1/workspaces/ws-a/releases", status: 200, body: fixture("releases_list.json")})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	freezeCLIClock(t)
	runGolden(t, "get-agents/basic", []string{"get", "agents", "-n", "nsa"}, dir)
}

func TestGoldenGetAgentsJSON(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, route{method: "GET", prefix: "/v1/workspaces/ws-a/releases", status: 200, body: fixture("releases_list.json")})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "get-agents/json", []string{"-o", "json", "get", "agents", "-n", "nsa"}, dir)
}

func TestGoldenGetAgentsEmpty(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, route{method: "GET", prefix: "/v1/workspaces/ws-a/releases", status: 200, body: `{"items":[],"nextCursor":null,"totalEstimate":0}`})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "get-agents/empty", []string{"get", "agents", "-n", "nsa"}, dir)
}

func TestGoldenGetDeployments(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, route{method: "GET", prefix: "/v1/workspaces/ws-a/releases", status: 200, body: fixture("releases_list.json")})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "get-deployments/basic", []string{"get", "deployments", "-n", "nsa"}, dir)
}

// --- describe ---

func TestGoldenDescribeBasic(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, route{method: "GET", prefix: "/v1/workspaces/ws-a/releases/nsa/demo-b/describe", status: 200, body: fixture("describe_release.json")})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "describe/basic", []string{"describe", "nsa/demo-b"}, dir)
}

func TestGoldenDescribeJSON(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, route{method: "GET", prefix: "/v1/workspaces/ws-a/releases/nsa/demo-b/describe", status: 200, body: fixture("describe_release.json")})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "describe/json", []string{"-o", "json", "describe", "nsa/demo-b"}, dir)
}

func TestGoldenDescribeMissing(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t) // no describe route → default 404 problem
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "describe/missing", []string{"describe", "nsa/demo-b"}, dir)
}

// --- scale ---

func TestGoldenScaleBasic(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, route{method: "PATCH", prefix: "/v1/workspaces/ws-a/releases/nsa/demo-b", status: 200, body: fixture("release_demo_b.json")})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "scale/basic", []string{"scale", "nsa/demo-b", "--replicas", "2"}, dir)
}

func TestGoldenScaleWait(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t,
		route{method: "GET", prefix: "/v1/workspaces/ws-a/releases/nsa/demo-b/describe", status: 200, body: fixture("describe_ready.json")},
		route{method: "PATCH", prefix: "/v1/workspaces/ws-a/releases/nsa/demo-b", status: 200, body: fixture("release_demo_b.json")},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	freezeCLIClock(t)
	oldSleep := sleepFunc
	sleepFunc = func(time.Duration) {}
	defer func() { sleepFunc = oldSleep }()
	runGolden(t, "scale/wait", []string{"scale", "nsa/demo-b", "--replicas", "2", "--wait"}, dir)
}

// --- rollback ---

func rollbackRoutes(extra ...route) []route {
	r := []route{
		// Specific paths first: get-release precedes the list prefix.
		route{method: "GET", prefix: "/v1/workspaces/ws-a/releases/nsa/demo-b", status: 200, body: fixture("release_demo_b.json")},
		route{method: "GET", prefix: "/v1/workspaces/ws-a/releases", status: 200, body: fixture("releases_list.json")},
	}
	return append(r, extra...)
}

func TestGoldenRollbackBare(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, rollbackRoutes(
		route{method: "POST", prefix: "/v1/workspaces/ws-a/releases", status: 201, body: fixture("release_created.json")},
	)...)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "rollback/bare", []string{"rollback", "nsa/demo-b", "--yes"}, dir)
}

func TestGoldenRollbackDryRun(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, rollbackRoutes()...)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "rollback/dry-run", []string{"rollback", "nsa/demo-b", "--to-digest", digestV1, "--dry-run"}, dir)
}

func TestGoldenRollbackForeignDigest(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, rollbackRoutes()...)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "rollback/foreign-digest", []string{"rollback", "nsa/demo-b", "--to-digest",
		"sha256:3333333333333333333333333333333333333333333333333333333333333333", "--dry-run"}, dir)
}

// TestGoldenRollbackHistoryVersion: --to-version must reach a version that
// NO live release pins but the Core-owned Release.history records (§5.2
// rule 4 merge in timeline()) — without the merge this is "no release with
// version … in the timeline". The history digest is distinct from every
// pinned digest so the rendered target proves the entry came from history.
// The merge reads list-item history, so both the get and list routes carry it.
func TestGoldenRollbackHistoryVersion(t *testing.T) {
	dir := t.TempDir()
	histRelease := `{
  "id": "0190bbbb-2222-7222-8222-000000000002",
  "name": "demo-b",
  "namespace": "nsa",
  "workspace": "ws-a",
  "project": "nsa",
  "artifact": {
    "type": "agent",
    "name": "demo",
    "digest": "` + digestV2 + `",
    "repository": "` + repoDemo + `",
    "version": "1.0.0",
    "verification": {"cosignStatus": "verified", "policyState": "clear"}
  },
  "runtime": {"adapter": "kagent", "replicas": 2, "serviceAccountName": "demo-sa"},
  "revision": 2,
  "resourceVersion": "7",
  "conditions": [
    {"type": "Ready", "status": "False", "observedGeneration": 2, "lastTransitionTime": "2026-11-18T00:05:00Z", "reason": "Waiting", "message": "adapter rollout pending"},
    {"type": "Placed", "status": "True", "observedGeneration": 2, "lastTransitionTime": "2026-11-18T00:04:00Z", "reason": "Placed", "message": "placed on cluster kind-local"}
  ],
  "history": [
    {"digest": "` + digestHistory + `", "repository": "` + repoDemo + `", "version": "0.8.0", "type": "agent", "name": "demo", "revision": 1, "recordedAt": "2026-11-17T00:00:00Z"}
  ],
  "createdAt": "2026-11-18T00:00:00Z"
}`
	core := stubCore(t,
		route{method: "GET", prefix: "/v1/workspaces/ws-a/releases/nsa/demo-b", status: 200, body: histRelease},
		route{method: "GET", prefix: "/v1/workspaces/ws-a/releases", status: 200,
			body: `{"items":[` + histRelease + `],"nextCursor":null,"totalEstimate":1}`},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "rollback/history-version", []string{"rollback", "nsa/demo-b", "--to-version", "0.8.0", "--dry-run"}, dir)
}

// digestHistory is the superseded pin digest reachable only via history.
const digestHistory = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

// --- logs ---

const sseTwoLines = "id: 1\n" +
	"event: log\n" +
	`data: {"offset":1,"ts":"2026-11-18T00:00:01Z","line":"starting adapter"}` + "\n\n" +
	"id: 2\n" +
	"event: log\n" +
	`data: {"offset":2,"ts":"2026-11-18T00:00:02Z","line":"ready"}` + "\n\n" +
	"event: status\n" +
	`data: {"phase":"Streaming"}` + "\n\n"

func TestGoldenLogsBasic(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, route{method: "GET", prefix: logsPath, status: 200, body: sseTwoLines})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "logs/basic", []string{"logs", "nsa/demo-b"}, dir)
}

func TestGoldenLogsJSON(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, route{method: "GET", prefix: logsPath, status: 200, body: sseTwoLines})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "logs/json", []string{"-o", "json", "logs", "nsa/demo-b"}, dir)
}

func TestGoldenLogsTail(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, route{method: "GET", prefix: logsPath, status: 200, body: sseTwoLines})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "logs/tail", []string{"logs", "nsa/demo-b", "--tail", "1"}, dir)
}

func TestGoldenLogsErrorEvent(t *testing.T) {
	dir := t.TempDir()
	body := "event: error\n" +
		`data: {"type":"https://weftplane.io/problems/policy-enforcement-absent","title":"Policy enforcement absent","status":503,"detail":"Gate enforcement is unavailable; writes are refused (S1.1)","requestId":"req-golden-1"}` + "\n\n"
	core := stubCore(t, route{method: "GET", prefix: logsPath, status: 200, body: body})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "logs/error-event", []string{"logs", "nsa/demo-b"}, dir)
}

func TestGoldenLogsGap(t *testing.T) {
	dir := t.TempDir()
	body := "id: 1\n" +
		"event: log\n" +
		`data: {"offset":1,"ts":"2026-11-18T00:00:01Z","line":"first"}` + "\n\n" +
		"id: 5\n" +
		"event: log\n" +
		`data: {"offset":5,"ts":"2026-11-18T00:00:05Z","line":"after gap"}` + "\n\n"
	core := stubCore(t, route{method: "GET", prefix: logsPath, status: 200, body: body})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "logs/gap", []string{"logs", "nsa/demo-b"}, dir)
}

func TestGoldenLogsFollowKill(t *testing.T) {
	dir := t.TempDir()
	errBody := "event: error\n" +
		`data: {"type":"https://weftplane.io/problems/not-found","title":"Not Found","status":404}` + "\n\n"
	// First connection: two events then EOF (kill). Reconnects serve an
	// event:error, which exits 1 per §6.5.
	core, _ := seqCore(t, 200, sseTwoLines, errBody)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	oldMax := sseMaxAttempts
	sseMaxAttempts = 1
	oldSleep := sleepFunc
	sleepFunc = func(time.Duration) {}
	defer func() { sseMaxAttempts = oldMax; sleepFunc = oldSleep }()
	runGolden(t, "logs/follow-kill", []string{"logs", "nsa/demo-b", "--follow"}, dir)
}

func TestGoldenLogsFollowExhausted(t *testing.T) {
	dir := t.TempDir()
	// Every connection aborts (transport error) → reconnect budget exhausted.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		panic(http.ErrAbortHandler)
	}))
	t.Cleanup(srv.Close)
	restore := goldenEnv(t, dir, srv.URL)
	defer restore()
	oldMax := sseMaxAttempts
	sseMaxAttempts = 1
	oldSleep := sleepFunc
	sleepFunc = func(time.Duration) {}
	defer func() { sseMaxAttempts = oldMax; sleepFunc = oldSleep }()
	runGolden(t, "logs/follow-exhausted", []string{"logs", "nsa/demo-b", "--follow"}, dir)
}

// stubStdinTTY pins the stdinStat seam (fakeFileInfo lives in session_test.go)
// — go test inherits a char-device stdin in some environments and a pipe in
// others, so confirmation-path tests must not depend on the real one.
func stubStdinTTY(t *testing.T, tty bool) {
	t.Helper()
	mode := os.FileMode(0)
	if tty {
		mode = os.ModeCharDevice
	}
	old := stdinStat
	stdinStat = func() (os.FileInfo, error) { return fakeFileInfo{mode: mode}, nil }
	t.Cleanup(func() { stdinStat = old })
}
