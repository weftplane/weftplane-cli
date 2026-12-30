package cli

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/weftplane/weftplane-cli/internal/coreclient"
)

func TestGoldenFleetStatusList(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, route{method: http.MethodGet, prefix: "/v1/workspaces/ws-a/fleets", status: http.StatusOK, body: fixture("fleet_list.json")})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "fleet/status-list", []string{"fleet", "status"}, dir)
}

func TestGoldenFleetStatusListJSON(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, route{method: http.MethodGet, prefix: "/v1/workspaces/ws-a/fleets", status: http.StatusOK, body: fixture("fleet_list.json")})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "fleet/status-list-json", []string{"-o", "json", "fleet", "status"}, dir)
}

func TestGoldenFleetStatusListYAML(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, route{method: http.MethodGet, prefix: "/v1/workspaces/ws-a/fleets", status: http.StatusOK, body: fixture("fleet_list.json")})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "fleet/status-list-yaml", []string{"-o", "yaml", "fleet", "status"}, dir)
}

func TestGoldenFleetStatusDetail(t *testing.T) {
	freezeCLIClock(t)
	dir := t.TempDir()
	core := stubCore(t, route{method: http.MethodGet, prefix: "/v1/workspaces/ws-a/fleets/sample-fleet", status: http.StatusOK, body: fixture("fleet_detail.json")})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "fleet/status-detail", []string{"fleet", "status", "sample-fleet"}, dir)
}

func TestGoldenFleetStatusDetailJSON(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, route{method: http.MethodGet, prefix: "/v1/workspaces/ws-a/fleets/sample-fleet", status: http.StatusOK, body: fixture("fleet_detail.json")})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "fleet/status-detail-json", []string{"-o", "json", "fleet", "status", "sample-fleet"}, dir)
}

func TestGoldenFleetAbortRefused(t *testing.T) {
	dir := t.TempDir()
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	restore := goldenEnv(t, dir, srv.URL)
	defer restore()
	stubStdinTTY(t, false)
	runGolden(t, "fleet/abort-refused", []string{"fleet", "abort", "sample-fleet"}, dir)
	if calls != 0 {
		t.Fatalf("refused abort still called Core %d times", calls)
	}
}

func TestFleetAbortRollbackPlanBeforeRefusal(t *testing.T) {
	dir := t.TempDir()
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(srv.Close)
	restore := goldenEnv(t, dir, srv.URL)
	defer restore()
	stubStdinTTY(t, false)
	stdout, stderr, errText, code := captureRunErr(t, []string{"fleet", "abort", "sample-fleet", "--rollback"})
	if code != 1 {
		t.Fatalf("exit = %d, want 1; stdout=%s stderr=%s err=%s", code, stdout, stderr, errText)
	}
	if calls != 0 {
		t.Fatalf("refused abort still called Core %d times", calls)
	}
	if !strings.Contains(stdout, "cancel pending rollout waves") || !strings.Contains(stdout, "revert already-shipped clusters") || !strings.Contains(stdout, "rollback=true") {
		t.Fatalf("rollback plan missing: %s", stdout)
	}
	if !strings.Contains(errText, "refusing without confirmation") {
		t.Fatalf("error = %q", errText)
	}
}

func TestGoldenFleetAbortRollback(t *testing.T) {
	freezeCLIClock(t)
	dir := t.TempDir()
	var mu sync.Mutex
	var method, path, body, idem, contentType, auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		method = r.Method
		path = r.URL.Path
		body = string(raw)
		idem = r.Header.Get("Idempotency-Key")
		contentType = r.Header.Get("Content-Type")
		auth = r.Header.Get("Authorization")
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, fixture("fleet_aborted.json"))
	}))
	t.Cleanup(srv.Close)
	restore := goldenEnv(t, dir, srv.URL)
	defer restore()
	runGolden(t, "fleet/abort-rollback", []string{"fleet", "abort", "sample-fleet", "--rollback", "--yes"}, dir)

	mu.Lock()
	defer mu.Unlock()
	if method != http.MethodPost || path != "/v1/workspaces/ws-a/fleets/sample-fleet:abort" {
		t.Fatalf("request = %s %s", method, path)
	}
	if body != `{"rollback":true}` {
		t.Fatalf("body = %s", body)
	}
	if contentType != "application/json" || auth != "Bearer "+goldenToken || idem == "" {
		t.Fatalf("content-type=%q auth=%q idem=%q", contentType, auth, idem)
	}
}

func TestGoldenFleetAbortJSON(t *testing.T) {
	dir := t.TempDir()
	var mu sync.Mutex
	var body string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		body = string(raw)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, fixture("fleet_aborted.json"))
	}))
	t.Cleanup(srv.Close)
	restore := goldenEnv(t, dir, srv.URL)
	defer restore()
	runGolden(t, "fleet/abort-json", []string{"-o", "json", "fleet", "abort", "sample-fleet", "--yes"}, dir)
	mu.Lock()
	defer mu.Unlock()
	if body != `{"rollback":false}` {
		t.Fatalf("body = %s", body)
	}
}

func TestFleetProblemResponses(t *testing.T) {
	const (
		problem503 = `{"type":"https://weftplane.io/problems/kube-unavailable","title":"Cluster unavailable","status":503,"detail":"kubernetes client unavailable"}`
		problem404 = `{"type":"https://weftplane.io/problems/not-found","title":"Not Found","status":404,"detail":"fleet missing not found"}`
		problem409 = `{"type":"https://weftplane.io/problems/conflict","title":"Conflict","status":409,"detail":"fleet rollout is not abortable"}`
	)
	cases := []struct {
		name     string
		args     []string
		method   string
		prefix   string
		status   int
		body     string
		wantOut  string
		wantErr  string
		wantText string
	}{
		{
			name: "list 503", args: []string{"fleet", "status"},
			method: http.MethodGet, prefix: "/v1/workspaces/ws-a/fleets", status: http.StatusServiceUnavailable, body: problem503,
			wantErr: "Cluster unavailable [kube-unavailable]", wantText: "kubernetes client unavailable",
		},
		{
			name: "detail 404", args: []string{"fleet", "status", "missing"},
			method: http.MethodGet, prefix: "/v1/workspaces/ws-a/fleets/missing", status: http.StatusNotFound, body: problem404,
			wantErr: "Not Found [not-found]", wantText: "fleet missing not found",
		},
		{
			name: "abort 409", args: []string{"fleet", "abort", "sample-fleet", "--yes"},
			method: http.MethodPost, prefix: "/v1/workspaces/ws-a/fleets/sample-fleet:abort", status: http.StatusConflict, body: problem409,
			wantErr: "Conflict [conflict]", wantText: "fleet rollout is not abortable",
		},
		{
			name: "list 503 json", args: []string{"-o", "json", "fleet", "status"},
			method: http.MethodGet, prefix: "/v1/workspaces/ws-a/fleets", status: http.StatusServiceUnavailable, body: problem503,
			wantOut: `"type": "https://weftplane.io/problems/kube-unavailable"`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			core := stubCore(t, route{method: tc.method, prefix: tc.prefix, status: tc.status, body: tc.body})
			restore := goldenEnv(t, dir, core.URL)
			defer restore()
			stubStdinTTY(t, false)
			stdout, stderr, errText, code := captureRunErr(t, tc.args)
			if code != 1 {
				t.Fatalf("exit = %d, want 1; stdout=%s stderr=%s err=%s", code, stdout, stderr, errText)
			}
			if tc.wantErr != "" && (!strings.Contains(stderr, tc.wantErr) || !strings.Contains(stderr, tc.wantText)) {
				t.Fatalf("stderr = %q, want %q and %q", stderr, tc.wantErr, tc.wantText)
			}
			if tc.wantOut != "" && !strings.Contains(stdout, tc.wantOut) {
				t.Fatalf("stdout = %q, want %q", stdout, tc.wantOut)
			}
		})
	}
}

func TestFleetListFooterPagination(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, route{method: http.MethodGet, prefix: "/v1/workspaces/ws-a/fleets", status: http.StatusOK,
		body: `{"items":[{"name":"fleet-a","namespace":"ns","generation":1,"releaseRef":{"name":"rel-a"},"placement":{},"status":{"observedGeneration":1}}],"nextCursor":"cursor-2","totalEstimate":5}`})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()

	stdout, stderr, code := captureRun(t, []string{"fleet", "status"})
	if code != 0 {
		t.Fatalf("fleet status exit = %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "total: 5 · next cursor: cursor-2") {
		t.Fatalf("pagination footer missing: %q", stdout)
	}
}

func TestFleetOutputStripsTerminalEscapes(t *testing.T) {
	dir := t.TempDir()
	const raw = `{
	  "name":"safe\u001b[31mfleet",
	  "namespace":"ns\u0007a",
	  "releaseRef":{"name":"rel\u001b[0m"},
	  "generation":1,
	  "status":{
	    "observedGeneration":1,
	    "decisionId":"dec\u001b[2J1",
	    "conditions":[
	      {"type":"Placed","status":"True","reason":"safe\u001b[32mreason"},
	      {"type":"RolloutAborted","status":"False","reason":"active"}
	    ],
	    "perCluster":[{"cluster":"cl\u001b[31ma","revision":1,"conditions":[
	      {"type":"Ready\u001b[0m","status":"True","reason":"ok\u001b]8;;https://evil.example\u0007"}
	    ]}]
	  },
	  "annotations":{"safe\u001b[31m":"value\u001b]8;;https://evil.example\u0007"}
	}`
	core := stubCore(t, route{method: http.MethodGet, prefix: "/v1/workspaces/ws-a/fleets/safe", status: http.StatusOK, body: raw})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()

	stdout, stderr, code := captureRun(t, []string{"fleet", "status", "safe"})
	if code != 0 {
		t.Fatalf("fleet status exit = %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	if strings.ContainsAny(stdout, "\x1b\x07\x00") || strings.Contains(stdout, "https://evil.example") {
		t.Fatalf("fleet output leaked terminal escape payload: %q", stdout)
	}
	for _, want := range []string{"fleet: safefleet", "namespace: nsa", "release: rel", "decision: dec1", "placed: True (safereason)", "safe: value"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("sanitized fleet output missing %q:\n%s", want, stdout)
		}
	}
}

func TestFleetConditionRendering(t *testing.T) {
	freezeCLIClock(t)
	conds := []coreclient.FleetCondition{
		{Type: "Ready", Status: "True", Reason: "AllChecksPassed"},
		{Type: "Ready", Status: "False", Reason: "ProbeFailed"},
		{Type: "Verified", Status: "True"},
	}
	if got, want := fleetConditions(conds), "Ready=False (ProbeFailed), Verified=True"; got != want {
		t.Fatalf("fleetConditions = %q, want %q", got, want)
	}
	if got := fleetConditions(nil); got != "-" {
		t.Fatalf("empty fleetConditions = %q", got)
	}
	ackConds := []coreclient.FleetCondition{
		{Type: "Ready", LastTransitionTime: "2026-11-17T23:50:00Z"},
		{Type: "Verified", LastTransitionTime: "2026-11-17T23:55:00Z"},
		{Type: "Bad", LastTransitionTime: "not-a-time"},
	}
	if got, want := fleetAckAge(ackConds), "5m"; got != want {
		t.Fatalf("fleetAckAge = %q, want %q", got, want)
	}
	if got := fleetAckAge(nil); got != "-" {
		t.Fatalf("empty fleetAckAge = %q", got)
	}
	future := []coreclient.FleetCondition{{Type: "Ready", LastTransitionTime: time.Date(2026, 11, 18, 0, 5, 0, 0, time.UTC).Format(time.RFC3339)}}
	if got := fleetAckAge(future); got != "0s" {
		t.Fatalf("future fleetAckAge = %q, want 0s", got)
	}
}
