package cli

// Unit tests for the verb seams: reference parsing, confirmation,
// values loading, SSE framing, wait timeouts, and Last-Event-ID resume.

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/weftplane/weftplane-cli/internal/coreclient"
	"github.com/weftplane/weftplane-cli/internal/output"
	"github.com/weftplane/weftplane-cli/internal/store"
)

func testRuntime(out, errOut *bytes.Buffer) *Runtime {
	return &Runtime{
		Settings: &store.Settings{Server: "http://stub", Workspace: "ws-a", Output: "table"},
		Out:      &output.Options{Format: output.FormatTable, Out: out, ErrOut: errOut},
	}
}

func TestParseReleaseRef(t *testing.T) {
	cases := []struct {
		arg, flag string
		ns, name  string
		wantErr   bool
	}{
		{arg: "nsa/demo-b", ns: "nsa", name: "demo-b"},
		{arg: "demo-b", flag: "nsa", ns: "nsa", name: "demo-b"},
		{arg: "demo-b", wantErr: true}, // no namespace anywhere (§5.1: no silent default)
		{arg: "nsa/", wantErr: true},
	}
	for _, c := range cases {
		ns, name, err := parseReleaseRef(c.arg, c.flag)
		if c.wantErr {
			if err == nil {
				t.Errorf("parseReleaseRef(%q,%q) = %s/%s, want error", c.arg, c.flag, ns, name)
			}
			continue
		}
		if err != nil || ns != c.ns || name != c.name {
			t.Errorf("parseReleaseRef(%q,%q) = %s/%s, %v; want %s/%s", c.arg, c.flag, ns, name, err, c.ns, c.name)
		}
	}
}

func TestParseRefColonForm(t *testing.T) {
	r, err := ParseRef("agent/demo:1.2.3")
	if err != nil || r.Name != "demo" || r.Version != "1.2.3" {
		t.Errorf("colon form: %+v, %v", r, err)
	}
	if _, err := ParseRef("agent/demo:notasemver"); err == nil {
		t.Error("non-semver colon suffix must be rejected")
	}
	r, err = ParseRef("agent/demo@1.2.3")
	if err != nil || r.Version != "1.2.3" {
		t.Errorf("@ form changed: %+v, %v", r, err)
	}
}

func TestConfirmWrite(t *testing.T) {
	out, eb := &bytes.Buffer{}, &bytes.Buffer{}
	rt := testRuntime(out, eb)
	if err := confirmWrite(rt, true, "prompt: "); err != nil {
		t.Errorf("--yes must skip confirmation: %v", err)
	}
	// Pin stdin non-TTY: the harness stdin is a char device in some
	// environments and a pipe in others (§5.2 rule 4).
	stubStdinTTY(t, false)
	err := confirmWrite(rt, false, "prompt: ")
	var ec *ExitCoder
	if !errors.As(err, &ec) || ec.Code != output.ExitError || !strings.Contains(err.Error(), "refusing without confirmation") {
		t.Errorf("non-TTY refusal: %v", err)
	}
}

func TestLoadValuesSecretShapeWarning(t *testing.T) {
	dir := t.TempDir()
	eb := &bytes.Buffer{}
	rt := testRuntime(&bytes.Buffer{}, eb)

	p := filepath.Join(dir, "values.yaml")
	if err := os.WriteFile(p, []byte("temperature: \"0.2\"\napi_key: hunter2\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	v, err := loadValues(rt, p)
	if err != nil {
		t.Fatal(err)
	}
	if v["temperature"].Value != "0.2" {
		t.Errorf("scalar values pass through as ValueSource data: %+v", v["temperature"])
	}
	if !strings.Contains(eb.String(), `values key "api_key" matches the secret-shape predicate`) {
		t.Errorf("secret-shape warning missing: %q", eb.String())
	}

	eb.Reset()
	p2 := filepath.Join(dir, "values2.yaml")
	if err := os.WriteFile(p2, []byte("api_key:\n  secretKeyRef:\n    name: s\n    key: k\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	v2, err := loadValues(rt, p2)
	if err != nil {
		t.Fatal(err)
	}
	if v2["api_key"].SecretKeyRef == nil || v2["api_key"].SecretKeyRef.Name != "s" || v2["api_key"].SecretKeyRef.Key != "k" {
		t.Errorf("secretKeyRef passthrough: %+v", v2["api_key"])
	}
	if eb.Len() != 0 {
		t.Errorf("secretKeyRef values must not warn: %q", eb.String())
	}
}

func TestParseSSE(t *testing.T) {
	body := ": keepalive comment\n" +
		"id: 7\n" +
		"event: log\n" +
		"data: line1\n" +
		"data: line2\n" +
		"\n" +
		"event: status\n" +
		"data: {\"phase\":\"done\"}\n\n"
	var got []sseEvent
	if err := parseSSE(strings.NewReader(body), func(e sseEvent) error {
		got = append(got, e)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d events, want 2: %+v", len(got), got)
	}
	if got[0].ID != "7" || got[0].Event != "log" || string(got[0].Data) != "line1\nline2" {
		t.Errorf("event 0: %+v", got[0])
	}
	if got[1].Event != "status" || string(got[1].Data) != `{"phase":"done"}` {
		t.Errorf("event 1: %+v", got[1])
	}
}

func TestReconnectBackoff(t *testing.T) {
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second,
		10 * time.Second, 10 * time.Second}
	for i, w := range want {
		if got := reconnectBackoff(i + 1); got != w {
			t.Errorf("reconnectBackoff(%d) = %v, want %v", i+1, got, w)
		}
	}
}

func TestWaitForReadyTimeout(t *testing.T) {
	dir := t.TempDir()
	body := `{"release":{"name":"demo-b","conditions":[{"type":"Ready","status":"False","lastTransitionTime":"2026-11-18T00:00:00Z","reason":"Waiting","message":"rollout pending"}]}}`
	core := stubCore(t, route{method: "GET", prefix: "/v1/workspaces/ws-a/releases/nsa/demo-b/describe", status: 200, body: body})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()

	// Stepping clock: each nowFunc call advances 10s so the 30s deadline
	// arrives after a handful of polls (sleepFunc is a no-op).
	old := nowFunc
	cur := time.Date(2026, 11, 18, 0, 0, 0, 0, time.UTC)
	nowFunc = func() time.Time { cur = cur.Add(10 * time.Second); return cur }
	oldSleep := sleepFunc
	sleepFunc = func(time.Duration) {}
	defer func() { nowFunc = old; sleepFunc = oldSleep }()

	rt := testRuntime(&bytes.Buffer{}, &bytes.Buffer{})
	rt.Client = coreclient.New(core.URL)
	rt.Client.APIToken = goldenToken
	_, _, err := waitForReady(rt, context.Background(), "ws-a", "nsa", "demo-b", 30*time.Second)
	var ec *ExitCoder
	if !errors.As(err, &ec) || ec.Code != output.ExitError {
		t.Fatalf("timeout must exit 1: %v", err)
	}
	if !strings.Contains(err.Error(), "timeout") {
		t.Errorf("timeout error: %v", err)
	}
}

func TestLogsLastEventIDResume(t *testing.T) {
	dir := t.TempDir()
	errBody := "event: error\n" +
		`data: {"type":"https://weftplane.io/problems/internal","title":"Internal","status":500}` + "\n\n"
	srv, seen := seqCore(t, 200, sseTwoLines, errBody)
	restore := goldenEnv(t, dir, srv.URL)
	defer restore()

	rt := testRuntime(&bytes.Buffer{}, &bytes.Buffer{})
	rt.Client = coreclient.New(srv.URL)
	rt.Client.APIToken = goldenToken
	err := runLogs(rt, context.Background(), "nsa/demo-b", logsOpts{Follow: true})
	var ec *ExitCoder
	if !errors.As(err, &ec) || ec.Code != output.ExitError {
		t.Fatalf("error event must exit 1: %v", err)
	}
	h := *seen
	if len(h) < 2 {
		t.Fatalf("expected reconnect, got %d requests", len(h))
	}
	if got := h[1].Get("Last-Event-ID"); got != "2" {
		t.Errorf("Last-Event-ID resume header = %q, want \"2\"", got)
	}
}

func TestLogsReconnectExhausted(t *testing.T) {
	dir := t.TempDir()
	// Every connection aborts (transport error) → reconnect budget exhausted
	// with the actionable message (§6.5 step 3).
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

	rt := testRuntime(&bytes.Buffer{}, &bytes.Buffer{})
	rt.Client = coreclient.New(srv.URL)
	rt.Client.APIToken = goldenToken
	err := runLogs(rt, context.Background(), "nsa/demo-b", logsOpts{Follow: true})
	var ec *ExitCoder
	if !errors.As(err, &ec) || ec.Code != output.ExitError {
		t.Fatalf("exhaustion must exit 1: %v", err)
	}
	if !strings.Contains(err.Error(), "reconnect attempts") {
		t.Errorf("exhaustion message: %v", err)
	}
}

func TestParseReplicasBounds(t *testing.T) {
	if _, err := coreclient.ParseReplicas("100"); err == nil {
		t.Error("100 must exceed the CRD bound")
	}
	if v, err := coreclient.ParseReplicas("0"); err != nil || *v != 0 {
		t.Errorf("0 is valid (scale-to-zero): %v %v", v, err)
	}
}
