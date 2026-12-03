package cli

// wftctl logs vs a hub that does not mount the log-stream route: the
// router's plain-text 404 must yield the truthful capability message
// (once, no reconnects), while a typed handler 404 (missing release)
// keeps rendering as a problem.

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/weftplane/weftplane-cli/internal/coreclient"
	"github.com/weftplane/weftplane-cli/internal/output"
	"github.com/weftplane/weftplane-cli/internal/store"
)

func logsTestRuntime(srvURL string) *Runtime {
	return &Runtime{
		Settings: &store.Settings{Server: srvURL, Workspace: "ws-a", Output: "table"},
		Out:      &output.Options{Format: output.FormatTable, Out: &bytes.Buffer{}, ErrOut: &bytes.Buffer{}},
		Client:   coreclient.New(srvURL),
	}
}

func TestLogsRouteMissingRouter404(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		// Go's NotFoundHandler shape: plain text, no problem envelope.
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("404 page not found\n"))
	}))
	defer srv.Close()

	rt := logsTestRuntime(srv.URL)
	err := runLogs(rt, context.Background(), "nsa/demo", logsOpts{})
	ec, ok := err.(*ExitCoder)
	if !ok {
		t.Fatalf("err = %v (%T), want ExitCoder", err, err)
	}
	if ec.Code != output.ExitError {
		t.Fatalf("code = %d, want %d", ec.Code, output.ExitError)
	}
	if ec.Err == nil || !strings.Contains(ec.Err.Error(), "not served by this hub yet") {
		t.Fatalf("err = %v, want the truthful hub-capability message", ec.Err)
	}
	if hits != 1 {
		t.Fatalf("router 404 retried %d times — a missing route is permanent", hits)
	}
}

func TestLogsHandler404StillAProblem(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"type":"not-found","title":"not found","status":404,"detail":"release nsa/demo"}`))
	}))
	defer srv.Close()

	rt := logsTestRuntime(srv.URL)
	err := runLogs(rt, context.Background(), "nsa/demo", logsOpts{})
	ec, ok := err.(*ExitCoder)
	if !ok {
		t.Fatalf("err = %v (%T), want ExitCoder", err, err)
	}
	if ec.Err != nil && strings.Contains(ec.Err.Error(), "not served by this hub yet") {
		t.Fatalf("typed handler 404 misclassified as missing route: %v", ec.Err)
	}
}

func TestLogsRouteMissingClassification(t *testing.T) {
	plain := &coreclient.Result{Status: 404}
	plain.Header = http.Header{"Content-Type": []string{"text/plain; charset=utf-8"}}
	typed := &coreclient.Result{Status: 404}
	typed.Header = http.Header{"Content-Type": []string{"application/problem+json"}}
	cases := []struct {
		name string
		res  *coreclient.Result
		want bool
	}{
		{"nil result", nil, false},
		{"plain-text 404", plain, true},
		{"problem+json 404", typed, false},
		{"plain-text 500", &coreclient.Result{Status: 500}, false},
	}
	for _, c := range cases {
		if got := logRouteMissing(c.res); got != c.want {
			t.Errorf("%s: logRouteMissing = %v, want %v", c.name, got, c.want)
		}
	}
}
