package cli

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/weftplane/weftplane-cli/internal/coreclient"
	"github.com/weftplane/weftplane-cli/internal/output"
)

// TestWaitForPublishSessionTimeout drives the poll loop with a session stuck
// in validating and a clock that jumps past the deadline after the first poll.
func TestWaitForPublishSessionTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"session":{"id":"ps-1","state":"validating"}}`)
	}))
	defer srv.Close()

	calls := 0
	oldNow, oldSleep := nowFunc, sleepFunc
	nowFunc = func() time.Time {
		calls++
		return time.Date(2026, 1, 1, 0, 0, 30*calls, 0, time.UTC) // +30s per call: deadline passes on the 3rd
	}
	sleepFunc = func(time.Duration) {}
	defer func() { nowFunc, sleepFunc = oldNow, oldSleep }()

	rt := &Runtime{
		Out:    &output.Options{Format: output.FormatTable, Out: &bytes.Buffer{}, ErrOut: &bytes.Buffer{}},
		Client: coreclient.New(srv.URL),
	}
	_, err := waitForPublishSession(rt, "ps-1")
	ec, ok := err.(*ExitCoder)
	if !ok {
		t.Fatalf("err = %v (%T), want ExitCoder", err, err)
	}
	if ec.Code != output.ExitError {
		t.Fatalf("code = %d", ec.Code)
	}
	if ec.Err == nil || ec.Err.Error() != "timed out waiting for publish session ps-1" {
		t.Fatalf("err = %v", ec.Err)
	}
}

// TestWaitForPublishSessionCommitted returns the session as soon as it is
// committed.
func TestWaitForPublishSessionCommitted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"session":{"id":"ps-1","state":"committed","manifestDigest":"sha256:abc"}}`)
	}))
	defer srv.Close()

	oldNow, oldSleep := nowFunc, sleepFunc
	nowFunc = func() time.Time { return time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) }
	sleepFunc = func(time.Duration) {}
	defer func() { nowFunc, sleepFunc = oldNow, oldSleep }()

	rt := &Runtime{
		Out:    &output.Options{Format: output.FormatTable, Out: &bytes.Buffer{}, ErrOut: &bytes.Buffer{}},
		Client: coreclient.New(srv.URL),
	}
	s, err := waitForPublishSession(rt, "ps-1")
	if err != nil {
		t.Fatal(err)
	}
	if s.State != "committed" || s.ManifestDigest != "sha256:abc" {
		t.Fatalf("session = %+v", s)
	}
}
