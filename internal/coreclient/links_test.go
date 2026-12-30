package coreclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const testLinkToken = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1c2VyLTEiLCJ3ZnBfdmlldyI6Ii9sZW5zL2Nvc3QifQ.c2lnbmF0dXJlLWF1dGg"

func TestCreateDashboardLinkPostsViewAndDecodes(t *testing.T) {
	var method, path, contentType, idem, auth string
	var raw []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.Path
		contentType = r.Header.Get("Content-Type")
		idem = r.Header.Get("Idempotency-Key")
		auth = r.Header.Get("Authorization")
		raw, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprintf(w, `{"token":%q,"expiresAt":"2026-11-18T00:05:00Z","workspace":"ws-a","view":"/lens/cost","url":"https://console.weftplane.local/link?slt=%s"}`, testLinkToken, testLinkToken)
	}))
	defer srv.Close()

	got, err := authedClient(srv.URL).CreateDashboardLink(context.Background(), "ws-a", "/lens/cost")
	if err != nil {
		t.Fatal(err)
	}
	if method != http.MethodPost || path != "/v1/workspaces/ws-a/dashboard/links" {
		t.Fatalf("request = %s %s", method, path)
	}
	if contentType != "application/json" || auth != "Bearer cli-test-token" {
		t.Fatalf("content-type=%q auth=%q", contentType, auth)
	}
	if idem == "" {
		t.Fatal("missing Idempotency-Key")
	}
	if string(raw) != `{"view":"/lens/cost"}` {
		t.Fatalf("body = %s", raw)
	}
	if got.Token != testLinkToken || got.ExpiresAt != "2026-11-18T00:05:00Z" || got.Workspace != "ws-a" || got.View != "/lens/cost" || !strings.HasSuffix(got.URL, "?slt="+testLinkToken) {
		t.Fatalf("link = %+v", got)
	}
}

func TestCreateDashboardLinkWithoutURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"token":"opaque-token","expiresAt":"2026-11-18T00:05:00Z","workspace":"ws-a","view":"/lens/usage"}`)
	}))
	defer srv.Close()

	got, err := authedClient(srv.URL).CreateDashboardLink(context.Background(), "ws-a", "/lens/usage")
	if err != nil {
		t.Fatal(err)
	}
	if got.URL != "" || got.View != "/lens/usage" || got.Token != "opaque-token" {
		t.Fatalf("link = %+v", got)
	}
}

func TestCreateDashboardLinkRequiresWorkspace(t *testing.T) {
	if _, err := authedClient("http://127.0.0.1:1").CreateDashboardLink(context.Background(), "", "/lens/cost"); err == nil || !strings.Contains(err.Error(), "workspace") {
		t.Fatalf("err = %v", err)
	}
}

func TestCreateDashboardLinkProblemPropagation(t *testing.T) {
	cases := []struct {
		name   string
		status int
		slug   string
		title  string
		detail string
	}{
		{name: "400 validation", status: http.StatusBadRequest, slug: "validation-failed", title: "Validation failed", detail: "view must be one of /lens/traces, /lens/usage, /lens/cost, /lens/reconciliation, /lens/deploy-events"},
		{name: "401 unauthenticated", status: http.StatusUnauthorized, slug: "unauthenticated", title: "Unauthenticated", detail: "missing credentials"},
		{name: "403 forbidden", status: http.StatusForbidden, slug: "forbidden", title: "Forbidden", detail: "workspace read required"},
		{name: "503 signing", status: http.StatusServiceUnavailable, slug: "signing-unavailable", title: "Signing unavailable", detail: "dashboard link signing key unavailable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(tc.status)
				_, _ = fmt.Fprintf(w, `{"type":"https://weftplane.io/problems/%s","title":%q,"status":%d,"detail":%q}`, tc.slug, tc.title, tc.status, tc.detail)
			}))
			defer srv.Close()
			_, err := authedClient(srv.URL).CreateDashboardLink(context.Background(), "ws-a", "/lens/bogus")
			var ce *Error
			if !errors.As(err, &ce) || ce.Problem == nil {
				t.Fatalf("err = %v, want *Error", err)
			}
			if ce.Problem.Status != tc.status || ce.Problem.Slug() != tc.slug || ce.Problem.Title != tc.title || ce.Problem.Detail != tc.detail {
				t.Fatalf("problem = %+v", ce.Problem)
			}
		})
	}
}

func TestCreateDashboardLinkVerboseLogRedactsToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprintf(w, `{"token":%q,"expiresAt":"2026-11-18T00:05:00Z","workspace":"ws-a","view":"/lens/cost","url":"https://console.weftplane.local/link?slt=%s"}`, testLinkToken, testLinkToken)
	}))
	defer srv.Close()

	var logs bytes.Buffer
	c := authedClient(srv.URL)
	c.Verbose = 2
	c.ErrOut = &logs
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := c.CreateDashboardLink(ctx, "ws-a", "/lens/cost"); err != nil {
		t.Fatal(err)
	}
	out := logs.String()
	if strings.Contains(out, testLinkToken) || strings.Contains(out, "eyJzdWIiOiJ1c2VyLTEi") {
		t.Fatalf("verbose log leaked link token:\n%s", out)
	}
	if !strings.Contains(out, "eyJhbGciOiJF…") {
		t.Fatalf("verbose log missing redacted token prefix:\n%s", out)
	}
}
