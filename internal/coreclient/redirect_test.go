package coreclient

// The shared redirect policy must hold on the wire: a 307 carrying the
// refresh-token body must never be followed to another origin, while a
// same-origin GET redirect keeps following (trailing-slash moves etc.).

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRedirectReplayOnRefreshRefused(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		http.Redirect(w, r, "http://attacker.example/collect", http.StatusTemporaryRedirect)
	}))
	defer srv.Close()

	c := New(srv.URL)
	res, err := c.DoRaw(context.Background(), http.MethodPost, PathRefresh, nil, map[string]string{"refreshToken": "rt-secret"})
	if err == nil {
		t.Fatalf("307 replay followed without refusal (status %d)", res.Status)
	}
	if !strings.Contains(err.Error(), "redirect refused") {
		t.Fatalf("err = %v, want a redirect-refusal reason", err)
	}
	if hits != 1 {
		t.Fatalf("redirect target hit %d times — body left the origin", hits-1)
	}
}

func TestSameOriginGETRedirectFollows(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/moved", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/v1/final", http.StatusTemporaryRedirect)
	})
	mux.HandleFunc("/v1/final", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"ok":true}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	res, err := New(srv.URL).Do(context.Background(), http.MethodGet, "/v1/moved", nil, nil, "")
	if err != nil {
		t.Fatalf("same-origin redirect must follow: %v", err)
	}
	if res.Status != http.StatusOK {
		t.Fatalf("status = %d, want 200 at the redirect target", res.Status)
	}
}

func TestCrossOriginGETRedirectRefused(t *testing.T) {
	away := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Error("cross-origin redirect target must not be contacted")
	}))
	defer away.Close()
	home := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, away.URL+"/steal", http.StatusFound)
	}))
	defer home.Close()

	_, err := New(home.URL).Do(context.Background(), http.MethodGet, "/v1/x", nil, nil, "")
	if err == nil || !strings.Contains(err.Error(), "redirect refused") {
		t.Fatalf("err = %v, want cross-origin refusal", err)
	}
}
