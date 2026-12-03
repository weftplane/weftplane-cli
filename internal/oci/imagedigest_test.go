package oci

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// FetchImageDigest resolves the digest from the tag against a backend that
// omits Docker-Content-Digest — the digest must be computed from the body
// (verified content), not echoed from a header.
func TestFetchImageDigestResolvesFromTag(t *testing.T) {
	mf := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json","layers":[]}`)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/weftplane/mcp/weather/manifests/1.0.0" {
			w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
			_, _ = w.Write(mf)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	dg, err := FetchImageDigest(context.Background(), "weftplane/mcp/weather:1.0.0", host, nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprintf("sha256:%x", sha256.Sum256(mf)); dg != want {
		t.Fatalf("digest: got %s want %s", dg, want)
	}
}

func TestFetchImageDigestRequiresTag(t *testing.T) {
	if _, err := FetchImageDigest(context.Background(), "weftplane/mcp/weather", "reg.example", nil); err == nil || !strings.Contains(err.Error(), "no tag") {
		t.Fatalf("want no-tag error, got %v", err)
	}
}

// A 401/403 from the registry names the host and points at docker login —
// the ambient chain's anonymous fallback is the expected ladder.
func TestFetchImageDigestAuthDenied(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"errors":[{"code":"UNAUTHORIZED","message":"authentication required"}]}`))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	_, err := FetchImageDigest(context.Background(), "weftplane/mcp/weather:1.0.0", host, nil)
	if err == nil {
		t.Fatal("want error")
	}
	if !strings.Contains(err.Error(), host) || !strings.Contains(err.Error(), "docker login "+host) {
		t.Fatalf("auth-denied error must name the host and the login hint, got: %v", err)
	}
}

func TestQualifyImageRef(t *testing.T) {
	cases := []struct {
		ref, host, want string
		wantErr         bool
	}{
		{"reg.example/a/b:1", "", "reg.example/a/b:1", false},
		{"localhost/a:1", "", "localhost/a:1", false},
		{"reg.example:5000/a:1", "other.example", "reg.example:5000/a:1", false},
		{"a/b:1", "reg.example", "reg.example/a/b:1", false},
		{"a/b:1", "", "", true},
	}
	for _, c := range cases {
		got, err := QualifyImageRef(c.ref, c.host)
		if c.wantErr {
			if err == nil {
				t.Errorf("QualifyImageRef(%q,%q): want error", c.ref, c.host)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("QualifyImageRef(%q,%q): got %q, %v; want %q", c.ref, c.host, got, err, c.want)
		}
	}
}
