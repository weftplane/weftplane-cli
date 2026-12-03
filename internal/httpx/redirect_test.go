package httpx

import (
	"net/http"
	"net/url"
	"testing"
)

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatalf("parse %q: %v", s, err)
	}
	return u
}

func TestRedirectPolicyRefusals(t *testing.T) {
	origin := mustURL(t, "https://hub.example/v1/x")
	cases := []struct {
		name    string
		method  string
		target  string
		refused bool
	}{
		{"same-origin GET follows", http.MethodGet, "https://hub.example/v1/y", false},
		{"cross-origin GET refused", http.MethodGet, "https://other.example/v1/y", true},
		{"scheme downgrade refused", http.MethodGet, "http://hub.example/v1/y", true},
		{"POST refused even same-origin", http.MethodPost, "https://hub.example/v1/y", true},
		{"307 body replay refused", http.MethodPut, "https://hub.example/v1/y", true},
	}
	for _, c := range cases {
		via := []*http.Request{{URL: origin, Method: http.MethodGet}}
		req := &http.Request{URL: mustURL(t, c.target), Method: c.method}
		err := RedirectPolicy(req, via)
		if c.refused && err == nil {
			t.Errorf("%s: want refusal, got nil", c.name)
		}
		if !c.refused && err != nil {
			t.Errorf("%s: want follow, got %v", c.name, err)
		}
	}
}

func TestRedirectPolicyPinsOriginalOrigin(t *testing.T) {
	// The anchor is via[0], not the immediately preceding hop: a chain that
	// hops hub-a -> hub-b must refuse the second hop even though the
	// previous hop also left home.
	home := mustURL(t, "https://hub-a.example/v1/x")
	away := mustURL(t, "https://hub-b.example/v1/x")
	via := []*http.Request{{URL: home, Method: http.MethodGet}, {URL: away, Method: http.MethodGet}}
	req := &http.Request{URL: mustURL(t, "https://hub-b.example/v1/y"), Method: http.MethodGet}
	if err := RedirectPolicy(req, via); err == nil {
		t.Error("second cross-origin hop must refuse")
	}
}
