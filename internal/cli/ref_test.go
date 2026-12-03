package cli

import (
	"strings"
	"testing"
)

func TestParseRef(t *testing.T) {
	cases := []struct {
		in      string
		want    Ref
		wantErr string
	}{
		{in: "agent/demo", want: Ref{Type: "agent", Name: "demo"}},
		{in: "mcp/fetcher@1.2.3", want: Ref{Type: "mcp", Name: "fetcher", Version: "1.2.3"}},
		{in: "skill/scan@sha256:abc", want: Ref{Type: "skill", Name: "scan", Digest: "sha256:abc"}},
		{in: "prompt/summary@stable", want: Ref{Type: "prompt", Name: "summary", Channel: "stable"}},
		{in: "prompt/summary@channel:stable", want: Ref{Type: "prompt", Name: "summary", Channel: "stable"}},
		{in: "agent/demo@version:1.0.0-rc.1", want: Ref{Type: "agent", Name: "demo", Version: "1.0.0-rc.1"}},
		{in: "agent/demo@1.2.3+build.7", want: Ref{Type: "agent", Name: "demo", Version: "1.2.3+build.7"}},
		{in: "demo", wantErr: "must be <type>/<name>"},
		{in: "widget/demo", wantErr: "must be <type>/<name>"},
		{in: "agent/", wantErr: "empty name"},
		{in: "agent/demo@version:notasemver", wantErr: "not SemVer 2.0.0"},
		// A token that is not semver falls back to channel (§5.1).
		{in: "agent/demo@01.2.3", want: Ref{Type: "agent", Name: "demo", Channel: "01.2.3"}},
	}
	for _, c := range cases {
		r, err := ParseRef(c.in)
		if c.wantErr != "" {
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Errorf("ParseRef(%q) err = %v, want %q", c.in, err, c.wantErr)
			}
			continue
		}
		if err != nil {
			t.Errorf("ParseRef(%q): %v", c.in, err)
			continue
		}
		if *r != c.want {
			t.Errorf("ParseRef(%q) = %+v, want %+v", c.in, *r, c.want)
		}
	}
}

func TestRefStringRoundTrip(t *testing.T) {
	for _, s := range []string{"agent/demo", "mcp/fetcher@1.2.3", "skill/scan@sha256:abc", "prompt/s@stable"} {
		r, err := ParseRef(s)
		if err != nil {
			t.Fatal(err)
		}
		if r.String() != s {
			t.Errorf("round trip: %q -> %q", s, r.String())
		}
	}
}

func TestRefArtifactID(t *testing.T) {
	r, _ := ParseRef("mcp/fetcher@1.2.3")
	if r.ArtifactID() != "mcp/fetcher" {
		t.Fatalf("ArtifactID = %q", r.ArtifactID())
	}
}
