package oci

import "testing"

func TestParseRefRequiresHostAndKeepsMultiSegmentPath(t *testing.T) {
	ref, err := ParseRef("ghcr.io/acme-corp/team/ns/weftplane/agent/demo")
	if err != nil {
		t.Fatal(err)
	}
	if ref.Host != "ghcr.io" || ref.Repo != "acme-corp/team/ns/weftplane/agent/demo" {
		t.Fatalf("ParseRef = %+v", ref)
	}
	if _, err := repository(ref, nil); err != nil {
		t.Fatalf("repository rejected hostful multi-segment repo: %v", err)
	}
	if _, err := ParseRef("weftplane/agent/demo"); err == nil {
		t.Fatal("host-less repository accepted")
	}
}
