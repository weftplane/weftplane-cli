package registry

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeBundleDir(t *testing.T, yaml string, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "BUNDLE.yaml")
	if err := os.WriteFile(path, []byte(yaml), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func agentBundleYAML(extraSpec string, layers string) string {
	return "schemaVersion: 1\ntype: agent\nname: demo\nversion: 1.0.0\n" + extraSpec + "layers:\n" + layers
}

func TestLoadBundleAgentDescriptorAndManifest(t *testing.T) {
	instr := "# demo\nDo things.\n"
	readme := "# README\n"
	path := writeBundleDir(t, `schemaVersion: 1
type: agent
spec:
  name: demo
  version: 1.0.0
  description: strict descriptor
  labels: [stable, demo]
  annotations:
    io.weftplane.owner: ops
  references:
    mcp:
      - kind: mcp
        name: fetcher
        version: 1.2.0
    tools:
      - kind: tool
        name: kubectl
channels: [stable, beta, stable]
layers:
  instructions: instructions.md
  readme: README.md
`, map[string]string{"instructions.md": instr, "README.md": readme})
	b, err := LoadBundle(path)
	if err != nil {
		t.Fatal(err)
	}
	wantDigest := "sha256:" + hex.EncodeToString(func() []byte { s := sha256.Sum256([]byte(instr)); return s[:] }())
	if b.Name != "demo" || b.Version != "1.0.0" {
		t.Fatalf("name/version = %q/%q", b.Name, b.Version)
	}
	if len(b.Channels) != 2 || b.Channels[0] != "stable" || b.Channels[1] != "beta" {
		t.Fatalf("channels = %v", b.Channels)
	}
	if len(b.Layers) != 2 || b.Layers[0].MediaType != MTReadme || b.Layers[1].MediaType != MTAgentInstr {
		t.Fatalf("layer order = %+v", b.Layers)
	}
	if b.Layers[1].Digest != wantDigest || !bytes.Contains(b.Descriptor, []byte(wantDigest)) {
		t.Fatalf("instructions digest not computed from exact bytes: layer=%s desc=%s", b.Layers[1].Digest, b.Descriptor)
	}
	if len(b.Referrals) != 2 {
		t.Fatalf("referrals = %+v", b.Referrals)
	}
	descriptorBefore := append([]byte(nil), b.Descriptor...)
	if _, err := b.BuildManifest("ws-a"); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(descriptorBefore, b.Descriptor) {
		t.Fatal("BuildManifest mutated descriptor bytes")
	}
	cfgDigest := "sha256:" + hex.EncodeToString(func() []byte { s := sha256.Sum256(descriptorBefore); return s[:] }())
	if !bytes.Contains(b.Manifest, []byte(cfgDigest)) {
		t.Fatalf("manifest config digest does not match descriptor bytes: %s", b.Manifest)
	}
}

func TestLoadBundleInstructionsDigestChecks(t *testing.T) {
	valid := "sha256:" + strings.Repeat("ab", 32)
	path := writeBundleDir(t, `schemaVersion: 1
type: agent
name: demo
version: 1.0.0
instructionsDigest: `+valid+`
layers:
  instructions: instructions.md
`, map[string]string{"instructions.md": "# demo\n"})
	if _, err := LoadBundle(path); err == nil || !strings.Contains(err.Error(), "does not match instructions layer digest") {
		t.Fatalf("mismatched digest err = %v, want mismatch", err)
	}

	badType := writeBundleDir(t, `schemaVersion: 1
type: agent
name: demo
version: 1.0.0
instructionsDigest: 123
layers:
  instructions: instructions.md
`, map[string]string{"instructions.md": "# demo\n"})
	if _, err := LoadBundle(badType); err == nil || !strings.Contains(err.Error(), "instructionsDigest must be a string") {
		t.Fatalf("non-string digest err = %v", err)
	}

	missing := writeBundleDir(t, `schemaVersion: 1
type: agent
name: demo
version: 1.0.0
layers:
  readme: README.md
`, map[string]string{"README.md": "# README\n"})
	if _, err := LoadBundle(missing); err == nil || !strings.Contains(err.Error(), "requires an instructions layer") {
		t.Fatalf("missing instructions err = %v", err)
	}

	instr := "# demo\n"
	digest := "sha256:" + hex.EncodeToString(func() []byte { s := sha256.Sum256([]byte(instr)); return s[:] }())
	matching := writeBundleDir(t, `schemaVersion: 1
type: agent
spec:
  name: demo
  version: 1.0.0
  instructionsDigest: `+digest+`
layers:
  instructions: instructions.md
`, map[string]string{"instructions.md": instr})
	if _, err := LoadBundle(matching); err != nil {
		t.Fatalf("matching instructionsDigest rejected: %v", err)
	}
}

func TestLoadBundleStrictCommonFields(t *testing.T) {
	files := map[string]string{"instructions.md": "# demo\n"}
	cases := []struct {
		name string
		yaml string
		want string
	}{
		{"name too short", "schemaVersion: 1\ntype: agent\nname: ab\nversion: 1.0.0\nlayers:\n  instructions: instructions.md\n", "name"},
		{"name uppercase", "schemaVersion: 1\ntype: agent\nname: Demo\nversion: 1.0.0\nlayers:\n  instructions: instructions.md\n", "name"},
		{"version leading v", "schemaVersion: 1\ntype: agent\nname: demo\nversion: v1.0.0\nlayers:\n  instructions: instructions.md\n", "leading 'v'"},
		{"version not semver", "schemaVersion: 1\ntype: agent\nname: demo\nversion: \"1.0\"\nlayers:\n  instructions: instructions.md\n", "SemVer"},
		{"bad label", agentBundleYAML("labels: [Bad_Label]\n", "  instructions: instructions.md\n"), "invalid label"},
		{"too many labels", agentBundleYAML("labels: ["+strings.TrimSuffix(strings.Repeat("x, ", 21), ", ")+"]\n", "  instructions: instructions.md\n"), "too many labels"},
		{"bad annotation key", agentBundleYAML("annotations:\n  bad_key: v\n", "  instructions: instructions.md\n"), "reverse-DNS"},
		{"unknown bundle field", agentBundleYAML("bogus: true\n", "  instructions: instructions.md\n"), "unknown bundle field"},
		{"unknown spec field", "schemaVersion: 1\ntype: agent\nspec:\n  name: demo\n  version: 1.0.0\n  bogus: true\nlayers:\n  instructions: instructions.md\n", "unknown field"},
		{"unknown layer key", agentBundleYAML("", "  instructions: instructions.md\n  secrets: secrets.txt\n"), "not an allowed layer"},
		{"mcp instructions layer", "schemaVersion: 1\ntype: mcp\nspec:\n  name: demo\n  version: 1.0.0\n  transport:\n    type: stdio\n    command: [run]\nlayers:\n  instructions: instructions.md\n", "not an allowed layer for mcp"},
		{"agent assets layer", agentBundleYAML("", "  instructions: instructions.md\n  assets: assets.tar\n"), "not an allowed layer for agent"},
		{"mixed spec and top level", "schemaVersion: 1\ntype: agent\nname: other\nspec:\n  name: demo\n  version: 1.0.0\nlayers:\n  instructions: instructions.md\n", "mixes spec"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path := writeBundleDir(t, c.yaml, files)
			_, err := LoadBundle(path)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want substring %q", err, c.want)
			}
		})
	}
}

func TestLoadBundleReferralStrictness(t *testing.T) {
	cases := []struct {
		name    string
		refs    string
		wantErr string
	}{
		{"tool name only", "references:\n  tools:\n    - {kind: tool, name: kubectl}\n", ""},
		{"tool digest rejected", "references:\n  tools:\n    - {kind: tool, name: kubectl, digest: sha256:" + strings.Repeat("ab", 32) + "}\n", "digests are not accepted"},
		{"non-tool needs selector", "references:\n  mcp:\n    - {kind: mcp, name: fetcher}\n", "needs a version or digest"},
		{"external sentinel", "references:\n  prompts:\n    - {kind: prompt, name: triage, digest: sha256:external}\n", "sha256:external"},
		{"kind mismatch", "references:\n  mcp:\n    - {kind: prompt, name: fetcher, version: 1.0.0}\n", "does not match bucket"},
		{"bad referral name", "references:\n  mcp:\n    - {kind: mcp, name: Bad_Name, version: 1.0.0}\n", "invalid name"},
		{"bad referral version", "references:\n  mcp:\n    - {kind: mcp, name: fetcher, version: v1.0.0}\n", "leading 'v'"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			path := writeBundleDir(t, agentBundleYAML(c.refs, "  instructions: instructions.md\n"), map[string]string{"instructions.md": "# demo\n"})
			_, err := LoadBundle(path)
			if c.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), c.wantErr) {
				t.Fatalf("err = %v, want substring %q", err, c.wantErr)
			}
		})
	}

	var tools []string
	for i := 0; i <= MaxReferrals; i++ {
		tools = append(tools, fmt.Sprintf("    - {kind: tool, name: tool-%d}\n", i))
	}
	path := writeBundleDir(t, agentBundleYAML("references:\n  tools:\n"+strings.Join(tools, ""), "  instructions: instructions.md\n"), map[string]string{"instructions.md": "# demo\n"})
	if _, err := LoadBundle(path); err == nil || !strings.Contains(err.Error(), "cap") {
		t.Fatalf("referral cap err = %v", err)
	}
}

func TestLoadBundleOtherTypesStrict(t *testing.T) {
	files := map[string]string{"readme.md": "# README\n"}
	if _, err := LoadBundle(writeBundleDir(t, `schemaVersion: 1
type: mcp
name: weather
version: 1.0.0
transport:
  type: stdio
  command: [run-mcp]
tools:
  - name: forecast
layers:
  readme: readme.md
`, files)); err != nil {
		t.Fatalf("valid mcp rejected: %v", err)
	}
	if _, err := LoadBundle(writeBundleDir(t, `schemaVersion: 1
type: mcp
name: weather
version: 1.0.0
layers:
  readme: readme.md
`, files)); err == nil || !strings.Contains(err.Error(), "transport is required") {
		t.Fatalf("missing mcp transport err = %v", err)
	}
	if _, err := LoadBundle(writeBundleDir(t, `schemaVersion: 1
type: skill
name: logs
version: 1.0.0
requiredTools:
  - {kind: tool, name: kubectl}
`, files)); err != nil {
		t.Fatalf("valid skill rejected: %v", err)
	}
	if _, err := LoadBundle(writeBundleDir(t, `schemaVersion: 1
type: prompt
name: triage
version: 1.0.0
templates:
  - {name: main, body: "Triage {{issue}}"}
`, files)); err != nil {
		t.Fatalf("valid prompt rejected: %v", err)
	}
	if _, err := LoadBundle(writeBundleDir(t, `schemaVersion: 1
type: prompt
name: triage
version: 1.0.0
templates: []
`, files)); err == nil || !strings.Contains(err.Error(), "at least one template") {
		t.Fatalf("empty prompt templates err = %v", err)
	}
}

func TestLoadBundleSecretShapedKeysRecursive(t *testing.T) {
	path := writeBundleDir(t, `schemaVersion: 1
type: prompt
name: triage
version: 1.0.0
templates:
  - name: main
    body: "Triage"
    variables:
      - name: context
        default:
          password: hunter2
`, nil)
	b, err := LoadBundle(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Warnings) != 1 || !strings.Contains(b.Warnings[0], "templates[0].variables[0].default.password") {
		t.Fatalf("warnings = %v", b.Warnings)
	}
}

func TestLoadBundleLayerSizeCap(t *testing.T) {
	huge := strings.Repeat("x", MaxInstructions+1)
	path := writeBundleDir(t, agentBundleYAML("", "  instructions: instructions.md\n"), map[string]string{"instructions.md": huge})
	if _, err := LoadBundle(path); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("oversized instructions err = %v", err)
	}
}
