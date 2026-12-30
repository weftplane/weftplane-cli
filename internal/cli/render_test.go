package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/weftplane/weftplane-cli/internal/output"
)

const renderTestKagent = `
apiVersion: agents.weftplane.io/v1alpha1
kind: AgentRelease
metadata:
  name: demo
  namespace: ai
spec:
  artifact:
    repository: registry.example/weftplane/agent/demo
    digest: sha256:1111111111111111111111111111111111111111111111111111111111111111
  definitionRef:
    name: def
  runtime:
    adapter: kagent
---
apiVersion: agents.weftplane.io/v1alpha1
kind: AgentDefinition
metadata:
  name: def
  namespace: ai
spec:
  modelProfile:
    provider: OpenAI
    model: gpt-4o
  instructions:
    inline: Hi.
`

const renderTestCustom = `
apiVersion: agents.weftplane.io/v1alpha1
kind: AgentRelease
metadata:
  name: demo
  namespace: ai
spec:
  artifact:
    repository: registry.example/weftplane/agent/demo
    digest: sha256:1111111111111111111111111111111111111111111111111111111111111111
  definitionRef:
    name: def
  runtime:
    adapter: custom-agent
---
apiVersion: agents.weftplane.io/v1alpha1
kind: AgentDefinition
metadata:
  name: def
  namespace: ai
spec:
  modelProfile:
    provider: OpenAI
    model: gpt-4o
    apiKeySecretRef:
      name: model-key
      key: token
  instructions:
    inline: Hi.
`

const (
	testPuller       = "ghcr.io/weftplane/puller@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testRuntimeImage = "ghcr.io/weftplane/runtime@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

func writeRenderInput(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "release.yaml")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRunRenderStdoutAndJSON(t *testing.T) {
	file := writeRenderInput(t, renderTestKagent)
	out, eb := &bytes.Buffer{}, &bytes.Buffer{}
	rt := testRuntime(out, eb)
	if err := runRender(rt, &renderOpts{File: file, Stdout: true, HarnessName: "weftplane-default"}); err != nil {
		t.Fatalf("runRender stdout: %v", err)
	}
	got := out.String()
	for _, want := range []string{"# digest-set: sha256:", "kind: Agent", "kind: ModelConfig", "systemPrompt: Hi."} {
		if !strings.Contains(got, want) {
			t.Errorf("stdout missing %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "AgentDefinition") {
		t.Errorf("referenced input objects must not be emitted:\n%s", got)
	}
	if eb.Len() != 0 {
		t.Errorf("unexpected stderr: %s", eb.String())
	}

	out, eb = &bytes.Buffer{}, &bytes.Buffer{}
	rt = testRuntime(out, eb)
	rt.Out.Format = output.FormatJSON
	if err := runRender(rt, &renderOpts{File: file, HarnessName: "weftplane-default"}); err != nil {
		t.Fatalf("runRender json: %v", err)
	}
	var res struct {
		Adapter   string `json:"adapter"`
		Release   string `json:"release"`
		Namespace string `json:"namespace"`
		DigestSet string `json:"digestSet"`
		Children  []struct {
			Kind string `json:"kind"`
			Name string `json:"name"`
			NS   string `json:"namespace"`
		} `json:"children"`
		Objects any `json:"objects"`
	}
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("json output: %v\n%s", err, out.String())
	}
	if res.Adapter != "kagent" || res.Release != "demo" || res.Namespace != "ai" || !strings.HasPrefix(res.DigestSet, "sha256:") || len(res.Children) == 0 {
		t.Fatalf("result = %+v", res)
	}
	if res.Objects != nil {
		t.Fatalf("objects must not appear in machine result: %s", out.String())
	}
}

func TestRunRenderTableAndOutputDir(t *testing.T) {
	file := writeRenderInput(t, renderTestKagent)
	out, eb := &bytes.Buffer{}, &bytes.Buffer{}
	rt := testRuntime(out, eb)
	if err := runRender(rt, &renderOpts{File: file, HarnessName: "weftplane-default"}); err != nil {
		t.Fatalf("runRender table: %v", err)
	}
	got := out.String()
	for _, want := range []string{"KIND", "NAME", "NAMESPACE", "DIGEST", "digest-set: sha256:", "Agent"} {
		if !strings.Contains(got, want) {
			t.Errorf("table missing %q:\n%s", want, got)
		}
	}

	dir := filepath.Join(t.TempDir(), "rendered")
	out, eb = &bytes.Buffer{}, &bytes.Buffer{}
	rt = testRuntime(out, eb)
	if err := runRender(rt, &renderOpts{File: file, OutputDir: dir, HarnessName: "weftplane-default"}); err != nil {
		t.Fatalf("runRender dir: %v", err)
	}
	if out.Len() != 0 {
		t.Errorf("output-dir should not print to stdout: %s", out.String())
	}
	ds, err := os.ReadFile(filepath.Join(dir, "digest-set"))
	if err != nil || !strings.HasPrefix(string(ds), "sha256:") || !strings.HasSuffix(string(ds), "\n") {
		t.Fatalf("digest-set file = %q, %v", ds, err)
	}
	entries, _ := os.ReadDir(dir)
	names := map[string]bool{}
	for _, e := range entries {
		names[e.Name()] = true
	}
	for _, want := range []string{"digest-set", "agent-wp-demo.yaml", "modelconfig-"} {
		found := false
		for n := range names {
			if n == want || (strings.HasSuffix(want, "-") && strings.HasPrefix(n, want)) {
				found = true
			}
		}
		if !found {
			t.Errorf("missing output file %q in %v", want, names)
		}
	}
	if err := runRender(rt, &renderOpts{File: file, OutputDir: dir, HarnessName: "weftplane-default"}); err == nil || !strings.Contains(err.Error(), "not empty") {
		t.Fatalf("non-empty output dir error = %v", err)
	}
}

func TestRunRenderCustomAgentFlags(t *testing.T) {
	file := writeRenderInput(t, renderTestCustom)
	out, eb := &bytes.Buffer{}, &bytes.Buffer{}
	rt := testRuntime(out, eb)
	rt.Out.Format = output.FormatJSON
	o := &renderOpts{File: file, HarnessName: "weftplane-default", PullerImage: testPuller, RuntimeImage: testRuntimeImage}
	if err := runRender(rt, o); err != nil {
		t.Fatalf("runRender custom: %v", err)
	}
	var res struct {
		Adapter  string `json:"adapter"`
		Children []any  `json:"children"`
	}
	if err := json.Unmarshal(out.Bytes(), &res); err != nil || res.Adapter != "custom-agent" || len(res.Children) != 3 {
		t.Fatalf("custom result = %+v, %v", res, err)
	}
	if err := runRender(rt, &renderOpts{File: file, HarnessName: "weftplane-default"}); err == nil || !strings.Contains(err.Error(), "must be name@sha256") {
		t.Fatalf("missing images error = %v", err)
	}
}

func TestRunRenderValidation(t *testing.T) {
	out, eb := &bytes.Buffer{}, &bytes.Buffer{}
	rt := testRuntime(out, eb)
	if err := runRender(rt, &renderOpts{}); err == nil || !strings.Contains(err.Error(), "--file is required") {
		t.Fatalf("missing file error = %v", err)
	}
	if err := runRender(rt, &renderOpts{File: "x", Stdout: true, OutputDir: "y"}); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("exclusive error = %v", err)
	}
	if err := runRender(rt, &renderOpts{File: filepath.Join(t.TempDir(), "absent.yaml")}); err == nil || !strings.Contains(err.Error(), "read") {
		t.Fatalf("missing file error = %v", err)
	}
}

func TestRenderCommandFlags(t *testing.T) {
	cmd := newRenderCmd()
	for _, name := range []string{"file", "values-file", "output-dir", "stdout", "puller-image", "runtime-image", "harness-name", "gateway-endpoint"} {
		if cmd.Flags().Lookup(name) == nil {
			t.Errorf("render missing flag --%s", name)
		}
	}
	if cmd.Flags().ShorthandLookup("f") == nil {
		t.Errorf("render missing -f shorthand")
	}
	dev := newDevCmd()
	if !dev.Hidden {
		t.Errorf("dev noun must be hidden")
	}
	apply := newDevApplyCmd()
	for _, name := range []string{"file", "values-file", "kubeconfig", "kube-context", "puller-image", "runtime-image"} {
		if apply.Flags().Lookup(name) == nil {
			t.Errorf("dev apply missing flag --%s", name)
		}
	}
}

func TestRenderAndDevApplyIgnoreMalformedConfig(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfg, []byte("schemaVersion: [unterminated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WEFTPLANE_CONFIG", cfg)
	t.Setenv("WEFTPLANE_HOME", dir)
	t.Setenv("WEFTPLANE_OUTPUT", "")

	file := writeRenderInput(t, renderTestCustom)
	stdout, stderr, code := captureRun(t, []string{
		"render", "--file", file,
		"--puller-image", testPuller, "--runtime-image", testRuntimeImage,
	})
	if code != 0 {
		t.Fatalf("render with malformed config exit = %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "digest-set: sha256:") || !strings.Contains(stdout, "Deployment") {
		t.Fatalf("render output missing expected fields:\n%s", stdout)
	}

	oldLook, oldRun := kubectlLookPath, kubectlRun
	t.Cleanup(func() { kubectlLookPath, kubectlRun = oldLook, oldRun })
	kubectlLookPath = func(string) (string, error) { return "/usr/bin/kubectl", nil }
	kubectlRun = func(string, []byte, ...string) ([]byte, []byte, error) { return []byte("applied\n"), nil, nil }
	stdout, stderr, code = captureRun(t, []string{
		"dev", "apply", "--file", file,
		"--puller-image", testPuller, "--runtime-image", testRuntimeImage,
	})
	if code != 0 {
		t.Fatalf("dev apply with malformed config exit = %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, "applied") || !strings.Contains(stderr, "bypasses Core") {
		t.Fatalf("dev apply output = %q stderr = %q", stdout, stderr)
	}
}

func TestRunDevApplyWarnsAndApplies(t *testing.T) {
	file := writeRenderInput(t, renderTestCustom)
	oldLook, oldRun := kubectlLookPath, kubectlRun
	t.Cleanup(func() { kubectlLookPath, kubectlRun = oldLook, oldRun })
	kubectlLookPath = func(string) (string, error) { return "/usr/bin/kubectl", nil }
	var gotKubeconfig string
	var gotStdin []byte
	var gotArgs []string
	kubectlRun = func(kubeconfig string, stdin []byte, args ...string) ([]byte, []byte, error) {
		gotKubeconfig = kubeconfig
		gotStdin = append([]byte(nil), stdin...)
		gotArgs = append([]string(nil), args...)
		return []byte("applied\n"), nil, nil
	}
	out, eb := &bytes.Buffer{}, &bytes.Buffer{}
	rt := testRuntime(out, eb)
	rt.Out.Format = output.FormatJSON
	rt.Out.Quiet = true
	o := &renderOpts{
		File:         file,
		PullerImage:  testPuller,
		RuntimeImage: testRuntimeImage,
		Kubeconfig:   "/tmp/kc",
		KubeContext:  "kind-dev",
		HarnessName:  "weftplane-default",
	}
	if err := runDevApply(rt, o); err != nil {
		t.Fatalf("runDevApply: %v", err)
	}
	if !strings.Contains(eb.String(), "bypasses Core") || !strings.Contains(eb.String(), "no RBAC, no policy, no audit") {
		t.Errorf("warning missing from stderr: %q", eb.String())
	}
	if gotKubeconfig != "/tmp/kc" {
		t.Errorf("kubeconfig = %q", gotKubeconfig)
	}
	wantArgs := []string{"--context", "kind-dev", "apply", "--server-side", "--field-manager=weftplane-operator", "--force-conflicts", "-f", "-"}
	if strings.Join(gotArgs, " ") != strings.Join(wantArgs, " ") {
		t.Errorf("kubectl args = %v, want %v", gotArgs, wantArgs)
	}
	if !strings.Contains(string(gotStdin), "# digest-set: sha256:") || !strings.Contains(string(gotStdin), "kind: Deployment") {
		t.Errorf("kubectl stdin = %s", gotStdin)
	}
	if out.Len() != 0 {
		t.Errorf("quiet must suppress kubectl stdout: %q", out.String())
	}

	// Non-quiet writes kubectl stdout; every run still warns.
	rt.Out.Quiet = false
	out.Reset()
	eb.Reset()
	if err := runDevApply(rt, o); err != nil {
		t.Fatalf("runDevApply non-quiet: %v", err)
	}
	if out.String() != "applied\n" {
		t.Errorf("stdout = %q", out.String())
	}
	if !strings.Contains(eb.String(), "bypasses Core") {
		t.Errorf("warning missing: %q", eb.String())
	}
}
