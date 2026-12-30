package cli

// Tests for the cluster/agent lifecycle and the login simplification
// (design-cli §6.6, D-13). The security invariant under test throughout:
// the one-time bootstrap token never appears in stdout, stderr, or argv —
// it travels to the target cluster via kubectl stdin only.

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/weftplane/weftplane-cli/internal/store"
)

// --- fakes ---

type kubectlCall struct {
	Kubeconfig string
	Stdin      []byte
	Args       []string
}

// fakeKubectl replaces the exec seam. respond returns (stdout, stderr, err).
func fakeKubectl(t *testing.T, respond func(stdin []byte, args []string) (string, string, error)) *[]kubectlCall {
	t.Helper()
	var calls []kubectlCall
	oldRun, oldLook := kubectlRun, kubectlLookPath
	kubectlLookPath = func(string) (string, error) { return "/usr/bin/kubectl", nil }
	kubectlRun = func(kubeconfig string, stdin []byte, args ...string) ([]byte, []byte, error) {
		calls = append(calls, kubectlCall{Kubeconfig: kubeconfig, Stdin: stdin, Args: append([]string(nil), args...)})
		out, errs, err := respond(stdin, args)
		return []byte(out), []byte(errs), err
	}
	t.Cleanup(func() { kubectlRun, kubectlLookPath = oldRun, oldLook })
	return &calls
}

const testCA = "-----BEGIN CERTIFICATE-----\nTEST-CA\n-----END CERTIFICATE-----\n"

// planKubectl answers the install-plan discovery calls and records the
// apply manifests on stdin.
func planKubectl(t *testing.T) *[]kubectlCall {
	t.Helper()
	return fakeKubectl(t, func(_ []byte, args []string) (string, string, error) {
		joined := strings.Join(args, " ")
		switch {
		case joined == "get nodes -o json":
			return `{"items":[{"metadata":{"name":"cp-1","labels":{"node-role.kubernetes.io/control-plane":""}},"spec":{"podCIDR":"10.244.0.0/24"},"status":{"addresses":[{"type":"InternalIP","address":"10.0.0.5"}]}}]}`, "", nil
		case strings.HasPrefix(joined, "get namespace "):
			return "namespace/" + strings.TrimPrefix(joined, "get namespace ") + "\n", "", nil
		case strings.HasPrefix(joined, "create namespace "):
			return "namespace/" + strings.TrimPrefix(joined, "create namespace ") + " created\n", "", nil
		case strings.Contains(joined, "get pods"):
			return `{"items":[{"spec":{"nodeName":"cp-1"}}]}`, "", nil
		case strings.Contains(joined, "get secret weftplane-platform-ca"):
			return `{"data":{"ca.crt":"` + base64.StdEncoding.EncodeToString([]byte(testCA)) + `"}}`, "", nil
		case strings.Contains(joined, "apply -f -"):
			return "applied\n", "", nil
		case joined == "get storageclass -o json":
			return `{"items":[{"metadata":{"name":"standard","annotations":{"storageclass.kubernetes.io/is-default-class":"true"}}}]}`, "", nil
		}
		return "", "unexpected kubectl args: " + joined, fmt.Errorf("unexpected kubectl invocation")
	})
}

func fakeHelm(t *testing.T) *[][]string {
	t.Helper()
	var calls [][]string
	oldRun, oldLook := helmRun, helmLookPath
	helmLookPath = func(string) (string, error) { return "/usr/bin/helm", nil }
	helmRun = func(args ...string) ([]byte, []byte, error) {
		calls = append(calls, append([]string(nil), args...))
		return []byte("release \"weftplane-agent\" deployed\n"), nil, nil
	}
	t.Cleanup(func() { helmRun, helmLookPath = oldRun, oldLook })
	return &calls
}

// captureRunErr mirrors captureRun but also returns the error text returned
// by Execute (SilenceErrors means pre-flight validation errors are never
// printed to stderr by cobra).
func captureRunErr(t *testing.T, args []string) (stdout, stderr, errText string, code int) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	or, ow, _ := os.Pipe()
	er, ew, _ := os.Pipe()
	os.Stdout, os.Stderr = ow, ew
	var ob, eb bytes.Buffer
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, _ = io.Copy(&ob, or) }()
	go func() { defer wg.Done(); _, _ = io.Copy(&eb, er) }()
	root := NewRoot()
	root.SetArgs(args)
	runErr := root.Execute()
	_ = ow.Close()
	_ = ew.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	wg.Wait()
	code = 1
	if runErr == nil {
		code = 0
	} else {
		errText = runErr.Error()
		var ec *ExitCoder
		if errors.As(runErr, &ec) {
			code = ec.Code
		}
	}
	return ob.String(), eb.String(), errText, code
}

func mustNotContain(t *testing.T, haystack, needle, what string) {
	t.Helper()
	if strings.Contains(haystack, needle) {
		t.Fatalf("%s leaked the bootstrap token", what)
	}
}

func writeConfig(t *testing.T, dir, contents string) {
	t.Helper()
	mustWrite(t, filepath.Join(dir, "config.yaml"), contents)
}

// loginEnv points the CLI at a plaintext-store context (so login can persist
// without an OS keyring) and clears WEFTPLANE_TOKEN.
func loginEnv(t *testing.T, dir, server, workspace string) func() {
	t.Helper()
	rs := []func(){
		setEnv(t, "WEFTPLANE_HOME", dir),
		setEnv(t, "WEFTPLANE_CONFIG", filepath.Join(dir, "config.yaml")),
		setEnv(t, "WEFTPLANE_TOKEN", ""),
		setEnv(t, "WEFTPLANE_SERVER", ""),
		setEnv(t, "WEFTPLANE_CONTEXT", ""),
		setEnv(t, "NO_COLOR", "1"),
	}
	ws := ""
	if workspace != "" {
		ws = "    workspace: " + workspace + "\n"
	}
	writeConfig(t, dir, "schemaVersion: 1\ncurrent-context: test\ncontexts:\n  test:\n    server: "+server+"\n"+ws+"    store: plaintext\n")
	return func() {
		for i := len(rs) - 1; i >= 0; i-- {
			rs[i]()
		}
	}
}

// --- cluster register ---

const oneTimeToken = "wfp_abt_one_time_TOKEN_abc123"

func TestClusterRegisterStagesSecretAndPrintsHelm(t *testing.T) {
	dir := t.TempDir()
	srv := stubCore(t, route{method: "POST", prefix: "/v1/clusters", status: http.StatusCreated,
		body: `{"id":"0191-cl","name":"prod-west","status":"registered","bootstrapToken":"` + oneTimeToken + `","createdAt":"2026-12-11T00:00:00Z"}`})
	defer goldenEnv(t, dir, srv.URL)()
	kube := planKubectl(t)
	helm := fakeHelm(t)

	stdout, stderr, code := captureRun(t, []string{"cluster", "register", "--name", "prod-west", "--kubeconfig", "/tmp/target.kubeconfig"})
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}

	// Only non-sensitive facts are printed.
	for _, want := range []string{
		"cluster prod-west (0191-cl) registered — status registered",
		"bootstrap Secret: wp-demo/weftplane-bootstrap (one-time token staged)",
		"hub endpoint:     weftplane-core.weftplane-system.svc:9443",
		"apiserver CIDR:   10.0.0.5/32",
		"hub CIDR:         10.244.0.0/24",
		"storage class:    standard",
		"helm upgrade --install weftplane-agent oci://ghcr.io/weftplane/weftplane-agent --version 1.0.3",
		"--set networkPolicy.apiserverPort=6443",
		"--set credentials.storageClass=standard",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("stdout missing %q:\n%s", want, stdout)
		}
	}
	mustNotContain(t, stdout, oneTimeToken, "stdout")
	mustNotContain(t, stderr, oneTimeToken, "stderr")

	if len(*helm) != 0 {
		t.Fatalf("helm must not run without --install: %v", *helm)
	}

	var applies int
	for _, c := range *kube {
		if strings.Join(c.Args, " ") == "-n wp-demo apply -f -" {
			applies++
			if c.Kubeconfig != "/tmp/target.kubeconfig" {
				t.Fatalf("--kubeconfig not forwarded: %q", c.Kubeconfig)
			}
		}
		for _, a := range c.Args {
			mustNotContain(t, a, oneTimeToken, "kubectl argv")
		}
		mustNotContain(t, string(c.Stdin), oneTimeToken, "kubectl stdin (must be base64 only)")
	}
	if applies != 2 {
		t.Fatalf("expected Secret+ConfigMap applies, got %d", applies)
	}
}

func TestClusterRegisterPrintSkipsStaging(t *testing.T) {
	dir := t.TempDir()
	srv := stubCore(t, route{method: "POST", prefix: "/v1/clusters", status: http.StatusCreated,
		body: `{"id":"0191-cl","name":"prod","status":"registered","bootstrapToken":"` + oneTimeToken + `"}`})
	defer goldenEnv(t, dir, srv.URL)()
	kube := planKubectl(t)
	helm := fakeHelm(t)

	stdout, stderr, code := captureRun(t, []string{"cluster", "register", "--name", "prod", "--print"})
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	for _, c := range *kube {
		if strings.Contains(strings.Join(c.Args, " "), "apply -f -") {
			t.Fatalf("--print must not write to the cluster: %v", c.Args)
		}
	}
	if len(*helm) != 0 {
		t.Fatalf("--print must not run helm")
	}
	if !strings.Contains(stdout, "(NOT staged — --print)") {
		t.Fatalf("stdout missing --print marker:\n%s", stdout)
	}
	if !strings.Contains(stderr, "--print skipped the Secret/ConfigMap writes") {
		t.Fatalf("stderr missing --print warning:\n%s", stderr)
	}
	mustNotContain(t, stdout+stderr, oneTimeToken, "output")
}

// ensureNamespace runs immediately before staging, and --print must not
// touch the target cluster's namespace at all.
func TestClusterRegisterEnsuresNamespaceBeforeStaging(t *testing.T) {
	t.Run("staging probes the namespace first", func(t *testing.T) {
		dir := t.TempDir()
		srv := stubCore(t, route{method: "POST", prefix: "/v1/clusters", status: http.StatusCreated,
			body: `{"id":"0191-cl","name":"prod","status":"registered","bootstrapToken":"` + oneTimeToken + `"}`})
		defer goldenEnv(t, dir, srv.URL)()
		kube := planKubectl(t)
		fakeHelm(t)

		_, stderr, code := captureRun(t, []string{"cluster", "register", "--name", "prod", "--namespace", "wp-demo"})
		if code != 0 {
			t.Fatalf("exit %d, stderr:\n%s", code, stderr)
		}
		nsIdx, applyIdx := -1, -1
		for i, c := range *kube {
			joined := strings.Join(c.Args, " ")
			if joined == "get namespace wp-demo" {
				nsIdx = i
			}
			if strings.Contains(joined, "apply -f -") && applyIdx < 0 {
				applyIdx = i
			}
		}
		if nsIdx < 0 {
			t.Fatalf("ensureNamespace probe did not run: %+v", *kube)
		}
		if applyIdx < 0 || nsIdx > applyIdx {
			t.Fatalf("namespace probe must precede staging: ns=%d apply=%d calls=%+v", nsIdx, applyIdx, *kube)
		}
	})

	t.Run("--print does not touch the namespace", func(t *testing.T) {
		dir := t.TempDir()
		srv := stubCore(t, route{method: "POST", prefix: "/v1/clusters", status: http.StatusCreated,
			body: `{"id":"0191-cl","name":"prod","status":"registered","bootstrapToken":"` + oneTimeToken + `"}`})
		defer goldenEnv(t, dir, srv.URL)()
		kube := planKubectl(t)
		fakeHelm(t)

		_, stderr, code := captureRun(t, []string{"cluster", "register", "--name", "prod", "--print"})
		if code != 0 {
			t.Fatalf("exit %d, stderr:\n%s", code, stderr)
		}
		for _, c := range *kube {
			joined := strings.Join(c.Args, " ")
			if strings.Contains(joined, "namespace") || strings.Contains(joined, "apply -f -") {
				t.Fatalf("--print touched the cluster: %v", c.Args)
			}
		}
	})
}

func TestClusterRegisterPrintInstallConflict(t *testing.T) {
	dir := t.TempDir()
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	defer goldenEnv(t, dir, srv.URL)()
	fakeKubectl(t, func([]byte, []string) (string, string, error) { return "", "", nil })

	_, stderr, errText, code := captureRunErr(t, []string{"cluster", "register", "--name", "prod", "--print", "--install"})
	if code == 0 {
		t.Fatal("expected failure")
	}
	if !strings.Contains(stderr+errText, "--print and --install are mutually exclusive") {
		t.Fatalf("stderr:\n%s\n%v", stderr, errText)
	}
	if hits != 0 {
		t.Fatalf("flag conflict must fail before POSTing, got %d requests", hits)
	}
}

func TestClusterRegisterConflictSuggestsRotate(t *testing.T) {
	dir := t.TempDir()
	srv := stubCore(t, route{method: "POST", prefix: "/v1/clusters", status: http.StatusConflict,
		body: `{"type":"https://weftplane.io/problems/conflict","title":"Cluster name already exists","status":409}`})
	defer goldenEnv(t, dir, srv.URL)()
	fakeKubectl(t, func([]byte, []string) (string, string, error) { return "", "", nil })

	_, stderr, code := captureRun(t, []string{"cluster", "register", "--name", "dup"})
	if code == 0 {
		t.Fatal("expected failure")
	}
	if !strings.Contains(stderr, "wftctl cluster rotate-token dup --namespace wp-demo --secret-name weftplane-bootstrap") {
		t.Fatalf("stderr missing rotate suggestion:\n%s", stderr)
	}
}

func TestClusterRegistrationSendsWorkspaceQuery(t *testing.T) {
	commands := []struct {
		name string
		args []string
	}{
		{"cluster register", []string{"cluster", "register", "--name", "prod", "--print"}},
		{"agent install", []string{"agent", "install", "--cluster", "prod", "--print"}},
	}
	workspaces := []struct {
		name     string
		configWS string
		want     string
	}{
		{"context workspace", "ws-a", "workspace=ws-a"},
		{"empty workspace omits query", "", ""},
	}
	for _, cmd := range commands {
		for _, ws := range workspaces {
			t.Run(cmd.name+"/"+ws.name, func(t *testing.T) {
				dir := t.TempDir()
				var gotQuery, gotPath string
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodPost && r.URL.Path == "/v1/clusters" {
						gotPath, gotQuery = r.URL.Path, r.URL.RawQuery
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(http.StatusCreated)
						fmt.Fprint(w, `{"id":"0191-cl","name":"prod","status":"registered","bootstrapToken":"`+oneTimeToken+`"}`)
						return
					}
					http.NotFound(w, r)
				}))
				defer srv.Close()
				restore := goldenEnv(t, dir, srv.URL)
				defer restore()
				if ws.configWS == "" {
					writeConfig(t, dir, "schemaVersion: 1\ncurrent-context: test\ncontexts:\n  test:\n    server: "+srv.URL+"\n")
				}
				planKubectl(t)

				_, stderr, code := captureRun(t, cmd.args)
				if code != 0 {
					t.Fatalf("exit %d, stderr:\n%s", code, stderr)
				}
				if gotPath != "/v1/clusters" {
					t.Fatalf("path = %q", gotPath)
				}
				if gotQuery != ws.want {
					t.Fatalf("query = %q, want %q", gotQuery, ws.want)
				}
			})
		}
	}
}

func TestClusterRegistrationWorkspaceScopeProblemSuggestsFlag(t *testing.T) {
	commands := []struct {
		name string
		args []string
	}{
		{"cluster register", []string{"cluster", "register", "--name", "prod"}},
		{"agent install", []string{"agent", "install", "--cluster", "prod"}},
	}
	for _, tc := range commands {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			srv := stubCore(t, route{method: "POST", prefix: "/v1/clusters", status: http.StatusBadRequest,
				body: `{"type":"https://weftplane.io/problems/validation-failed","title":"Workspace scope required","status":400,"detail":"Pass ?workspace=<name> when multiple workspaces exist so maxClusters is scoped."}`})
			defer goldenEnv(t, dir, srv.URL)()

			_, stderr, code := captureRun(t, tc.args)
			if code != 1 {
				t.Fatalf("exit = %d, want 1", code)
			}
			for _, want := range []string{
				"error: Workspace scope required [validation-failed]",
				"Pass ?workspace=<name> when multiple workspaces exist so maxClusters is scoped.",
				"suggestion: workspace scope is required for cluster registration — pass --workspace <name>",
			} {
				if !strings.Contains(stderr, want) {
					t.Fatalf("stderr missing %q:\n%s", want, stderr)
				}
			}
		})
	}
}

func TestClusterRegisterInstallRunsHelm(t *testing.T) {
	dir := t.TempDir()
	srv := stubCore(t, route{method: "POST", prefix: "/v1/clusters", status: http.StatusCreated,
		body: `{"id":"0191-cl","name":"prod","status":"registered","bootstrapToken":"` + oneTimeToken + `"}`})
	defer goldenEnv(t, dir, srv.URL)()
	planKubectl(t)
	helm := fakeHelm(t)

	stdout, stderr, code := captureRun(t, []string{"cluster", "register", "--name", "prod", "--install"})
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	if len(*helm) != 1 {
		t.Fatalf("helm runs = %d", len(*helm))
	}
	for _, a := range (*helm)[0] {
		mustNotContain(t, a, oneTimeToken, "helm argv")
	}
	if !strings.Contains(stdout, "agent installed in namespace wp-demo") {
		t.Fatalf("stdout:\n%s", stdout)
	}
}

// --- rotate-token / list / status / identity ---

func TestClusterRotateTokenStagesSecret(t *testing.T) {
	dir := t.TempDir()
	srv := stubCore(t, route{method: "POST", prefix: "/v1/clusters/prod:rotate-token", status: http.StatusOK,
		body: `{"bootstrapToken":"` + oneTimeToken + `","expiresAt":"2027-01-10T00:00:00Z"}`})
	defer goldenEnv(t, dir, srv.URL)()
	kube := fakeKubectl(t, func(_ []byte, args []string) (string, string, error) {
		joined := strings.Join(args, " ")
		switch {
		case joined == "get namespace wp-demo":
			return "namespace/wp-demo\n", "", nil
		case strings.Contains(joined, "apply -f -"):
			return "applied\n", "", nil
		}
		return "", "unexpected", fmt.Errorf("unexpected")
	})

	stdout, stderr, code := captureRun(t, []string{"cluster", "rotate-token", "prod", "--namespace", "wp-demo"})
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	if !strings.Contains(stdout, "rotated bootstrap token for cluster prod and staged Secret wp-demo/weftplane-bootstrap") {
		t.Fatalf("stdout:\n%s", stdout)
	}
	mustNotContain(t, stdout+stderr, oneTimeToken, "output")
	// The namespace probe runs before the Secret apply.
	if len(*kube) != 2 || strings.Join((*kube)[0].Args, " ") != "get namespace wp-demo" || !strings.Contains(strings.Join((*kube)[1].Args, " "), "apply -f -") {
		t.Fatalf("kubectl calls = %+v", *kube)
	}
	for _, a := range (*kube)[1].Args {
		mustNotContain(t, a, oneTimeToken, "kubectl argv")
	}
	if !strings.Contains(string((*kube)[1].Stdin), base64.StdEncoding.EncodeToString([]byte(oneTimeToken))) {
		t.Fatal("apply stdin missing the base64 token")
	}
}

// The namespace must be ready before the one-time token is minted: a failed
// probe/create aborts with no rotate call, and the success path probes before
// rotating and still stages afterwards.
func TestClusterRotateTokenEnsuresNamespaceBeforeMinting(t *testing.T) {
	t.Run("namespace failure skips rotate", func(t *testing.T) {
		dir := t.TempDir()
		var rotateHits int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/v1/clusters/prod:rotate-token" {
				atomic.AddInt32(&rotateHits, 1)
				fmt.Fprintf(w, `{"bootstrapToken":"`+oneTimeToken+`","expiresAt":"2027-01-10T00:00:00Z"}`)
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()
		defer goldenEnv(t, dir, srv.URL)()
		kube := fakeKubectl(t, func(_ []byte, args []string) (string, string, error) {
			if strings.Join(args, " ") == "get namespace wp-demo" {
				return "", `Error from server (Forbidden): namespaces "wp-demo" is forbidden`, fmt.Errorf("exit status 1")
			}
			return "", "unexpected", fmt.Errorf("unexpected")
		})

		_, stderr, errText, code := captureRunErr(t, []string{"cluster", "rotate-token", "prod", "--namespace", "wp-demo"})
		if code == 0 {
			t.Fatal("expected failure")
		}
		if got := atomic.LoadInt32(&rotateHits); got != 0 {
			t.Fatalf("rotate-token was minted before the namespace check: %d call(s)", got)
		}
		if !strings.Contains(stderr+errText, "get namespace wp-demo") {
			t.Fatalf("error lost the probe cause:\n%s\n%v", stderr, errText)
		}
		if len(*kube) != 1 || strings.Join((*kube)[0].Args, " ") != "get namespace wp-demo" {
			t.Fatalf("kubectl calls = %+v", *kube)
		}
	})

	t.Run("success probes namespace before rotate then stages", func(t *testing.T) {
		dir := t.TempDir()
		var rotateHits int32
		var probedBeforeRotate bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost && r.URL.Path == "/v1/clusters/prod:rotate-token" {
				atomic.AddInt32(&rotateHits, 1)
				fmt.Fprintf(w, `{"bootstrapToken":"`+oneTimeToken+`","expiresAt":"2027-01-10T00:00:00Z"}`)
				return
			}
			http.NotFound(w, r)
		}))
		defer srv.Close()
		defer goldenEnv(t, dir, srv.URL)()
		kube := fakeKubectl(t, func(_ []byte, args []string) (string, string, error) {
			joined := strings.Join(args, " ")
			switch {
			case joined == "get namespace wp-demo":
				probedBeforeRotate = atomic.LoadInt32(&rotateHits) == 0
				return "namespace/wp-demo\n", "", nil
			case strings.Contains(joined, "apply -f -"):
				return "applied\n", "", nil
			}
			return "", "unexpected", fmt.Errorf("unexpected")
		})

		stdout, stderr, code := captureRun(t, []string{"cluster", "rotate-token", "prod", "--namespace", "wp-demo"})
		if code != 0 {
			t.Fatalf("exit %d, stderr:\n%s", code, stderr)
		}
		if !probedBeforeRotate {
			t.Fatal("namespace probe ran after rotate-token was minted")
		}
		if got := atomic.LoadInt32(&rotateHits); got != 1 {
			t.Fatalf("rotate-token calls = %d", got)
		}
		if len(*kube) != 2 || !strings.Contains(strings.Join((*kube)[1].Args, " "), "apply -f -") {
			t.Fatalf("staging did not follow the rotate: %+v", *kube)
		}
		if !strings.Contains(stdout, "rotated bootstrap token for cluster prod and staged Secret wp-demo/weftplane-bootstrap") {
			t.Fatalf("stdout:\n%s", stdout)
		}
		mustNotContain(t, stdout+stderr, oneTimeToken, "output")
	})
}

func TestClusterList(t *testing.T) {
	dir := t.TempDir()
	srv := stubCore(t, route{method: "GET", prefix: "/v1/clusters", status: http.StatusOK,
		body: `[{"id":"0191-a","name":"prod","status":"connected","lastSeen":"2026-12-11T01:00:00Z"},{"id":"0191-b","name":"idle","status":"unreachable","lastSeen":null}]`})
	defer goldenEnv(t, dir, srv.URL)()

	stdout, stderr, code := captureRun(t, []string{"cluster", "list"})
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	for _, want := range []string{"NAME", "STATUS", "LAST SEEN", "prod", "connected", "2026-12-11T01:00:00Z", "idle", "unreachable"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("stdout missing %q:\n%s", want, stdout)
		}
	}
	for _, phantom := range []string{"AGENT VERSION", "CREATED"} {
		if strings.Contains(stdout, phantom) {
			t.Fatalf("phantom %s column:\n%s", phantom, stdout)
		}
	}
}

func TestAgentStatus(t *testing.T) {
	dir := t.TempDir()
	srv := stubCore(t, route{method: "GET", prefix: "/v1/clusters/prod", status: http.StatusOK,
		body: `{"id":"0191-a","name":"prod","status":"connected","labels":{},"lastSeen":"2026-12-11T01:00:00Z","createdAt":"2026-12-10T00:00:00Z"}`})
	defer goldenEnv(t, dir, srv.URL)()

	stdout, stderr, code := captureRun(t, []string{"agent", "status", "--cluster", "prod"})
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	for _, want := range []string{"NAME", "STATUS", "LAST SEEN", "prod", "connected", "2026-12-11T01:00:00Z"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("stdout missing %q:\n%s", want, stdout)
		}
	}
	if strings.Contains(stdout, "AGENT VERSION") {
		t.Fatalf("phantom agent-version column:\n%s", stdout)
	}
}

func TestAgentInstallWaitPollsUntilConnected(t *testing.T) {
	dir := t.TempDir()
	gets := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/clusters":
			w.WriteHeader(http.StatusCreated)
			fmt.Fprint(w, `{"id":"0191-cl","name":"prod","status":"registered","bootstrapToken":"`+oneTimeToken+`"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/clusters/prod":
			gets++
			status := "registered"
			if gets >= 2 {
				status = "connected"
			}
			fmt.Fprintf(w, `{"id":"0191-cl","name":"prod","status":%q,"lastSeen":"2026-12-11T01:00:00Z"}`, status)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	defer goldenEnv(t, dir, srv.URL)()
	planKubectl(t)
	fakeHelm(t)

	oldNow, oldSleep := nowFunc, sleepFunc
	nowFunc = func() time.Time { return time.Unix(0, 0) }
	sleepFunc = func(time.Duration) {}
	t.Cleanup(func() { nowFunc, sleepFunc = oldNow, oldSleep })

	stdout, stderr, code := captureRun(t, []string{"agent", "install", "--cluster", "prod", "--wait"})
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	if !strings.Contains(stdout, "cluster prod connected (last seen 2026-12-11T01:00:00Z)") {
		t.Fatalf("stdout:\n%s", stdout)
	}
	mustNotContain(t, stdout+stderr, oneTimeToken, "output")
}

func TestClusterIdentityVerbs(t *testing.T) {
	dir := t.TempDir()
	const uid = "0191a2b3-c4d5-6e7f-8a9b-0c1d2e3f4a5b"
	srv := stubCore(t,
		route{method: "POST", prefix: "/v1/clusters/prod/identity_mappings", status: http.StatusCreated,
			body: `{"k8sPrincipal":"system:serviceaccount:ci:deployer","principalId":"` + uid + `","createdAt":"2026-12-11T00:00:00Z"}`},
		route{method: "GET", prefix: "/v1/clusters/prod/identity_mappings", status: http.StatusOK,
			body: `[{"k8sPrincipal":"system:serviceaccount:ci:deployer","principalId":"` + uid + `","createdAt":"2026-12-11T00:00:00Z"},{"k8sPrincipal":"system:anonymous","principalId":null,"createdAt":"2026-12-11T00:00:00Z"}]`},
		route{method: "DELETE", prefix: "/v1/clusters/prod/identity_mappings/", status: http.StatusNoContent},
	)
	defer goldenEnv(t, dir, srv.URL)()

	stdout, stderr, code := captureRun(t, []string{"cluster", "map-identity", "--cluster", "prod", "--principal", "system:serviceaccount:ci:deployer", "--user-id", uid})
	if code != 0 {
		t.Fatalf("map: exit %d, stderr:\n%s", code, stderr)
	}
	if !strings.Contains(stdout, "mapped system:serviceaccount:ci:deployer -> user "+uid+" on cluster prod") {
		t.Fatalf("map stdout:\n%s", stdout)
	}

	stdout, stderr, code = captureRun(t, []string{"cluster", "identities", "--cluster", "prod"})
	if code != 0 {
		t.Fatalf("identities: exit %d, stderr:\n%s", code, stderr)
	}
	if !strings.Contains(stdout, uid) || !strings.Contains(stdout, "(deny)") {
		t.Fatalf("identities stdout:\n%s", stdout)
	}

	stdout, stderr, code = captureRun(t, []string{"cluster", "unmap-identity", "--cluster", "prod", "--principal", "system:serviceaccount:ci:deployer"})
	if code != 0 {
		t.Fatalf("unmap: exit %d, stderr:\n%s", code, stderr)
	}
	if !strings.Contains(stdout, "removed identity mapping system:serviceaccount:ci:deployer on cluster prod") {
		t.Fatalf("unmap stdout:\n%s", stdout)
	}
}

func TestClusterMapIdentityRequiresUserID(t *testing.T) {
	dir := t.TempDir()
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	defer goldenEnv(t, dir, srv.URL)()

	_, stderr, errText, code := captureRunErr(t, []string{"cluster", "map-identity", "--cluster", "prod", "--principal", "system:anonymous"})
	if code == 0 {
		t.Fatal("expected failure")
	}
	if !strings.Contains(stderr+errText, "--user-id is required") {
		t.Fatalf("stderr:\n%s\n%v", stderr, errText)
	}
	if hits != 0 {
		t.Fatalf("missing --user-id must fail before POSTing, got %d requests", hits)
	}
}

// --- login --from-cluster ---

func TestLoginFromClusterReadsSecretWithoutPrintingIt(t *testing.T) {
	dir := t.TempDir()
	f := &bootstrapFakeCore{}
	revokes := 0
	srv := bootstrapLoginServer(f, &revokes)
	defer srv.Close()
	// Empty workspace: the checklist guarantees workspace default, so login
	// records it into the context.
	defer loginEnv(t, dir, srv.URL, "")()

	kube := fakeKubectl(t, func(_ []byte, args []string) (string, string, error) {
		if strings.Join(args, " ") != "-n weftplane-system get secret weftplane-core-bootstrap -o json" {
			return "", "unexpected", fmt.Errorf("unexpected kubectl args: %v", args)
		}
		return `{"data":{"token":"` + base64.StdEncoding.EncodeToString([]byte(oneTimeToken)) + `"}}`, "", nil
	})

	stdout, stderr, code := captureRun(t, []string{"login", "--from-cluster"})
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	if !strings.Contains(stderr, "bootstrap complete") {
		t.Fatalf("stderr:\n%s", stderr)
	}
	mustNotContain(t, stdout, oneTimeToken, "stdout")
	mustNotContain(t, stderr, oneTimeToken, "stderr")
	if revokes != 0 {
		t.Fatalf("admin session must not be revoked: %d", revokes)
	}
	if len(*kube) != 1 || (*kube)[0].Kubeconfig != "" {
		t.Fatalf("kubectl calls = %+v", *kube)
	}
	for _, a := range (*kube)[0].Args {
		mustNotContain(t, a, oneTimeToken, "kubectl argv")
	}
	// Persisted: session stored and workspace default recorded.
	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Contexts["test"].Workspace != "default" {
		t.Fatalf("workspace not persisted: %+v", cfg.Contexts["test"])
	}
}

func TestLoginFromClusterMissingSecret(t *testing.T) {
	dir := t.TempDir()
	srv := stubCore(t)
	defer loginEnv(t, dir, srv.URL, "ws-a")()
	fakeKubectl(t, func([]byte, []string) (string, string, error) {
		return "", "Error from server (NotFound): secrets \"weftplane-core-bootstrap\" not found", fmt.Errorf("exit status 1")
	})

	_, stderr, errText, code := captureRunErr(t, []string{"login", "--from-cluster"})
	if code == 0 {
		t.Fatal("expected failure")
	}
	if !strings.Contains(stderr+errText, "Secret weftplane-core-bootstrap not found in namespace weftplane-system") {
		t.Fatalf("stderr:\n%s\n%v", stderr, errText)
	}
}

func TestLoginFromClusterMissingKubectl(t *testing.T) {
	dir := t.TempDir()
	srv := stubCore(t)
	defer loginEnv(t, dir, srv.URL, "ws-a")()

	old := kubectlLookPath
	kubectlLookPath = func(string) (string, error) { return "", fmt.Errorf("not found") }
	t.Cleanup(func() { kubectlLookPath = old })

	_, stderr, errText, code := captureRunErr(t, []string{"login", "--from-cluster"})
	if code == 0 {
		t.Fatal("expected failure")
	}
	if !strings.Contains(stderr+errText, "kubectl not found on PATH") {
		t.Fatalf("stderr:\n%s\n%v", stderr, errText)
	}
}

func TestLoginTokenSourceConflict(t *testing.T) {
	dir := t.TempDir()
	srv := stubCore(t)
	defer loginEnv(t, dir, srv.URL, "ws-a")()
	kube := fakeKubectl(t, func([]byte, []string) (string, string, error) { return "", "", nil })

	_, stderr, errText, code := captureRunErr(t, []string{"login", "--from-cluster", "--bootstrap-token"})
	if code == 0 {
		t.Fatal("expected failure")
	}
	if !strings.Contains(stderr+errText, "use exactly one token source") {
		t.Fatalf("stderr:\n%s\n%v", stderr, errText)
	}
	if len(*kube) != 0 {
		t.Fatalf("kubectl must not run on a flag conflict")
	}
}

func TestBootstrapToken401IsActionableWithRequestID(t *testing.T) {
	dir := t.TempDir()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/v1/auth/bootstrap/session" {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Request-Id", "req-401-x")
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"type":"https://weftplane.io/problems/unauthorized","title":"Unauthorized","status":401}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	defer loginEnv(t, dir, srv.URL, "ws-a")()
	swapStdin(t, "wfp_abt_redeemed_token\n")

	_, stderr, code := captureRun(t, []string{"login", "--bootstrap-token"})
	if code == 0 {
		t.Fatal("expected failure")
	}
	for _, want := range []string{
		"requestId: req-401-x",
		"invalid, expired, or already redeemed",
		"single-use",
		"core.bootstrap.existingSecret",
		"OIDC/browser",
	} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("stderr missing %q:\n%s", want, stderr)
		}
	}
	mustNotContain(t, stderr, "wfp_abt_redeemed_token", "stderr")
}

// --- context auto-create / workspace persistence ---

func TestEnsureLoginContextCreatesDefault(t *testing.T) {
	dir := t.TempDir()
	rs := []func(){
		setEnv(t, "WEFTPLANE_HOME", dir),
		setEnv(t, "WEFTPLANE_CONFIG", filepath.Join(dir, "config.yaml")),
		setEnv(t, "WEFTPLANE_TOKEN", ""),
		setEnv(t, "WEFTPLANE_SERVER", ""),
		setEnv(t, "WEFTPLANE_CONTEXT", ""),
	}
	defer func() {
		for i := len(rs) - 1; i >= 0; i-- {
			rs[i]()
		}
	}()
	writeConfig(t, dir, "schemaVersion: 1\n")

	oldServer := flags.Server
	flags.Server = "https://core.example:8443"
	t.Cleanup(func() { flags.Server = oldServer })

	rt, err := resolve()
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureLoginContext(rt); err != nil {
		t.Fatal(err)
	}
	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	ctx, ok := cfg.Contexts["default"]
	if !ok || ctx.Server != "https://core.example:8443" || ctx.Workspace != "default" || ctx.Store != "keyring" {
		t.Fatalf("auto-created context = %+v", ctx)
	}
	if cfg.CurrentContext != "default" {
		t.Fatalf("current-context = %q", cfg.CurrentContext)
	}
	if rt.Settings.Context != "default" || rt.Settings.Workspace != "default" {
		t.Fatalf("runtime settings = %+v", rt.Settings)
	}
}

// A --server override must not silently store server B's credentials under a
// context that points at server A.
func TestEnsureLoginContextRefusesDifferentServer(t *testing.T) {
	dir := t.TempDir()
	rs := []func(){
		setEnv(t, "WEFTPLANE_HOME", dir),
		setEnv(t, "WEFTPLANE_CONFIG", filepath.Join(dir, "config.yaml")),
		setEnv(t, "WEFTPLANE_TOKEN", ""),
		setEnv(t, "WEFTPLANE_SERVER", ""),
		setEnv(t, "WEFTPLANE_CONTEXT", ""),
	}
	defer func() {
		for i := len(rs) - 1; i >= 0; i-- {
			rs[i]()
		}
	}()
	writeConfig(t, dir, "schemaVersion: 1\ncurrent-context: test\ncontexts:\n  test:\n    server: https://old.example\n    workspace: ws-x\n    store: plaintext\n")

	oldServer := flags.Server
	flags.Server = "https://new.example"
	t.Cleanup(func() { flags.Server = oldServer })

	rt, err := resolve()
	if err != nil {
		t.Fatal(err)
	}
	err = ensureLoginContext(rt)
	if err == nil {
		t.Fatal("expected refusal")
	}
	if !strings.Contains(err.Error(), "already points at") || !strings.Contains(err.Error(), "create a new context") {
		t.Fatalf("error = %v", err)
	}
	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	ctx := cfg.Contexts["test"]
	if ctx.Server != "https://old.example" || ctx.Workspace != "ws-x" || ctx.Store != "plaintext" {
		t.Fatalf("existing context was modified: %+v", ctx)
	}
}

func TestEnsureLoginContextAcceptsSameServer(t *testing.T) {
	dir := t.TempDir()
	rs := []func(){
		setEnv(t, "WEFTPLANE_HOME", dir),
		setEnv(t, "WEFTPLANE_CONFIG", filepath.Join(dir, "config.yaml")),
		setEnv(t, "WEFTPLANE_TOKEN", ""),
		setEnv(t, "WEFTPLANE_SERVER", ""),
		setEnv(t, "WEFTPLANE_CONTEXT", ""),
	}
	defer func() {
		for i := len(rs) - 1; i >= 0; i-- {
			rs[i]()
		}
	}()
	writeConfig(t, dir, "schemaVersion: 1\ncurrent-context: test\ncontexts:\n  test:\n    server: https://same.example\n    workspace: ws-x\n    store: plaintext\n")

	oldServer := flags.Server
	flags.Server = "https://same.example"
	t.Cleanup(func() { flags.Server = oldServer })

	rt, err := resolve()
	if err != nil {
		t.Fatal(err)
	}
	if err := ensureLoginContext(rt); err != nil {
		t.Fatal(err)
	}
	if rt.Settings.Context != "test" {
		t.Fatalf("context = %q", rt.Settings.Context)
	}
}

func TestPersistDefaultWorkspace(t *testing.T) {
	dir := t.TempDir()
	rs := []func(){
		setEnv(t, "WEFTPLANE_HOME", dir),
		setEnv(t, "WEFTPLANE_CONFIG", filepath.Join(dir, "config.yaml")),
		setEnv(t, "WEFTPLANE_TOKEN", ""),
		setEnv(t, "WEFTPLANE_SERVER", ""),
	}
	defer func() {
		for i := len(rs) - 1; i >= 0; i-- {
			rs[i]()
		}
	}()
	writeConfig(t, dir, "schemaVersion: 1\ncurrent-context: test\ncontexts:\n  test:\n    server: https://core.example\n    store: plaintext\n")

	rt, err := resolve()
	if err != nil {
		t.Fatal(err)
	}
	if rt.Settings.Workspace != "" {
		t.Fatalf("precondition: workspace = %q", rt.Settings.Workspace)
	}
	persistDefaultWorkspace(rt)
	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Contexts["test"].Workspace != "default" {
		t.Fatalf("workspace = %q", cfg.Contexts["test"].Workspace)
	}
	if rt.Settings.Workspace != "default" {
		t.Fatalf("runtime workspace = %q", rt.Settings.Workspace)
	}
}

// --- review follow-ups ---

func helmArgValue(args []string, key string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == key {
			return args[i+1]
		}
	}
	return ""
}

func TestClusterRegisterHelmUsesKubeconfigAndChartVersion(t *testing.T) {
	dir := t.TempDir()
	srv := stubCore(t, route{method: "POST", prefix: "/v1/clusters", status: http.StatusCreated,
		body: `{"id":"0191-cl","name":"prod","status":"registered","bootstrapToken":"` + oneTimeToken + `"}`})
	defer goldenEnv(t, dir, srv.URL)()
	planKubectl(t)
	helm := fakeHelm(t)

	stdout, stderr, code := captureRun(t, []string{"cluster", "register", "--name", "prod", "--kubeconfig", "/tmp/target.kubeconfig", "--chart-version", "1.0.4", "--install"})
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	if len(*helm) != 1 {
		t.Fatalf("helm runs = %d", len(*helm))
	}
	argv := (*helm)[0]
	if got := helmArgValue(argv, "--kubeconfig"); got != "/tmp/target.kubeconfig" {
		t.Fatalf("helm --kubeconfig = %q (argv %v)", got, argv)
	}
	if got := helmArgValue(argv, "--version"); got != "1.0.4" {
		t.Fatalf("helm --version = %q", got)
	}
	if !strings.Contains(stdout, "--kubeconfig /tmp/target.kubeconfig") || !strings.Contains(stdout, "--version 1.0.4") {
		t.Fatalf("printed command missing kubeconfig/chart version:\n%s", stdout)
	}
}

func TestClusterRegisterRolebindingNamespaces(t *testing.T) {
	dir := t.TempDir()
	srv := stubCore(t, route{method: "POST", prefix: "/v1/clusters", status: http.StatusCreated,
		body: `{"id":"0191-cl","name":"prod","status":"registered","bootstrapToken":"` + oneTimeToken + `"}`})
	defer goldenEnv(t, dir, srv.URL)()
	planKubectl(t)
	helm := fakeHelm(t)

	stdout, stderr, code := captureRun(t, []string{"cluster", "register", "--name", "prod", "--rolebinding-namespaces", "wp-a,wp-b", "--install"})
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	found := false
	for i := 0; i+1 < len((*helm)[0]); i++ {
		if (*helm)[0][i] == "--set" && (*helm)[0][i+1] == "rolebindingNamespaces={wp-a,wp-b}" {
			found = true
		}
	}
	if !found {
		t.Fatalf("helm argv missing rolebindingNamespaces: %v", (*helm)[0])
	}
	// Brace lists are brace-expanded by a shell, so the display form quotes
	// them for safe copy-paste.
	if !strings.Contains(stdout, "--set 'rolebindingNamespaces={wp-a,wp-b}'") {
		t.Fatalf("stdout:\n%s", stdout)
	}
}

func TestClusterRegisterPlatformKubeconfig(t *testing.T) {
	dir := t.TempDir()
	srv := stubCore(t, route{method: "POST", prefix: "/v1/clusters", status: http.StatusCreated,
		body: `{"id":"0191-cl","name":"prod","status":"registered","bootstrapToken":"` + oneTimeToken + `"}`})
	defer goldenEnv(t, dir, srv.URL)()
	kube := planKubectl(t)
	fakeHelm(t)

	_, stderr, code := captureRun(t, []string{"cluster", "register", "--name", "prod", "--kubeconfig", "/tmp/target", "--platform-kubeconfig", "/tmp/platform"})
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	var nodesTarget, nodesPlatform, caRead, podList bool
	for _, c := range *kube {
		joined := strings.Join(c.Args, " ")
		switch {
		case joined == "get nodes -o json" && c.Kubeconfig == "/tmp/target":
			nodesTarget = true
		case joined == "get nodes -o json" && c.Kubeconfig == "/tmp/platform":
			nodesPlatform = true
		case strings.Contains(joined, "get secret weftplane-platform-ca"):
			if c.Kubeconfig == "/tmp/platform" {
				caRead = true
			}
		case strings.Contains(joined, "get pods"):
			if c.Kubeconfig == "/tmp/platform" {
				podList = true
			}
		case strings.Contains(joined, "apply -f -"):
			if c.Kubeconfig != "/tmp/target" {
				t.Fatalf("apply must target --kubeconfig: %+v", c)
			}
		}
	}
	if !nodesTarget || !nodesPlatform || !caRead || !podList {
		t.Fatalf("platform/target kubeconfig routing wrong: nodesTarget=%v nodesPlatform=%v caRead=%v podList=%v", nodesTarget, nodesPlatform, caRead, podList)
	}
}

func TestClusterRegisterStagesCASecretAndConfigMap(t *testing.T) {
	dir := t.TempDir()
	srv := stubCore(t, route{method: "POST", prefix: "/v1/clusters", status: http.StatusCreated,
		body: `{"id":"0191-cl","name":"prod","status":"registered","bootstrapToken":"` + oneTimeToken + `"}`})
	defer goldenEnv(t, dir, srv.URL)()
	kube := planKubectl(t)
	fakeHelm(t)

	_, stderr, code := captureRun(t, []string{"cluster", "register", "--name", "prod"})
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	var sawSecret, sawConfigMap bool
	for _, c := range *kube {
		joined := strings.Join(c.Args, " ")
		if strings.Contains(joined, "get secret weftplane-platform-ca") {
			if !strings.Contains(joined, "-n weftplane-system") {
				t.Fatalf("CA read namespace = %v", c.Args)
			}
		}
		if !strings.Contains(joined, "apply -f -") {
			continue
		}
		manifest := string(c.Stdin)
		switch {
		case strings.Contains(manifest, "kind: Secret"):
			sawSecret = true
			if !strings.Contains(manifest, "namespace: wp-demo") {
				t.Fatalf("Secret namespace:\n%s", manifest)
			}
		case strings.Contains(manifest, "kind: ConfigMap"):
			sawConfigMap = true
			if !strings.Contains(manifest, "namespace: wp-demo") || !strings.Contains(manifest, "TEST-CA") {
				t.Fatalf("ConfigMap content:\n%s", manifest)
			}
		}
	}
	if !sawSecret || !sawConfigMap {
		t.Fatalf("secret=%v configmap=%v", sawSecret, sawConfigMap)
	}
}

func TestKubectlApplyStderrRedacted(t *testing.T) {
	dir := t.TempDir()
	srv := stubCore(t, route{method: "POST", prefix: "/v1/clusters", status: http.StatusCreated,
		body: `{"id":"0191-cl","name":"prod","status":"registered","bootstrapToken":"` + oneTimeToken + `"}`})
	defer goldenEnv(t, dir, srv.URL)()
	leaked := "wfp_abt_LEAKED_TOKEN_abc123"
	fakeKubectl(t, func(_ []byte, args []string) (string, string, error) {
		joined := strings.Join(args, " ")
		switch {
		case joined == "get nodes -o json":
			return `{"items":[{"metadata":{"name":"cp-1","labels":{"node-role.kubernetes.io/control-plane":""}},"spec":{"podCIDR":"10.244.0.0/24"},"status":{"addresses":[{"type":"InternalIP","address":"10.0.0.5"}]}}]}`, "", nil
		case strings.HasPrefix(joined, "get namespace "):
			return "namespace/" + strings.TrimPrefix(joined, "get namespace ") + "\n", "", nil
		case strings.Contains(joined, "get pods"):
			return `{"items":[{"spec":{"nodeName":"cp-1"}}]}`, "", nil
		case strings.Contains(joined, "get secret weftplane-platform-ca"):
			return `{"data":{"ca.crt":"` + base64.StdEncoding.EncodeToString([]byte(testCA)) + `"}}`, "", nil
		case strings.Contains(joined, "apply -f -"):
			return "", "error: " + leaked + " rejected", fmt.Errorf("exit status 1")
		case joined == "get storageclass -o json":
			return `{"items":[{"metadata":{"name":"standard","annotations":{"storageclass.kubernetes.io/is-default-class":"true"}}}]}`, "", nil
		}
		return "", "", fmt.Errorf("unexpected")
	})
	fakeHelm(t)

	_, stderr, errText, code := captureRunErr(t, []string{"cluster", "register", "--name", "prod"})
	if code == 0 {
		t.Fatal("expected failure")
	}
	combined := stderr + errText
	mustNotContain(t, combined, leaked, "staging error")
	if !strings.Contains(combined, "wfp_abt_LEAK…") {
		t.Fatalf("kubectl stderr was not redacted:\n%s", combined)
	}
	for _, want := range []string{
		"is registered but staging the bootstrap material failed",
		"the one-time token was discarded",
		"wftctl cluster rotate-token prod --namespace wp-demo --secret-name weftplane-bootstrap",
	} {
		if !strings.Contains(combined, want) {
			t.Fatalf("missing %q:\n%s", want, combined)
		}
	}
}

func TestClusterRegisterEmptyToken(t *testing.T) {
	dir := t.TempDir()
	srv := stubCore(t, route{method: "POST", prefix: "/v1/clusters", status: http.StatusCreated,
		body: `{"id":"0191-cl","name":"prod","status":"registered","bootstrapToken":""}`})
	defer goldenEnv(t, dir, srv.URL)()
	planKubectl(t)
	fakeHelm(t)

	_, stderr, errText, code := captureRunErr(t, []string{"cluster", "register", "--name", "prod"})
	if code == 0 {
		t.Fatal("expected failure")
	}
	combined := stderr + errText
	if !strings.Contains(combined, "empty bootstrap token") || !strings.Contains(combined, "rotate a fresh token") {
		t.Fatalf("error:\n%s", combined)
	}
}

func TestAgentInstallIdempotentRotates(t *testing.T) {
	dir := t.TempDir()
	rotated := "wfp_abt_rotated_TOKEN_def456"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/clusters":
			w.WriteHeader(http.StatusConflict)
			fmt.Fprint(w, `{"type":"https://weftplane.io/problems/conflict","title":"Cluster name already exists","status":409}`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/clusters/prod:rotate-token":
			fmt.Fprint(w, `{"bootstrapToken":"`+rotated+`","expiresAt":"2027-01-10T00:00:00Z"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/clusters/prod":
			fmt.Fprint(w, `{"id":"0191-cl","name":"prod","status":"registered"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	defer goldenEnv(t, dir, srv.URL)()
	kube := planKubectl(t)
	helm := fakeHelm(t)

	stdout, stderr, code := captureRun(t, []string{"agent", "install", "--cluster", "prod"})
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	if !strings.Contains(stderr, "already exists — rotated its bootstrap token") {
		t.Fatalf("stderr:\n%s", stderr)
	}
	if len(*helm) != 1 {
		t.Fatalf("helm runs = %d", len(*helm))
	}
	var staged string
	for _, c := range *kube {
		if strings.Contains(strings.Join(c.Args, " "), "apply -f -") && strings.Contains(string(c.Stdin), "kind: Secret") {
			staged = string(c.Stdin)
		}
	}
	if !strings.Contains(staged, base64.StdEncoding.EncodeToString([]byte(rotated))) {
		t.Fatalf("rotated token not staged:\n%s", staged)
	}
	mustNotContain(t, stdout+stderr, rotated, "output")
}

func TestAgentInstallRetiredCluster(t *testing.T) {
	dir := t.TempDir()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/clusters":
			w.WriteHeader(http.StatusConflict)
			fmt.Fprint(w, `{"type":"conflict","title":"Cluster name already exists","status":409}`)
		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/clusters/prod:rotate-token"):
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"type":"https://weftplane.io/problems/not-found","title":"Not Found","status":404}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	defer goldenEnv(t, dir, srv.URL)()
	planKubectl(t)
	fakeHelm(t)

	_, stderr, errText, code := captureRunErr(t, []string{"agent", "install", "--cluster", "prod"})
	if code == 0 {
		t.Fatal("expected failure")
	}
	if !strings.Contains(stderr+errText, "retired or missing") {
		t.Fatalf("error:\n%s\n%v", stderr, errText)
	}
}

func TestAgentInstallPrintSkipsStagingAndWaitConflicts(t *testing.T) {
	dir := t.TempDir()
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()
	defer goldenEnv(t, dir, srv.URL)()

	_, stderr, errText, code := captureRunErr(t, []string{"agent", "install", "--cluster", "prod", "--print", "--wait"})
	if code == 0 {
		t.Fatal("expected failure")
	}
	if !strings.Contains(stderr+errText, "--print and --wait are mutually exclusive") {
		t.Fatalf("error:\n%s\n%v", stderr, errText)
	}
	if hits != 0 {
		t.Fatalf("flag conflict must fail before POSTing, got %d", hits)
	}
}

func TestAgentInstallPrintSkipsStaging(t *testing.T) {
	dir := t.TempDir()
	srv := stubCore(t, route{method: "POST", prefix: "/v1/clusters", status: http.StatusCreated,
		body: `{"id":"0191-cl","name":"prod","status":"registered","bootstrapToken":"` + oneTimeToken + `"}`})
	defer goldenEnv(t, dir, srv.URL)()
	kube := planKubectl(t)
	helm := fakeHelm(t)

	stdout, stderr, code := captureRun(t, []string{"agent", "install", "--cluster", "prod", "--print"})
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	for _, c := range *kube {
		if strings.Contains(strings.Join(c.Args, " "), "apply -f -") {
			t.Fatalf("--print must not stage: %v", c.Args)
		}
	}
	if len(*helm) != 0 {
		t.Fatalf("--print must not run helm")
	}
	if !strings.Contains(stdout, "(NOT staged — --print)") {
		t.Fatalf("stdout:\n%s", stdout)
	}
}

func TestAgentInstallNameAlias(t *testing.T) {
	dir := t.TempDir()
	srv := stubCore(t, route{method: "POST", prefix: "/v1/clusters", status: http.StatusCreated,
		body: `{"id":"0191-cl","name":"prod","status":"registered","bootstrapToken":"` + oneTimeToken + `"}`})
	defer goldenEnv(t, dir, srv.URL)()
	planKubectl(t)
	fakeHelm(t)

	stdout, stderr, code := captureRun(t, []string{"agent", "install", "--name", "prod", "--print"})
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	if !strings.Contains(stdout, "cluster prod (0191-cl) registered") {
		t.Fatalf("stdout:\n%s", stdout)
	}
}

func TestClusterDeleteYes(t *testing.T) {
	dir := t.TempDir()
	srv := stubCore(t, route{method: "DELETE", prefix: "/v1/clusters/prod", status: http.StatusNoContent})
	defer goldenEnv(t, dir, srv.URL)()

	stdout, stderr, code := captureRun(t, []string{"cluster", "delete", "prod", "--yes"})
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	if !strings.Contains(stdout, "deleted cluster prod (agent cert and bootstrap tokens revoked)") {
		t.Fatalf("stdout:\n%s", stdout)
	}
}

func TestClusterRegisterMultipleControlPlaneWarns(t *testing.T) {
	dir := t.TempDir()
	srv := stubCore(t, route{method: "POST", prefix: "/v1/clusters", status: http.StatusCreated,
		body: `{"id":"0191-cl","name":"prod","status":"registered","bootstrapToken":"` + oneTimeToken + `"}`})
	defer goldenEnv(t, dir, srv.URL)()
	fakeKubectl(t, func(_ []byte, args []string) (string, string, error) {
		joined := strings.Join(args, " ")
		switch {
		case joined == "get nodes -o json":
			return `{"items":[
				{"metadata":{"name":"cp-1","labels":{"node-role.kubernetes.io/control-plane":""}},"spec":{"podCIDR":"10.244.0.0/24"},"status":{"addresses":[{"type":"InternalIP","address":"10.0.0.5"}]}},
				{"metadata":{"name":"cp-2","labels":{"node-role.kubernetes.io/control-plane":""}},"spec":{"podCIDR":"10.244.1.0/24"},"status":{"addresses":[{"type":"InternalIP","address":"10.0.0.6"}]}}
			]}`, "", nil
		case strings.Contains(joined, "get pods"):
			return `{"items":[{"spec":{"nodeName":"cp-1"}}]}`, "", nil
		case strings.Contains(joined, "get secret weftplane-platform-ca"):
			return `{"data":{"ca.crt":"` + base64.StdEncoding.EncodeToString([]byte(testCA)) + `"}}`, "", nil
		case strings.Contains(joined, "apply -f -"):
			return "applied\n", "", nil
		case joined == "get storageclass -o json":
			return `{"items":[{"metadata":{"name":"standard","annotations":{"storageclass.kubernetes.io/is-default-class":"true"}}}]}`, "", nil
		}
		return "", "", fmt.Errorf("unexpected")
	})
	fakeHelm(t)

	_, stderr, code := captureRun(t, []string{"cluster", "register", "--name", "prod", "--print"})
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	if !strings.Contains(stderr, "2 control-plane nodes found") {
		t.Fatalf("stderr:\n%s", stderr)
	}
}

func TestClusterRegisterHubPortFromEndpoint(t *testing.T) {
	dir := t.TempDir()
	srv := stubCore(t, route{method: "POST", prefix: "/v1/clusters", status: http.StatusCreated,
		body: `{"id":"0191-cl","name":"prod","status":"registered","bootstrapToken":"` + oneTimeToken + `"}`})
	defer goldenEnv(t, dir, srv.URL)()
	planKubectl(t)
	fakeHelm(t)

	stdout, stderr, code := captureRun(t, []string{"cluster", "register", "--name", "prod", "--hub-endpoint", "core.example:1234", "--print"})
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	if !strings.Contains(stdout, "--set networkPolicy.hubPort=1234") {
		t.Fatalf("stdout:\n%s", stdout)
	}
}

func TestHelmStdoutRedacted(t *testing.T) {
	dir := t.TempDir()
	srv := stubCore(t, route{method: "POST", prefix: "/v1/clusters", status: http.StatusCreated,
		body: `{"id":"0191-cl","name":"prod","status":"registered","bootstrapToken":"` + oneTimeToken + `"}`})
	defer goldenEnv(t, dir, srv.URL)()
	planKubectl(t)
	leaked := "wfp_abt_helm_LEAK_TOKEN_xyz"
	oldRun, oldLook := helmRun, helmLookPath
	helmLookPath = func(string) (string, error) { return "/usr/bin/helm", nil }
	helmRun = func(...string) ([]byte, []byte, error) {
		return []byte("values: " + leaked + "\n"), nil, nil
	}
	t.Cleanup(func() { helmRun, helmLookPath = oldRun, oldLook })

	stdout, stderr, code := captureRun(t, []string{"cluster", "register", "--name", "prod", "--install"})
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	mustNotContain(t, stdout+stderr, leaked, "helm stdout")
	if !strings.Contains(stdout, "wfp_abt_helm…") {
		t.Fatalf("helm stdout was not redacted:\n%s", stdout)
	}
}

func TestShellJoinQuotesShellMetacharacters(t *testing.T) {
	got := shellJoin([]string{"helm", "$HOME", "`id`", "a;b", "x|y", "p&q", "line1\nline2", "plain"})
	want := "helm '$HOME' '`id`' 'a;b' 'x|y' 'p&q' 'line1\nline2' plain"
	if got != want {
		t.Fatalf("shellJoin:\n got: %q\nwant: %q", got, want)
	}
}

func TestClusterMapIdentityUserAliasAndUUIDValidation(t *testing.T) {
	dir := t.TempDir()
	const uid = "0191a2b3-c4d5-6e7f-8a9b-0c1d2e3f4a5b"
	srv := stubCore(t, route{method: "POST", prefix: "/v1/clusters/prod/identity_mappings", status: http.StatusCreated,
		body: `{"clusterName":"prod","k8sPrincipal":"system:anonymous","principalId":"` + uid + `"}`})
	defer goldenEnv(t, dir, srv.URL)()

	stdout, stderr, code := captureRun(t, []string{"cluster", "map-identity", "--cluster", "prod", "--principal", "system:anonymous", "--user", uid})
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	if !strings.Contains(stdout, "mapped system:anonymous -> user "+uid) {
		t.Fatalf("stdout:\n%s", stdout)
	}

	_, stderr, errText, code := captureRunErr(t, []string{"cluster", "map-identity", "--cluster", "prod", "--principal", "system:anonymous", "--user-id", "0191-usr"})
	if code == 0 {
		t.Fatal("expected UUID validation failure")
	}
	if !strings.Contains(stderr+errText, "expected a UUID") {
		t.Fatalf("error:\n%s\n%v", stderr, errText)
	}
}

func TestLoginFromClusterEmptyAndBadBase64(t *testing.T) {
	for _, tc := range []struct {
		name string
		data string
		want string
	}{
		{"empty", `{"data":{"token":""}}`, `has no "token" key`},
		{"bad-base64", `{"data":{"token":"!!!"}}`, "decode Secret"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			srv := stubCore(t)
			defer loginEnv(t, dir, srv.URL, "ws-a")()
			fakeKubectl(t, func([]byte, []string) (string, string, error) { return tc.data, "", nil })

			_, stderr, errText, code := captureRunErr(t, []string{"login", "--from-cluster"})
			if code == 0 {
				t.Fatal("expected failure")
			}
			if !strings.Contains(stderr+errText, tc.want) {
				t.Fatalf("error:\n%s\n%v", stderr, errText)
			}
		})
	}
}

func TestLoginFromClusterRejectsBrowserAndPrintCode(t *testing.T) {
	for _, extra := range []string{"--browser", "--print-code"} {
		t.Run(extra, func(t *testing.T) {
			dir := t.TempDir()
			srv := stubCore(t)
			defer loginEnv(t, dir, srv.URL, "ws-a")()
			kube := fakeKubectl(t, func([]byte, []string) (string, string, error) { return "", "", nil })

			_, stderr, errText, code := captureRunErr(t, []string{"login", "--from-cluster", extra})
			if code == 0 {
				t.Fatal("expected failure")
			}
			if !strings.Contains(stderr+errText, "--from-cluster cannot be combined") {
				t.Fatalf("error:\n%s\n%v", stderr, errText)
			}
			if len(*kube) != 0 {
				t.Fatal("kubectl must not run on a flag conflict")
			}
		})
	}
}

type failingLoadStore struct{ err error }

func (f failingLoadStore) Load(string) (*store.Credentials, error) { return nil, f.err }
func (f failingLoadStore) Save(string, *store.Credentials) error   { return nil }
func (f failingLoadStore) Wipe(string) error                       { return nil }

func TestBootstrapLoginKeyringPreflight(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits++
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	rt := &Runtime{
		Settings: &store.Settings{Server: srv.URL, Context: "dev", Store: "keyring"},
		Store:    failingLoadStore{err: store.ErrNoKeyring},
	}
	err := runBootstrapLogin(rt, "", "wfp_boot_preflight_token", true)
	if err == nil {
		t.Fatal("expected failure")
	}
	if !strings.Contains(err.Error(), "credential store unavailable") || !strings.Contains(err.Error(), "single-use") {
		t.Fatalf("error = %v", err)
	}
	if hits != 0 {
		t.Fatalf("BootstrapSession must not run: %d requests", hits)
	}
}

func TestLoginServerOverrideRefusesExistingContext(t *testing.T) {
	dir := t.TempDir()
	srv := stubCore(t)
	defer loginEnv(t, dir, srv.URL, "ws-a")()
	kube := fakeKubectl(t, func([]byte, []string) (string, string, error) { return "", "", nil })

	_, stderr, errText, code := captureRunErr(t, []string{"login", "--server", "https://other.example", "--from-cluster"})
	if code == 0 {
		t.Fatal("expected failure")
	}
	if !strings.Contains(stderr+errText, "already points at") || !strings.Contains(stderr+errText, "create a new context") {
		t.Fatalf("error:\n%s\n%v", stderr, errText)
	}
	if len(*kube) != 0 {
		t.Fatal("kubectl must not run when the server override is refused")
	}
}
