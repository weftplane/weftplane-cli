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
		if strings.Contains(strings.Join(args, " "), "apply -f -") {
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
	if len(*kube) != 1 {
		t.Fatalf("kubectl calls = %d", len(*kube))
	}
	for _, a := range (*kube)[0].Args {
		mustNotContain(t, a, oneTimeToken, "kubectl argv")
	}
	if !strings.Contains(string((*kube)[0].Stdin), base64.StdEncoding.EncodeToString([]byte(oneTimeToken))) {
		t.Fatal("apply stdin missing the base64 token")
	}
}

func TestClusterList(t *testing.T) {
	dir := t.TempDir()
	srv := stubCore(t, route{method: "GET", prefix: "/v1/clusters", status: http.StatusOK,
		body: `{"items":[{"id":"0191-a","name":"prod","status":"connected","agentVersion":"1.0.3","lastSeenAt":"2026-12-11T01:00:00Z","createdAt":"2026-12-10T00:00:00Z"}]}`})
	defer goldenEnv(t, dir, srv.URL)()

	stdout, stderr, code := captureRun(t, []string{"cluster", "list"})
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	for _, want := range []string{"NAME", "prod", "connected", "1.0.3"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("stdout missing %q:\n%s", want, stdout)
		}
	}
}

func TestAgentStatus(t *testing.T) {
	dir := t.TempDir()
	srv := stubCore(t, route{method: "GET", prefix: "/v1/clusters/prod", status: http.StatusOK,
		body: `{"id":"0191-a","name":"prod","status":"connected","agentVersion":"1.0.3","lastSeenAt":"2026-12-11T01:00:00Z"}`})
	defer goldenEnv(t, dir, srv.URL)()

	stdout, stderr, code := captureRun(t, []string{"agent", "status", "--cluster", "prod"})
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, stderr)
	}
	for _, want := range []string{"prod", "connected", "2026-12-11T01:00:00Z"} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("stdout missing %q:\n%s", want, stdout)
		}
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
			fmt.Fprintf(w, `{"id":"0191-cl","name":"prod","status":%q,"agentVersion":"1.0.3","lastSeenAt":"2026-12-11T01:00:00Z"}`, status)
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
	if !strings.Contains(stdout, "cluster prod connected") {
		t.Fatalf("stdout:\n%s", stdout)
	}
	mustNotContain(t, stdout+stderr, oneTimeToken, "output")
}

func TestClusterIdentityVerbs(t *testing.T) {
	dir := t.TempDir()
	srv := stubCore(t,
		route{method: "POST", prefix: "/v1/clusters/prod/identity_mappings", status: http.StatusCreated,
			body: `{"clusterName":"prod","k8sPrincipal":"system:serviceaccount:ci:deployer","principalId":"0191-usr"}`},
		route{method: "GET", prefix: "/v1/clusters/prod/identity_mappings", status: http.StatusOK,
			body: `{"items":[{"clusterName":"prod","k8sPrincipal":"system:serviceaccount:ci:deployer","principalId":"0191-usr"},{"clusterName":"prod","k8sPrincipal":"system:anonymous","principalId":null}]}`},
		route{method: "DELETE", prefix: "/v1/clusters/prod/identity_mappings/", status: http.StatusNoContent},
	)
	defer goldenEnv(t, dir, srv.URL)()

	stdout, stderr, code := captureRun(t, []string{"cluster", "map-identity", "--cluster", "prod", "--principal", "system:serviceaccount:ci:deployer", "--user-id", "0191-usr"})
	if code != 0 {
		t.Fatalf("map: exit %d, stderr:\n%s", code, stderr)
	}
	if !strings.Contains(stdout, "mapped system:serviceaccount:ci:deployer -> user 0191-usr on cluster prod") {
		t.Fatalf("map stdout:\n%s", stdout)
	}

	stdout, stderr, code = captureRun(t, []string{"cluster", "identities", "--cluster", "prod"})
	if code != 0 {
		t.Fatalf("identities: exit %d, stderr:\n%s", code, stderr)
	}
	if !strings.Contains(stdout, "0191-usr") || !strings.Contains(stdout, "(deny)") {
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
		"rotate a fresh token",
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

func TestEnsureLoginContextLeavesExistingContextAlone(t *testing.T) {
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
	if err := ensureLoginContext(rt); err != nil {
		t.Fatal(err)
	}
	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	ctx := cfg.Contexts["test"]
	if ctx.Server != "https://old.example" || ctx.Workspace != "ws-x" || ctx.Store != "plaintext" {
		t.Fatalf("existing context was modified: %+v", ctx)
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
