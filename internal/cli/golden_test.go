package cli

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/weftplane/weftplane-cli/internal/registry"
)

var updateGoldens = flag.Bool("update", false, "rewrite golden files")

func TestMain(m *testing.M) {
	flag.Parse()
	os.Exit(m.Run())
}

// --- output capture ---

func captureRun(t *testing.T, args []string) (stdout, stderr string, code int) {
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
	stdout, stderr = ob.String(), eb.String()
	code = 1
	if runErr == nil {
		code = 0
	} else {
		var ec *ExitCoder
		if errors.As(runErr, &ec) {
			code = ec.Code
		}
	}
	return stdout, stderr, code
}

var portRe = regexp.MustCompile(`127\.0\.0\.1:[0-9]+`)

// runGolden executes args with the temp env and diffs captured output against
// tests/golden/<name>.{out,err,exit}. Dynamic host:port and temp paths are
// normalized so goldens are stable.
func runGolden(t *testing.T, name string, args []string, dir string, replaces ...[2]string) {
	t.Helper()
	stdout, stderr, code := captureRun(t, args)
	norm := func(s string) string {
		s = strings.ReplaceAll(s, dir, "$TMP")
		s = portRe.ReplaceAllString(s, "127.0.0.1:PORT")
		for _, r := range replaces {
			s = strings.ReplaceAll(s, r[0], r[1])
		}
		// Trailing whitespace is insignificant: table padding width can vary
		// with normalized dynamic values (port digits).
		lines := strings.Split(s, "\n")
		for i := range lines {
			lines[i] = strings.TrimRight(lines[i], " ")
		}
		return strings.Join(lines, "\n")
	}
	stdout, stderr = norm(stdout), norm(stderr)
	goldenDir := filepath.Join("..", "..", "tests", "golden", filepath.Dir(name))
	if *updateGoldens {
		if err := os.MkdirAll(goldenDir, 0o755); err != nil {
			t.Fatal(err)
		}
		base := filepath.Join("..", "..", "tests", "golden", name)
		mustWrite(t, base+".out", stdout)
		mustWrite(t, base+".err", stderr)
		mustWrite(t, base+".exit", fmt.Sprintf("%d\n", code))
		return
	}
	if got, want := stdout, readGolden(t, name+".out"); got != want {
		t.Errorf("%s stdout mismatch:\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
	}
	if got, want := stderr, readGolden(t, name+".err"); got != want {
		t.Errorf("%s stderr mismatch:\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
	}
	if got, want := fmt.Sprint(code), strings.TrimSpace(readGolden(t, name+".exit")); got != want {
		t.Errorf("%s exit code: got %s want %s", name, got, want)
	}
}

func readGolden(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "tests", "golden", name))
	if err != nil {
		t.Fatalf("golden %s missing (run with -update): %v", name, err)
	}
	return string(b)
}

func mustWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// --- test environment ---

const goldenToken = "wfp_golden_token_0123456789abcdef"

// goldenEnv points the CLI at dir (state home + config) and server, sets the
// env token, and returns a restore func.
func goldenEnv(t *testing.T, dir, server string) func() {
	t.Helper()
	r1 := setEnv(t, "WEFTPLANE_HOME", dir)
	r2 := setEnv(t, "WEFTPLANE_CONFIG", filepath.Join(dir, "config.yaml"))
	r3 := setEnv(t, "WEFTPLANE_TOKEN", goldenToken)
	r4 := setEnv(t, "NO_COLOR", "1")
	cfg := "schemaVersion: 1\ncurrent-context: test\ncontexts:\n  test:\n    server: " + server + "\n    workspace: ws-a\n"
	mustWrite(t, filepath.Join(dir, "config.yaml"), cfg)
	return func() { r1(); r2(); r3(); r4() }
}

func setEnv(t *testing.T, k, v string) func() {
	t.Helper()
	old, had := os.LookupEnv(k)
	if err := os.Setenv(k, v); err != nil {
		t.Fatal(err)
	}
	return func() {
		if had {
			_ = os.Setenv(k, old)
		} else {
			_ = os.Unsetenv(k)
		}
	}
}

func fixture(name string) string {
	b, err := os.ReadFile(filepath.Join("..", "..", "tests", "fixtures", "recorded", name))
	if err != nil {
		panic(err)
	}
	return string(b)
}

// --- stub Core (C1/C2 edge) ---

type route struct {
	method string
	prefix string
	status int
	header map[string]string
	body   string
}

func stubCore(t *testing.T, routes ...route) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, rt := range routes {
			if r.Method == rt.method && strings.HasPrefix(r.URL.Path, rt.prefix) {
				for k, v := range rt.header {
					w.Header().Set(k, v)
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Request-Id", "req-golden-1")
				w.WriteHeader(rt.status)
				_, _ = io.WriteString(w, rt.body)
				return
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"type":"https://weftplane.io/problems/not-found","title":"Not Found","status":404}`)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// --- stub OCI distribution backend (minimal: enough for ORAS push/pull) ---

type ociStub struct {
	srv       *httptest.Server
	mu        sync.Mutex
	blobs     map[string][]byte // digest -> content
	manifests map[string][]byte // "<repo>/<ref>" -> content
	uploadN   int
}

func newOCIStub(t *testing.T) *ociStub {
	o := &ociStub{blobs: map[string][]byte{}, manifests: map[string][]byte{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		o.mu.Lock()
		defer o.mu.Unlock()
		path := strings.TrimPrefix(r.URL.Path, "/v2/")
		switch {
		case path == "":
			w.WriteHeader(http.StatusOK)
		case strings.Contains(path, "/blobs/uploads/") && r.Method == http.MethodPost:
			o.uploadN++
			repo := strings.TrimSuffix(path, "/blobs/uploads/")
			w.Header().Set("Location", "/v2/"+repo+"/blobs/uploads/u"+fmt.Sprint(o.uploadN))
			w.WriteHeader(http.StatusAccepted)
		case strings.Contains(path, "/blobs/uploads/") && r.Method == http.MethodPut:
			dg := r.URL.Query().Get("digest")
			b, _ := io.ReadAll(r.Body)
			o.blobs[dg] = b
			w.WriteHeader(http.StatusCreated)
		case strings.Contains(path, "/blobs/"):
			dg := path[strings.Index(path, "/blobs/")+len("/blobs/"):]
			if b, ok := o.blobs[dg]; ok {
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write(b)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		case strings.Contains(path, "/manifests/"):
			key := path[strings.Index(path, "/manifests/")+len("/manifests/"):]
			if r.Method == http.MethodPut || r.Method == http.MethodPost {
				b, _ := io.ReadAll(r.Body)
				// Live registries reject a manifest whose config/layer blobs
				// are absent; the stub enforces the same so the referrer
				// config push can't be skipped (caught live against the dev
				// OCI backend).
				var mf struct {
					Config struct {
						Digest string `json:"digest"`
					} `json:"config"`
					Layers []struct {
						Digest string `json:"digest"`
					} `json:"layers"`
				}
				if json.Unmarshal(b, &mf) == nil {
					refs := make([]string, 0, len(mf.Layers)+1)
					if mf.Config.Digest != "" {
						refs = append(refs, mf.Config.Digest)
					}
					for _, l := range mf.Layers {
						if l.Digest != "" {
							refs = append(refs, l.Digest)
						}
					}
					for _, dg := range refs {
						if _, ok := o.blobs[dg]; !ok {
							w.WriteHeader(http.StatusBadRequest)
							_, _ = w.Write([]byte(`{"errors":[{"code":"BLOB_UNKNOWN","message":"blob unknown to registry"}]}`))
							return
						}
					}
				}
				o.manifests[key] = b
				o.manifests[fmt.Sprintf("sha256:%x", sha256.Sum256(b))] = b
				w.WriteHeader(http.StatusCreated)
				return
			}
			if b, ok := o.manifests[key]; ok {
				w.Header().Set("Content-Type", "application/vnd.oci.image.manifest.v1+json")
				_, _ = w.Write(b)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	o.srv = httptest.NewServer(mux)
	t.Cleanup(o.srv.Close)
	return o
}

func hostOf(url string) string {
	return strings.TrimPrefix(strings.TrimPrefix(url, "http://"), "https://")
}

// seedArtifact writes a manifest + blobs into the stub and returns the digest.
func (o *ociStub) seedArtifact(repo string) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	layer := []byte("# demo instructions\n")
	layerDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(layer))
	o.blobs[layerDigest] = layer
	cfg := []byte(`{"schemaVersion":1,"type":"agent","spec":{"name":"demo","version":"1.0.0"}}`)
	cfgDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(cfg))
	o.blobs[cfgDigest] = cfg
	mf := map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"config":        map[string]any{"mediaType": "application/vnd.weftplane.agent.v1+json", "digest": cfgDigest, "size": len(cfg)},
		"layers":        []map[string]any{{"mediaType": "application/vnd.weftplane.agent.instructions.v1+markdown", "digest": layerDigest, "size": len(layer)}},
	}
	mfb, _ := json.Marshal(mf)
	dgst := "sha256:" + fmt.Sprintf("%x", sha256.Sum256(mfb))
	o.manifests[repo+"/v1.0.0"] = mfb
	o.manifests[repo+"/"+dgst] = mfb
	o.manifests[dgst] = mfb
	return dgst
}

// --- bundle fixture ---

func writeBundle(t *testing.T, dir string) string {
	t.Helper()
	bdir := filepath.Join(dir, "bundle")
	if err := os.MkdirAll(bdir, 0o755); err != nil {
		t.Fatal(err)
	}
	bundleYAML := `schemaVersion: 1
type: agent
name: demo
version: 1.0.0
description: Demo agent for goldens
channels: [stable]
layers:
  instructions: instructions.md
`
	mustWrite(t, filepath.Join(bdir, "BUNDLE.yaml"), bundleYAML)
	mustWrite(t, filepath.Join(bdir, "instructions.md"), "# demo\nDo things.\n")
	return filepath.Join(bdir, "BUNDLE.yaml")
}

func freezeClock(t *testing.T) {
	t.Helper()
	restore := registry.NowForTest(time.Date(2026, 11, 17, 0, 0, 0, 0, time.UTC))
	oldSleep := sleepFunc
	sleepFunc = func(time.Duration) {}
	t.Cleanup(func() {
		restore()
		sleepFunc = oldSleep
	})
}

// --- golden cases: search ---

func TestGoldenSearchBasic(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, route{method: "GET", prefix: "/v1/artifacts", status: 200,
		body: fixture("search_agent.json")})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "search/basic", []string{"search", "agent", "deploy"}, dir)
}

func TestGoldenSearchDegraded(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, route{method: "GET", prefix: "/v1/artifacts", status: 200,
		header: map[string]string{"X-Weftplane-Degraded": "catalog-only"},
		body:   fixture("search_agent.json")})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "search/degraded", []string{"search", "agent", "deploy"}, dir)
}

func TestGoldenSearchJSON(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, route{method: "GET", prefix: "/v1/artifacts", status: 200,
		body: fixture("search_agent.json")})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "search/json", []string{"-o", "json", "search", "agent", "deploy"}, dir)
}

func TestGoldenSearchProblem401(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, route{method: "GET", prefix: "/v1/artifacts", status: 401,
		body: fixture("problem_401.json")})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "search/problem-401", []string{"search", "agent", "deploy"}, dir)
}

// --- golden cases: inspect ---

// artifactDemoID is artifact_demo.json's id — the catalog UUID the CLI
// resolves via search before the UUID-keyed detail/verification routes.
const artifactDemoID = "0190cccc-1111-7111-8111-000000000001"

func artifactRoutes(verificationBody string) []route {
	// Order matters: stub matching is by method+prefix, so the verification
	// and detail paths precede the bare search path they share a prefix with.
	return []route{
		{method: "GET", prefix: "/v1/artifacts/" + artifactDemoID + "/versions/1.0.0/verification", status: 200, body: verificationBody},
		{method: "GET", prefix: "/v1/artifacts/" + artifactDemoID, status: 200, body: fixture("artifact_demo.json")},
		{method: "GET", prefix: "/v1/artifacts", status: 200, body: fixture("search_agent.json")},
	}
}

// verificationFixture renders the Registry verification passthrough shape
// (§7.1 hooks): cosign/sbom/provenance verdicts — no sigstore bundle.
func verificationFixture(cosignStatus string) string {
	return `{"cosign":{"status":"` + cosignStatus + `","details":null},"sbom":{"digest":"","mediaType":""},"provenance":{"digest":"","status":""},"verifiedAt":"2026-11-01T00:00:00Z"}`
}

func TestGoldenInspectBasic(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, artifactRoutes(verificationFixture("verified"))...)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "inspect/basic", []string{"inspect", "agent/demo"}, dir)
}

func TestGoldenInspectVerifyUnsigned(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, artifactRoutes(verificationFixture("unsigned"))...)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "inspect/verify-unsigned", []string{"inspect", "agent/demo@1.0.0", "--verify"}, dir)
}

func TestGoldenInspectVerifyFailed(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, artifactRoutes(verificationFixture("untrusted"))...)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "inspect/verify-failed", []string{"inspect", "agent/demo@1.0.0", "--verify"}, dir)
}

// pullCredentialsRoute is the M-2 proxy leg the bundle fetch rides; the
// repo points at the stub OCI backend (platform-managed: no credentials).
func pullCredentialsRoute(repo string) route {
	return route{method: "POST", prefix: "/v1/pull-credentials", status: 200, body: fmt.Sprintf(
		`{"repo":%q,"digest":"sha256:dd06117e781aa560fd59c14c83bd77f26e0b90e8b127466050a4335d8116bf79","mode":"platform-managed","expiresAt":"2026-01-01T00:15:00Z"}`, repo)}
}

// seedSignature signs the inspect fixture digest with a fresh P-256 key,
// writes the public PEM, and seeds the .sig referrer (tag manifest + bundle
// blob) into the stub.
func seedSignature(t *testing.T, o *ociStub, repo, subjectDigest, pubPath string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	privPath := filepath.Join(t.TempDir(), "signing.key")
	if err := os.WriteFile(privPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	bundle, err := registry.SignManifest(subjectDigest, repo+":v1.0.0", privPath)
	if err != nil {
		t.Fatal(err)
	}
	bdg := "sha256:" + fmt.Sprintf("%x", sha256.Sum256(bundle))
	o.mu.Lock()
	defer o.mu.Unlock()
	o.blobs[bdg] = bundle
	tag := "sha256-" + strings.TrimPrefix(subjectDigest, "sha256:") + ".sig"
	rm := map[string]any{
		"schemaVersion": 2,
		"mediaType":     "application/vnd.oci.image.manifest.v1+json",
		"artifactType":  registry.ATSig,
		"config":        map[string]any{"mediaType": "application/vnd.oci.empty.v1+json", "digest": "sha256:" + fmt.Sprintf("%x", sha256.Sum256([]byte("{}"))), "size": 2},
		"layers":        []map[string]any{{"mediaType": registry.BundleMediaType, "digest": bdg, "size": len(bundle)}},
	}
	rmb, err := json.Marshal(rm)
	if err != nil {
		t.Fatal(err)
	}
	// The stub keys manifests by reference only (everything after the first
	// /manifests/ path segment), so the tag is seeded bare.
	o.manifests[tag] = rmb
}

// TestGoldenInspectVerifyKey: the §7.1 path-4 leg — the .sig referrer
// bundle is fetched from the backend repo and verified offline against
// --key (exit 0 on a valid signature over the PAE).
func TestGoldenInspectVerifyKey(t *testing.T) {
	dir := t.TempDir()
	oci := newOCIStub(t)
	pubPath := filepath.Join(dir, "pub.pem")
	seedSignature(t, oci, "weftplane/agent/demo", "sha256:dd06117e781aa560fd59c14c83bd77f26e0b90e8b127466050a4335d8116bf79", pubPath)
	core := stubCore(t, append([]route{pullCredentialsRoute(hostOf(oci.srv.URL) + "/weftplane/agent/demo")}, artifactRoutes(verificationFixture("verified"))...)...)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "inspect/verify-key", []string{"inspect", "agent/demo@1.0.0", "--verify", "--key", pubPath}, dir)
}

// TestGoldenInspectVerifyKeyUnsigned: no .sig referrer in the backend —
// exit 2 with the actionable pointer.
func TestGoldenInspectVerifyKeyUnsigned(t *testing.T) {
	dir := t.TempDir()
	oci := newOCIStub(t)
	pubPath := filepath.Join(dir, "pub.pem")
	core := stubCore(t, append([]route{pullCredentialsRoute(hostOf(oci.srv.URL) + "/weftplane/agent/demo")}, artifactRoutes(verificationFixture("verified"))...)...)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "inspect/verify-key-unsigned", []string{"inspect", "agent/demo@1.0.0", "--verify", "--key", pubPath}, dir)
}

// TestGoldenInspectSBOMAbsent: the e2e step-15 seed — an artifact whose
// verification carries no SBOM renders "not present" on stderr and exits 0
// (§6.3: absence is a recorded fact, never a failure).
func TestGoldenInspectSBOMAbsent(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, artifactRoutes(verificationFixture("verified"))...)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "inspect/sbom-absent", []string{"inspect", "agent/demo@1.0.0", "--show-sbom"}, dir)
}

// --- golden cases: pull ---

func TestGoldenPullOK(t *testing.T) {
	dir := t.TempDir()
	oci := newOCIStub(t)
	dgst := oci.seedArtifact("weftplane/agent/demo")
	core := stubCore(t,
		route{method: "GET", prefix: "/v1/resolve", status: 200, body: fmt.Sprintf(
			`{"artifactId":"0190cccc-1111-7111-8111-000000000001","versionId":"0190cccc-2222-7222-8222-00000000000a","version":"1.0.0","digest":%q,"repo":"%s/weftplane/agent/demo","manifestMediaType":"application/vnd.oci.image.manifest.v1+json","policyState":"ok"}`,
			dgst, hostOf(oci.srv.URL))},
		route{method: "POST", prefix: "/v1/pull-credentials", status: 200, body: fmt.Sprintf(
			`{"repo":"%s/weftplane/agent/demo","digest":%q,"mode":"platform-managed","expiresAt":"2026-01-01T00:15:00Z"}`,
			hostOf(oci.srv.URL), dgst)},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "pull/ok", []string{"pull", "agent/demo@1.0.0", "--output-dir", filepath.Join(dir, "pulled")}, dir)
}

// --- golden cases: publish ---

// publishCase builds the stub Core + OCI for a full publish run and returns
// the golden env restore.
func publishCase(t *testing.T, dir string, extra ...route) *httptest.Server {
	oci := newOCIStub(t)
	plan := strings.ReplaceAll(fixture("publish_session_plan.json"), "%OCI%", hostOf(oci.srv.URL))
	routes := []route{
		{method: "PUT", prefix: "/v1/publish/sessions/0190cccc-8888-7888-8888-0000000000f1/manifest", status: 200, body: fixture("publish_session_validated.json")},
		{method: "POST", prefix: "/v1/workspaces/ws-a/publish/sessions", status: 200, body: plan},
	}
	routes = append(routes, extra...)
	return stubCore(t, routes...)
}

func TestGoldenPublishDryRun(t *testing.T) {
	dir := t.TempDir()
	bundlePath := writeBundle(t, dir)
	core := stubCore(t, route{method: "POST", prefix: "/v1/workspaces/ws-a/publish/sessions", status: 200,
		body: fixture("publish_session_validating.json")})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "publish/dry-run", []string{"publish", "agent", "--file", bundlePath, "--dry-run", "--yes"}, dir)
}

func TestGoldenPublishConflict409(t *testing.T) {
	dir := t.TempDir()
	bundlePath := writeBundle(t, dir)
	core := stubCore(t, route{method: "POST", prefix: "/v1/workspaces/ws-a/publish/sessions", status: 409,
		body: fixture("problem_409.json")})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "publish/conflict-409", []string{"publish", "agent", "--file", bundlePath, "--yes"}, dir)
}

func TestGoldenPublishOK(t *testing.T) {
	dir := t.TempDir()
	bundlePath := writeBundle(t, dir)
	core := publishCase(t, dir,
		route{method: "POST", prefix: "/v1/workspaces/ws-a/publishes", status: 201, body: fixture("publish_response.json")},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	freezeClock(t)
	runGolden(t, "publish/ok", []string{"publish", "agent", "--file", bundlePath, "--yes"}, dir)
}

// TestGoldenPublishSignKey: --sign-key rides the referrer push after the
// artifact manifest; the stub's blob-existence enforcement fails the run if
// the referrer config blob is skipped (caught live against the dev backend).
func TestGoldenPublishSignKey(t *testing.T) {
	dir := t.TempDir()
	bundlePath := writeBundle(t, dir)
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "signing.key")
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	core := publishCase(t, dir,
		route{method: "POST", prefix: "/v1/workspaces/ws-a/publishes", status: 201, body: fixture("publish_response.json")},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	freezeClock(t)
	runGolden(t, "publish/sign-key", []string{"publish", "agent", "--file", bundlePath, "--sign-key", keyPath, "--yes"}, dir)
}

func TestGoldenPublishPolicyDenied(t *testing.T) {
	dir := t.TempDir()
	bundlePath := writeBundle(t, dir)
	core := publishCase(t, dir,
		route{method: "POST", prefix: "/v1/workspaces/ws-a/publishes", status: 422, body: fixture("problem_422_policy_denied.json")},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	freezeClock(t)
	runGolden(t, "publish/policy-denied", []string{"publish", "agent", "--file", bundlePath, "--yes"}, dir)
}

func TestGoldenPublishPolicyPending(t *testing.T) {
	dir := t.TempDir()
	bundlePath := writeBundle(t, dir)
	core := publishCase(t, dir,
		route{method: "POST", prefix: "/v1/workspaces/ws-a/publishes", status: 201, body: fixture("publish_response_pending.json")},
	)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	freezeClock(t)
	runGolden(t, "publish/policy-pending", []string{"publish", "agent", "--file", bundlePath, "--yes"}, dir)
}

// --- golden cases: meta/config ---

func TestGoldenVersionJSON(t *testing.T) {
	dir := t.TempDir()
	restore := goldenEnv(t, dir, "https://core.example.invalid")
	defer restore()
	runGolden(t, "version/json", []string{"-o", "json", "version"}, dir)
}

func TestGoldenConfigView(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "config/view", []string{"config", "view"}, dir)
}
