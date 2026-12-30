package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

type publishCapture struct {
	mu                  sync.Mutex
	events              []string
	createBody          []byte
	createIdem          string
	createContentType   string
	createAuth          string
	manifestMethod      string
	manifestPath        string
	manifestWorkspace   string
	manifestBody        map[string]string
	manifestIdem        string
	manifestContentType string
	manifestAuth        string
	publishBody         map[string]any
	publishIdem         string
	publishContentType  string
	publishAuth         string
	cancelMethod        string
	cancelPath          string
	cancelWorkspace     string
	cancelIdem          string
	cancelContentType   string
	cancelAuth          string
}

func (c *publishCapture) event(name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.events = append(c.events, name)
}

func publishContractCore(t *testing.T, oci *ociStub, pubResponse string) (*httptest.Server, *publishCapture) {
	t.Helper()
	repo := hostOf(oci.srv.URL) + "/acme-corp/team/ns/weftplane/agent/demo"
	return publishContractCoreRepo(t, repo, pubResponse)
}

func publishContractCoreRepo(t *testing.T, repo, pubResponse string) (*httptest.Server, *publishCapture) {
	t.Helper()
	cap := &publishCapture{}
	plan := fmt.Sprintf(`{"session":{"id":"0190cccc-8888-7888-8888-0000000000f1","workspaceId":"ws-a","artifactKey":"agent/demo","version":"1.0.0","state":"validating"},"pushPlan":{"repo":%q,"versionTag":"v1.0.0"},"report":{"referrals":{"schema":"weftplane.referral-report.v1","status":"passed","checked_at":"2026-11-17T00:00:00Z","workspace":"ws-a","references":[],"failures":0},"labels":["demo"],"channels":["stable"]}}`, repo)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/workspaces/ws-a/publish/sessions":
			raw, _ := io.ReadAll(r.Body)
			cap.mu.Lock()
			cap.createBody = raw
			cap.createIdem = r.Header.Get("Idempotency-Key")
			cap.createContentType = r.Header.Get("Content-Type")
			cap.createAuth = r.Header.Get("Authorization")
			cap.events = append(cap.events, "create")
			cap.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, plan)
		case r.Method == http.MethodPut && r.URL.Path == "/v1/publish/sessions/0190cccc-8888-7888-8888-0000000000f1/manifest":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			cap.mu.Lock()
			cap.manifestMethod = r.Method
			cap.manifestPath = r.URL.Path
			cap.manifestWorkspace = r.URL.Query().Get("workspace")
			cap.manifestBody = body
			cap.manifestIdem = r.Header.Get("Idempotency-Key")
			cap.manifestContentType = r.Header.Get("Content-Type")
			cap.manifestAuth = r.Header.Get("Authorization")
			cap.events = append(cap.events, "manifest")
			cap.mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]any{"session": map[string]any{
				"id": "0190cccc-8888-7888-8888-0000000000f1", "state": "validated", "manifestDigest": body["manifestDigest"],
			}})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/workspaces/ws-a/publishes":
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			cap.mu.Lock()
			cap.publishBody = body
			cap.publishIdem = r.Header.Get("Idempotency-Key")
			cap.publishContentType = r.Header.Get("Content-Type")
			cap.publishAuth = r.Header.Get("Authorization")
			cap.events = append(cap.events, "publish")
			cap.mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, pubResponse)
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/publish/sessions/0190cccc-8888-7888-8888-0000000000f1":
			cap.mu.Lock()
			cap.cancelMethod = r.Method
			cap.cancelPath = r.URL.Path
			cap.cancelWorkspace = r.URL.Query().Get("workspace")
			cap.cancelIdem = r.Header.Get("Idempotency-Key")
			cap.cancelContentType = r.Header.Get("Content-Type")
			cap.cancelAuth = r.Header.Get("Authorization")
			cap.events = append(cap.events, "cancel")
			cap.mu.Unlock()
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"session":{"id":"0190cccc-8888-7888-8888-0000000000f1","state":"failed"}}`)
		default:
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"type":"https://weftplane.io/problems/not-found","title":"Not Found","status":404}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, cap
}

func TestPublishDescriptorBytesMatchCreateAndConfigBlob(t *testing.T) {
	dir := t.TempDir()
	bundlePath := writeBundle(t, dir)
	oci := newOCIStub(t)
	core, cap := publishContractCore(t, oci, fixture("publish_response.json"))
	restore := goldenEnv(t, dir, core.URL)
	defer restore()

	stdout, stderr, code := captureRun(t, []string{"publish", "agent", "--file", bundlePath, "--yes"})
	if code != 0 {
		t.Fatalf("publish exit = %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	if !strings.Contains(stderr, "0b140aaf920596cc23380c6629c73d60a9fd4f3aa0b3443ef67def152fb1a273") {
		t.Fatalf("human output does not prefer releaseDigest:\n%s", stderr)
	}
	for _, want := range []string{
		"channel tags: channel-stable",
		"validation: referrals passed · labels demo",
		"verification: cosign verified · sbom present · provenance verified · scan: 0 critical, 1 high · verifiedAt 2026-11-17T00:00:00Z",
	} {
		if !strings.Contains(stderr, want) {
			t.Fatalf("human post-publish output missing %q:\n%s", want, stderr)
		}
	}

	cap.mu.Lock()
	events := append([]string(nil), cap.events...)
	createRaw := append([]byte(nil), cap.createBody...)
	createIdem := cap.createIdem
	createContentType := cap.createContentType
	createAuth := cap.createAuth
	manifestMethod := cap.manifestMethod
	manifestPath := cap.manifestPath
	manifestWorkspace := cap.manifestWorkspace
	manifestBody := map[string]string{}
	for k, v := range cap.manifestBody {
		manifestBody[k] = v
	}
	manifestIdem := cap.manifestIdem
	manifestContentType := cap.manifestContentType
	manifestAuth := cap.manifestAuth
	publishBody := map[string]any{}
	for k, v := range cap.publishBody {
		publishBody[k] = v
	}
	publishIdem := cap.publishIdem
	publishContentType := cap.publishContentType
	publishAuth := cap.publishAuth
	cap.mu.Unlock()

	if strings.Join(events, ",") != "create,manifest,publish" {
		t.Fatalf("call order = %v, want create,manifest,publish", events)
	}
	if createIdem == "" || manifestIdem == "" || publishIdem == "" {
		t.Fatalf("missing Idempotency-Key: create=%q manifest=%q publish=%q", createIdem, manifestIdem, publishIdem)
	}
	if createContentType != "application/json" || manifestContentType != "application/json" || publishContentType != "application/json" {
		t.Fatalf("content types: create=%q manifest=%q publish=%q", createContentType, manifestContentType, publishContentType)
	}
	wantAuth := "Bearer " + goldenToken
	if createAuth != wantAuth || manifestAuth != wantAuth || publishAuth != wantAuth {
		t.Fatalf("authorization: create=%q manifest=%q publish=%q", createAuth, manifestAuth, publishAuth)
	}
	if manifestMethod != http.MethodPut || manifestPath != "/v1/publish/sessions/0190cccc-8888-7888-8888-0000000000f1/manifest" || manifestWorkspace != "ws-a" {
		t.Fatalf("manifest report route = %s %s?workspace=%s", manifestMethod, manifestPath, manifestWorkspace)
	}

	var create struct {
		Type       string          `json:"type"`
		Name       string          `json:"name"`
		Version    string          `json:"version"`
		Descriptor json.RawMessage `json:"descriptor"`
		Channels   []string        `json:"channels"`
	}
	if err := json.Unmarshal(createRaw, &create); err != nil {
		t.Fatalf("decode create body: %v", err)
	}
	if create.Type != "agent" || create.Name != "demo" || create.Version != "1.0.0" || len(create.Channels) != 1 || create.Channels[0] != "stable" {
		t.Fatalf("create envelope = %+v", create)
	}
	descriptor := []byte(create.Descriptor)
	if !json.Valid(descriptor) {
		t.Fatalf("descriptor is not valid JSON: %s", descriptor)
	}

	var desc struct {
		SchemaVersion int `json:"schemaVersion"`
		Spec          struct {
			InstructionsDigest string `json:"instructionsDigest"`
		} `json:"spec"`
	}
	if err := json.Unmarshal(descriptor, &desc); err != nil {
		t.Fatal(err)
	}

	oci.mu.Lock()
	manifestRaw, ok := oci.manifests["v1.0.0"]
	manifestRaw = append([]byte(nil), manifestRaw...)
	blobs := map[string][]byte{}
	for k, v := range oci.blobs {
		blobs[k] = append([]byte(nil), v...)
	}
	oci.mu.Unlock()
	if !ok {
		t.Fatal("version tag manifest was not pushed")
	}

	var manifest struct {
		Config struct {
			MediaType string `json:"mediaType"`
			Digest    string `json:"digest"`
			Size      int64  `json:"size"`
		} `json:"config"`
		Layers []struct {
			MediaType string `json:"mediaType"`
			Digest    string `json:"digest"`
			Size      int64  `json:"size"`
		} `json:"layers"`
	}
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		t.Fatal(err)
	}
	descriptorDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(descriptor))
	if manifest.Config.Digest != descriptorDigest {
		t.Fatalf("manifest config digest = %s, want sha256(descriptor) = %s", manifest.Config.Digest, descriptorDigest)
	}
	if manifest.Config.Size != int64(len(descriptor)) {
		t.Fatalf("manifest config size = %d, descriptor len = %d", manifest.Config.Size, len(descriptor))
	}
	cfgBlob, ok := blobs[manifest.Config.Digest]
	if !ok {
		t.Fatalf("config blob %s was not pushed", manifest.Config.Digest)
	}
	if !bytes.Equal(cfgBlob, descriptor) {
		t.Fatalf("pushed config blob differs from session-create descriptor bytes:\n blob: %s\n desc: %s", cfgBlob, descriptor)
	}

	var instrLayer *struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
		Size      int64  `json:"size"`
	}
	for i := range manifest.Layers {
		if manifest.Layers[i].MediaType == "application/vnd.weftplane.agent.instructions.v1+markdown" {
			instrLayer = &manifest.Layers[i]
			break
		}
	}
	if instrLayer == nil {
		t.Fatal("instructions layer missing from manifest")
	}
	instrBytes := []byte("# demo\nDo things.\n")
	wantInstrDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(instrBytes))
	if desc.Spec.InstructionsDigest != wantInstrDigest {
		t.Fatalf("descriptor instructionsDigest = %q, want %q", desc.Spec.InstructionsDigest, wantInstrDigest)
	}
	if instrLayer.Digest != wantInstrDigest || instrLayer.Size != int64(len(instrBytes)) {
		t.Fatalf("instructions layer = %+v, want digest %s size %d", instrLayer, wantInstrDigest, len(instrBytes))
	}
	if !bytes.Equal(blobs[instrLayer.Digest], instrBytes) {
		t.Fatalf("pushed instructions blob differs from uploaded bytes")
	}

	manifestDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(manifestRaw))
	if manifestBody["manifestDigest"] != manifestDigest {
		t.Fatalf("report manifestDigest = %q, want %q", manifestBody["manifestDigest"], manifestDigest)
	}
	wantStagingRef := "0190cccc-8888-7888-8888-0000000000f1#" + manifestDigest
	if publishBody["stagingRef"] != wantStagingRef || publishBody["type"] != "agent" || publishBody["expectedVersion"] != "1.0.0" {
		t.Fatalf("publish body = %+v, want stagingRef %q", publishBody, wantStagingRef)
	}
	if _, inline := publishBody["artifact"]; inline {
		t.Fatalf("CLI must use stagingRef, not inline artifact: %+v", publishBody)
	}
}

func TestPublishMachineOutputPrefersReleaseDigest(t *testing.T) {
	dir := t.TempDir()
	bundlePath := writeBundle(t, dir)
	oci := newOCIStub(t)
	core, _ := publishContractCore(t, oci, fixture("publish_response.json"))
	restore := goldenEnv(t, dir, core.URL)
	defer restore()

	stdout, stderr, code := captureRun(t, []string{"-o", "json", "publish", "agent", "--file", bundlePath, "--yes"})
	if code != 0 {
		t.Fatalf("publish exit = %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	var out struct {
		SessionID     string `json:"sessionId"`
		ArtifactID    string `json:"artifactId"`
		VersionID     string `json:"versionId"`
		Version       string `json:"version"`
		Digest        string `json:"digest"`
		ReleaseDigest string `json:"releaseDigest"`
		PolicyState   string `json:"policyState"`
		PolicyPending bool   `json:"policyPending"`
		DecisionID    string `json:"decisionId"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("machine output is not valid JSON: %v\n%s", err, stdout)
	}
	const release = "sha256:0b140aaf920596cc23380c6629c73d60a9fd4f3aa0b3443ef67def152fb1a273"
	if out.SessionID != "0190cccc-8888-7888-8888-0000000000f1" || out.Version != "1.0.0" || out.Digest != release || out.ReleaseDigest != release {
		t.Fatalf("machine output = %+v", out)
	}
	if out.PolicyState != "clear" || out.PolicyPending || out.DecisionID == "" {
		t.Fatalf("machine policy fields = %+v", out)
	}
	if strings.Contains(stderr, "policyPending=true") {
		t.Fatalf("unexpected pending warning for clear publish: %s", stderr)
	}
}

func TestPublishMachineOutputWarnsPolicyPending(t *testing.T) {
	dir := t.TempDir()
	bundlePath := writeBundle(t, dir)
	oci := newOCIStub(t)
	core, _ := publishContractCore(t, oci, fixture("publish_response_pending.json"))
	restore := goldenEnv(t, dir, core.URL)
	defer restore()

	stdout, stderr, code := captureRun(t, []string{"-o", "json", "publish", "agent", "--file", bundlePath, "--yes"})
	if code != 0 {
		t.Fatalf("publish exit = %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	var out struct {
		Digest        string `json:"digest"`
		PolicyState   string `json:"policyState"`
		PolicyPending bool   `json:"policyPending"`
	}
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("machine output is not valid JSON: %v\n%s", err, stdout)
	}
	if !out.PolicyPending || out.PolicyState != "pending" || out.Digest != "sha256:0b140aaf920596cc23380c6629c73d60a9fd4f3aa0b3443ef67def152fb1a273" {
		t.Fatalf("machine pending output = %+v", out)
	}
	if !strings.Contains(stderr, "warning: policyPending=true") {
		t.Fatalf("missing policyPending warning: %s", stderr)
	}
}

func TestPublishDryRunCancelsSession(t *testing.T) {
	dir := t.TempDir()
	bundlePath := writeBundle(t, dir)
	oci := newOCIStub(t)
	core, cap := publishContractCore(t, oci, fixture("publish_response.json"))
	restore := goldenEnv(t, dir, core.URL)
	defer restore()

	stdout, stderr, code := captureRun(t, []string{"publish", "agent", "--file", bundlePath, "--dry-run", "--yes"})
	if code != 0 {
		t.Fatalf("dry-run publish exit = %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}

	cap.mu.Lock()
	events := append([]string(nil), cap.events...)
	cancelMethod, cancelPath, cancelWorkspace := cap.cancelMethod, cap.cancelPath, cap.cancelWorkspace
	cancelIdem, cancelAuth := cap.cancelIdem, cap.cancelAuth
	cap.mu.Unlock()

	if strings.Join(events, ",") != "create,cancel" {
		t.Fatalf("dry-run call order = %v, want create,cancel", events)
	}
	if cancelMethod != http.MethodDelete || cancelPath != "/v1/publish/sessions/0190cccc-8888-7888-8888-0000000000f1" || cancelWorkspace != "ws-a" {
		t.Fatalf("cancel route = %s %s?workspace=%s", cancelMethod, cancelPath, cancelWorkspace)
	}
	if cancelIdem == "" || cancelAuth != "Bearer "+goldenToken {
		t.Fatalf("cancel headers: idem=%q auth=%q", cancelIdem, cancelAuth)
	}
}

func TestPublishPushFailureCancelsSession(t *testing.T) {
	dir := t.TempDir()
	bundlePath := writeBundle(t, dir)
	failOCI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v2/" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"errors":[{"code":"UNSUPPORTED","message":"push disabled"}]}`)
	}))
	t.Cleanup(failOCI.Close)
	repo := hostOf(failOCI.URL) + "/acme-corp/team/ns/weftplane/agent/demo"
	core, cap := publishContractCoreRepo(t, repo, fixture("publish_response.json"))
	restore := goldenEnv(t, dir, core.URL)
	defer restore()

	_, _, errText, code := captureRunErr(t, []string{"publish", "agent", "--file", bundlePath, "--yes"})
	if code != 1 {
		t.Fatalf("push-failure publish exit = %d, want 1; err=%s", code, errText)
	}
	if !strings.Contains(errText, "push config") {
		t.Fatalf("original push error masked: %q", errText)
	}

	cap.mu.Lock()
	events := append([]string(nil), cap.events...)
	cancelMethod, cancelPath, cancelWorkspace := cap.cancelMethod, cap.cancelPath, cap.cancelWorkspace
	cancelIdem, cancelAuth := cap.cancelIdem, cap.cancelAuth
	cap.mu.Unlock()

	if strings.Join(events, ",") != "create,cancel" {
		t.Fatalf("push-failure call order = %v, want create,cancel", events)
	}
	if cancelMethod != http.MethodDelete || cancelPath != "/v1/publish/sessions/0190cccc-8888-7888-8888-0000000000f1" || cancelWorkspace != "ws-a" {
		t.Fatalf("cancel route = %s %s?workspace=%s", cancelMethod, cancelPath, cancelWorkspace)
	}
	if cancelIdem == "" || cancelAuth != "Bearer "+goldenToken {
		t.Fatalf("cancel headers: idem=%q auth=%q", cancelIdem, cancelAuth)
	}
}

func TestPublishSuccessDoesNotCancelSession(t *testing.T) {
	dir := t.TempDir()
	bundlePath := writeBundle(t, dir)
	oci := newOCIStub(t)
	core, cap := publishContractCore(t, oci, fixture("publish_response.json"))
	restore := goldenEnv(t, dir, core.URL)
	defer restore()

	stdout, stderr, code := captureRun(t, []string{"publish", "agent", "--file", bundlePath, "--yes"})
	if code != 0 {
		t.Fatalf("publish exit = %d\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	cap.mu.Lock()
	events := append([]string(nil), cap.events...)
	cancelMethod := cap.cancelMethod
	cap.mu.Unlock()
	if strings.Join(events, ",") != "create,manifest,publish" {
		t.Fatalf("successful publish call order = %v, want create,manifest,publish (no cancel)", events)
	}
	if cancelMethod != "" {
		t.Fatalf("successful commit sent DELETE %s", cancelMethod)
	}
}

func TestPublishSummaryHelpers(t *testing.T) {
	if got, want := strings.Join(publishChannelTags(
		[]string{"stable"},
		nil,
		[]string{"stable", "beta"},
	), ", "), "channel-stable, channel-beta"; got != want {
		t.Fatalf("channel tags = %q, want %q", got, want)
	}
	if got := summarizePublishVerification(json.RawMessage(`{"cosign":{"status":"unsigned"},"sbom":{"digest":""},"provenance":{"digest":"","status":"absent"}}`)); got != "cosign unsigned · sbom absent · provenance absent" {
		t.Fatalf("verification summary = %q", got)
	}
	if got := summarizePublishVerification(json.RawMessage(`{"status":"verified"}`)); got != "verified" {
		t.Fatalf("generic verification summary = %q", got)
	}
	if got := summarizePublishValidation(publishValidation{
		Referrals: &struct {
			Status   string `json:"status"`
			Failures int    `json:"failures"`
		}{Status: "failed", Failures: 2},
		Labels: []string{"demo", "prod"},
	}); got != "referrals failed (2 failures) · labels demo,prod" {
		t.Fatalf("validation summary = %q", got)
	}
}
