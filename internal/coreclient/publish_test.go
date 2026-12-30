package coreclient

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPublishArtifactPostsOrchestration(t *testing.T) {
	var body map[string]any
	var idem, contentType, auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/workspaces/ws-a/publishes" {
			t.Fatalf("%s %s", r.Method, r.URL.Path)
		}
		auth = r.Header.Get("Authorization")
		contentType = r.Header.Get("Content-Type")
		idem = r.Header.Get("Idempotency-Key")
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"sessionId":"0190cccc-8888-7888-8888-0000000000f1","artifactId":"0191-art","versionId":"0191-ver","version":"1.0.0","digest":"sha256:abc","releaseDigest":"sha256:def","policyState":"clear","policyPending":false,"decisionId":"0191-dec","verification":{"status":"verified"},"validation":{"referrals":{"status":"passed"},"labels":["demo"],"channels":["stable"]}}`)
	}))
	defer srv.Close()

	stagingRef := "0190cccc-8888-7888-8888-0000000000f1#sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	got, err := authedClient(srv.URL).PublishArtifact(context.Background(), "ws-a", "agent", stagingRef, "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer cli-test-token" || contentType != "application/json" {
		t.Fatalf("auth=%q content-type=%q", auth, contentType)
	}
	if idem == "" {
		t.Fatal("missing Idempotency-Key")
	}
	if len(body) != 3 || body["type"] != "agent" || body["stagingRef"] != stagingRef || body["expectedVersion"] != "1.0.0" {
		t.Fatalf("body = %+v", body)
	}
	if got.SessionID != "0190cccc-8888-7888-8888-0000000000f1" || got.ArtifactID != "0191-art" || got.VersionID != "0191-ver" || got.Version != "1.0.0" {
		t.Fatalf("response ids = %+v", got)
	}
	if got.Digest != "sha256:abc" || got.ReleaseDigest != "sha256:def" || got.PolicyState != "clear" || got.PolicyPending || got.DecisionID != "0191-dec" {
		t.Fatalf("response = %+v", got)
	}
	if len(got.Verification) == 0 || len(got.Validation) == 0 {
		t.Fatalf("response verification/validation missing: %+v", got)
	}
}

func TestCreatePublishSessionPreservesDescriptorBytes(t *testing.T) {
	descriptor := []byte("{\n  \"schemaVersion\": 1, \"type\": \"prompt\", \"spec\": {\"name\": \"demo\", \"version\": \"1.0.0\", \"templates\": [{\"name\": \"t\", \"body\": \"<hi> & \\\"quoted\\\"\"}]} }\n")
	wantBody := `{"type":"prompt","name":"demo","version":"1.0.0","descriptor":` + string(descriptor) + `,"channels":["stable"]}`
	var contentType, auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/workspaces/ws-a/publish/sessions" {
			t.Fatalf("%s %s", r.Method, r.URL.Path)
		}
		auth = r.Header.Get("Authorization")
		contentType = r.Header.Get("Content-Type")
		if r.Header.Get("Idempotency-Key") == "" {
			t.Fatal("missing Idempotency-Key")
		}
		raw, err := io.ReadAll(r.Body)
		if err != nil {
			t.Fatal(err)
		}
		if string(raw) != wantBody {
			t.Fatalf("request body re-marshaled descriptor:\n got: %s\nwant: %s", raw, wantBody)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"session":{"id":"0190cccc-8888-7888-8888-0000000000f1","state":"validating"},"pushPlan":{"repo":"ghcr.io/acme-corp/ns/weftplane/agent/demo","versionTag":"v1.0.0"}}`)
	}))
	defer srv.Close()

	got, err := authedClient(srv.URL).CreatePublishSession(context.Background(), "ws-a", "prompt", "demo", "1.0.0", descriptor, []string{"stable"})
	if err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer cli-test-token" || contentType != "application/json" {
		t.Fatalf("auth=%q content-type=%q", auth, contentType)
	}
	if got.Session.ID != "0190cccc-8888-7888-8888-0000000000f1" || got.PushPlan == nil || got.PushPlan.Repo != "ghcr.io/acme-corp/ns/weftplane/agent/demo" {
		t.Fatalf("response = %+v", got)
	}
}

func TestCreatePublishSessionRejectsInvalidDescriptor(t *testing.T) {
	if _, err := New("http://127.0.0.1:1").CreatePublishSession(context.Background(), "ws-a", "prompt", "demo", "1.0.0", []byte("{"), nil); err == nil {
		t.Fatal("invalid descriptor accepted")
	}
}

func TestReportManifestUsesCoreRouteWithWorkspace(t *testing.T) {
	var body map[string]string
	var contentType, auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPut || r.URL.Path != "/v1/publish/sessions/0190cccc-8888-7888-8888-0000000000f1/manifest" {
			t.Fatalf("%s %s", r.Method, r.URL.Path)
		}
		if got := r.URL.Query().Get("workspace"); got != "ws-a" {
			t.Fatalf("workspace query = %q", got)
		}
		auth = r.Header.Get("Authorization")
		contentType = r.Header.Get("Content-Type")
		if r.Header.Get("Idempotency-Key") == "" {
			t.Fatal("missing Idempotency-Key")
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"session":{"id":"0190cccc-8888-7888-8888-0000000000f1","state":"validated","manifestDigest":"sha256:abc"}}`)
	}))
	defer srv.Close()

	got, err := authedClient(srv.URL).ReportManifest(context.Background(), "ws-a", "0190cccc-8888-7888-8888-0000000000f1", "sha256:abc")
	if err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer cli-test-token" || contentType != "application/json" {
		t.Fatalf("auth=%q content-type=%q", auth, contentType)
	}
	if body["manifestDigest"] != "sha256:abc" {
		t.Fatalf("body = %+v", body)
	}
	if got.State != "validated" || got.ManifestDigest != "sha256:abc" {
		t.Fatalf("session = %+v", got)
	}
}

func TestPublishSessionStatusUsesWorkspaceQuery(t *testing.T) {
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/publish/sessions/0190cccc-8888-7888-8888-0000000000f1" {
			t.Fatalf("%s %s", r.Method, r.URL.Path)
		}
		if got := r.URL.Query().Get("workspace"); got != "ws-a" {
			t.Fatalf("workspace query = %q", got)
		}
		if r.Header.Get("Idempotency-Key") != "" {
			t.Fatal("GET must not carry Idempotency-Key")
		}
		auth = r.Header.Get("Authorization")
		_, _ = io.WriteString(w, `{"session":{"id":"0190cccc-8888-7888-8888-0000000000f1","state":"validated"}}`)
	}))
	defer srv.Close()

	got, err := authedClient(srv.URL).PublishSessionStatus(context.Background(), "ws-a", "0190cccc-8888-7888-8888-0000000000f1")
	if err != nil {
		t.Fatal(err)
	}
	if auth != "Bearer cli-test-token" {
		t.Fatalf("authorization = %q", auth)
	}
	if got.ID != "0190cccc-8888-7888-8888-0000000000f1" || got.State != "validated" {
		t.Fatalf("session = %+v", got)
	}
}

func TestCancelPublishSessionUsesWorkspaceQuery(t *testing.T) {
	var method, path, workspace, idem, auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method, path = r.Method, r.URL.Path
		workspace = r.URL.Query().Get("workspace")
		idem = r.Header.Get("Idempotency-Key")
		auth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"session":{"id":"0190cccc-8888-7888-8888-0000000000f1","state":"failed","manifestDigest":"sha256:abc"}}`)
	}))
	defer srv.Close()

	got, err := authedClient(srv.URL).CancelPublishSession(context.Background(), "ws-a", "0190cccc-8888-7888-8888-0000000000f1")
	if err != nil {
		t.Fatal(err)
	}
	if method != http.MethodDelete || path != "/v1/publish/sessions/0190cccc-8888-7888-8888-0000000000f1" {
		t.Fatalf("request = %s %s", method, path)
	}
	if workspace != "ws-a" || idem == "" || auth != "Bearer cli-test-token" {
		t.Fatalf("workspace=%q idem=%q auth=%q", workspace, idem, auth)
	}
	if got.ID != "0190cccc-8888-7888-8888-0000000000f1" || got.State != "failed" {
		t.Fatalf("session = %+v", got)
	}
}

func TestCancelPublishSessionDecodesDirectBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete || r.URL.Query().Get("workspace") != "ws-a" {
			t.Errorf("request = %s %s?workspace=%s", r.Method, r.URL.Path, r.URL.Query().Get("workspace"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"0190cccc-8888-7888-8888-0000000000f1","state":"failed"}`)
	}))
	defer srv.Close()

	got, err := authedClient(srv.URL).CancelPublishSession(context.Background(), "ws-a", "0190cccc-8888-7888-8888-0000000000f1")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != "0190cccc-8888-7888-8888-0000000000f1" || got.State != "failed" {
		t.Fatalf("session = %+v", got)
	}
}

func TestPublishSessionRequiresWorkspace(t *testing.T) {
	c := authedClient("http://127.0.0.1:1")
	if _, err := c.CreatePublishSession(context.Background(), "", "prompt", "demo", "1.0.0", []byte(`{}`), nil); err == nil || !strings.Contains(err.Error(), "workspace") {
		t.Fatalf("CreatePublishSession err = %v", err)
	}
	if _, err := c.PublishArtifact(context.Background(), "", "agent", "0190cccc-8888-7888-8888-0000000000f1", "1.0.0"); err == nil || !strings.Contains(err.Error(), "workspace") {
		t.Fatalf("PublishArtifact err = %v", err)
	}
	if _, err := c.ReportManifest(context.Background(), "", "0190cccc-8888-7888-8888-0000000000f1", "sha256:abc"); err == nil || !strings.Contains(err.Error(), "workspace") {
		t.Fatalf("ReportManifest err = %v", err)
	}
	if _, err := c.PublishSessionStatus(context.Background(), "", "0190cccc-8888-7888-8888-0000000000f1"); err == nil || !strings.Contains(err.Error(), "workspace") {
		t.Fatalf("PublishSessionStatus err = %v", err)
	}
	if _, err := c.CancelPublishSession(context.Background(), "", "0190cccc-8888-7888-8888-0000000000f1"); err == nil || !strings.Contains(err.Error(), "workspace") {
		t.Fatalf("CancelPublishSession workspace err = %v", err)
	}
	if _, err := c.CancelPublishSession(context.Background(), "ws-a", ""); err == nil || !strings.Contains(err.Error(), "session id") {
		t.Fatalf("CancelPublishSession session err = %v", err)
	}
}
