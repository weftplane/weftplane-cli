package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/weftplane/weftplane-cli/internal/coreclient"
	"github.com/weftplane/weftplane-cli/internal/output"
	"github.com/weftplane/weftplane-cli/internal/store"
)

func iamTestRuntime(t *testing.T, handler http.HandlerFunc, format output.Format, tty bool) (*Runtime, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	out, errOut := &bytes.Buffer{}, &bytes.Buffer{}
	rt := testRuntime(out, errOut)
	rt.Settings.Server = srv.URL
	rt.Settings.Workspace = "acme"
	rt.Out = &output.Options{Format: format, Out: out, ErrOut: errOut, IsTTY: tty}
	if format == output.FormatTable {
		rt.Out.NoColor = true
	}
	rt.Client = coreclient.New(srv.URL)
	rt.Client.APIToken = "cli-test-token"
	rt.Client.ErrOut = errOut
	return rt, out, errOut
}

const (
	iamUserID  = "0190cccc-7777-7777-7777-0000000000aa"
	iamSAID    = "0190cccc-7777-7777-7777-0000000000bb"
	iamTokenID = "0190cccc-7777-7777-7777-0000000000cc"
	iamBindID  = "0190cccc-7777-7777-7777-0000000000dd"
	iamNewTok  = "wfp_12345678_secret_new_token_value_0123456789"
)

func TestIAMWorkspaceCreate(t *testing.T) {
	var got coreclient.WorkspaceCreate
	rt, out, _ := iamTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/workspaces" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Errorf("decode: %v", err)
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"0191-ws","name":"acme2","displayName":"Acme Two","status":"active","createdAt":"2026-12-27T00:00:00Z"}`)
	}, output.FormatTable, false)

	if err := runIAMWorkspaceCreate(rt, context.Background(), "acme2", "Acme Two"); err != nil {
		t.Fatal(err)
	}
	if got.Name != "acme2" || got.DisplayName != "Acme Two" {
		t.Fatalf("body = %+v", got)
	}
	for _, want := range []string{"0191-ws", "acme2", "Acme Two", "active"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output missing %q: %s", want, out.String())
		}
	}
	if err := runIAMWorkspaceCreate(rt, context.Background(), "  ", ""); err == nil {
		t.Fatal("blank workspace name accepted")
	}
}

func TestIAMProjectCreate(t *testing.T) {
	var got map[string]any
	rt, out, _ := iamTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/workspaces/acme/projects" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&got)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"0191-prj","workspaceId":"0191-ws","name":"proj","namespace":"proj","status":"active"}`)
	}, output.FormatTable, false)

	if err := runIAMProjectCreate(rt, context.Background(), "proj"); err != nil {
		t.Fatal(err)
	}
	if got["name"] != "proj" {
		t.Fatalf("body = %v", got)
	}
	if !strings.Contains(out.String(), "0191-prj") || !strings.Contains(out.String(), "proj") {
		t.Fatalf("output = %s", out.String())
	}
}

func TestIAMBindingGrantResourceScope(t *testing.T) {
	var body map[string]any
	rt, out, _ := iamTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/workspaces/acme/projects/proj/role_bindings" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"`+iamBindID+`","scope":"resource","workspaceId":"0191-ws","workspace":"acme","project":"proj","resource":"release/ns/demo","role":{"name":"viewer"},"subject":{"type":"service_account","id":"`+iamSAID+`"},"createdAt":"2026-12-27T00:00:00Z"}`)
	}, output.FormatTable, false)

	err := runIAMBindingGrant(rt, context.Background(), iamBindingOpts{
		Scope: "resource", Role: "viewer", Subject: "sa:" + iamSAID,
		Project: "proj", Resource: "release/ns/demo",
	})
	if err != nil {
		t.Fatal(err)
	}
	if body["scope"] != "resource" || body["resource"] != "release/ns/demo" {
		t.Fatalf("body = %v", body)
	}
	if _, ok := body["project"]; ok {
		t.Fatalf("project must be path-anchored, not in body: %v", body)
	}
	sub, _ := body["subject"].(map[string]any)
	if sub["type"] != "service_account" || sub["id"] != iamSAID {
		t.Fatalf("subject = %v", sub)
	}
	role, _ := body["role"].(map[string]any)
	if role["name"] != "viewer" {
		t.Fatalf("role = %v", role)
	}
	for _, want := range []string{iamBindID, "resource", "viewer", "service_account:" + iamSAID, "release/ns/demo"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output missing %q: %s", want, out.String())
		}
	}
}

func TestIAMBindingGrantPlatformScope(t *testing.T) {
	rt, _, _ := iamTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/platform/role_bindings" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["scope"] != "platform" {
			t.Errorf("scope = %v", body["scope"])
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"`+iamBindID+`","scope":"platform","role":{"name":"admin"},"subject":{"type":"user","id":"`+iamUserID+`"},"createdAt":"2026-12-27T00:00:00Z"}`)
	}, output.FormatJSON, false)

	rt.Settings.Workspace = ""
	err := runIAMBindingGrant(rt, context.Background(), iamBindingOpts{
		Scope: "platform", Role: "admin", Subject: "user:" + iamUserID,
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestIAMBindingValidationErrors(t *testing.T) {
	rt, _, _ := iamTestRuntime(t, func(w http.ResponseWriter, _ *http.Request) {
		t.Error("request must not be sent on validation failure")
		w.WriteHeader(http.StatusInternalServerError)
	}, output.FormatTable, false)

	cases := []struct {
		name string
		opts iamBindingOpts
	}{
		{"bad subject", iamBindingOpts{Role: "viewer", Subject: "bogus"}},
		{"bad subject type", iamBindingOpts{Role: "viewer", Subject: "robot:" + iamUserID}},
		{"bad subject id", iamBindingOpts{Role: "viewer", Subject: "user:not-a-uuid"}},
		{"both role forms", iamBindingOpts{Role: "viewer", CustomRoleID: iamUserID, Subject: "user:" + iamUserID}},
		{"missing role", iamBindingOpts{Subject: "user:" + iamUserID}},
		{"resource scope missing resource", iamBindingOpts{Scope: "resource", Project: "proj", Role: "viewer", Subject: "user:" + iamUserID}},
		{"project scope missing project", iamBindingOpts{Scope: "project", Role: "viewer", Subject: "user:" + iamUserID}},
		{"storage workspace with project", iamBindingOpts{Scope: "workspace", Project: "proj", Role: "viewer", Subject: "user:" + iamUserID}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := runIAMBindingGrant(rt, context.Background(), tc.opts); err == nil {
				t.Fatal("validation error expected")
			}
		})
	}
}

func TestIAMBindingListFiltersProjectResource(t *testing.T) {
	rt, out, _ := iamTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/workspaces/acme/projects/proj/role_bindings" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.URL.Query().Get("limit") != "10" {
			t.Errorf("limit = %q", r.URL.Query().Get("limit"))
		}
		_, _ = io.WriteString(w, `{"items":[`+
			`{"id":"p1","scope":"project","project":"proj","role":{"name":"viewer"},"subject":{"type":"user","id":"`+iamUserID+`"},"createdAt":"2026-12-27T00:00:00Z"},`+
			`{"id":"r1","scope":"resource","project":"proj","resource":"release/ns/demo","role":{"name":"viewer"},"subject":{"type":"service_account","id":"`+iamSAID+`"},"createdAt":"2026-12-27T00:00:00Z"},`+
			`{"id":"r2","scope":"resource","project":"proj","resource":"release/ns/other","role":{"name":"viewer"},"subject":{"type":"service_account","id":"`+iamSAID+`"},"createdAt":"2026-12-27T00:00:00Z"}`+
			`],"nextCursor":null,"totalEstimate":3}`)
	}, output.FormatJSON, false)

	err := runIAMBindingList(rt, context.Background(), iamBindingOpts{
		Scope: "resource", Project: "proj", Subject: "sa:" + iamSAID,
		Resource: "release/ns/demo", Limit: 10,
	})
	if err != nil {
		t.Fatal(err)
	}
	var got coreclient.RoleBindingList
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Items) != 1 || got.Items[0].ID != "r1" || got.Items[0].Scope != "resource" {
		t.Fatalf("items = %+v", got.Items)
	}
}

func TestIAMBindingRevokeByID(t *testing.T) {
	deleted := false
	rt, out, _ := iamTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete || r.URL.Path != "/v1/workspaces/acme/role_bindings/"+iamBindID {
			t.Errorf("%s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		deleted = true
		w.WriteHeader(http.StatusNoContent)
	}, output.FormatTable, false)

	if err := runIAMBindingRevoke(rt, context.Background(), iamBindID, iamBindingOpts{Scope: "workspace"}); err != nil {
		t.Fatal(err)
	}
	if !deleted || !strings.Contains(out.String(), "revoked role binding "+iamBindID) {
		t.Fatalf("deleted=%v output=%s", deleted, out.String())
	}
}

func TestIAMBindingRevokeByFilter(t *testing.T) {
	var deleted []string
	rt, out, _ := iamTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/workspaces/acme/role_bindings":
			_, _ = io.WriteString(w, `{"items":[`+
				`{"id":"match-1","scope":"workspace","workspace":"acme","role":{"name":"viewer"},"subject":{"type":"user","id":"`+iamUserID+`"}},`+
				`{"id":"other-1","scope":"workspace","workspace":"acme","role":{"name":"admin"},"subject":{"type":"user","id":"`+iamUserID+`"}}`+
				`],"nextCursor":null,"totalEstimate":2}`)
		case r.Method == http.MethodDelete:
			deleted = append(deleted, r.URL.Path)
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}, output.FormatTable, false)

	err := runIAMBindingRevoke(rt, context.Background(), "", iamBindingOpts{
		Scope: "workspace", Role: "viewer", Subject: "user:" + iamUserID,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(deleted) != 1 || deleted[0] != "/v1/workspaces/acme/role_bindings/match-1" {
		t.Fatalf("deleted = %v", deleted)
	}
	if !strings.Contains(out.String(), "revoked 1 role binding(s)") {
		t.Fatalf("output = %s", out.String())
	}
}

func TestIAMServiceAccountCreate(t *testing.T) {
	var body map[string]any
	rt, out, _ := iamTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/workspaces/acme/service_accounts" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"`+iamSAID+`","workspaceId":"0191-ws","name":"ci-bot","description":"CI bot","status":"active","createdAt":"2026-12-27T00:00:00Z"}`)
	}, output.FormatTable, false)

	if err := runIAMServiceAccountCreate(rt, context.Background(), "ci-bot", "CI bot"); err != nil {
		t.Fatal(err)
	}
	if body["name"] != "ci-bot" || body["description"] != "CI bot" {
		t.Fatalf("body = %v", body)
	}
	for _, want := range []string{iamSAID, "ci-bot", "active", "CI bot"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output missing %q: %s", want, out.String())
		}
	}
}

func TestIAMAPITokensListSingleAndAggregate(t *testing.T) {
	rt, out, _ := iamTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/workspaces/acme/service_accounts/" + iamSAID + "/tokens":
			if l := r.URL.Query().Get("limit"); l != "" && l != "5" {
				t.Errorf("limit = %q", l)
			}
			_, _ = io.WriteString(w, `{"items":[{"id":"`+iamTokenID+`","name":"deploy","tokenPrefix":"wfp_12345678","expiresAt":"2027-01-02T03:04:05Z","lastUsedAt":null,"createdAt":"2026-12-27T00:00:00Z"}],"nextCursor":null,"totalEstimate":1}`)
		case "/v1/workspaces/acme/service_accounts":
			_, _ = io.WriteString(w, `{"items":[{"id":"`+iamSAID+`","name":"ci-bot"}],"nextCursor":null,"totalEstimate":1}`)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}, output.FormatJSON, false)

	if err := runIAMAPITokensList(rt, context.Background(), iamTokenListOpts{SA: iamSAID, Limit: 5}); err != nil {
		t.Fatal(err)
	}
	var single iamTokenListView
	if err := json.Unmarshal(out.Bytes(), &single); err != nil {
		t.Fatal(err)
	}
	if len(single.Items) != 1 || single.Items[0].ServiceAccountID != iamSAID || single.Items[0].TokenPrefix != "wfp_12345678" {
		t.Fatalf("single = %+v", single)
	}
	if store.ContainsCredential(out.String()) {
		t.Fatalf("token-shaped material in list output: %s", out.String())
	}

	out.Reset()
	if err := runIAMAPITokensList(rt, context.Background(), iamTokenListOpts{}); err != nil {
		t.Fatal(err)
	}
	var agg iamTokenListView
	if err := json.Unmarshal(out.Bytes(), &agg); err != nil {
		t.Fatal(err)
	}
	if len(agg.Items) != 1 || agg.Items[0].ServiceAccountID != iamSAID {
		t.Fatalf("aggregate = %+v", agg)
	}
}

func TestIAMAPITokenCreateRevealOnceTTY(t *testing.T) {
	oldNow := nowFunc
	nowFunc = func() time.Time { return time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { nowFunc = oldNow })

	var body map[string]any
	rt, out, errOut := iamTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/workspaces/acme/service_accounts/"+iamSAID+"/tokens" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"`+iamTokenID+`","name":"ci","tokenPrefix":"wfp_12345678","token":"`+iamNewTok+`","expiresAt":"2027-01-26T00:00:00Z"}`)
	}, output.FormatTable, true)
	rt.Client.Verbose = 2

	if err := runIAMAPITokensCreate(rt, context.Background(), iamTokenCreateOpts{SA: iamSAID, Name: "ci", ExpiresIn: "30d"}); err != nil {
		t.Fatal(err)
	}
	if body["name"] != "ci" || body["expiresAt"] != "2027-01-26T00:00:00Z" {
		t.Fatalf("body = %v", body)
	}
	if n := strings.Count(out.String(), iamNewTok); n != 1 {
		t.Fatalf("token must appear exactly once on interactive stdout, got %d:\n%s", n, out.String())
	}
	if !strings.Contains(out.String(), "wfp_12345678") {
		t.Fatalf("prefix missing from table: %s", out.String())
	}
	if strings.Contains(out.String(), "tokenShown") {
		t.Fatalf("table unexpectedly exposed machine field: %s", out.String())
	}
	if strings.Contains(errOut.String(), iamNewTok) || store.ContainsCredential(errOut.String()) {
		t.Fatalf("raw token leaked to stderr/verbose logs: %s", errOut.String())
	}
	if !store.ContainsCredential(out.String()) {
		t.Fatal("test invariant: reveal-once output should contain the raw token")
	}
}

func TestIAMAPITokenCreateNeverInJSON(t *testing.T) {
	rt, out, errOut := iamTestRuntime(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"`+iamTokenID+`","name":"ci","tokenPrefix":"wfp_12345678","token":"`+iamNewTok+`","expiresAt":"2027-01-26T00:00:00Z"}`)
	}, output.FormatJSON, true)

	if err := runIAMAPITokensCreate(rt, context.Background(), iamTokenCreateOpts{SA: iamSAID, Name: "ci"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), iamNewTok) || store.ContainsCredential(out.String()) {
		t.Fatalf("raw token leaked into --output json: %s", out.String())
	}
	var view apiTokenCreatedView
	if err := json.Unmarshal(out.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if view.TokenShown || view.ID != iamTokenID || view.TokenPrefix != "wfp_12345678" {
		t.Fatalf("view = %+v", view)
	}
	if strings.Contains(errOut.String(), iamNewTok) {
		t.Fatalf("raw token leaked to stderr: %s", errOut.String())
	}
	if errOut.Len() != 0 {
		t.Fatalf("unexpected stderr for machine output: %s", errOut.String())
	}
}

func TestIAMAPITokenCreateNonTTYOmitsToken(t *testing.T) {
	rt, out, errOut := iamTestRuntime(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"`+iamTokenID+`","name":"ci","tokenPrefix":"wfp_12345678","token":"`+iamNewTok+`","expiresAt":"2027-01-26T00:00:00Z"}`)
	}, output.FormatTable, false)

	if err := runIAMAPITokensCreate(rt, context.Background(), iamTokenCreateOpts{SA: iamSAID, Name: "ci"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), iamNewTok) || store.ContainsCredential(out.String()) {
		t.Fatalf("raw token leaked on non-TTY stdout: %s", out.String())
	}
	if !strings.Contains(errOut.String(), "shown only once on an interactive terminal") {
		t.Fatalf("missing non-TTY note: %s", errOut.String())
	}
}

func TestIAMAPITokenRotate(t *testing.T) {
	oldNow := nowFunc
	nowFunc = func() time.Time { return time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { nowFunc = oldNow })

	var calls []string
	var newName string
	rt, out, _ := iamTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		p := "/v1/workspaces/acme/service_accounts/" + iamSAID + "/tokens"
		switch {
		case r.Method == http.MethodGet && r.URL.Path == p:
			calls = append(calls, "list")
			_, _ = io.WriteString(w, `{"items":[{"id":"old-1","name":"deploy-key","tokenPrefix":"wfp_old00001","expiresAt":"2027-01-01T00:00:00Z","lastUsedAt":null},{"id":"old-2","name":"deploy-key","tokenPrefix":"wfp_old00002","expiresAt":"2027-01-01T00:00:00Z","lastUsedAt":null}],"nextCursor":null,"totalEstimate":2}`)
		case r.Method == http.MethodPost && r.URL.Path == p:
			calls = append(calls, "create")
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			newName, _ = body["name"].(string)
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"new-1","name":"deploy-key","tokenPrefix":"wfp_12345678","token":"`+iamNewTok+`","expiresAt":"2027-01-26T00:00:00Z"}`)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, p+"/"):
			calls = append(calls, "delete:"+r.URL.Path[len(p)+1:])
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}, output.FormatTable, true)

	if err := runIAMAPITokensRotate(rt, context.Background(), iamTokenRotateOpts{SA: iamSAID, ExpiresIn: "30d"}); err != nil {
		t.Fatal(err)
	}
	if newName != "deploy-key" {
		t.Fatalf("new token name = %q, want existing name", newName)
	}
	wantCalls := []string{"list", "create", "delete:old-1", "delete:old-2"}
	if strings.Join(calls, ",") != strings.Join(wantCalls, ",") {
		t.Fatalf("calls = %v, want %v", calls, wantCalls)
	}
	if n := strings.Count(out.String(), iamNewTok); n != 1 {
		t.Fatalf("new token must appear exactly once, got %d:\n%s", n, out.String())
	}
	if !strings.Contains(out.String(), "revoked 2 old token(s): old-1, old-2") {
		t.Fatalf("output = %s", out.String())
	}
}

func TestIAMAPITokenRotateJSONOmitsToken(t *testing.T) {
	rt, out, _ := iamTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		p := "/v1/workspaces/acme/service_accounts/" + iamSAID + "/tokens"
		switch {
		case r.Method == http.MethodGet && r.URL.Path == p:
			_, _ = io.WriteString(w, `{"items":[{"id":"old-1","name":"deploy","tokenPrefix":"wfp_old00001","expiresAt":"2027-01-01T00:00:00Z","lastUsedAt":null}],"nextCursor":null,"totalEstimate":1}`)
		case r.Method == http.MethodPost && r.URL.Path == p:
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"new-1","name":"deploy","tokenPrefix":"wfp_12345678","token":"`+iamNewTok+`","expiresAt":"2027-01-26T00:00:00Z"}`)
		case r.Method == http.MethodDelete && r.URL.Path == p+"/old-1":
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}, output.FormatJSON, true)

	if err := runIAMAPITokensRotate(rt, context.Background(), iamTokenRotateOpts{SA: iamSAID, ExpiresIn: "30d"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), iamNewTok) || store.ContainsCredential(out.String()) {
		t.Fatalf("token leaked into rotate JSON: %s", out.String())
	}
	var view apiTokenCreatedView
	if err := json.Unmarshal(out.Bytes(), &view); err != nil {
		t.Fatal(err)
	}
	if view.TokenShown || len(view.RevokedTokenIDs) != 1 || view.RevokedTokenIDs[0] != "old-1" {
		t.Fatalf("view = %+v", view)
	}
}

func TestIAMAPITokenDeleteAutoResolvesSA(t *testing.T) {
	stubStdinTTY(t, false)
	var deletedPath string
	rt, out, _ := iamTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/workspaces/acme/service_accounts":
			_, _ = io.WriteString(w, `{"items":[{"id":"`+iamSAID+`","name":"ci-bot"}],"nextCursor":null,"totalEstimate":1}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/workspaces/acme/service_accounts/"+iamSAID+"/tokens":
			_, _ = io.WriteString(w, `{"items":[{"id":"`+iamTokenID+`","name":"ci","tokenPrefix":"wfp_12345678","expiresAt":"2027-01-01T00:00:00Z","lastUsedAt":null}],"nextCursor":null,"totalEstimate":1}`)
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/workspaces/acme/service_accounts/"+iamSAID+"/tokens/"+iamTokenID:
			deletedPath = r.URL.Path
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}, output.FormatTable, false)

	if err := runIAMAPITokensDelete(rt, context.Background(), iamTokenID, "", false); err == nil || !strings.Contains(err.Error(), "refusing without confirmation") {
		t.Fatalf("non-TTY delete without --yes: %v", err)
	}
	if deletedPath != "" {
		t.Fatalf("DELETE sent without confirmation: %s", deletedPath)
	}
	if err := runIAMAPITokensDelete(rt, context.Background(), iamTokenID, "", true); err != nil {
		t.Fatal(err)
	}
	if deletedPath == "" || !strings.Contains(out.String(), "deleted API token "+iamTokenID) {
		t.Fatalf("deleted=%q output=%s", deletedPath, out.String())
	}
}

func TestIAMBindingListFiltersAcrossPagesBeforeLimit(t *testing.T) {
	var cursors []string
	rt, out, _ := iamTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/workspaces/acme/projects/proj/role_bindings" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		cursor := r.URL.Query().Get("cursor")
		cursors = append(cursors, cursor)
		switch cursor {
		case "":
			_, _ = io.WriteString(w, `{"items":[`+
				`{"id":"skip-1","scope":"resource","project":"proj","resource":"release/ns/other","role":{"name":"admin"},"subject":{"type":"service_account","id":"`+iamSAID+`"}},`+
				`{"id":"skip-2","scope":"resource","project":"proj","resource":"release/ns/demo","role":{"name":"admin"},"subject":{"type":"service_account","id":"`+iamSAID+`"}}`+
				`],"nextCursor":"p2","totalEstimate":5}`)
		case "p2":
			_, _ = io.WriteString(w, `{"items":[`+
				`{"id":"r1","scope":"resource","project":"proj","resource":"release/ns/demo","role":{"name":"viewer"},"subject":{"type":"service_account","id":"`+iamSAID+`"}},`+
				`{"id":"skip-3","scope":"resource","project":"proj","resource":"release/ns/demo","role":{"name":"viewer"},"subject":{"type":"user","id":"`+iamUserID+`"}}`+
				`],"nextCursor":"p3","totalEstimate":5}`)
		case "p3":
			_, _ = io.WriteString(w, `{"items":[`+
				`{"id":"r2","scope":"resource","project":"proj","resource":"release/ns/demo","role":{"name":"viewer"},"subject":{"type":"service_account","id":"`+iamSAID+`"}}`+
				`],"nextCursor":"p4","totalEstimate":5}`)
		default:
			t.Errorf("unexpected cursor %q", cursor)
			w.WriteHeader(http.StatusNotFound)
		}
	}, output.FormatJSON, false)

	err := runIAMBindingList(rt, context.Background(), iamBindingOpts{
		Scope: "resource", Project: "proj", Role: "viewer", Subject: "sa:" + iamSAID,
		Resource: "release/ns/demo", Limit: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(cursors, ",") != ",p2,p3" {
		t.Fatalf("cursors = %v", cursors)
	}
	var got coreclient.RoleBindingList
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got.Items) != 2 || got.Items[0].ID != "r1" || got.Items[1].ID != "r2" {
		t.Fatalf("items = %+v", got.Items)
	}
	if got.NextCursor != "p4" || got.TotalEstimate != 2 {
		t.Fatalf("page metadata = next:%q total:%d", got.NextCursor, got.TotalEstimate)
	}
}

func TestIAMAPITokensListPaginatesAllPages(t *testing.T) {
	var tokenCursors []string
	rt, out, _ := iamTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/workspaces/acme/service_accounts":
			_, _ = io.WriteString(w, `{"items":[{"id":"`+iamSAID+`","name":"ci-bot"}],"nextCursor":null,"totalEstimate":1}`)
		case "/v1/workspaces/acme/service_accounts/" + iamSAID + "/tokens":
			cursor := r.URL.Query().Get("cursor")
			tokenCursors = append(tokenCursors, cursor)
			switch cursor {
			case "":
				_, _ = io.WriteString(w, `{"items":[{"id":"t1","name":"a","tokenPrefix":"wfp_11111111","expiresAt":"2027-01-01T00:00:00Z","lastUsedAt":null}],"nextCursor":"p2","totalEstimate":3}`)
			case "p2":
				_, _ = io.WriteString(w, `{"items":[{"id":"t2","name":"b","tokenPrefix":"wfp_22222222","expiresAt":"2027-01-01T00:00:00Z","lastUsedAt":null},{"id":"t3","name":"c","tokenPrefix":"wfp_33333333","expiresAt":"2027-01-01T00:00:00Z","lastUsedAt":null}],"nextCursor":null,"totalEstimate":3}`)
			default:
				t.Errorf("unexpected cursor %q", cursor)
				w.WriteHeader(http.StatusNotFound)
			}
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}, output.FormatJSON, false)

	if err := runIAMAPITokensList(rt, context.Background(), iamTokenListOpts{SA: iamSAID}); err != nil {
		t.Fatal(err)
	}
	var single iamTokenListView
	if err := json.Unmarshal(out.Bytes(), &single); err != nil {
		t.Fatal(err)
	}
	if len(single.Items) != 3 || single.NextCursor != "" || single.TotalEstimate != 3 {
		t.Fatalf("single = %+v", single)
	}
	if strings.Join(tokenCursors, ",") != ",p2" {
		t.Fatalf("single cursors = %v", tokenCursors)
	}

	tokenCursors = nil
	out.Reset()
	if err := runIAMAPITokensList(rt, context.Background(), iamTokenListOpts{}); err != nil {
		t.Fatal(err)
	}
	var agg iamTokenListView
	if err := json.Unmarshal(out.Bytes(), &agg); err != nil {
		t.Fatal(err)
	}
	if len(agg.Items) != 3 || agg.TotalEstimate != 3 {
		t.Fatalf("aggregate = %+v", agg)
	}
	if strings.Join(tokenCursors, ",") != ",p2" {
		t.Fatalf("aggregate cursors = %v", tokenCursors)
	}
}

func TestIAMAPITokenRotatePaginatesOldTokens(t *testing.T) {
	oldNow := nowFunc
	nowFunc = func() time.Time { return time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { nowFunc = oldNow })

	var cursors []string
	var deleted []string
	rt, out, _ := iamTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		p := "/v1/workspaces/acme/service_accounts/" + iamSAID + "/tokens"
		switch {
		case r.Method == http.MethodGet && r.URL.Path == p:
			cursor := r.URL.Query().Get("cursor")
			cursors = append(cursors, cursor)
			switch cursor {
			case "":
				_, _ = io.WriteString(w, `{"items":[{"id":"old-1","name":"deploy-key","tokenPrefix":"wfp_old00001","expiresAt":"2027-01-01T00:00:00Z","lastUsedAt":null}],"nextCursor":"p2","totalEstimate":2}`)
			case "p2":
				_, _ = io.WriteString(w, `{"items":[{"id":"old-2","name":"deploy-key","tokenPrefix":"wfp_old00002","expiresAt":"2027-01-01T00:00:00Z","lastUsedAt":null}],"nextCursor":null,"totalEstimate":2}`)
			default:
				t.Errorf("unexpected cursor %q", cursor)
				w.WriteHeader(http.StatusNotFound)
			}
		case r.Method == http.MethodPost && r.URL.Path == p:
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"new-1","name":"deploy-key","tokenPrefix":"wfp_12345678","token":"`+iamNewTok+`","expiresAt":"2027-01-26T00:00:00Z"}`)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, p+"/"):
			deleted = append(deleted, r.URL.Path[len(p)+1:])
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}, output.FormatTable, true)

	if err := runIAMAPITokensRotate(rt, context.Background(), iamTokenRotateOpts{SA: iamSAID, ExpiresIn: "30d"}); err != nil {
		t.Fatal(err)
	}
	if strings.Join(cursors, ",") != ",p2" {
		t.Fatalf("cursors = %v", cursors)
	}
	if strings.Join(deleted, ",") != "old-1,old-2" {
		t.Fatalf("deleted = %v", deleted)
	}
	if n := strings.Count(out.String(), iamNewTok); n != 1 {
		t.Fatalf("new token must appear exactly once, got %d:\n%s", n, out.String())
	}
}

func TestIAMAPITokenRotateRevokeFailureRollsBack(t *testing.T) {
	var deleted []string
	rt, out, errOut := iamTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		p := "/v1/workspaces/acme/service_accounts/" + iamSAID + "/tokens"
		switch {
		case r.Method == http.MethodGet && r.URL.Path == p:
			_, _ = io.WriteString(w, `{"items":[{"id":"old-1","name":"deploy","tokenPrefix":"wfp_old00001","expiresAt":"2027-01-01T00:00:00Z","lastUsedAt":null},{"id":"old-2","name":"deploy","tokenPrefix":"wfp_old00002","expiresAt":"2027-01-01T00:00:00Z","lastUsedAt":null}],"nextCursor":null,"totalEstimate":2}`)
		case r.Method == http.MethodPost && r.URL.Path == p:
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"new-1","name":"deploy","tokenPrefix":"wfp_12345678","token":"`+iamNewTok+`","expiresAt":"2027-01-26T00:00:00Z"}`)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, p+"/"):
			id := r.URL.Path[len(p)+1:]
			deleted = append(deleted, id)
			if id == "old-2" {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(http.StatusInternalServerError)
				_, _ = io.WriteString(w, `{"type":"https://weftplane.io/problems/internal","title":"Internal","status":500}`)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}, output.FormatTable, true)

	err := runIAMAPITokensRotate(rt, context.Background(), iamTokenRotateOpts{SA: iamSAID, ExpiresIn: "30d"})
	if err == nil {
		t.Fatal("rotate unexpectedly succeeded")
	}
	if !strings.Contains(err.Error(), "old-2") || !strings.Contains(err.Error(), "rollback of new token new-1 succeeded") {
		t.Fatalf("error = %v", err)
	}
	if strings.Join(deleted, ",") != "old-1,old-2,new-1" {
		t.Fatalf("deleted = %v", deleted)
	}
	if strings.Contains(out.String(), iamNewTok) || strings.Contains(errOut.String(), iamNewTok) || strings.Contains(err.Error(), iamNewTok) {
		t.Fatalf("raw token leaked during failed rotate: out=%q errOut=%q err=%v", out.String(), errOut.String(), err)
	}
	if out.Len() != 0 {
		t.Fatalf("failed rotate must not emit success output: %s", out.String())
	}
}

func TestIAMAPITokenRotateRevokeFailureReportsRollbackFailure(t *testing.T) {
	rt, out, _ := iamTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		p := "/v1/workspaces/acme/service_accounts/" + iamSAID + "/tokens"
		switch {
		case r.Method == http.MethodGet && r.URL.Path == p:
			_, _ = io.WriteString(w, `{"items":[{"id":"old-1","name":"deploy","tokenPrefix":"wfp_old00001","expiresAt":"2027-01-01T00:00:00Z","lastUsedAt":null}],"nextCursor":null,"totalEstimate":1}`)
		case r.Method == http.MethodPost && r.URL.Path == p:
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"new-1","name":"deploy","tokenPrefix":"wfp_12345678","token":"`+iamNewTok+`","expiresAt":"2027-01-26T00:00:00Z"}`)
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, p+"/"):
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"type":"https://weftplane.io/problems/internal","title":"Internal","status":500}`)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}, output.FormatTable, true)

	err := runIAMAPITokensRotate(rt, context.Background(), iamTokenRotateOpts{SA: iamSAID, ExpiresIn: "30d"})
	if err == nil {
		t.Fatal("rotate unexpectedly succeeded")
	}
	if !strings.Contains(err.Error(), "old-1") || !strings.Contains(err.Error(), "rollback of new token new-1 failed") {
		t.Fatalf("error = %v", err)
	}
	if strings.Contains(out.String(), iamNewTok) {
		t.Fatalf("raw token leaked: %s", out.String())
	}
}

func TestIAMAPITokenDeleteResolvesTokenOnLaterPage(t *testing.T) {
	stubStdinTTY(t, false)
	var deletedPath string
	rt, out, _ := iamTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/workspaces/acme/service_accounts":
			_, _ = io.WriteString(w, `{"items":[{"id":"`+iamSAID+`","name":"ci-bot"}],"nextCursor":null,"totalEstimate":1}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/workspaces/acme/service_accounts/"+iamSAID+"/tokens":
			switch r.URL.Query().Get("cursor") {
			case "":
				_, _ = io.WriteString(w, `{"items":[{"id":"other-token","name":"other","tokenPrefix":"wfp_other000","expiresAt":"2027-01-01T00:00:00Z","lastUsedAt":null}],"nextCursor":"p2","totalEstimate":2}`)
			case "p2":
				_, _ = io.WriteString(w, `{"items":[{"id":"`+iamTokenID+`","name":"ci","tokenPrefix":"wfp_12345678","expiresAt":"2027-01-01T00:00:00Z","lastUsedAt":null}],"nextCursor":null,"totalEstimate":2}`)
			default:
				t.Errorf("unexpected cursor %q", r.URL.Query().Get("cursor"))
				w.WriteHeader(http.StatusNotFound)
			}
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/workspaces/acme/service_accounts/"+iamSAID+"/tokens/"+iamTokenID:
			deletedPath = r.URL.Path
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}, output.FormatTable, false)

	if err := runIAMAPITokensDelete(rt, context.Background(), iamTokenID, "", true); err != nil {
		t.Fatal(err)
	}
	if deletedPath == "" || !strings.Contains(out.String(), "deleted API token "+iamTokenID) {
		t.Fatalf("deleted=%q output=%s", deletedPath, out.String())
	}
}

func TestIAMAPITokenCreateQuietSuppressesRevealAndTable(t *testing.T) {
	rt, out, errOut := iamTestRuntime(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"`+iamTokenID+`","name":"ci","tokenPrefix":"wfp_12345678","token":"`+iamNewTok+`","expiresAt":"2027-01-26T00:00:00Z"}`)
	}, output.FormatTable, true)
	rt.Out.Quiet = true

	if err := runIAMAPITokensCreate(rt, context.Background(), iamTokenCreateOpts{SA: iamSAID, Name: "ci"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), iamNewTok) || strings.Contains(errOut.String(), iamNewTok) {
		t.Fatalf("quiet leaked raw token: out=%q errOut=%q", out.String(), errOut.String())
	}
	if out.Len() != 0 {
		t.Fatalf("quiet must suppress stdout table: %q", out.String())
	}
	if !strings.Contains(errOut.String(), "note:") || !strings.Contains(errOut.String(), "not printed") {
		t.Fatalf("quiet missing non-secret note: %q", errOut.String())
	}
}

func TestIAMAPITokenRotateQuietSuppressesRevealAndSummary(t *testing.T) {
	oldNow := nowFunc
	nowFunc = func() time.Time { return time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC) }
	t.Cleanup(func() { nowFunc = oldNow })

	rt, out, errOut := iamTestRuntime(t, func(w http.ResponseWriter, r *http.Request) {
		p := "/v1/workspaces/acme/service_accounts/" + iamSAID + "/tokens"
		switch {
		case r.Method == http.MethodGet && r.URL.Path == p:
			_, _ = io.WriteString(w, `{"items":[{"id":"old-1","name":"deploy","tokenPrefix":"wfp_old00001","expiresAt":"2027-01-01T00:00:00Z","lastUsedAt":null}],"nextCursor":null,"totalEstimate":1}`)
		case r.Method == http.MethodPost && r.URL.Path == p:
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"new-1","name":"deploy","tokenPrefix":"wfp_12345678","token":"`+iamNewTok+`","expiresAt":"2027-01-26T00:00:00Z"}`)
		case r.Method == http.MethodDelete && r.URL.Path == p+"/old-1":
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}, output.FormatTable, true)
	rt.Out.Quiet = true

	if err := runIAMAPITokensRotate(rt, context.Background(), iamTokenRotateOpts{SA: iamSAID, ExpiresIn: "30d"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), iamNewTok) || strings.Contains(out.String(), "revoked") {
		t.Fatalf("quiet leaked rotate stdout: %q", out.String())
	}
	if out.Len() != 0 {
		t.Fatalf("quiet must suppress rotate summary stdout: %q", out.String())
	}
	if strings.Contains(errOut.String(), iamNewTok) || !strings.Contains(errOut.String(), "note:") {
		t.Fatalf("quiet stderr = %q", errOut.String())
	}
}

func TestParseTokenExpiry(t *testing.T) {
	oldNow := nowFunc
	fixed := time.Date(2026, 12, 27, 0, 0, 0, 0, time.UTC)
	nowFunc = func() time.Time { return fixed }
	t.Cleanup(func() { nowFunc = oldNow })

	got, err := parseTokenExpiry("90d")
	if err != nil || got == nil || !got.Equal(fixed.Add(90*24*time.Hour)) {
		t.Fatalf("90d = %v, %v", got, err)
	}
	got, err = parseTokenExpiry("720h")
	if err != nil || got == nil || !got.Equal(fixed.Add(30*24*time.Hour)) {
		t.Fatalf("720h = %v, %v", got, err)
	}
	if got, err := parseTokenExpiry(""); err != nil || got != nil {
		t.Fatalf("empty = %v, %v", got, err)
	}
	for _, bad := range []string{"0d", "366d", "-1d", "9000h", "-1h", "abc", "1.5d"} {
		if _, err := parseTokenExpiry(bad); err == nil {
			t.Errorf("parseTokenExpiry(%q) accepted", bad)
		}
	}
}

func TestIAMAPITokensCreateValidation(t *testing.T) {
	rt, _, _ := iamTestRuntime(t, func(w http.ResponseWriter, _ *http.Request) {
		t.Error("request must not be sent on validation failure")
		w.WriteHeader(http.StatusInternalServerError)
	}, output.FormatTable, false)

	if err := runIAMAPITokensCreate(rt, context.Background(), iamTokenCreateOpts{}); err == nil {
		t.Fatal("missing --sa accepted")
	}
	if err := runIAMAPITokensRotate(rt, context.Background(), iamTokenRotateOpts{}); err == nil {
		t.Fatal("rotate without --sa accepted")
	}
	if err := runIAMAPITokensDelete(rt, context.Background(), " ", "", true); err == nil {
		t.Fatal("blank token id accepted")
	}
}
