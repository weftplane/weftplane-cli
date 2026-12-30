package coreclient

// Wire tests for the CLI administration surface (design-cli §5.2 iam; Core C1
// §5.2): audit verification, workspaces, projects, role bindings, service
// accounts, and API tokens.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func authedClient(url string) *Client {
	c := New(url)
	c.APIToken = "cli-test-token"
	return c
}

func TestVerifyAudit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != PathAuditVerify {
			t.Fatalf("%s %s, want GET %s", r.Method, r.URL.Path, PathAuditVerify)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer cli-test-token" {
			t.Fatalf("authorization = %q", got)
		}
		_, _ = io.WriteString(w, `{"valid":true,"headId":"0190cccc-7777-7777-7777-000000000010","headHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","verifiedRows":42,"lastAnchoredAt":"2026-12-27T10:00:00Z","mode":"tail","interruptedPending":1,"anchored":true,"startedAt":"2026-12-27T10:00:01Z","finishedAt":"2026-12-27T10:00:02Z"}`)
	}))
	defer srv.Close()

	got, err := authedClient(srv.URL).VerifyAudit(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !got.Valid || got.VerifiedRows != 42 || got.HeadID == nil || *got.HeadID != "0190cccc-7777-7777-7777-000000000010" || got.HeadHash == nil || *got.HeadHash != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" || got.LastAnchoredAt == nil || *got.LastAnchoredAt != "2026-12-27T10:00:00Z" || got.InterruptedPending != 1 || !got.Anchored || got.Mode != "tail" || got.StartedAt == nil || got.FinishedAt == nil {
		t.Fatalf("got = %+v", got)
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"interruptedPending":1`, `"anchored":true`, `"mode":"tail"`, `"startedAt":"2026-12-27T10:00:01Z"`, `"finishedAt":"2026-12-27T10:00:02Z"`} {
		if !strings.Contains(string(raw), key) {
			t.Fatalf("serialized AuditVerify missing %s: %s", key, raw)
		}
	}
}

func TestVerifyAuditInvalidNullHead(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"valid":false,"headId":null,"headHash":null,"verifiedRows":0,"lastAnchoredAt":null,"mode":"tail","brokenAt":"0190cccc-7777-7777-7777-000000000011","error":"chain hash mismatch","interruptedPending":2,"anchored":false}`)
	}))
	defer srv.Close()

	got, err := authedClient(srv.URL).VerifyAudit(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got.Valid || got.HeadID != nil || got.HeadHash != nil || got.LastAnchoredAt != nil || got.InterruptedPending != 2 || got.Anchored || got.BrokenAt == nil || *got.BrokenAt != "0190cccc-7777-7777-7777-000000000011" || got.Error != "chain hash mismatch" {
		t.Fatalf("got = %+v", got)
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{`"interruptedPending":2`, `"anchored":false`, `"brokenAt":"0190cccc-7777-7777-7777-000000000011"`, `"error":"chain hash mismatch"`} {
		if !strings.Contains(string(raw), key) {
			t.Fatalf("serialized AuditVerify missing %s: %s", key, raw)
		}
	}
}

func TestCreateWorkspaceWithOptions(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != PathWorkspaces {
			t.Fatalf("%s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Idempotency-Key") == "" {
			t.Fatal("missing Idempotency-Key")
		}
		var body WorkspaceCreate
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body.Name != "acme" || body.DisplayName != "Acme Corp" || body.Quota["maxProjects"] != 5 {
			t.Fatalf("body = %+v", body)
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"0191-ws","name":"acme","displayName":"Acme Corp","status":"active","quota":{"maxProjects":5},"createdAt":"2026-12-27T00:00:00Z"}`)
	}))
	defer srv.Close()

	got, err := authedClient(srv.URL).CreateWorkspaceWithOptions(context.Background(), WorkspaceCreate{
		Name: "acme", DisplayName: "Acme Corp", Quota: map[string]int{"maxProjects": 5},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != "0191-ws" || got.Name != "acme" || got.DisplayName != "Acme Corp" || got.Status != "active" || got.Quota["maxProjects"] != 5 {
		t.Fatalf("got = %+v", got)
	}
}

func TestListWorkspacesQuery(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != PathWorkspaces {
			t.Fatalf("%s %s", r.Method, r.URL.Path)
		}
		if r.URL.Query().Get("cursor") != "cur-1" || r.URL.Query().Get("limit") != "10" {
			t.Fatalf("query = %q", r.URL.RawQuery)
		}
		_, _ = io.WriteString(w, `{"items":[{"id":"0191-ws","name":"acme","status":"active"}],"nextCursor":"cur-2","totalEstimate":3}`)
	}))
	defer srv.Close()

	got, err := authedClient(srv.URL).ListWorkspaces(context.Background(), "cur-1", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Items) != 1 || got.Items[0].Name != "acme" || got.NextCursor != "cur-2" || got.TotalEstimate != 3 {
		t.Fatalf("got = %+v", got)
	}
}

func TestGrantRoleBindingRoutes(t *testing.T) {
	role := RoleRef{Name: "viewer"}
	subject := Subject{Type: "user", ID: "0191-user"}
	digest := strings.Repeat("a", 64)

	cases := []struct {
		name     string
		req      RoleBindingCreate
		ws       string
		project  string
		wantPath string
		wantBody map[string]any
	}{
		{
			name: "platform", ws: "", project: "",
			req:      RoleBindingCreate{Scope: "platform", Role: role, Subject: subject},
			wantPath: PathPlatformRoleBindings,
			wantBody: map[string]any{"scope": "platform"},
		},
		{
			name: "workspace", ws: "acme", project: "",
			req:      RoleBindingCreate{Scope: "workspace", Role: role, Subject: subject},
			wantPath: "/v1/workspaces/acme/role_bindings",
			wantBody: map[string]any{"scope": "workspace"},
		},
		{
			name: "project", ws: "acme", project: "proj",
			req:      RoleBindingCreate{Scope: "project", Project: "proj", Role: role, Subject: subject},
			wantPath: "/v1/workspaces/acme/projects/proj/role_bindings",
			wantBody: map[string]any{"scope": "project"},
		},
		{
			name: "resource", ws: "acme", project: "proj",
			req:      RoleBindingCreate{Scope: "resource", Project: "proj", Resource: "release/ns/" + digest, Role: role, Subject: subject},
			wantPath: "/v1/workspaces/acme/projects/proj/role_bindings",
			wantBody: map[string]any{"scope": "resource", "resource": "release/ns/" + digest},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPost || r.URL.Path != tc.wantPath {
					t.Fatalf("%s %s, want POST %s", r.Method, r.URL.Path, tc.wantPath)
				}
				if r.Header.Get("Idempotency-Key") == "" {
					t.Fatal("missing Idempotency-Key")
				}
				var body map[string]any
				if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
					t.Fatal(err)
				}
				for k, v := range tc.wantBody {
					if body[k] != v {
						t.Fatalf("body[%q] = %v, want %v (body=%v)", k, body[k], v, body)
					}
				}
				if _, ok := body["project"]; ok {
					t.Fatalf("project must not be sent on %s route: %v", tc.name, body)
				}
				if tc.name != "resource" {
					if _, ok := body["resource"]; ok {
						t.Fatalf("resource unexpectedly present: %v", body)
					}
				}
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, `{"id":"0191-bind","scope":"`+tc.name+`","role":{"name":"viewer"},"subject":{"type":"user","id":"0191-user"},"createdAt":"2026-12-27T00:00:00Z"}`)
			}))
			defer srv.Close()

			got, err := authedClient(srv.URL).GrantRoleBinding(context.Background(), tc.ws, tc.project, tc.req)
			if err != nil {
				t.Fatal(err)
			}
			if got.ID != "0191-bind" || got.Scope != tc.name || got.Role.Name != "viewer" || got.Subject.ID != "0191-user" {
				t.Fatalf("got = %+v", got)
			}
		})
	}
}

func TestGrantRoleBindingUnknownScope(t *testing.T) {
	if _, err := authedClient("http://127.0.0.1:1").GrantRoleBinding(context.Background(), "acme", "", RoleBindingCreate{Scope: "bogus"}); err == nil {
		t.Fatal("unknown scope accepted")
	}
}

func TestDeleteRoleBindingRoutes(t *testing.T) {
	cases := []struct {
		scope, ws, project, id, want string
	}{
		{"platform", "", "", "0191-bind", "/v1/platform/role_bindings/0191-bind"},
		{"workspace", "acme", "", "0191-bind", "/v1/workspaces/acme/role_bindings/0191-bind"},
		{"project", "acme", "proj", "0191-bind", "/v1/workspaces/acme/projects/proj/role_bindings/0191-bind"},
		{"resource", "acme", "proj", "0191-bind", "/v1/workspaces/acme/projects/proj/role_bindings/0191-bind"},
	}
	for _, tc := range cases {
		t.Run(tc.scope, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodDelete || r.URL.Path != tc.want {
					t.Fatalf("%s %s, want DELETE %s", r.Method, r.URL.Path, tc.want)
				}
				if r.Header.Get("Idempotency-Key") == "" {
					t.Fatal("missing Idempotency-Key")
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			defer srv.Close()
			if err := authedClient(srv.URL).DeleteRoleBinding(context.Background(), tc.scope, tc.ws, tc.project, tc.id); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestListRoleBindingsRoutes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Fatalf("method = %s", r.Method)
		}
		if r.URL.Query().Get("cursor") != "c1" || r.URL.Query().Get("limit") != "25" {
			t.Fatalf("query = %q", r.URL.RawQuery)
		}
		switch r.URL.Path {
		case PathPlatformRoleBindings:
			_, _ = io.WriteString(w, `{"items":[{"id":"b1","scope":"platform","role":{"name":"admin"},"subject":{"type":"user","id":"u1"}}],"nextCursor":null,"totalEstimate":1}`)
		case "/v1/workspaces/acme/role_bindings":
			_, _ = io.WriteString(w, `{"items":[{"id":"b2","scope":"workspace","workspace":"acme","role":{"name":"viewer"},"subject":{"type":"group","id":"g1"}}],"nextCursor":null,"totalEstimate":1}`)
		case "/v1/workspaces/acme/projects/proj/role_bindings":
			_, _ = io.WriteString(w, `{"items":[{"id":"b3","scope":"resource","project":"proj","resource":"release/ns/x","role":{"name":"deployer"},"subject":{"type":"service_account","id":"s1"}}],"nextCursor":null,"totalEstimate":1}`)
		default:
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
	}))
	defer srv.Close()
	c := authedClient(srv.URL)

	platform, err := c.PlatformRoleBindings(context.Background(), "c1", 25)
	if err != nil || len(platform.Items) != 1 || platform.Items[0].Role.Name != "admin" {
		t.Fatalf("platform = %+v, %v", platform, err)
	}
	workspace, err := c.WorkspaceRoleBindingsPage(context.Background(), "acme", "c1", 25)
	if err != nil || len(workspace.Items) != 1 || workspace.Items[0].Workspace != "acme" {
		t.Fatalf("workspace = %+v, %v", workspace, err)
	}
	project, err := c.ProjectRoleBindings(context.Background(), "acme", "proj", "c1", 25)
	if err != nil || len(project.Items) != 1 || project.Items[0].Resource != "release/ns/x" {
		t.Fatalf("project = %+v, %v", project, err)
	}
}

func TestServiceAccountCreateAndList(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/workspaces/acme/service_accounts":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if body["name"] != "ci-bot" || body["description"] != "CI" {
				t.Fatalf("body = %v", body)
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"0191-sa","workspaceId":"0191-ws","name":"ci-bot","description":"CI","status":"active","lastUsedAt":null,"createdAt":"2026-12-27T00:00:00Z"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/workspaces/acme/service_accounts":
			if r.URL.Query().Get("cursor") != "next" || r.URL.Query().Get("limit") != "5" {
				t.Fatalf("query = %q", r.URL.RawQuery)
			}
			_, _ = io.WriteString(w, `{"items":[{"id":"0191-sa","workspaceId":"0191-ws","name":"ci-bot","status":"active","lastUsedAt":null,"createdAt":"2026-12-27T00:00:00Z"}],"nextCursor":null,"totalEstimate":1}`)
		default:
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()
	c := authedClient(srv.URL)

	sa, err := c.CreateServiceAccount(context.Background(), "acme", "ci-bot", "CI")
	if err != nil {
		t.Fatal(err)
	}
	if sa.ID != "0191-sa" || sa.Name != "ci-bot" || sa.Description != "CI" || sa.Status != "active" {
		t.Fatalf("sa = %+v", sa)
	}
	list, err := c.ListServiceAccounts(context.Background(), "acme", "next", 5)
	if err != nil || len(list.Items) != 1 || list.Items[0].ID != "0191-sa" {
		t.Fatalf("list = %+v, %v", list, err)
	}
}

func TestAPITokenCreateListRevoke(t *testing.T) {
	expires := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/workspaces/acme/service_accounts/0191-sa/tokens":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			if body["name"] != "deploy" || body["expiresAt"] != "2027-01-02T03:04:05Z" {
				t.Fatalf("body = %v", body)
			}
			if r.Header.Get("Idempotency-Key") == "" {
				t.Fatal("missing Idempotency-Key")
			}
			w.WriteHeader(http.StatusCreated)
			_, _ = io.WriteString(w, `{"id":"0191-tok","name":"deploy","tokenPrefix":"wfp_abcdefgh","token":"wfp_abcdefgh_secret_value","expiresAt":"2027-01-02T03:04:05Z"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/workspaces/acme/service_accounts/0191-sa/tokens":
			if r.URL.Query().Get("cursor") != "cur" || r.URL.Query().Get("limit") != "20" {
				t.Fatalf("query = %q", r.URL.RawQuery)
			}
			_, _ = io.WriteString(w, `{"items":[{"id":"0191-tok","name":"deploy","tokenPrefix":"wfp_abcdefgh","expiresAt":"2027-01-02T03:04:05Z","lastUsedAt":null,"createdAt":"2026-12-27T00:00:00Z"}],"nextCursor":null,"totalEstimate":1}`)
		case r.Method == http.MethodDelete && r.URL.Path == "/v1/workspaces/acme/service_accounts/0191-sa/tokens/0191-tok":
			if r.Header.Get("Idempotency-Key") == "" {
				t.Fatal("missing Idempotency-Key")
			}
			w.WriteHeader(http.StatusNoContent)
		default:
			t.Fatalf("unexpected %s %s", r.Method, r.URL.Path)
		}
	}))
	defer srv.Close()
	c := authedClient(srv.URL)

	created, err := c.CreateAPIToken(context.Background(), "acme", "0191-sa", "deploy", &expires)
	if err != nil {
		t.Fatal(err)
	}
	if created.ID != "0191-tok" || created.Token != "wfp_abcdefgh_secret_value" || created.TokenPrefix != "wfp_abcdefgh" {
		t.Fatalf("created = %+v", created)
	}
	list, err := c.ListAPITokens(context.Background(), "acme", "0191-sa", "cur", 20)
	if err != nil || len(list.Items) != 1 || list.Items[0].ID != "0191-tok" || list.Items[0].TokenPrefix != "wfp_abcdefgh" || list.Items[0].LastUsedAt != nil {
		t.Fatalf("list = %+v, %v", list, err)
	}
	if err := c.RevokeAPIToken(context.Background(), "acme", "0191-sa", "0191-tok"); err != nil {
		t.Fatal(err)
	}
}

func TestCreateAPITokenWithoutExpiryOmitsField(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if _, ok := body["expiresAt"]; ok {
			t.Fatalf("expiresAt should be omitted: %v", body)
		}
		if body["name"] != "default" {
			t.Fatalf("name = %v", body["name"])
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"0191-tok","name":"default","tokenPrefix":"wfp_abcdefgh","token":"wfp_abcdefgh_secret_value","expiresAt":"2027-03-27T00:00:00Z"}`)
	}))
	defer srv.Close()

	if _, err := authedClient(srv.URL).CreateAPIToken(context.Background(), "acme", "0191-sa", "default", nil); err != nil {
		t.Fatal(err)
	}
}
