package coreclient

// Wire tests for the cluster registry and identity-mapping surface
// (design-core §5.2/§6.6): exact paths, bodies, and response decoding.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestCreateCluster(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != PathClusters {
			t.Fatalf("%s %s, want POST %s", r.Method, r.URL.Path, PathClusters)
		}
		if r.URL.RawQuery != "workspace=team+a%26b" {
			t.Fatalf("query = %q, want workspace=team+a%%26b", r.URL.RawQuery)
		}
		if got := r.URL.Query().Get("workspace"); got != "team a&b" {
			t.Fatalf("workspace query = %q", got)
		}
		var body struct {
			Name   string            `json:"name"`
			Labels map[string]string `json:"labels"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body.Name != "prod-west" || body.Labels["env"] != "prod" {
			t.Fatalf("body = %+v", body)
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"0191-cl","name":"prod-west","status":"registered","labels":{"env":"prod"},"bootstrapToken":"wfp_abt_secret","createdAt":"2026-12-11T00:00:00Z"}`)
	}))
	defer srv.Close()

	got, err := New(srv.URL).CreateCluster(context.Background(), "prod-west", map[string]string{"env": "prod"}, "team a&b")
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != "0191-cl" || got.Name != "prod-west" || got.Status != "registered" || got.BootstrapToken != "wfp_abt_secret" {
		t.Fatalf("got = %+v", got)
	}
	if got.Labels["env"] != "prod" {
		t.Fatalf("labels = %v", got.Labels)
	}
}

func TestCreateClusterOmitsWorkspaceQueryWhenEmpty(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != PathClusters {
			t.Fatalf("%s %s, want POST %s", r.Method, r.URL.Path, PathClusters)
		}
		if r.URL.RawQuery != "" {
			t.Fatalf("query = %q, want empty", r.URL.RawQuery)
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"id":"0191-cl","name":"prod-west","status":"registered","bootstrapToken":"wfp_abt_secret"}`)
	}))
	defer srv.Close()

	if _, err := New(srv.URL).CreateCluster(context.Background(), "prod-west", nil, ""); err != nil {
		t.Fatal(err)
	}
}

func TestCreateClusterConflict(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"type":"https://weftplane.io/problems/conflict","title":"Cluster name already exists","status":409}`)
	}))
	defer srv.Close()

	_, err := New(srv.URL).CreateCluster(context.Background(), "dup", nil, "")
	var ce *Error
	if err == nil || !errorAs(err, &ce) || ce.Problem.Status != http.StatusConflict {
		t.Fatalf("err = %v", err)
	}
}

func errorAs(err error, target **Error) bool {
	for err != nil {
		if e, ok := err.(*Error); ok {
			*target = e
			return true
		}
		type unwrappable interface{ Unwrap() error }
		u, ok := err.(unwrappable)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

func TestListClusters(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != PathClusters {
			t.Fatalf("%s %s", r.Method, r.URL.Path)
		}
		// Core 1.0.6 serves a bare array; lastSeen is nullable.
		_, _ = io.WriteString(w, `[{"id":"0191-a","name":"a","status":"connected","lastSeen":"2026-12-11T01:00:00Z"},{"id":"0191-b","name":"b","status":"unreachable","lastSeen":null}]`)
	}))
	defer srv.Close()

	list, err := New(srv.URL).ListClusters(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 2 || list.Items[0].Name != "a" || list.Items[0].Status != "connected" || list.Items[0].LastSeenAt != "2026-12-11T01:00:00Z" || list.Items[1].Status != "unreachable" || list.Items[1].LastSeenAt != "" {
		t.Fatalf("list = %+v", list)
	}
}

func TestGetCluster(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/clusters/prod-west" {
			t.Fatalf("%s %s", r.Method, r.URL.Path)
		}
		// Detail adds labels/createdAt; lastSeen is nullable and there is no
		// agentVersion field.
		_, _ = io.WriteString(w, `{"id":"0191-cl","name":"prod-west","status":"connected","labels":{"env":"prod"},"lastSeen":"2026-12-11T01:00:00Z","createdAt":"2026-12-10T00:00:00Z"}`)
	}))
	defer srv.Close()

	got, err := New(srv.URL).GetCluster(context.Background(), "prod-west")
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "prod-west" || got.Status != "connected" || got.LastSeenAt != "2026-12-11T01:00:00Z" || got.CreatedAt == "" || got.Labels["env"] != "prod" {
		t.Fatalf("got = %+v", got)
	}
}

func TestDeleteCluster(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete || r.URL.Path != "/v1/clusters/prod-west" {
			t.Fatalf("%s %s", r.Method, r.URL.Path)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	if err := New(srv.URL).DeleteCluster(context.Background(), "prod-west"); err != nil {
		t.Fatal(err)
	}
}

func TestRotateClusterToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/clusters/prod-west:rotate-token" {
			t.Fatalf("%s %s", r.Method, r.URL.Path)
		}
		_, _ = io.WriteString(w, `{"bootstrapToken":"wfp_abt_fresh","expiresAt":"2027-01-10T00:00:00Z"}`)
	}))
	defer srv.Close()

	got, err := New(srv.URL).RotateClusterToken(context.Background(), "prod-west")
	if err != nil {
		t.Fatal(err)
	}
	if got.BootstrapToken != "wfp_abt_fresh" || got.ExpiresAt == "" {
		t.Fatalf("got = %+v", got)
	}
}

func TestListIdentityMappings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/clusters/prod-west/identity_mappings" {
			t.Fatalf("%s %s", r.Method, r.URL.Path)
		}
		// Core 1.0.6 serves a bare array; principalId is nullable (deny row).
		_, _ = io.WriteString(w, `[{"k8sPrincipal":"system:serviceaccount:ci:deployer","principalId":"0191-usr","createdAt":"2026-12-11T00:00:00Z"},{"k8sPrincipal":"system:anonymous","principalId":null,"createdAt":"2026-12-11T00:00:00Z"}]`)
	}))
	defer srv.Close()

	list, err := New(srv.URL).ListIdentityMappings(context.Background(), "prod-west")
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Items) != 2 {
		t.Fatalf("list = %+v", list)
	}
	if list.Items[0].PrincipalID == nil || *list.Items[0].PrincipalID != "0191-usr" {
		t.Fatalf("first mapping = %+v", list.Items[0])
	}
	if list.Items[1].PrincipalID != nil {
		t.Fatalf("deny row must decode a nil principal id: %+v", list.Items[1])
	}
}

func TestCreateIdentityMapping(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/clusters/prod-west/identity_mappings" {
			t.Fatalf("%s %s", r.Method, r.URL.Path)
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Fatal(err)
		}
		if body["k8sPrincipal"] != "system:serviceaccount:ci:deployer" || body["principalId"] != "0191-usr" {
			t.Fatalf("body = %v", body)
		}
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"k8sPrincipal":"system:serviceaccount:ci:deployer","principalId":"0191-usr","createdAt":"2026-12-11T00:00:00Z"}`)
	}))
	defer srv.Close()

	got, err := New(srv.URL).CreateIdentityMapping(context.Background(), "prod-west", "system:serviceaccount:ci:deployer", "0191-usr")
	if err != nil {
		t.Fatal(err)
	}
	if got.K8sPrincipal != "system:serviceaccount:ci:deployer" || got.PrincipalID == nil || *got.PrincipalID != "0191-usr" {
		t.Fatalf("got = %+v", got)
	}
}

func TestDeleteIdentityMapping(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodDelete {
			t.Fatalf("method = %s", r.Method)
		}
		if r.URL.Path != "/v1/clusters/prod-west/identity_mappings/system:serviceaccount:ci:deployer" {
			t.Fatalf("path = %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	if err := New(srv.URL).DeleteIdentityMapping(context.Background(), "prod-west", "system:serviceaccount:ci:deployer"); err != nil {
		t.Fatal(err)
	}
}

// The principal must be path-escaped as one segment (a slash in a k8s
// principal must not invent a new path segment).
func TestDeleteIdentityMappingEscapesSlash(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// URL.Path decodes %2F back to "/", so it cannot prove escaping; the
		// raw request target must carry the escape and contain exactly the
		// expected number of segments.
		if !strings.Contains(r.RequestURI, "%2F") {
			t.Fatalf("request URI %q did not escape the principal slash", r.RequestURI)
		}
		if r.URL.Path != "/v1/clusters/prod-west/identity_mappings/system:serviceaccount:ci:deployer/extra" {
			t.Fatalf("decoded path = %s", r.URL.Path)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	err := New(srv.URL).DeleteIdentityMapping(context.Background(), "prod-west", "system:serviceaccount:ci:deployer/extra")
	if err != nil {
		t.Fatal(err)
	}
}

func TestClustersAuthHeader(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			t.Errorf("missing bearer auth: %q", r.Header.Get("Authorization"))
		}
		_, _ = io.WriteString(w, `[]`)
	}))
	defer srv.Close()

	c := New(srv.URL)
	c.APIToken = "wfp_api_token"
	if _, err := c.ListClusters(context.Background()); err != nil {
		t.Fatal(err)
	}
}
