package coreclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const fleetFixtureJSON = `{
  "name": "sample-fleet",
  "namespace": "nsa",
  "generation": 2,
  "resourceVersion": "42",
  "releaseRef": {"name": "demo-b"},
  "placement": {
    "clusterSelector": {"matchLabels": {"region": "us-east"}},
    "strategy": {"type": "RollingUpdate", "steps": [{"targetPercent": 50, "pauseDuration": "30s"}]}
  },
  "status": {
    "observedGeneration": 2,
    "decisionId": "0190cccc-8888-7888-8888-0000000000d1",
    "conditions": [
      {"type": "Placed", "status": "True", "reason": "AllTargetsAcked", "message": "placed", "lastTransitionTime": "2026-11-18T00:00:00Z", "observedGeneration": 2},
      {"type": "RolloutAborted", "status": "False", "reason": "RolloutActive", "message": "active", "lastTransitionTime": "2026-11-18T00:00:00Z", "observedGeneration": 2}
    ],
    "perCluster": [
      {"cluster": "cluster-a", "revision": 1, "conditions": [{"type": "Ready", "status": "True", "reason": "AllChecksPassed", "message": "ready", "lastTransitionTime": "2026-11-18T00:00:00Z", "observedGeneration": 1}]},
      {"cluster": "cluster-b", "revision": 2, "conditions": [{"type": "SyncFailed", "status": "False", "reason": "Synced", "message": "synced", "lastTransitionTime": "2026-11-17T23:55:00Z", "observedGeneration": 2}]}
    ]
  },
  "annotations": {"agents.weftplane.io/fleet-abort": "2"},
  "createdAt": "2026-11-17T23:00:00Z"
}`

func TestListFleetsEnvelopeAndPath(t *testing.T) {
	var path, idem string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		idem = r.Header.Get("Idempotency-Key")
		if r.Method != http.MethodGet {
			t.Errorf("method = %s, want GET", r.Method)
		}
		if got := r.Header.Get("Authorization"); got != "Bearer cli-test-token" {
			t.Errorf("authorization = %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"items":[`+fleetFixtureJSON+`],"nextCursor":null,"totalEstimate":1}`)
	}))
	defer srv.Close()

	got, err := authedClient(srv.URL).ListFleets(context.Background(), "ws-a")
	if err != nil {
		t.Fatal(err)
	}
	if path != "/v1/workspaces/ws-a/fleets" {
		t.Fatalf("path = %q", path)
	}
	if idem != "" {
		t.Fatalf("GET must not carry Idempotency-Key: %q", idem)
	}
	if len(got.Items) != 1 || got.NextCursor != nil || got.TotalEstimate != 1 {
		t.Fatalf("list envelope = %+v", got)
	}
	f := got.Items[0]
	if f.Name != "sample-fleet" || f.Namespace != "nsa" || f.Generation != 2 || f.ReleaseRef.Name != "demo-b" || f.Status.ObservedGeneration != 2 || len(f.Status.PerCluster) != 2 {
		t.Fatalf("fleet = %+v", f)
	}
	if _, ok := f.Placement["clusterSelector"]; !ok {
		t.Fatalf("placement lost: %+v", f.Placement)
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"nextCursor":null`) {
		t.Fatalf("envelope null nextCursor not preserved: %s", raw)
	}
}

func TestListFleetsEmptyItemsIsArray(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"items":[],"nextCursor":null,"totalEstimate":0}`)
	}))
	defer srv.Close()

	got, err := authedClient(srv.URL).ListFleets(context.Background(), "ws-a")
	if err != nil {
		t.Fatal(err)
	}
	if got.Items == nil || len(got.Items) != 0 {
		t.Fatalf("items = %#v, want non-nil empty slice", got.Items)
	}
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"items":[]`) {
		t.Fatalf("empty items must marshal as []: %s", raw)
	}
}

func TestGetFleetPathAndFields(t *testing.T) {
	var path, idem string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		idem = r.Header.Get("Idempotency-Key")
		if r.Method != http.MethodGet {
			t.Errorf("method = %s, want GET", r.Method)
		}
		if r.URL.RawQuery != "" {
			t.Errorf("unexpected query %q", r.URL.RawQuery)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, fleetFixtureJSON)
	}))
	defer srv.Close()

	got, err := authedClient(srv.URL).GetFleet(context.Background(), "ws-a", "sample-fleet")
	if err != nil {
		t.Fatal(err)
	}
	if path != "/v1/workspaces/ws-a/fleets/sample-fleet" || idem != "" {
		t.Fatalf("path=%q idem=%q", path, idem)
	}
	if got.Name != "sample-fleet" || got.Annotations["agents.weftplane.io/fleet-abort"] != "2" || got.Status.DecisionID != "0190cccc-8888-7888-8888-0000000000d1" {
		t.Fatalf("fleet = %+v", got)
	}
	if len(got.Status.Conditions) != 2 || got.Status.Conditions[0].Type != "Placed" || got.Status.Conditions[1].Type != "RolloutAborted" {
		t.Fatalf("conditions = %+v", got.Status.Conditions)
	}
	pc := got.Status.PerCluster[1]
	if pc.Cluster != "cluster-b" || pc.Revision != 2 || pc.Conditions[0].Type != "SyncFailed" || pc.Conditions[0].LastTransitionTime != "2026-11-17T23:55:00Z" {
		t.Fatalf("perCluster = %+v", pc)
	}
}

func TestAbortFleetPostsExplicitRollback(t *testing.T) {
	for _, rollback := range []bool{false, true} {
		rollback := rollback
		t.Run(map[bool]string{false: "false", true: "true"}[rollback], func(t *testing.T) {
			var path, method, idem, contentType, auth string
			var raw []byte
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				method, path = r.Method, r.URL.Path
				idem = r.Header.Get("Idempotency-Key")
				contentType = r.Header.Get("Content-Type")
				auth = r.Header.Get("Authorization")
				raw, _ = io.ReadAll(r.Body)
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, fleetFixtureJSON)
			}))
			defer srv.Close()

			got, err := authedClient(srv.URL).AbortFleet(context.Background(), "ws-a", "sample-fleet", rollback)
			if err != nil {
				t.Fatal(err)
			}
			if method != http.MethodPost || path != "/v1/workspaces/ws-a/fleets/sample-fleet:abort" {
				t.Fatalf("request = %s %s", method, path)
			}
			if contentType != "application/json" || auth != "Bearer cli-test-token" {
				t.Fatalf("content-type=%q auth=%q", contentType, auth)
			}
			if idem == "" {
				t.Fatal("missing Idempotency-Key")
			}
			want := `{"rollback":false}`
			if rollback {
				want = `{"rollback":true}`
			}
			if string(raw) != want {
				t.Fatalf("body = %s, want %s", raw, want)
			}
			if got.Name != "sample-fleet" || got.Annotations["agents.weftplane.io/fleet-abort"] != "2" {
				t.Fatalf("returned fleet = %+v", got)
			}
		})
	}
}

func TestFleetValidation(t *testing.T) {
	c := authedClient("http://127.0.0.1:1")
	if _, err := c.ListFleets(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "workspace") {
		t.Fatalf("ListFleets empty workspace err = %v", err)
	}
	if _, err := c.GetFleet(context.Background(), "", "sample-fleet"); err == nil || !strings.Contains(err.Error(), "workspace") {
		t.Fatalf("GetFleet empty workspace err = %v", err)
	}
	if _, err := c.GetFleet(context.Background(), "ws-a", ""); err == nil || !strings.Contains(err.Error(), "fleet name") {
		t.Fatalf("GetFleet empty name err = %v", err)
	}
	if _, err := c.AbortFleet(context.Background(), "", "sample-fleet", false); err == nil || !strings.Contains(err.Error(), "workspace") {
		t.Fatalf("AbortFleet empty workspace err = %v", err)
	}
	if _, err := c.AbortFleet(context.Background(), "ws-a", "", false); err == nil || !strings.Contains(err.Error(), "fleet name") {
		t.Fatalf("AbortFleet empty name err = %v", err)
	}
}

func TestFleetProblemPropagation(t *testing.T) {
	cases := []struct {
		name   string
		status int
		slug   string
		title  string
		call   func(c *Client) error
	}{
		{
			name: "list 503", status: http.StatusServiceUnavailable, slug: "kube-unavailable", title: "Cluster unavailable",
			call: func(c *Client) error { _, err := c.ListFleets(context.Background(), "ws-a"); return err },
		},
		{
			name: "get 404", status: http.StatusNotFound, slug: "not-found", title: "Not Found",
			call: func(c *Client) error { _, err := c.GetFleet(context.Background(), "ws-a", "missing"); return err },
		},
		{
			name: "abort 409", status: http.StatusConflict, slug: "conflict", title: "Conflict",
			call: func(c *Client) error {
				_, err := c.AbortFleet(context.Background(), "ws-a", "sample-fleet", true)
				return err
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/problem+json")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, fmt.Sprintf(`{"type":"https://weftplane.io/problems/%s","title":"%s","status":%d}`, tc.slug, tc.title, tc.status))
			}))
			defer srv.Close()
			err := tc.call(authedClient(srv.URL))
			var ce *Error
			if !errors.As(err, &ce) || ce.Problem == nil {
				t.Fatalf("err = %v, want *Error", err)
			}
			if ce.Problem.Status != tc.status || ce.Problem.Slug() != tc.slug || ce.Problem.Title != tc.title {
				t.Fatalf("problem = %+v", ce.Problem)
			}
		})
	}
}
