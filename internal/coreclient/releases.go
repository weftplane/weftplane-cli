package coreclient

// C1 release surface, bound to Core's api/openapi.yaml: flat API views, not
// the raw AgentRelease CR — the CLI renders what C1 returns, it never
// decides. No /logs path in the spec: the SSE consumer stays bound to
// design-cli §6.5.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
)

const (
	PathReleasesBase = "/v1/workspaces/" // + {ws} + /releases
	PathReleaseTmpl  = "/v1/workspaces/%s/releases/%s/%s"
	PathDescribeTmpl = "/v1/workspaces/%s/releases/%s/%s/describe"
	PathReleaseLogs  = "/v1/workspaces/%s/releases/%s/%s/logs" // envision §6.5; not yet in spec
)

// Condition is a K8sCondition (spec): status True|False|Unknown.
type Condition struct {
	Type               string `json:"type"`
	Status             string `json:"status"`
	ObservedGeneration int64  `json:"observedGeneration,omitempty"`
	LastTransitionTime string `json:"lastTransitionTime"`
	Reason             string `json:"reason"`
	Message            string `json:"message"`
}

// ValueSource is plain data or a secret reference — exactly one of the two
// (the hard check is enforced server-side).
type ValueSource struct {
	Value        string        `json:"value,omitempty"`
	SecretKeyRef *SecretKeyRef `json:"secretKeyRef,omitempty"`
}

// SecretKeyRef targets a key of a Secret in the release namespace.
type SecretKeyRef struct {
	Name string `json:"name"`
	Key  string `json:"key"`
}

// ReleaseArtifact is the release artifact view (spec Release.artifact):
// resolved digest + repository are server-populated; verification metadata
// is captured at write time from Registry C2 (§7.1). Distinct from the C2
// catalog Artifact in api.go.
type ReleaseArtifact struct {
	Type         string               `json:"type"`
	Name         string               `json:"name"`
	Digest       string               `json:"digest"`
	Repository   string               `json:"repository"`
	Version      string               `json:"version,omitempty"`
	Verification *ReleaseVerification `json:"verification,omitempty"`
}

// ReleaseVerification is the §7.1 write-time capture (camelCase per spec —
// distinct from the C2 Verification view in api.go). DecisionID is the
// advisory deploy-precheck decision (§6.4), absent when the pre-check was
// unavailable.
type ReleaseVerification struct {
	CosignStatus string `json:"cosignStatus,omitempty"`
	PolicyState  string `json:"policyState,omitempty"`
	DecisionID   string `json:"decisionId,omitempty"`
}

// Runtime is the release runtime view (spec Release.runtime).
type Runtime struct {
	Adapter            string `json:"adapter,omitempty"`
	Replicas           *int32 `json:"replicas,omitempty"`
	ServiceAccountName string `json:"serviceAccountName,omitempty"`
}

// ReleaseHistoryEntry is one superseded pin in the Core-owned release
// history (§5.2 rule 4): the "history" field rides the C1 Release view and
// is omitted while the release has no superseded pins.
type ReleaseHistoryEntry struct {
	Digest     string `json:"digest"`
	Repository string `json:"repository,omitempty"`
	Version    string `json:"version,omitempty"`
	Type       string `json:"type,omitempty"`
	Name       string `json:"name,omitempty"`
	// Revision is the Status.Revision the pin was current at (0 until its
	// first reconcile).
	Revision   int64  `json:"revision"`
	RecordedAt string `json:"recordedAt"`
}

// Release is the C1 API view of an AgentRelease (spec Release): flat, with
// id as the decision/audit linkage. It is the wire shape of C1 payloads.
type Release struct {
	ID              string                `json:"id"`
	Name            string                `json:"name"`
	Namespace       string                `json:"namespace"`
	Workspace       string                `json:"workspace"`
	Project         string                `json:"project"`
	Artifact        ReleaseArtifact       `json:"artifact"`
	Runtime         Runtime               `json:"runtime"`
	Revision        int64                 `json:"revision"`
	ResourceVersion string                `json:"resourceVersion,omitempty"`
	Conditions      []Condition           `json:"conditions,omitempty"`
	History         []ReleaseHistoryEntry `json:"history,omitempty"`
	CreatedAt       string                `json:"createdAt"`
}

// ReadyCondition returns the Ready condition, or nil when absent (§5.3:
// absent conditions render Unknown, never blank).
func (r *Release) ReadyCondition() *Condition {
	for i := range r.Conditions {
		if r.Conditions[i].Type == "Ready" {
			return &r.Conditions[i]
		}
	}
	return nil
}

// DeployRequest is the spec DeployRequest (required: project, name,
// artifact): name is a spec deviation (§5.3 omits it), runtime is
// optional (Core defaults adapter=kagent, serviceAccountName=default). The
// artifact carries exactly one of digest|version|channel — Core resolves to a
// digest at write time and answers 422 unpinned when unresolvable.
// MCP is the C-3 caller-supplied MCPArtifactSpec for type=mcp deploys; core
// never derives it from the registry.
type DeployRequest struct {
	Project  string                 `json:"project"`
	Name     string                 `json:"name"`
	Artifact DeployArtifact         `json:"artifact"`
	Target   *DeployTarget          `json:"target,omitempty"`
	Values   map[string]ValueSource `json:"values,omitempty"`
	MCP      *MCPArtifactSpec       `json:"mcp,omitempty"`
}

// DeployArtifact pins one of digest | version | channel (spec: exactly one).
type DeployArtifact struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Digest  string `json:"digest,omitempty"`
	Version string `json:"version,omitempty"`
	Channel string `json:"channel,omitempty"`
}

// DeployTarget carries the pass-through cluster target and replicas. Cluster is
// passed unchanged, but Core currently rejects a non-empty target.cluster with
// 422 validation-failed (no Fleet placement routing yet); replicas is Core-owned.
type DeployTarget struct {
	Cluster  string `json:"cluster,omitempty"`
	Replicas *int32 `json:"replicas,omitempty"`
}

// ReleasePatch is the flat spec patch (replicas/labels): new revision,
// digest pin immutable.
type ReleasePatch struct {
	Replicas *int32            `json:"replicas,omitempty"`
	Labels   map[string]string `json:"labels,omitempty"`
}

// ReleaseListPage is the pagination envelope (§5.1:
// items/nextCursor/totalEstimate). Namespace filtering is client-side — the
// spec list has no namespace parameter.
type ReleaseListPage struct {
	Items         []Release `json:"items"`
	NextCursor    string    `json:"nextCursor,omitempty"`
	TotalEstimate int       `json:"totalEstimate,omitempty"`
}

// DescribeEvent is one recent event (spec: free-form objects); known keys
// decode, unknown ones are ignored by the renderer.
type DescribeEvent struct {
	Type     string `json:"type,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Message  string `json:"message,omitempty"`
	Count    int    `json:"count,omitempty"`
	LastSeen string `json:"lastTimestamp,omitempty"`
	Object   string `json:"involvedObject,omitempty"`
}

// DescribeResult is the spec ReleaseDescribe envelope: release (required),
// definition (the related AgentDefinition when definitionRef is set), events
// (informer-cache backed, free-form).
type DescribeResult struct {
	Release    Release         `json:"release"`
	Events     []DescribeEvent `json:"events,omitempty"`
	Definition json.RawMessage `json:"definition,omitempty"`
}

func releasesPath(ws string) string { return PathReleasesBase + ws + "/releases" }

// ListReleases lists releases in the workspace (spec: cursor/limit only —
// namespace narrowing is the caller's job). Callers follow NextCursor until
// empty.
func (c *Client) ListReleases(ctx context.Context, ws, cursor string, limit int) (*ReleaseListPage, *Result, error) {
	q := url.Values{}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	res, err := c.Do(ctx, http.MethodGet, releasesPath(ws), q, nil, "")
	if err != nil {
		return nil, nil, err
	}
	var out ReleaseListPage
	if err := res.DecodeJSON(&out); err != nil {
		return nil, res, err
	}
	return &out, res, nil
}

// GetRelease fetches one release (404 → problem).
func (c *Client) GetRelease(ctx context.Context, ws, ns, name string) (*Release, *Result, error) {
	res, err := c.Do(ctx, http.MethodGet, fmt.Sprintf(PathReleaseTmpl, ws, ns, name), nil, nil, "")
	if err != nil {
		return nil, nil, err
	}
	var out Release
	if err := res.DecodeJSON(&out); err != nil {
		return nil, res, err
	}
	return &out, res, nil
}

// CreateRelease POSTs the deploy/rollback (F4): Core resolves the artifact
// selector to a digest and writes the CR. 422 unpinned / policy-denied /
// policy-pending, 503 policy-enforcement-absent surface as problems; 202
// returns the §6.4 park seam body (the CR is written, admission resume is
// the named decision).
func (c *Client) CreateRelease(ctx context.Context, ws string, req DeployRequest, idempotencyKey string) (*Release, *DeployParked, *Result, error) {
	res, err := c.Do(ctx, http.MethodPost, releasesPath(ws), nil, req, idempotencyKey)
	if err != nil {
		return nil, nil, nil, err
	}
	if res.Status == http.StatusAccepted {
		parked, res, err := decodeParked(res)
		return nil, parked, res, err
	}
	var out Release
	if err := res.DecodeJSON(&out); err != nil {
		return nil, nil, res, err
	}
	return &out, nil, res, nil
}

// CreateReleaseMCP POSTs a type=mcp deploy (C-3): the caller-supplied
// MCPArtifactSpec rides req.MCP and core writes an MCPArtifact CR. The 201
// render is the MCP shape; 202 is the shared park seam.
func (c *Client) CreateReleaseMCP(ctx context.Context, ws string, req DeployRequest, idempotencyKey string) (*MCPRelease, *DeployParked, *Result, error) {
	res, err := c.Do(ctx, http.MethodPost, releasesPath(ws), nil, req, idempotencyKey)
	if err != nil {
		return nil, nil, nil, err
	}
	if res.Status == http.StatusAccepted {
		parked, res, err := decodeParked(res)
		return nil, parked, res, err
	}
	var out MCPRelease
	if err := res.DecodeJSON(&out); err != nil {
		return nil, nil, res, err
	}
	return &out, nil, res, nil
}

func (c *Client) PatchRelease(ctx context.Context, ws, ns, name string, patch ReleasePatch) (*Release, *Result, error) {
	res, err := c.Do(ctx, http.MethodPatch, fmt.Sprintf(PathReleaseTmpl, ws, ns, name), nil, patch, UUIDv7())
	if err != nil {
		return nil, nil, err
	}
	var out Release
	if err := res.DecodeJSON(&out); err != nil {
		return nil, res, err
	}
	return &out, res, nil
}

// DescribeRelease fetches the describe bundle (spec ReleaseDescribe).
func (c *Client) DescribeRelease(ctx context.Context, ws, ns, name string) (*DescribeResult, *Result, error) {
	res, err := c.Do(ctx, http.MethodGet, fmt.Sprintf(PathDescribeTmpl, ws, ns, name), nil, nil, "")
	if err != nil {
		return nil, nil, err
	}
	var out DescribeResult
	if err := res.DecodeJSON(&out); err != nil {
		return nil, res, err
	}
	return &out, res, nil
}

// streamClient is the timeout-free HTTP client for long-lived SSE streams
// (§5.1: logs --follow defaults to no timeout).
func (c *Client) streamClient() *http.Client {
	if c.HTTP.Timeout == 0 {
		return c.HTTP
	}
	clone := *c.HTTP
	clone.Timeout = 0
	return &clone
}

// Stream opens a streaming request (SSE; §5.7) and returns the unread body.
// Auth and tracing ride the normal path; Last-Event-ID resumes the 256 KiB
// replay buffer (§6.5). The caller owns ctx cancellation.
func (c *Client) Stream(ctx context.Context, method, path string, query url.Values, accept string, lastEventID string) (io.ReadCloser, *Result, error) {
	if err := c.ensureAuth(ctx); err != nil {
		return nil, nil, err
	}
	full := c.Base + path
	if len(query) > 0 {
		full += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, full, nil)
	if err != nil {
		return nil, nil, err
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	if tok := c.bearerToken(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if lastEventID != "" {
		req.Header.Set("Last-Event-ID", lastEventID)
	}
	if tp := traceparent(); tp != "" {
		req.Header.Set("traceparent", tp)
	}
	c.logRequest(req)
	resp, err := c.streamClient().Do(req)
	if err != nil {
		return nil, nil, err
	}
	res := &Result{
		Status:    resp.StatusCode,
		RequestID: resp.Header.Get("X-Request-Id"),
		Degraded:  resp.Header.Get("X-Weftplane-Degraded"),
		Header:    resp.Header,
	}
	c.logResult(res)
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		res.Body = b
		resp.Body.Close()
		return nil, res, &Error{Problem: res.Problem()}
	}
	return resp.Body, res, nil
}

// Since returns the query value for a --since flag: durations pass through,
// RFC3339 timestamps pass through; the server owns the semantics (§6.5).
func SinceValue(d string) string { return d }

// ParseReplicas parses a --replicas flag value (0..99 per the spec bounds).
func ParseReplicas(s string) (*int32, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 || n > 99 {
		return nil, fmt.Errorf("replicas %q must be an integer 0..99 (spec bounds)", s)
	}
	v := int32(n)
	return &v, nil
}
