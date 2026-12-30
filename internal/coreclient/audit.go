package coreclient

// Audit is the self-serve view over Core's hash-chained decision log
// (design-core §4.2): GET /v1/workspaces/{workspace}/audit. Wire shapes are
// core's openapi (AuditEntry/AuditList) — actor identity surfaces only as
// actorDisplay; chain internals (prev/entry hashes) never leave the server.

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
)

// PathWorkspaceAuditTmpl is the self-serve audit query route (openapi
// queryWorkspaceAudit); the platform-wide /v1/audit is PA-only and not a
// CLI surface.
const PathWorkspaceAuditTmpl = "/v1/workspaces/%s/audit"

// PathAuditVerify is GET /v1/audit/verify (openapi verifyAudit): the latest
// full-chain verification result; PA/AU roles only.
const PathAuditVerify = "/v1/audit/verify"

// AuditVerify is the chain-verification result (openapi AuditVerify).
type AuditVerify struct {
	Valid              bool    `json:"valid"`
	HeadID             *string `json:"headId"`
	HeadHash           *string `json:"headHash"`
	VerifiedRows       int     `json:"verifiedRows"`
	InterruptedPending int     `json:"interruptedPending"`
	Anchored           bool    `json:"anchored"`
	LastAnchoredAt     *string `json:"lastAnchoredAt"`
	Mode               string  `json:"mode,omitempty"`
	BrokenAt           *string `json:"brokenAt,omitempty"`
	Error              string  `json:"error,omitempty"`
	StartedAt          *string `json:"startedAt,omitempty"`
	FinishedAt         *string `json:"finishedAt,omitempty"`
}

// VerifyAudit fetches the latest audit hash-chain verification result.
func (c *Client) VerifyAudit(ctx context.Context) (*AuditVerify, error) {
	res, err := c.Do(ctx, http.MethodGet, PathAuditVerify, nil, nil, "")
	if err != nil {
		return nil, err
	}
	var out AuditVerify
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// AuditEntry is one decision record as the read surface exposes it.
type AuditEntry struct {
	ID           string `json:"id"`
	Time         string `json:"time"`
	ActorType    string `json:"actorType"`
	ActorDisplay string `json:"actorDisplay,omitempty"`
	Workspace    string `json:"workspace,omitempty"`
	Action       string `json:"action"`
	ResourceType string `json:"resourceType,omitempty"`
	ResourceID   string `json:"resourceId,omitempty"`
	RequestID    string `json:"requestId"`
	DecisionID   string `json:"decisionId,omitempty"`
	Outcome      string `json:"outcome,omitempty"`
}

// AuditList is the pagination envelope (§5.1: items/nextCursor/
// totalEstimate).
type AuditList struct {
	Items         []AuditEntry `json:"items"`
	NextCursor    string       `json:"nextCursor,omitempty"`
	TotalEstimate int          `json:"totalEstimate,omitempty"`
}

// AuditQueryOpts carries the server-side filters core's contract defines
// (action, since, cursor, limit). Actor and until filters are client-side —
// the spec query has no such parameters.
type AuditQueryOpts struct {
	Action string
	Since  string
	Cursor string
	Limit  int
}

// QueryWorkspaceAudit fetches one page of the workspace audit log.
func (c *Client) QueryWorkspaceAudit(ctx context.Context, ws string, o AuditQueryOpts) (*AuditList, *Result, error) {
	q := url.Values{}
	if o.Action != "" {
		q.Set("action", o.Action)
	}
	if o.Since != "" {
		q.Set("since", o.Since)
	}
	if o.Limit > 0 {
		q.Set("limit", strconv.Itoa(o.Limit))
	}
	if o.Cursor != "" {
		q.Set("cursor", o.Cursor)
	}
	res, err := c.Do(ctx, http.MethodGet, fmt.Sprintf(PathWorkspaceAuditTmpl, ws), q, nil, "")
	if err != nil {
		return nil, nil, err
	}
	var out AuditList
	if err := res.DecodeJSON(&out); err != nil {
		return nil, res, err
	}
	return &out, res, nil
}
