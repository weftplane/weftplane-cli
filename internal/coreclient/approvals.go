package coreclient

// Approval surface (C6 proxy, design-cli §6.7): the §5.2 inbox list and the
// decision POST relay Gate's ApprovalService over Core's edge. The wire
// shapes are the protojson render of the gate v1 types (camelCase), pinned
// from core (handlers_approval.go + gatev1/approval.pb.go).

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
)

const (
	// PathApprovals is the workspace inbox (workspace via ?workspace=, per
	// core's resolveProxyWorkspace — no workspace path segment).
	PathApprovals = "/v1/approvals"
	// PathApprovalDecision posts the decision for one approval (UUID id).
	PathApprovalDecision = "/v1/approvals/%s/decision"
)

// ApproverRef is one required approver ("user" | "group").
type ApproverRef struct {
	Type string `json:"type,omitempty"`
	ID   string `json:"id,omitempty"`
}

// DecisionRecord is one recorded decision on an approval.
type DecisionRecord struct {
	By        string   `json:"by,omitempty"`
	At        string   `json:"at,omitempty"`
	Decision  string   `json:"decision,omitempty"`
	Note      string   `json:"note,omitempty"`
	ViaGroups []string `json:"viaGroups,omitempty"`
}

// Approval is the protojson wire shape of gate v1 Approval. Status is one of
// pending | approved | denied | expired | void. SnapshottedObject is the
// snapshot (no secret values) — passed through as raw JSON.
type Approval struct {
	ID                string           `json:"id,omitempty"`
	DecisionID        string           `json:"decisionId,omitempty"`
	ChangeDigest      string           `json:"changeDigest,omitempty"`
	SubjectKind       string           `json:"subjectKind,omitempty"`
	SubjectNs         string           `json:"subjectNs,omitempty"`
	SubjectName       string           `json:"subjectName,omitempty"`
	Workspace         string           `json:"workspace,omitempty"`
	RequestedBy       string           `json:"requestedBy,omitempty"`
	RequiredApprovers []ApproverRef    `json:"requiredApprovers,omitempty"`
	ApprovalsRequired int32            `json:"approvalsRequired,omitempty"`
	Status            string           `json:"status,omitempty"`
	ExpiresAt         string           `json:"expiresAt,omitempty"`
	DecidedBy         string           `json:"decidedBy,omitempty"`
	DecidedAt         string           `json:"decidedAt,omitempty"`
	Note              string           `json:"note,omitempty"`
	VoidReason        string           `json:"voidReason,omitempty"`
	Decisions         []DecisionRecord `json:"decisions,omitempty"`
	CreatedAt         string           `json:"createdAt,omitempty"`
	SnapshottedObject json.RawMessage  `json:"snapshottedObject,omitempty"`
}

// ApprovalListPage is the ListApprovals envelope.
type ApprovalListPage struct {
	Approvals     []Approval `json:"approvals,omitempty"`
	NextPageToken string     `json:"nextPageToken,omitempty"`
}

// ApprovalListOpts narrows the inbox (§5.6). Zero fields are omitted; the
// Subject* trio rides one Subject filter (core groups any present key).
type ApprovalListOpts struct {
	Status      string
	SubjectKind string
	SubjectNs   string
	SubjectName string
	PageSize    int
}

// ListApprovals lists the workspace approval inbox; callers follow
// NextPageToken until empty. pageToken continues a previous page.
func (c *Client) ListApprovals(ctx context.Context, ws string, o ApprovalListOpts, pageToken string) (*ApprovalListPage, *Result, error) {
	q := url.Values{}
	if ws != "" {
		q.Set("workspace", ws)
	}
	if o.Status != "" {
		q.Set("status", o.Status)
	}
	if o.SubjectKind != "" {
		q.Set("subject_kind", o.SubjectKind)
	}
	if o.SubjectNs != "" {
		q.Set("subject_ns", o.SubjectNs)
	}
	if o.SubjectName != "" {
		q.Set("subject_name", o.SubjectName)
	}
	if o.PageSize > 0 {
		q.Set("page_size", strconv.Itoa(o.PageSize))
	}
	if pageToken != "" {
		q.Set("page_token", pageToken)
	}
	res, err := c.Do(ctx, http.MethodGet, PathApprovals, q, nil, "")
	if err != nil {
		return nil, res, err
	}
	var out ApprovalListPage
	if err := res.DecodeJSON(&out); err != nil {
		return nil, res, err
	}
	return &out, res, nil
}

// DecideApproval posts the §6.7 decision ("approve" | "deny", note verbatim
// to the §5.6 record). The §5.6 invariant refusal arrives as a 409
// approval-refused problem with the refusal verbatim in the detail — the
// caller renders it via PrintProblem.
func (c *Client) DecideApproval(ctx context.Context, ws, id, decision, note string) (*Approval, *Result, error) {
	q := url.Values{}
	if ws != "" {
		q.Set("workspace", ws)
	}
	body := map[string]string{"decision": decision, "note": note}
	res, err := c.Do(ctx, http.MethodPost, fmt.Sprintf(PathApprovalDecision, id), q, body, UUIDv7())
	if err != nil {
		return nil, res, err
	}
	var out Approval
	if err := res.DecodeJSON(&out); err != nil {
		return nil, res, err
	}
	return &out, res, nil
}
