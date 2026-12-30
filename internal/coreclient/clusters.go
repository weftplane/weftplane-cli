package coreclient

// Cluster registry and identity-mapping calls (design-core §5.2/§6.6): the
// PA-authenticated surface wftctl cluster/agent verbs consume. POST returns
// the one-time bootstrap token exactly once; the CLI stages it in the target
// cluster and never prints it.

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
)

const (
	// PathClusters is the cluster registry collection (GET/POST).
	PathClusters = "/v1/clusters"
	// PathClusterTmpl addresses one cluster by name (GET/DELETE).
	PathClusterTmpl = "/v1/clusters/%s"
	// PathClusterRotateTokenTmpl mints a replacement one-time token.
	PathClusterRotateTokenTmpl = "/v1/clusters/%s:rotate-token"
	// PathClusterIdentityMappingsTmpl is the per-cluster admission mapping
	// collection (design-core §4.3 iam.k8s_identity_mappings).
	PathClusterIdentityMappingsTmpl = "/v1/clusters/%s/identity_mappings"
	// PathClusterIdentityMappingTmpl addresses one mapping by k8s principal.
	PathClusterIdentityMappingTmpl = "/v1/clusters/%s/identity_mappings/%s"
)

// ClusterRegistered is the POST /v1/clusters response (Core
// clusterRegistered): the registry row plus the one-time bootstrap token,
// returned exactly once and never persisted client-side.
type ClusterRegistered struct {
	ID             string         `json:"id"`
	Name           string         `json:"name"`
	Status         string         `json:"status"`
	Labels         map[string]any `json:"labels,omitempty"`
	BootstrapToken string         `json:"bootstrapToken"`
	CreatedAt      string         `json:"createdAt"`
}

// ClusterSummary is one cluster row (Core clusterSummary): registry state
// plus the agent connection facts surfaced by list/status. Core's list
// response is a bare array whose rows carry id/name/status/lastSeen (lastSeen
// is nullable); detail adds labels/createdAt.
type ClusterSummary struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	Status     string         `json:"status"`
	Labels     map[string]any `json:"labels,omitempty"`
	LastSeenAt string         `json:"lastSeen"`
	CreatedAt  string         `json:"createdAt,omitempty"`
}

// ClusterList is the envelope the CLI exposes for GET /v1/clusters. Core
// serves a bare JSON array (no cursor envelope), so ListClusters wraps the
// decoded rows here to keep callers on .Items.
type ClusterList struct {
	Items      []ClusterSummary `json:"items"`
	NextCursor string           `json:"nextCursor,omitempty"`
}

// RotateClusterTokenResponse is the POST /v1/clusters/{name}:rotate-token
// response: a replacement one-time token, shown once.
type RotateClusterTokenResponse struct {
	BootstrapToken string `json:"bootstrapToken"`
	ExpiresAt      string `json:"expiresAt,omitempty"`
}

// IdentityMapping is one iam.k8s_identity_mappings row. PrincipalID is
// nullable: a null mapping is an explicit deny row.
type IdentityMapping struct {
	ClusterName  string  `json:"clusterName"`
	K8sPrincipal string  `json:"k8sPrincipal"`
	PrincipalID  *string `json:"principalId"`
	CreatedBy    string  `json:"createdBy,omitempty"`
	CreatedAt    string  `json:"createdAt,omitempty"`
}

// IdentityMappingList is the envelope the CLI exposes for the mapping
// collection. Core serves a bare JSON array, so ListIdentityMappings wraps
// the decoded rows here to keep callers on .Items.
type IdentityMappingList struct {
	Items      []IdentityMapping `json:"items"`
	NextCursor string            `json:"nextCursor,omitempty"`
}

// CreateCluster registers a workload cluster (POST /v1/clusters). When
// workspace is non-empty it is sent as ?workspace=<name> so Core scopes
// maxClusters quota to that workspace; an empty workspace preserves the
// single-workspace request. The response carries the one-time bootstrap token.
func (c *Client) CreateCluster(ctx context.Context, name string, labels map[string]string, workspace string) (*ClusterRegistered, error) {
	body := map[string]any{"name": name}
	if len(labels) > 0 {
		body["labels"] = labels
	}
	var query url.Values
	if workspace != "" {
		query = url.Values{"workspace": {workspace}}
	}
	res, err := c.Do(ctx, http.MethodPost, PathClusters, query, body, UUIDv7())
	if err != nil {
		return nil, err
	}
	var out ClusterRegistered
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListClusters lists every non-revoked cluster (GET /v1/clusters).
func (c *Client) ListClusters(ctx context.Context) (*ClusterList, error) {
	res, err := c.Do(ctx, http.MethodGet, PathClusters, nil, nil, "")
	if err != nil {
		return nil, err
	}
	var rows []ClusterSummary
	if err := res.DecodeJSON(&rows); err != nil {
		return nil, err
	}
	return &ClusterList{Items: rows}, nil
}

// GetCluster reads one cluster by name (GET /v1/clusters/{name}).
func (c *Client) GetCluster(ctx context.Context, name string) (*ClusterSummary, error) {
	res, err := c.Do(ctx, http.MethodGet, fmt.Sprintf(PathClusterTmpl, url.PathEscape(name)), nil, nil, "")
	if err != nil {
		return nil, err
	}
	var out ClusterSummary
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteCluster retires a cluster and revokes its agent cert plus every
// bootstrap token (DELETE /v1/clusters/{name}).
func (c *Client) DeleteCluster(ctx context.Context, name string) error {
	_, err := c.Do(ctx, http.MethodDelete, fmt.Sprintf(PathClusterTmpl, url.PathEscape(name)), nil, nil, "")
	return err
}

// RotateClusterToken mints a replacement one-time bootstrap token
// (POST /v1/clusters/{name}:rotate-token).
func (c *Client) RotateClusterToken(ctx context.Context, name string) (*RotateClusterTokenResponse, error) {
	res, err := c.Do(ctx, http.MethodPost, fmt.Sprintf(PathClusterRotateTokenTmpl, url.PathEscape(name)), nil, nil, UUIDv7())
	if err != nil {
		return nil, err
	}
	var out RotateClusterTokenResponse
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListIdentityMappings lists the admission mappings of one cluster.
func (c *Client) ListIdentityMappings(ctx context.Context, cluster string) (*IdentityMappingList, error) {
	res, err := c.Do(ctx, http.MethodGet, fmt.Sprintf(PathClusterIdentityMappingsTmpl, url.PathEscape(cluster)), nil, nil, "")
	if err != nil {
		return nil, err
	}
	var rows []IdentityMapping
	if err := res.DecodeJSON(&rows); err != nil {
		return nil, err
	}
	return &IdentityMappingList{Items: rows}, nil
}

// CreateIdentityMapping maps a raw k8s principal to a platform user UUID.
func (c *Client) CreateIdentityMapping(ctx context.Context, cluster, principal, userID string) (*IdentityMapping, error) {
	body := map[string]string{"k8sPrincipal": principal, "principalId": userID}
	res, err := c.Do(ctx, http.MethodPost, fmt.Sprintf(PathClusterIdentityMappingsTmpl, url.PathEscape(cluster)), nil, body, UUIDv7())
	if err != nil {
		return nil, err
	}
	var out IdentityMapping
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteIdentityMapping removes one mapping by k8s principal.
func (c *Client) DeleteIdentityMapping(ctx context.Context, cluster, principal string) error {
	_, err := c.Do(ctx, http.MethodDelete,
		fmt.Sprintf(PathClusterIdentityMappingTmpl, url.PathEscape(cluster), url.PathEscape(principal)), nil, nil, "")
	return err
}
