package coreclient

// IAM administration surface (design-cli §5.2 iam; Core C1 §5.2): workspace,
// project, role-binding, service-account, and api-token operations. Wire
// shapes are Core's openapi (Workspace/Project/RoleBinding/ServiceAccount/
// ApiToken*); the CLI never decides authorization.

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

const (
	PathWorkspaceTmpl            = "/v1/workspaces/%s"
	PathWorkspaceRoleBindingTmpl = "/v1/workspaces/%s/role_bindings/%s"
	PathProjectRoleBindingsTmpl  = "/v1/workspaces/%s/projects/%s/role_bindings"
	PathProjectRoleBindingTmpl   = "/v1/workspaces/%s/projects/%s/role_bindings/%s"
	PathPlatformRoleBindings     = "/v1/platform/role_bindings"
	PathPlatformRoleBindingTmpl  = "/v1/platform/role_bindings/%s"
	PathServiceAccountsTmpl      = "/v1/workspaces/%s/service_accounts"
	PathServiceAccountTokensTmpl = "/v1/workspaces/%s/service_accounts/%s/tokens"
	PathServiceAccountTokenTmpl  = "/v1/workspaces/%s/service_accounts/%s/tokens/%s"
)

func pathEsc(s string) string { return url.PathEscape(s) }

// WorkspaceCreate is the openapi WorkspaceCreate body.
type WorkspaceCreate struct {
	Name        string         `json:"name"`
	DisplayName string         `json:"displayName,omitempty"`
	Quota       map[string]int `json:"quota,omitempty"`
}

// WorkspaceList is the cursor envelope for GET /v1/workspaces.
type WorkspaceList struct {
	Items         []Workspace `json:"items"`
	NextCursor    string      `json:"nextCursor,omitempty"`
	TotalEstimate int         `json:"totalEstimate,omitempty"`
}

// CreateWorkspaceWithOptions creates a workspace with the optional display
// name and quota fields.
func (c *Client) CreateWorkspaceWithOptions(ctx context.Context, req WorkspaceCreate) (*Workspace, error) {
	res, err := c.Do(ctx, http.MethodPost, PathWorkspaces, nil, req, UUIDv7())
	if err != nil {
		return nil, err
	}
	var out Workspace
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListWorkspaces lists workspaces visible to the caller (PA has all).
func (c *Client) ListWorkspaces(ctx context.Context, cursor string, limit int) (*WorkspaceList, error) {
	q := url.Values{}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	res, err := c.Do(ctx, http.MethodGet, PathWorkspaces, q, nil, "")
	if err != nil {
		return nil, err
	}
	var out WorkspaceList
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RoleBindingCreate is the openapi RoleBindingCreate body.
type RoleBindingCreate struct {
	Scope    string  `json:"scope"`
	Project  string  `json:"project,omitempty"`
	Resource string  `json:"resource,omitempty"`
	Role     RoleRef `json:"role"`
	Subject  Subject `json:"subject"`
}

// RoleBindingList is the cursor envelope for role-binding list routes.
type RoleBindingList struct {
	Items         []RoleBinding `json:"items"`
	NextCursor    string        `json:"nextCursor,omitempty"`
	TotalEstimate int           `json:"totalEstimate,omitempty"`
}

func (c *Client) listRoleBindings(ctx context.Context, path, cursor string, limit int) (*RoleBindingList, error) {
	q := url.Values{}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	res, err := c.Do(ctx, http.MethodGet, path, q, nil, "")
	if err != nil {
		return nil, err
	}
	var out RoleBindingList
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// PlatformRoleBindings lists platform-scoped bindings (PA).
func (c *Client) PlatformRoleBindings(ctx context.Context, cursor string, limit int) (*RoleBindingList, error) {
	return c.listRoleBindings(ctx, PathPlatformRoleBindings, cursor, limit)
}

// WorkspaceRoleBindingsPage lists workspace-scoped bindings.
func (c *Client) WorkspaceRoleBindingsPage(ctx context.Context, ws, cursor string, limit int) (*RoleBindingList, error) {
	return c.listRoleBindings(ctx, fmt.Sprintf(PathWorkspaceRoleBindingsTmpl, pathEsc(ws)), cursor, limit)
}

// ProjectRoleBindings lists project- and resource-scoped bindings for a project.
func (c *Client) ProjectRoleBindings(ctx context.Context, ws, project, cursor string, limit int) (*RoleBindingList, error) {
	return c.listRoleBindings(ctx, fmt.Sprintf(PathProjectRoleBindingsTmpl, pathEsc(ws), pathEsc(project)), cursor, limit)
}

// GrantRoleBinding creates a role binding at the scope's C1 route:
// platform → /v1/platform/role_bindings; workspace → workspace role_bindings;
// project/resource → project role_bindings (the project path anchors both).
func (c *Client) GrantRoleBinding(ctx context.Context, ws, project string, req RoleBindingCreate) (*RoleBinding, error) {
	var path string
	body := req
	switch req.Scope {
	case "platform":
		path = PathPlatformRoleBindings
	case "workspace":
		path = fmt.Sprintf(PathWorkspaceRoleBindingsTmpl, pathEsc(ws))
	case "project", "resource":
		path = fmt.Sprintf(PathProjectRoleBindingsTmpl, pathEsc(ws), pathEsc(project))
		body.Project = ""
	default:
		return nil, fmt.Errorf("unknown role binding scope %q", req.Scope)
	}
	res, err := c.Do(ctx, http.MethodPost, path, nil, body, UUIDv7())
	if err != nil {
		return nil, err
	}
	var out RoleBinding
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteRoleBinding deletes a binding at the route matching its scope.
func (c *Client) DeleteRoleBinding(ctx context.Context, scope, ws, project, bindingID string) error {
	var path string
	switch scope {
	case "platform":
		path = fmt.Sprintf(PathPlatformRoleBindingTmpl, pathEsc(bindingID))
	case "workspace":
		path = fmt.Sprintf(PathWorkspaceRoleBindingTmpl, pathEsc(ws), pathEsc(bindingID))
	case "project", "resource":
		path = fmt.Sprintf(PathProjectRoleBindingTmpl, pathEsc(ws), pathEsc(project), pathEsc(bindingID))
	default:
		return fmt.Errorf("unknown role binding scope %q", scope)
	}
	_, err := c.Do(ctx, http.MethodDelete, path, nil, nil, UUIDv7())
	return err
}

// ServiceAccount is the openapi ServiceAccount view.
type ServiceAccount struct {
	ID          string  `json:"id"`
	WorkspaceID string  `json:"workspaceId,omitempty"`
	Name        string  `json:"name"`
	Description string  `json:"description,omitempty"`
	Status      string  `json:"status,omitempty"`
	LastUsedAt  *string `json:"lastUsedAt,omitempty"`
	CreatedAt   string  `json:"createdAt,omitempty"`
}

// ServiceAccountList is the cursor envelope for service-account list.
type ServiceAccountList struct {
	Items         []ServiceAccount `json:"items"`
	NextCursor    string           `json:"nextCursor,omitempty"`
	TotalEstimate int              `json:"totalEstimate,omitempty"`
}

// CreateServiceAccount creates a workspace service account (no default
// bindings — least privilege, Core §5.2).
func (c *Client) CreateServiceAccount(ctx context.Context, ws, name, description string) (*ServiceAccount, error) {
	body := map[string]any{"name": name}
	if description != "" {
		body["description"] = description
	}
	res, err := c.Do(ctx, http.MethodPost, fmt.Sprintf(PathServiceAccountsTmpl, pathEsc(ws)), nil, body, UUIDv7())
	if err != nil {
		return nil, err
	}
	var out ServiceAccount
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListServiceAccounts lists workspace service accounts.
func (c *Client) ListServiceAccounts(ctx context.Context, ws, cursor string, limit int) (*ServiceAccountList, error) {
	q := url.Values{}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	res, err := c.Do(ctx, http.MethodGet, fmt.Sprintf(PathServiceAccountsTmpl, pathEsc(ws)), q, nil, "")
	if err != nil {
		return nil, err
	}
	var out ServiceAccountList
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// APIToken is one list row (metadata only — never the secret).
type APIToken struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	TokenPrefix string  `json:"tokenPrefix"`
	ExpiresAt   string  `json:"expiresAt,omitempty"`
	LastUsedAt  *string `json:"lastUsedAt"`
	CreatedAt   string  `json:"createdAt,omitempty"`
}

// APITokenCreated is the create response: token is returned exactly once.
type APITokenCreated struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	TokenPrefix string `json:"tokenPrefix"`
	Token       string `json:"token"`
	ExpiresAt   string `json:"expiresAt"`
	CreatedAt   string `json:"createdAt,omitempty"`
}

// APITokenList is the cursor envelope for token list.
type APITokenList struct {
	Items         []APIToken `json:"items"`
	NextCursor    string     `json:"nextCursor,omitempty"`
	TotalEstimate int        `json:"totalEstimate,omitempty"`
}

// CreateAPIToken mints a token for a service account. expiresAt is optional
// on the wire (Core defaults to 90 d and enforces the 365 d cap).
func (c *Client) CreateAPIToken(ctx context.Context, ws, saID, name string, expiresAt *time.Time) (*APITokenCreated, error) {
	body := map[string]any{"name": name}
	if expiresAt != nil {
		body["expiresAt"] = expiresAt.UTC().Format(time.RFC3339)
	}
	res, err := c.Do(ctx, http.MethodPost, fmt.Sprintf(PathServiceAccountTokensTmpl, pathEsc(ws), pathEsc(saID)), nil, body, UUIDv7())
	if err != nil {
		return nil, err
	}
	var out APITokenCreated
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ListAPITokens lists token metadata for a service account.
func (c *Client) ListAPITokens(ctx context.Context, ws, saID, cursor string, limit int) (*APITokenList, error) {
	q := url.Values{}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	res, err := c.Do(ctx, http.MethodGet, fmt.Sprintf(PathServiceAccountTokensTmpl, pathEsc(ws), pathEsc(saID)), q, nil, "")
	if err != nil {
		return nil, err
	}
	var out APITokenList
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RevokeAPIToken revokes one token (Core DELETE is idempotent).
func (c *Client) RevokeAPIToken(ctx context.Context, ws, saID, tokenID string) error {
	_, err := c.Do(ctx, http.MethodDelete, fmt.Sprintf(PathServiceAccountTokenTmpl, pathEsc(ws), pathEsc(saID), pathEsc(tokenID)), nil, nil, UUIDv7())
	return err
}
