package coreclient

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
)

const PathWorkspaceDashboardLinksTmpl = "/v1/workspaces/%s/dashboard/links"

// DashboardLink is Core's minted Console deep-link response. Token is opaque
// to the CLI; URL is present only when Core has a console URL configured.
type DashboardLink struct {
	Token     string `json:"token" yaml:"token"`
	ExpiresAt string `json:"expiresAt" yaml:"expiresAt"`
	Workspace string `json:"workspace" yaml:"workspace"`
	View      string `json:"view" yaml:"view"`
	URL       string `json:"url,omitempty" yaml:"url,omitempty"`
}

func (c *Client) CreateDashboardLink(ctx context.Context, ws, view string) (*DashboardLink, error) {
	if ws == "" {
		return nil, fmt.Errorf("workspace is required for dashboard links")
	}
	body := struct {
		View string `json:"view"`
	}{View: view}
	res, err := c.Do(ctx, http.MethodPost, fmt.Sprintf(PathWorkspaceDashboardLinksTmpl, url.PathEscape(ws)), nil, body, UUIDv7())
	if err != nil {
		return nil, err
	}
	var out DashboardLink
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}
