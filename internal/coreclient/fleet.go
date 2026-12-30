package coreclient

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
)

const (
	PathWorkspaceFleetsTmpl     = "/v1/workspaces/%s/fleets"
	PathWorkspaceFleetTmpl      = "/v1/workspaces/%s/fleets/%s"
	PathWorkspaceFleetAbortTmpl = "/v1/workspaces/%s/fleets/%s:abort"
)

// FleetList is Core's FleetList envelope. NextCursor is a pointer so Core's
// explicit null is preserved in machine output.
type FleetList struct {
	Items         []Fleet `json:"items" yaml:"items"`
	NextCursor    *string `json:"nextCursor" yaml:"nextCursor"`
	TotalEstimate int     `json:"totalEstimate" yaml:"totalEstimate"`
}

// Fleet is Core's AgentFleet view. Placement stays open-ended because the
// Fleet CRD owns its schema; the fields the CLI renders are typed.
type Fleet struct {
	Name            string            `json:"name" yaml:"name"`
	Namespace       string            `json:"namespace" yaml:"namespace"`
	Generation      int64             `json:"generation" yaml:"generation"`
	ResourceVersion string            `json:"resourceVersion,omitempty" yaml:"resourceVersion,omitempty"`
	ReleaseRef      FleetReleaseRef   `json:"releaseRef" yaml:"releaseRef"`
	Placement       map[string]any    `json:"placement" yaml:"placement"`
	Status          FleetStatus       `json:"status" yaml:"status"`
	Annotations     map[string]string `json:"annotations,omitempty" yaml:"annotations,omitempty"`
	CreatedAt       string            `json:"createdAt,omitempty" yaml:"createdAt,omitempty"`
}

type FleetReleaseRef struct {
	Name string `json:"name" yaml:"name"`
}

type FleetStatus struct {
	ObservedGeneration int64                   `json:"observedGeneration" yaml:"observedGeneration"`
	DecisionID         string                  `json:"decisionId,omitempty" yaml:"decisionId,omitempty"`
	Conditions         []FleetCondition        `json:"conditions,omitempty" yaml:"conditions,omitempty"`
	PerCluster         []FleetPerClusterStatus `json:"perCluster,omitempty" yaml:"perCluster,omitempty"`
}

type FleetPerClusterStatus struct {
	Cluster    string           `json:"cluster" yaml:"cluster"`
	Revision   int64            `json:"revision" yaml:"revision"`
	Conditions []FleetCondition `json:"conditions,omitempty" yaml:"conditions,omitempty"`
}

type FleetCondition struct {
	Type               string `json:"type" yaml:"type"`
	Status             string `json:"status" yaml:"status"`
	ObservedGeneration int64  `json:"observedGeneration,omitempty" yaml:"observedGeneration,omitempty"`
	LastTransitionTime string `json:"lastTransitionTime,omitempty" yaml:"lastTransitionTime,omitempty"`
	Reason             string `json:"reason,omitempty" yaml:"reason,omitempty"`
	Message            string `json:"message,omitempty" yaml:"message,omitempty"`
}

func (c *Client) ListFleets(ctx context.Context, ws string) (*FleetList, error) {
	if ws == "" {
		return nil, fmt.Errorf("workspace is required for fleets")
	}
	res, err := c.Do(ctx, http.MethodGet, fmt.Sprintf(PathWorkspaceFleetsTmpl, url.PathEscape(ws)), nil, nil, "")
	if err != nil {
		return nil, err
	}
	var out FleetList
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	if out.Items == nil {
		out.Items = []Fleet{}
	}
	return &out, nil
}

func (c *Client) GetFleet(ctx context.Context, ws, name string) (*Fleet, error) {
	if ws == "" {
		return nil, fmt.Errorf("workspace is required for fleets")
	}
	if name == "" {
		return nil, fmt.Errorf("fleet name is required")
	}
	res, err := c.Do(ctx, http.MethodGet, fmt.Sprintf(PathWorkspaceFleetTmpl, url.PathEscape(ws), url.PathEscape(name)), nil, nil, "")
	if err != nil {
		return nil, err
	}
	var out Fleet
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) AbortFleet(ctx context.Context, ws, name string, rollback bool) (*Fleet, error) {
	if ws == "" {
		return nil, fmt.Errorf("workspace is required for fleets")
	}
	if name == "" {
		return nil, fmt.Errorf("fleet name is required")
	}
	body := struct {
		Rollback bool `json:"rollback"`
	}{Rollback: rollback}
	res, err := c.Do(ctx, http.MethodPost, fmt.Sprintf(PathWorkspaceFleetAbortTmpl, url.PathEscape(ws), url.PathEscape(name)), nil, body, UUIDv7())
	if err != nil {
		return nil, err
	}
	var out Fleet
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}
