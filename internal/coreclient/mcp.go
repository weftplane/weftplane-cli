package coreclient

// C-3 MCP deploy surface: the caller-supplied MCPArtifactSpec rides the
// deploy body (json "mcp") — core does not derive the source from the
// registry (the descriptor's container field is repo:tag free text, no
// digest). The spec types mirror the operator CRD json tags exactly
// (weftplane-operator api/v1alpha1 MCPArtifactSpec); surfaces the CLI does
// not expose (headersFrom/resources/expose/argsFrom) stay off the wire, and
// the 201 render's mcp block is carried verbatim so admission defaults
// (expose, resources) are never dropped by a partial decode.

import (
	"encoding/json"
)

// MCPImageSource is a containerized MCP server (deployed in-cluster).
type MCPImageSource struct {
	// Repository is <registry-host>/<path> (OCI distribution grammar).
	Repository string `json:"repository"`
	// Digest is the resolved manifest digest (sha256:<64 hex>) — resolved
	// by the CLI from the container reference's tag.
	Digest  string   `json:"digest"`
	Command []string `json:"command,omitempty"`
	Args    []string `json:"args,omitempty"`
	// Port 0 = absent on the wire; the CRD structural default (8080)
	// applies at admission.
	Port int32 `json:"port"`
}

// MCPRemoteSource is a remote MCP over HTTPS — referenced only, never
// deployed.
type MCPRemoteSource struct {
	URL string `json:"url"`
}

// MCPStdioSource is a local-process MCP — resolved inside the agent's pod
// by the runtime.
type MCPStdioSource struct {
	Command []string `json:"command,omitempty"`
	Args    []string `json:"args,omitempty"`
}

// MCPSource is exactly one of image | remote | stdio (CEL-enforced
// server-side; the CLI does not duplicate the rule).
type MCPSource struct {
	Image  *MCPImageSource  `json:"image,omitempty"`
	Remote *MCPRemoteSource `json:"remote,omitempty"`
	Stdio  *MCPStdioSource  `json:"stdio,omitempty"`
}

// MCPTool is one informational tool entry (allowlist source for
// AgentDefinition.tools).
type MCPTool struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// MCPArtifactSpec mirrors the operator CRD spec (json tags exact).
type MCPArtifactSpec struct {
	Source       MCPSource `json:"source"`
	Transport    string    `json:"transport"`
	Description  string    `json:"description,omitempty"`
	Capabilities []string  `json:"capabilities,omitempty"`
	Tools        []MCPTool `json:"tools,omitempty"`
}

// DeployParked is the 202 awaiting_approval body (§6.4 park seam): the CR
// holds the desired state and the named decision gates resume — Gate's
// controller flips the policy condition, never a decide-response.
type DeployParked struct {
	State      string   `json:"state"`
	DecisionID string   `json:"decisionId"`
	RuleIDs    []string `json:"ruleIds,omitempty"`
}

// MCPReleaseArtifact is the 201 MCP render's artifact view: the pin digest
// is the image digest for image sources and the descriptor bundle digest
// otherwise (C-3 annotation set).
type MCPReleaseArtifact struct {
	Type                 string         `json:"type"`
	Name                 string         `json:"name"`
	Digest               string         `json:"digest,omitempty"`
	DescriptorDigest     string         `json:"descriptorDigest,omitempty"`
	DescriptorRepository string         `json:"descriptorRepository,omitempty"`
	Verification         map[string]any `json:"verification,omitempty"`
}

// MCPRelease is the 201 render for a type=mcp deploy (renderMCPArtifact).
// MCP is verbatim: the render is the stored CRD spec, which carries
// admission defaults the CLI never sends.
type MCPRelease struct {
	ID              string             `json:"id"`
	Name            string             `json:"name"`
	Namespace       string             `json:"namespace"`
	Workspace       string             `json:"workspace"`
	Project         string             `json:"project"`
	Artifact        MCPReleaseArtifact `json:"artifact"`
	MCP             json.RawMessage    `json:"mcp"`
	ResourceVersion string             `json:"resourceVersion,omitempty"`
	Conditions      []Condition        `json:"conditions,omitempty"`
	CreatedAt       string             `json:"createdAt"`
}

func decodeParked(res *Result) (*DeployParked, *Result, error) {
	var parked DeployParked
	if err := json.Unmarshal(res.Body, &parked); err != nil {
		return nil, res, err
	}
	return &parked, res, nil
}
