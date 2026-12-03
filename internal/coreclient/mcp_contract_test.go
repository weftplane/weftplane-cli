package coreclient

// Contract drift test: the hand-written mcp DeployRequest wire
// shape is pinned byte-for-byte against core's request shape (weftplane-core
// handlers_release.go deployRequest.mcp + operator api/v1alpha1
// MCPArtifactSpec json tags). A json-tag or shape change fails here; the
// fixture is then re-pinned consciously against the new wire shape — same
// lesson as the lens contract pin (mirrors without a drift test rot silently).

import (
	"encoding/json"
	"testing"
)

const mcpDeployRequestGolden = `{"project":"nsa","name":"weather","artifact":{"type":"mcp","name":"weather","digest":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},"mcp":{"source":{"image":{"repository":"reg.example/a/b","digest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","command":["run"],"args":["-y"],"port":8080}},"transport":"streamable-http","description":"Weather MCP server","capabilities":["tools"],"tools":[{"name":"get_forecast","description":"Forecast lookup"}]}}`

func TestMCPDeployRequestWireShape(t *testing.T) {
	req := DeployRequest{
		Project: "nsa",
		Name:    "weather",
		Artifact: DeployArtifact{
			Type:   "mcp",
			Name:   "weather",
			Digest: "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		},
		MCP: &MCPArtifactSpec{
			Source: MCPSource{
				Image: &MCPImageSource{
					Repository: "reg.example/a/b",
					Digest:     "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
					Command:    []string{"run"},
					Args:       []string{"-y"},
					Port:       8080,
				},
			},
			Transport:    "streamable-http",
			Description:  "Weather MCP server",
			Capabilities: []string{"tools"},
			Tools:        []MCPTool{{Name: "get_forecast", Description: "Forecast lookup"}},
		},
	}
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != mcpDeployRequestGolden {
		t.Fatalf("mcp deploy wire shape drifted from the pinned contract:\n got: %s\nwant: %s", b, mcpDeployRequestGolden)
	}
}

// The agent path must never carry an mcp block, and an mcp source block must
// omit the two sources it does not use (exactly-one on the wire).
func TestDeployRequestOmitsUnusedSurface(t *testing.T) {
	agent, err := json.Marshal(DeployRequest{Project: "nsa", Name: "demo"})
	if err != nil {
		t.Fatal(err)
	}
	if string(agent) != `{"project":"nsa","name":"demo","artifact":{"type":"","name":""}}` {
		t.Fatalf("agent deploy body carries unexpected surface: %s", agent)
	}
	mcp, err := json.Marshal(MCPArtifactSpec{
		Source:    MCPSource{Remote: &MCPRemoteSource{URL: "https://mcp.example.net"}},
		Transport: "streamable-http",
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(mcp) != `{"source":{"remote":{"url":"https://mcp.example.net"}},"transport":"streamable-http"}` {
		t.Fatalf("mcp source block does not omit unused sources: %s", mcp)
	}
}
