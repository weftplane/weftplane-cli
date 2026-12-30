package render

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
)

const (
	kagentGroup   = "api.kagent.dev"
	kagentVersion = "v1alpha3"
)

var providerEnum = map[string]bool{
	"Anthropic":         true,
	"OpenAI":            true,
	"AzureOpenAI":       true,
	"Ollama":            true,
	"Gemini":            true,
	"GeminiVertexAI":    true,
	"AnthropicVertexAI": true,
	"Bedrock":           true,
	"SAPAICore":         true,
	"Foundry":           true,
	"Mistral":           true,
}

func renderKagent(in *Input, opts Options) ([]Child, error) {
	if in.Definition == nil {
		return nil, fmt.Errorf("bundle-embedded definitions are not supported by the kagent adapter yet (definition seam open, M3b)")
	}
	if len(in.Release.Spec.Values) > 0 {
		return nil, fmt.Errorf("release values are not supported by the kagent adapter; drop the values or use the custom-agent adapter")
	}
	ns := in.Release.Namespace
	mcpByName := make(map[string]MCPArtifact, len(in.MCPServers))
	for _, m := range in.MCPServers {
		mcpByName[m.Name] = m
	}

	modelConfigs := map[string]*unstructured.Unstructured{}
	modelConfigBaseURLs := map[string]string{}
	modelConfigFor := func(def *AgentDefinition) (string, error) {
		p := def.Spec.ModelProfile
		if p.Provider != "Gateway" && !providerEnum[p.Provider] {
			return "", fmt.Errorf("model provider %q is not mapped by the kagent adapter (§5.3: never silently map)", p.Provider)
		}
		if len(p.Parameters) > 0 {
			return "", fmt.Errorf("modelProfile.parameters are not mapped by the kagent adapter; kagent parameters are typed per-provider and unmapped keys fail closed (D-op-05)")
		}
		name := modelConfigName(p, in.Release.Spec.Artifact.Digest, in.Release.Name)
		if prev, ok := modelConfigBaseURLs[name]; ok {
			if prev != p.BaseURL {
				return "", fmt.Errorf("model config name collision: provider %q model %q profiles differ in baseUrl but hash to %s", p.Provider, p.Model, name)
			}
			return name, nil
		}
		blockKey, block, err := providerBlock(p, opts.GatewayEndpoint)
		if err != nil {
			return "", err
		}
		modelConfigBaseURLs[name] = p.BaseURL
		modelConfigs[name] = modelConfigObject(name, ns, in.Release.Name, p, renderedProvider(p), blockKey, block)
		return name, nil
	}

	if err := requireInlineInstructions(in.Definition); err != nil {
		return nil, err
	}
	mcName, err := modelConfigFor(in.Definition)
	if err != nil {
		return nil, err
	}
	mcpTools, err := mcpToolEntries(in.Definition, mcpByName)
	if err != nil {
		return nil, err
	}
	skills, err := skillEntries(in.Definition, in.Skills)
	if err != nil {
		return nil, err
	}
	subNames := make([]string, 0, len(in.Definition.Spec.SubAgents))
	for _, sa := range in.Definition.Spec.SubAgents {
		subNames = append(subNames, sa.Name)
	}
	sort.Strings(subNames)

	defs := make([]*AgentDefinition, 0, len(subNames)+1)
	defs = append(defs, in.Definition)
	for _, name := range subNames {
		sub, ok := in.SubDefs[name]
		if !ok {
			return nil, fmt.Errorf("sub-agent agentdefinition %q not pre-fetched", name)
		}
		defs = append(defs, sub)
	}
	cfgName := promptConfigMapName(in.Release.Name)
	cfgData, err := promptData(defs, in.Prompts)
	if err != nil {
		return nil, err
	}

	tools := append(mcpTools, subAgentEntries(in.Definition, in.Release.Name)...)
	inline := map[string]interface{}{
		"systemPrompt": *in.Definition.Spec.Instructions.Inline,
		"modelConfig":  map[string]interface{}{"name": mcName, "namespace": ns},
	}
	if in.Definition.Spec.Description != "" {
		inline["description"] = in.Definition.Spec.Description
	}
	if raw := in.Definition.Spec.OutputSchema; raw != nil && len(raw.Raw) > 0 {
		var decoded interface{}
		if err := json.Unmarshal(raw.Raw, &decoded); err != nil {
			return nil, fmt.Errorf("decode output schema: %w", err)
		}
		inline["outputSchema"] = decoded
	}
	if len(tools) > 0 {
		inline["tools"] = tools
	}
	if len(skills) > 0 {
		inline["skills"] = skills
	}
	if len(in.Definition.Spec.Prompts) > 0 {
		inline["promptTemplate"] = map[string]interface{}{"dataSources": promptSources(cfgName)}
	}
	agent := newKagentObject("Agent")
	agent.SetName("wp-" + in.Release.Name)
	agent.SetNamespace(ns)
	agent.Object["spec"] = map[string]interface{}{
		"harnessRef": map[string]interface{}{"name": opts.HarnessName},
		"template":   map[string]interface{}{"inline": inline},
	}

	children := []Child{agent}

	sorted := make([]MCPArtifact, len(in.MCPServers))
	copy(sorted, in.MCPServers)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	for _, m := range sorted {
		obj, err := remoteMCPServerObject(m, ns)
		if err != nil {
			return nil, err
		}
		children = append(children, obj)
	}

	for _, name := range subNames {
		at, err := renderKagentTemplate(name, in, mcpByName, modelConfigFor)
		if err != nil {
			return nil, err
		}
		children = append(children, at)
	}

	for _, name := range sortedModelConfigNames(modelConfigs) {
		children = append(children, modelConfigs[name])
	}

	if len(cfgData) > 0 {
		children = append(children, &corev1.ConfigMap{
			TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"},
			ObjectMeta: metav1.ObjectMeta{Name: cfgName, Namespace: ns, Labels: kagentChildLabels()},
			Data:       cfgData,
		})
	}
	return children, nil
}

func renderKagentTemplate(subName string, in *Input, mcpByName map[string]MCPArtifact, modelConfigFor func(*AgentDefinition) (string, error)) (*unstructured.Unstructured, error) {
	sub, ok := in.SubDefs[subName]
	if !ok {
		return nil, fmt.Errorf("sub-agent agentdefinition %q not pre-fetched", subName)
	}
	if len(sub.Spec.SubAgents) > 0 {
		return nil, fmt.Errorf("sub-agent %q declares nested sub-agents; the kagent adapter renders one level (M2)", subName)
	}
	if err := requireInlineInstructions(sub); err != nil {
		return nil, fmt.Errorf("sub-agent %q: %w", subName, err)
	}
	mcName, err := modelConfigFor(sub)
	if err != nil {
		return nil, fmt.Errorf("sub-agent %q: %w", subName, err)
	}
	tools, err := mcpToolEntries(sub, mcpByName)
	if err != nil {
		return nil, fmt.Errorf("sub-agent %q: %w", subName, err)
	}
	skills, err := skillEntries(sub, in.Skills)
	if err != nil {
		return nil, fmt.Errorf("sub-agent %q: %w", subName, err)
	}
	at := newKagentObject("AgentTemplate")
	at.SetName(agentTemplateName(in.Release.Name, subName))
	at.SetNamespace(in.Release.Namespace)
	spec := map[string]interface{}{
		"systemPrompt": *sub.Spec.Instructions.Inline,
		"modelConfig":  map[string]interface{}{"name": mcName, "namespace": in.Release.Namespace},
	}
	if sub.Spec.Description != "" {
		spec["description"] = sub.Spec.Description
	}
	if len(tools) > 0 {
		spec["tools"] = tools
	}
	if len(skills) > 0 {
		spec["skills"] = skills
	}
	if len(sub.Spec.Prompts) > 0 {
		spec["promptTemplate"] = map[string]interface{}{"dataSources": promptSources(promptConfigMapName(in.Release.Name))}
	}
	at.Object["spec"] = spec
	return at, nil
}

func requireInlineInstructions(def *AgentDefinition) error {
	if def.Spec.Instructions.Inline == nil {
		return fmt.Errorf("kagent rendering requires inline instructions (configMapRef is resolved by the controller; artifactRef has no kagent mapping in M2)")
	}
	return nil
}

func newKagentObject(kind string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{}
	u.SetGroupVersionKind(schema.GroupVersionKind{Group: kagentGroup, Version: kagentVersion, Kind: kind})
	u.SetLabels(kagentChildLabels())
	return u
}

func kagentChildLabels() map[string]string {
	return map[string]string{
		"app.kubernetes.io/managed-by": "weftplane-operator",
		"agents.weftplane.io/kind":     "agent",
	}
}

func modelConfigName(p ModelProfile, artifactDigest, releaseName string) string {
	input := p.Provider + "\n" + p.Model + "\n" + artifactDigest
	if p.Provider == "Gateway" {
		input += "\n" + releaseName
	}
	sum := sha256.Sum256([]byte(input))
	return "wp-mc-" + hex.EncodeToString(sum[:4])
}

func providerBlock(p ModelProfile, gatewayEndpoint string) (string, map[string]interface{}, error) {
	switch p.Provider {
	case "Gateway":
		if gatewayEndpoint == "" {
			return "", nil, fmt.Errorf("provider Gateway requires the chart value adapters.kagent.gatewayEndpoint, which is unset; the operator will not guess an endpoint (§5.3 rule 1)")
		}
		if p.APIKeySecretRef != nil {
			return "", nil, fmt.Errorf("provider Gateway holds provider keys at the Gateway (D10); drop ModelProfile.apiKeySecretRef or declare the provider directly")
		}
		if p.BaseURL != "" {
			return "", nil, fmt.Errorf("provider Gateway routes through the chart-configured gatewayEndpoint; ModelProfile.baseUrl would be silently dropped")
		}
		return "openAI", map[string]interface{}{"baseUrl": gatewayEndpoint}, nil
	case "OpenAI":
		return optionalBaseURL(p, "openAI", "baseUrl")
	case "Anthropic":
		return optionalBaseURL(p, "anthropic", "baseUrl")
	case "Gemini":
		return optionalBaseURL(p, "gemini", "baseUrl")
	case "Mistral":
		return optionalBaseURL(p, "mistral", "baseUrl")
	case "Ollama":
		return optionalBaseURL(p, "ollama", "host")
	case "AzureOpenAI":
		if p.BaseURL == "" {
			return "", nil, fmt.Errorf("provider AzureOpenAI requires ModelProfile.baseUrl (kagent azureOpenAI.azureEndpoint is required)")
		}
		return "azureOpenAI", map[string]interface{}{"azureEndpoint": p.BaseURL, "apiFormat": "responses"}, nil
	case "SAPAICore":
		if p.BaseURL == "" {
			return "", nil, fmt.Errorf("provider SAPAICore requires ModelProfile.baseUrl (kagent sapAICore.baseUrl is required)")
		}
		return "sapAICore", map[string]interface{}{"baseUrl": p.BaseURL}, nil
	default:
		return "", nil, fmt.Errorf("provider %s requires kagent config fields ModelProfile does not carry; no valid ModelConfig is renderable", p.Provider)
	}
}

func renderedProvider(p ModelProfile) string {
	if p.Provider == "Gateway" {
		return "OpenAI"
	}
	return p.Provider
}

func optionalBaseURL(p ModelProfile, block, field string) (string, map[string]interface{}, error) {
	if p.BaseURL == "" {
		return "", nil, nil
	}
	return block, map[string]interface{}{field: p.BaseURL}, nil
}

func modelConfigObject(name, ns, releaseName string, p ModelProfile, provider, blockKey string, block map[string]interface{}) *unstructured.Unstructured {
	spec := map[string]interface{}{"provider": provider, "model": p.Model}
	if block != nil {
		spec[blockKey] = block
	}
	if p.Provider == "Gateway" {
		spec["apiKeySecret"] = leaseSecretName(releaseName)
		spec["apiKeySecretKey"] = leaseTokenKey
	} else if p.APIKeySecretRef != nil {
		spec["apiKeySecret"] = p.APIKeySecretRef.Name
		spec["apiKeySecretKey"] = p.APIKeySecretRef.Key
	}
	mc := newKagentObject("ModelConfig")
	mc.SetName(name)
	mc.SetNamespace(ns)
	mc.Object["spec"] = spec
	return mc
}

func mcpToolEntries(def *AgentDefinition, mcpByName map[string]MCPArtifact) ([]interface{}, error) {
	type entry struct {
		server string
		tools  []string
	}
	entries := make([]entry, 0, len(def.Spec.Tools))
	for _, tr := range def.Spec.Tools {
		if _, ok := mcpByName[tr.MCPRef.Name]; !ok {
			return nil, fmt.Errorf("referenced MCPArtifact %q not pre-fetched", tr.MCPRef.Name)
		}
		entries = append(entries, entry{server: tr.MCPRef.Name, tools: tr.Tools})
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].server < entries[j].server })
	out := make([]interface{}, 0, len(entries))
	for _, e := range entries {
		mcp := map[string]interface{}{
			"server": map[string]interface{}{"kind": "RemoteMCPServer", "name": e.server},
		}
		if len(e.tools) > 0 {
			mcp["tools"] = stringSlice(e.tools)
		}
		out = append(out, map[string]interface{}{"mcp": mcp})
	}
	return out, nil
}

func stringSlice(ss []string) []interface{} {
	out := make([]interface{}, len(ss))
	for i, s := range ss {
		out[i] = s
	}
	return out
}

func subAgentEntries(def *AgentDefinition, releaseName string) []interface{} {
	names := make([]string, 0, len(def.Spec.SubAgents))
	for _, sa := range def.Spec.SubAgents {
		names = append(names, sa.Name)
	}
	sort.Strings(names)
	out := make([]interface{}, 0, len(names))
	for _, n := range names {
		out = append(out, map[string]interface{}{
			"subAgent": map[string]interface{}{
				"name":        n,
				"description": "Weftplane-managed sub-agent " + n,
				"templateRef": map[string]interface{}{"name": agentTemplateName(releaseName, n)},
			},
		})
	}
	return out
}

func skillEntries(def *AgentDefinition, skills map[string]*AgentSkill) ([]interface{}, error) {
	type entry struct {
		name string
		oci  string
	}
	entries := make([]entry, 0, len(def.Spec.Skills))
	for _, pr := range def.Spec.Skills {
		skill := skills[pr.Ref.Name]
		if skill == nil {
			return nil, fmt.Errorf("referenced AgentSkill %q not pre-fetched", pr.Ref.Name)
		}
		art := skill.Spec.Source.Artifact
		if art == nil {
			return nil, fmt.Errorf("inline skill %q has no OCI artifact; kagent requires digest-pinned sources", pr.Ref.Name)
		}
		if art.Digest != pr.Ref.Digest {
			return nil, fmt.Errorf("skill %q artifact digest %s does not match pinned digest %s", pr.Ref.Name, art.Digest, pr.Ref.Digest)
		}
		entries = append(entries, entry{name: pr.Ref.Name, oci: art.Repository + "@" + art.Digest})
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
	out := make([]interface{}, 0, len(entries))
	for _, e := range entries {
		out = append(out, map[string]interface{}{
			"name": e.name,
			"source": map[string]interface{}{
				"artifact": map[string]interface{}{"oci": e.oci},
			},
		})
	}
	return out, nil
}

func promptData(defs []*AgentDefinition, prompts map[string]*AgentPrompt) (map[string]string, error) {
	data := map[string]string{}
	for _, def := range defs {
		for _, pr := range def.Spec.Prompts {
			p := prompts[pr.Ref.Name]
			if p == nil {
				return nil, fmt.Errorf("referenced AgentPrompt %q not pre-fetched", pr.Ref.Name)
			}
			inline := p.Spec.Source.Inline
			if inline == nil {
				return nil, fmt.Errorf("prompt %q has no inline templates; kagent adapter supports inline prompts only", pr.Ref.Name)
			}
			parts := make([]string, 0, len(inline.Templates))
			for _, t := range inline.Templates {
				parts = append(parts, t.Template)
			}
			data["prompt-"+pr.Ref.Name] = strings.Join(parts, "\n")
		}
	}
	return data, nil
}

func promptConfigMapName(releaseName string) string {
	return "wp-" + releaseName + "-cfg"
}

func promptSources(cmName string) []interface{} {
	return []interface{}{map[string]interface{}{"name": cmName}}
}

func remoteMCPServerObject(m MCPArtifact, ns string) (*unstructured.Unstructured, error) {
	var protocol string
	switch m.Spec.Transport {
	case "streamable-http":
		protocol = "STREAMABLE_HTTP"
	case "sse":
		protocol = "SSE"
	default:
		return nil, fmt.Errorf("stdio MCP %q is not supported by the kagent adapter", m.Name)
	}
	var url string
	switch {
	case m.Spec.Source.Remote != nil:
		url = m.Spec.Source.Remote.URL
	case m.Spec.Source.Image != nil:
		url = fmt.Sprintf("http://%s.%s.svc:%d", m.Name, ns, m.Spec.Source.Image.Port)
	case m.Spec.Source.Stdio != nil:
		return nil, fmt.Errorf("stdio MCP %q is not supported by the kagent adapter", m.Name)
	default:
		return nil, fmt.Errorf("MCPArtifact %q has no source", m.Name)
	}
	desc := m.Spec.Description
	if desc == "" {
		desc = "weftplane-managed MCP server " + m.Name
	}
	obj := newKagentObject("RemoteMCPServer")
	obj.SetName(m.Name)
	obj.SetNamespace(ns)
	spec := map[string]interface{}{
		"protocol":    protocol,
		"url":         url,
		"description": desc,
	}
	if hf := headersFromEntries(m.Spec.HeadersFrom); len(hf) > 0 {
		spec["headersFrom"] = hf
	}
	obj.Object["spec"] = spec
	return obj, nil
}

func headersFromEntries(hs []HeaderSource) []interface{} {
	sorted := make([]HeaderSource, len(hs))
	copy(sorted, hs)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	out := make([]interface{}, 0, len(sorted))
	for _, h := range sorted {
		out = append(out, map[string]interface{}{
			"name": h.Name,
			"valueFrom": map[string]interface{}{
				"name": h.SecretKeyRef.Name,
				"key":  h.SecretKeyRef.Key,
				"type": "Secret",
			},
		})
	}
	return out
}

func agentTemplateName(releaseName, subName string) string {
	return "wp-" + releaseName + "-at-" + subName
}

func sortedModelConfigNames(m map[string]*unstructured.Unstructured) []string {
	names := make([]string, 0, len(m))
	for k := range m {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}
