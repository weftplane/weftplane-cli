package render

import (
	"encoding/json"
	"strings"
	"testing"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
)

const (
	d1 = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	d2 = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	d3 = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
	d4 = "sha256:4444444444444444444444444444444444444444444444444444444444444444"
	d5 = "sha256:5555555555555555555555555555555555555555555555555555555555555555"
)

const kagentManifest = `
apiVersion: agents.weftplane.io/v1alpha1
kind: AgentRelease
metadata:
  name: demo
  namespace: ai
spec:
  artifact:
    repository: registry.example/weftplane/agent/demo
    digest: sha256:1111111111111111111111111111111111111111111111111111111111111111
    version: 1.0.0
  definitionRef:
    name: def-main
  runtime:
    adapter: kagent
---
apiVersion: agents.weftplane.io/v1alpha1
kind: AgentDefinition
metadata:
  name: def-main
  namespace: ai
spec:
  description: main agent
  modelProfile:
    provider: Anthropic
    model: claude-sonnet
    baseUrl: https://api.example
    apiKeySecretRef:
      name: model-key
      key: token
  instructions:
    configMapRef:
      name: main-cfg
      key: system.txt
  tools:
    - mcpRef:
        name: docs
      tools:
        - search
  skills:
    - ref:
        name: lint
        digest: sha256:2222222222222222222222222222222222222222222222222222222222222222
  prompts:
    - ref:
        name: greet
        digest: sha256:3333333333333333333333333333333333333333333333333333333333333333
  subAgents:
    - name: helper
---
apiVersion: agents.weftplane.io/v1alpha1
kind: AgentDefinition
metadata:
  name: helper
  namespace: ai
spec:
  description: helper agent
  modelProfile:
    provider: OpenAI
    model: gpt-4o
  instructions:
    inline: You are a helper.
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: main-cfg
  namespace: ai
data:
  system.txt: You are helpful.
---
apiVersion: agents.weftplane.io/v1alpha1
kind: AgentSkill
metadata:
  name: lint
  namespace: ai
spec:
  description: lint skill
  source:
    artifact:
      repository: registry.example/weftplane/skill/lint
      digest: sha256:2222222222222222222222222222222222222222222222222222222222222222
  requiredTools:
    - search
---
apiVersion: agents.weftplane.io/v1alpha1
kind: AgentPrompt
metadata:
  name: greet
  namespace: ai
spec:
  source:
    inline:
      templates:
        - name: system
          template: Hello {{.name}}
        - name: user
          template: Ask {{.name}}
  variables:
    - name: name
---
apiVersion: agents.weftplane.io/v1alpha1
kind: MCPArtifact
metadata:
  name: docs
  namespace: ai
spec:
  source:
    remote:
      url: https://mcp.example/sse
  transport: sse
  headersFrom:
    - name: Authorization
      secretKeyRef:
        name: docs-auth
        key: token
`

const customManifest = `
apiVersion: agents.weftplane.io/v1alpha1
kind: AgentRelease
metadata:
  name: demo
  namespace: ai
spec:
  artifact:
    repository: registry.example/weftplane/agent/demo
    digest: sha256:1111111111111111111111111111111111111111111111111111111111111111
  definitionRef:
    name: def-main
  runtime:
    adapter: custom-agent
    replicas: 2
    serviceAccountName: agent-sa
    resources:
      requests:
        cpu: 100m
  values:
    LOG_LEVEL:
      value: debug
    db_password:
      secretKeyRef:
        name: db
        key: password
---
apiVersion: agents.weftplane.io/v1alpha1
kind: AgentDefinition
metadata:
  name: def-main
  namespace: ai
spec:
  description: main agent
  modelProfile:
    provider: OpenAI
    model: gpt-4o
    apiKeySecretRef:
      name: model-key
      key: token
  instructions:
    artifactRef:
      repository: registry.example/weftplane/agent/demo
      digest: sha256:1111111111111111111111111111111111111111111111111111111111111111
      path: prompt.txt
  outputSchema:
    type: object
    properties:
      ok:
        type: boolean
  tools:
    - mcpRef:
        name: docs
  skills:
    - ref:
        name: lint
        digest: sha256:2222222222222222222222222222222222222222222222222222222222222222
  prompts:
    - ref:
        name: greet
        digest: sha256:3333333333333333333333333333333333333333333333333333333333333333
  subAgents:
    - name: helper
---
apiVersion: agents.weftplane.io/v1alpha1
kind: AgentDefinition
metadata:
  name: helper
  namespace: ai
spec:
  modelProfile:
    provider: Anthropic
    model: claude-haiku
  instructions:
    inline: Help.
---
apiVersion: agents.weftplane.io/v1alpha1
kind: AgentSkill
metadata:
  name: lint
  namespace: ai
spec:
  source:
    artifact:
      repository: registry.example/weftplane/skill/lint
      digest: sha256:2222222222222222222222222222222222222222222222222222222222222222
---
apiVersion: agents.weftplane.io/v1alpha1
kind: AgentPrompt
metadata:
  name: greet
  namespace: ai
spec:
  source:
    inline:
      templates:
        - name: system
          template: Hi
  variables:
    - name: who
---
apiVersion: agents.weftplane.io/v1alpha1
kind: MCPArtifact
metadata:
  name: docs
  namespace: ai
spec:
  source:
    remote:
      url: https://mcp.example/mcp
  transport: streamable-http
  headersFrom:
    - name: Authorization
      secretKeyRef:
        name: docs-auth
        key: token
`

func mustParse(t *testing.T, manifest string, values []byte) *Input {
	t.Helper()
	in, err := Parse([]byte(manifest), values)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return in
}

func TestParseResolvesInputs(t *testing.T) {
	in := mustParse(t, kagentManifest, nil)
	if in.Release.Namespace != "ai" {
		t.Fatalf("namespace = %q", in.Release.Namespace)
	}
	if got := *in.Definition.Spec.Instructions.Inline; got != "You are helpful." {
		t.Fatalf("resolved instructions = %q", got)
	}
	if len(in.MCPServers) != 1 || in.MCPServers[0].Name != "docs" {
		t.Fatalf("MCPServers = %+v", in.MCPServers)
	}
	if in.SubDefs["helper"] == nil || in.SubDefs["helper"].Namespace != "ai" {
		t.Fatalf("SubDefs helper = %+v", in.SubDefs["helper"])
	}
	if in.MCPServers[0].Namespace != "ai" {
		t.Fatalf("MCP namespace = %q", in.MCPServers[0].Namespace)
	}
}

func TestParseRejectsUnknownField(t *testing.T) {
	bad := strings.Replace(kagentManifest, "  description: main agent", "  description: main agent\n  bogusField: nope", 1)
	if _, err := Parse([]byte(bad), nil); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("Parse error = %v, want unknown field", err)
	}
}

func TestParseRejectsForeignNamespaceAndMissingRefs(t *testing.T) {
	bad := strings.Replace(kagentManifest, "  name: def-main\n  namespace: ai", "  name: def-main\n  namespace: other", 1)
	if _, err := Parse([]byte(bad), nil); err == nil || !strings.Contains(err.Error(), "must match AgentRelease namespace") {
		t.Fatalf("foreign namespace error = %v", err)
	}
	missing := strings.Replace(kagentManifest, "    configMapRef:\n      name: main-cfg", "    configMapRef:\n      name: absent", 1)
	if _, err := Parse([]byte(missing), nil); err == nil || !strings.Contains(err.Error(), "not found in input") {
		t.Fatalf("missing configmap error = %v", err)
	}
	noDef := strings.Replace(kagentManifest, "  definitionRef:\n    name: def-main", "  definitionRef:\n    name: absent", 1)
	if _, err := Parse([]byte(noDef), nil); err == nil || !strings.Contains(err.Error(), "not found in input") {
		t.Fatalf("missing definition error = %v", err)
	}
}

func TestRenderKagent(t *testing.T) {
	in := mustParse(t, kagentManifest, nil)
	res, err := Render(in, Options{})
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if res.Adapter != "kagent" {
		t.Fatalf("adapter = %q", res.Adapter)
	}
	if len(res.Children) == 0 || !strings.HasPrefix(res.DigestSet, "sha256:") || len(res.DigestSet) != 7+64 {
		t.Fatalf("digest-set = %q children=%d", res.DigestSet, len(res.Children))
	}
	byKindName := map[string]Child{}
	for _, obj := range res.Objects {
		byKindName[obj.GetObjectKind().GroupVersionKind().Kind+"/"+obj.GetName()] = obj
	}
	agent, ok := byKindName["Agent/wp-demo"].(*unstructured.Unstructured)
	if !ok {
		t.Fatalf("missing Agent: %v", keysOf(byKindName))
	}
	inline, _, _ := unstructured.NestedMap(agent.Object, "spec", "template", "inline")
	if inline["systemPrompt"] != "You are helpful." {
		t.Fatalf("systemPrompt = %v", inline["systemPrompt"])
	}
	mc, _ := inline["modelConfig"].(map[string]interface{})
	if mc["namespace"] != "ai" || !strings.HasPrefix(mc["name"].(string), "wp-mc-") {
		t.Fatalf("modelConfig = %v", mc)
	}
	tools, _ := inline["tools"].([]interface{})
	if len(tools) != 2 {
		t.Fatalf("tools = %v, want mcp+subAgent", tools)
	}
	skills, _ := inline["skills"].([]interface{})
	if len(skills) != 1 {
		t.Fatalf("skills = %v", skills)
	}
	skill := skills[0].(map[string]interface{})
	if skill["source"].(map[string]interface{})["artifact"].(map[string]interface{})["oci"] != "registry.example/weftplane/skill/lint@"+d2 {
		t.Fatalf("skill = %v", skill)
	}
	if _, ok := byKindName["AgentTemplate/wp-demo-at-helper"]; !ok {
		t.Fatalf("missing AgentTemplate: %v", keysOf(byKindName))
	}
	mcp, ok := byKindName["RemoteMCPServer/docs"].(*unstructured.Unstructured)
	if !ok {
		t.Fatalf("missing RemoteMCPServer: %v", keysOf(byKindName))
	}
	hf, _, _ := unstructured.NestedSlice(mcp.Object, "spec", "headersFrom")
	if len(hf) != 1 || hf[0].(map[string]interface{})["valueFrom"].(map[string]interface{})["name"] != "docs-auth" {
		t.Fatalf("headersFrom = %v", hf)
	}
	cfg, ok := byKindName["ConfigMap/wp-demo-cfg"].(*corev1.ConfigMap)
	if !ok || cfg.Data["prompt-greet"] != "Hello {{.name}}\nAsk {{.name}}" {
		t.Fatalf("prompt configmap = %+v", cfg)
	}
	if len(byKindName) != 6 {
		t.Fatalf("children = %v, want 6 (main + sub model configs)", keysOf(byKindName))
	}

	res2, err := Render(mustParse(t, kagentManifest, nil), Options{})
	if err != nil {
		t.Fatalf("Render second: %v", err)
	}
	if res2.DigestSet != res.DigestSet {
		t.Fatalf("digest-set not deterministic: %s vs %s", res.DigestSet, res2.DigestSet)
	}
}

func TestRenderKagentErrors(t *testing.T) {
	in := mustParse(t, kagentManifest, nil)
	in.Release.Spec.Values = map[string]ValueSource{"A": {Value: "b"}}
	if _, err := Render(in, Options{}); err == nil || !strings.Contains(err.Error(), "values are not supported") {
		t.Fatalf("values error = %v", err)
	}

	in = mustParse(t, kagentManifest, nil)
	rep := int32(2)
	in.Release.Spec.Runtime.Replicas = &rep
	if _, err := Render(in, Options{}); err == nil || !strings.Contains(err.Error(), "does not render the spec.runtime") {
		t.Fatalf("runtime shape error = %v", err)
	}

	in = mustParse(t, kagentManifest, nil)
	in.Definition.Spec.ModelProfile.Provider = "NoSuchProvider"
	if _, err := Render(in, Options{}); err == nil || !strings.Contains(err.Error(), "not mapped") {
		t.Fatalf("provider error = %v", err)
	}

	in = mustParse(t, kagentManifest, nil)
	in.Definition.Spec.ModelProfile.Provider = "Gateway"
	in.Definition.Spec.ModelProfile.APIKeySecretRef = nil
	in.Definition.Spec.ModelProfile.BaseURL = ""
	if _, err := Render(in, Options{}); err == nil || !strings.Contains(err.Error(), "gatewayEndpoint") {
		t.Fatalf("gateway error = %v", err)
	}
	if _, err := Render(in, Options{GatewayEndpoint: "http://gw:8080/v1"}); err != nil {
		t.Fatalf("gateway with endpoint: %v", err)
	}

	in = mustParse(t, kagentManifest, nil)
	in.Definition.Spec.Instructions = Instructions{ArtifactRef: &ArtifactRef{Repository: "r", Digest: d1}}
	if _, err := Render(in, Options{}); err == nil || !strings.Contains(err.Error(), "inline instructions") {
		t.Fatalf("artifact instructions error = %v", err)
	}

	in = mustParse(t, kagentManifest, nil)
	in.Skills["lint"].Spec.Source = AgentSkillSource{Inline: &InlineSkill{Procedure: "p"}}
	if _, err := Render(in, Options{}); err == nil || !strings.Contains(err.Error(), "inline skill") {
		t.Fatalf("inline skill error = %v", err)
	}

	in = mustParse(t, kagentManifest, nil)
	in.Definition.Spec.SubAgents = nil
	in.Definition.Spec.SubAgents = []SubAgentRef{{Name: "helper"}}
	in.SubDefs["helper"].Spec.SubAgents = []SubAgentRef{{Name: "nested"}}
	if _, err := Render(in, Options{}); err == nil || !strings.Contains(err.Error(), "nested sub-agents") {
		t.Fatalf("nested sub-agent error = %v", err)
	}
}

func TestRenderCustomAgent(t *testing.T) {
	in := mustParse(t, customManifest, nil)
	opts := Options{
		PullerImage:  "ghcr.io/weftplane/puller@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		RuntimeImage: "ghcr.io/weftplane/runtime@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
	}
	res, err := Render(in, opts)
	if err != nil {
		t.Fatalf("Render: %v", err)
	}
	if res.Adapter != "custom-agent" || len(res.Children) != 6 {
		t.Fatalf("adapter=%q children=%d", res.Adapter, len(res.Children))
	}
	var mainCM *corev1.ConfigMap
	var mainDep *appsv1.Deployment
	var mainSvc *corev1.Service
	for _, obj := range res.Objects {
		switch o := obj.(type) {
		case *corev1.ConfigMap:
			if o.Name == "wp-demo-cfg" {
				mainCM = o
			}
		case *appsv1.Deployment:
			if o.Name == "wp-demo" {
				mainDep = o
			}
		case *corev1.Service:
			if o.Name == "wp-demo" {
				mainSvc = o
			}
		}
	}
	if mainCM == nil || mainDep == nil || mainSvc == nil {
		t.Fatalf("missing main children")
	}
	var cfg agentConfig
	if err := json.Unmarshal([]byte(mainCM.Data["config.json"]), &cfg); err != nil {
		t.Fatalf("config.json: %v", err)
	}
	if cfg.Name != "def-main" || cfg.URL != "http://wp-demo.ai.svc" || cfg.Model.APIKeyEnv != "WP_API_KEY" {
		t.Fatalf("cfg identity/model = %+v", cfg)
	}
	if cfg.InstructionsArtifact == nil || cfg.InstructionsArtifact.Path != "prompt.txt" {
		t.Fatalf("instructions_artifact = %+v", cfg.InstructionsArtifact)
	}
	if string(cfg.OutputSchema) != `{"properties":{"ok":{"type":"boolean"}},"type":"object"}` {
		t.Fatalf("output schema = %s", cfg.OutputSchema)
	}
	if cfg.Values["LOG_LEVEL"] != "debug" || cfg.ValuesSecretEnv["db_password"] != "WP_VALUE_DB_PASSWORD" {
		t.Fatalf("values = %v secretEnv = %v", cfg.Values, cfg.ValuesSecretEnv)
	}
	if len(cfg.MCPServers) != 1 || cfg.MCPServers[0].Headers["Authorization"] != "WP_MCP_DOCS_0_AUTHORIZATION" {
		t.Fatalf("mcp = %+v", cfg.MCPServers)
	}
	if len(cfg.Skills) != 1 || cfg.Skills[0].Digest != d2 || cfg.Skills[0].Procedure != "" {
		t.Fatalf("skills = %+v", cfg.Skills)
	}
	if len(cfg.Prompts) != 1 || cfg.Prompts[0].Templates["system"] != "Hi" || len(cfg.Prompts[0].Variables) != 1 {
		t.Fatalf("prompts = %+v", cfg.Prompts)
	}
	var pulls []pullEntry
	if err := json.Unmarshal([]byte(mainCM.Data["pull.json"]), &pulls); err != nil {
		t.Fatalf("pull.json: %v", err)
	}
	if len(pulls) != 3 || pulls[0].Dest != "agent/" || pulls[1].Dest != "instructions/prompt.txt" || pulls[2].Dest != "skills/lint" {
		t.Fatalf("pulls = %+v", pulls)
	}
	if _, ok := mainCM.Data["instructions"]; ok {
		t.Fatalf("artifact instructions should not be in ConfigMap data")
	}
	if _, ok := mainCM.Data["output-schema.json"]; !ok {
		t.Fatalf("missing output-schema.json")
	}
	if mainDep.Spec.Replicas == nil || *mainDep.Spec.Replicas != 2 || mainDep.Spec.Template.Spec.ServiceAccountName != "agent-sa" {
		t.Fatalf("replicas/sa = %+v", mainDep.Spec)
	}
	agentC := mainDep.Spec.Template.Spec.Containers[0]
	if agentC.Image != opts.RuntimeImage || agentC.Resources.Requests.Cpu().String() != "100m" {
		t.Fatalf("agent container = %+v", agentC)
	}
	if len(agentC.Env) != 3 {
		t.Fatalf("env = %+v", agentC.Env)
	}
	if mainDep.Spec.Template.Spec.InitContainers[0].Image != opts.PullerImage {
		t.Fatalf("init image = %q", mainDep.Spec.Template.Spec.InitContainers[0].Image)
	}
	if mainDep.Spec.Template.Spec.AutomountServiceAccountToken == nil || *mainDep.Spec.Template.Spec.AutomountServiceAccountToken {
		t.Fatalf("automount should be false")
	}
	if mainSvc.Spec.Ports[0].Port != 80 {
		t.Fatalf("service port = %+v", mainSvc.Spec.Ports)
	}

	if _, err := Render(mustParse(t, customManifest, nil), Options{PullerImage: "puller:latest", RuntimeImage: opts.RuntimeImage}); err == nil || !strings.Contains(err.Error(), "must be name@sha256") {
		t.Fatalf("unpinned puller error = %v", err)
	}
}

func TestValuesFileOverlayAndValidation(t *testing.T) {
	ans := map[string]ValueSource{}
	entries := []struct {
		raw  string
		want string
	}{
		{`LOG_LEVEL: {value: info}`, "info"},
		{`db_password: {secretKeyRef: {name: db2, key: pw}}`, ""},
	}
	for _, e := range entries {
		vs, err := parseValuesFile([]byte(e.raw))
		if err != nil {
			t.Fatalf("parseValuesFile(%q): %v", e.raw, err)
		}
		for k, v := range vs {
			ans[k] = v
		}
	}
	if ans["LOG_LEVEL"].Value != "info" || ans["db_password"].SecretKeyRef == nil || ans["db_password"].SecretKeyRef.Name != "db2" {
		t.Fatalf("values = %+v", ans)
	}
	valuesData := []byte("LOG_LEVEL: {value: info}\nextra: {secretKeyRef: {name: s, key: k}}\n")
	in := mustParse(t, customManifest, valuesData)
	if in.Release.Spec.Values["LOG_LEVEL"].Value != "info" || in.Release.Spec.Values["db_password"].SecretKeyRef == nil || len(in.Release.Spec.Values) != 3 {
		t.Fatalf("overlaid values = %+v", in.Release.Spec.Values)
	}
	if _, err := Parse([]byte(customManifest), []byte("api_key: literal\n")); err == nil || !strings.Contains(err.Error(), "secret-shaped") {
		t.Fatalf("secret-shape error = %v", err)
	}
	if _, err := Parse([]byte(customManifest), []byte("bad: {value: a, secretKeyRef: {name: s, key: k}}\n")); err == nil || !strings.Contains(err.Error(), "exactly one") {
		t.Fatalf("both sources error = %v", err)
	}
	if _, err := Parse([]byte(customManifest), []byte("bad: {bogus: x}\n")); err == nil || !strings.Contains(err.Error(), "unknown field") {
		t.Fatalf("unknown values field error = %v", err)
	}
}

func TestParseListAndNamespaceDefault(t *testing.T) {
	manifest := `
apiVersion: agents.weftplane.io/v1alpha1
kind: List
items:
  - apiVersion: agents.weftplane.io/v1alpha1
    kind: AgentRelease
    metadata: {name: demo}
    spec:
      artifact: {repository: r, digest: ` + d1 + `}
      definitionRef: {name: def}
      runtime: {adapter: kagent}
  - apiVersion: agents.weftplane.io/v1alpha1
    kind: AgentDefinition
    metadata: {name: def}
    spec:
      modelProfile: {provider: OpenAI, model: m}
      instructions: {inline: hi}
`
	in := mustParse(t, manifest, nil)
	if in.Release.Namespace != "default" || in.Definition.Namespace != "default" {
		t.Fatalf("default namespace not applied: %q %q", in.Release.Namespace, in.Definition.Namespace)
	}
	if _, err := Render(in, Options{}); err != nil {
		t.Fatalf("Render list input: %v", err)
	}
}

func TestGatewayRendering(t *testing.T) {
	in := mustParse(t, kagentManifest, nil)
	in.Definition.Spec.ModelProfile = ModelProfile{Provider: "Gateway", Model: "claude-sonnet"}
	res, err := Render(in, Options{GatewayEndpoint: "http://gw.example/v1"})
	if err != nil {
		t.Fatalf("kagent gateway render: %v", err)
	}
	mcName := modelConfigName(in.Definition.Spec.ModelProfile, d1, "demo")
	if mcName == modelConfigName(in.Definition.Spec.ModelProfile, d1, "other") {
		t.Fatalf("gateway model config name must bind the release lease")
	}
	var gwMC *unstructured.Unstructured
	for _, obj := range res.Objects {
		if u, ok := obj.(*unstructured.Unstructured); ok && u.GetKind() == "ModelConfig" && u.GetName() == mcName {
			gwMC = u
		}
	}
	if gwMC == nil {
		t.Fatalf("gateway ModelConfig %s not found", mcName)
	}
	spec, _, _ := unstructured.NestedMap(gwMC.Object, "spec")
	if spec["apiKeySecret"] != "wp-gw-lease-demo" || spec["apiKeySecretKey"] != "token" {
		t.Fatalf("gateway apiKeySecret = %v", spec)
	}
	openai, _, _ := unstructured.NestedMap(spec, "openAI")
	if openai["baseUrl"] != "http://gw.example/v1" || spec["provider"] != "OpenAI" {
		t.Fatalf("gateway model config = %v", spec)
	}

	cin := mustParse(t, customManifest, nil)
	cin.Definition.Spec.ModelProfile = ModelProfile{Provider: "Gateway", Model: "claude-sonnet"}
	opts := Options{
		PullerImage:     "ghcr.io/weftplane/puller@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		RuntimeImage:    "ghcr.io/weftplane/runtime@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		GatewayEndpoint: "http://gw.example/v1",
	}
	cres, err := Render(cin, opts)
	if err != nil {
		t.Fatalf("custom gateway render: %v", err)
	}
	var dep *appsv1.Deployment
	var cm *corev1.ConfigMap
	for _, obj := range cres.Objects {
		switch o := obj.(type) {
		case *appsv1.Deployment:
			if o.Name == "wp-demo" {
				dep = o
			}
		case *corev1.ConfigMap:
			if o.Name == "wp-demo-cfg" {
				cm = o
			}
		}
	}
	if dep == nil || cm == nil {
		t.Fatalf("missing custom gateway children")
	}
	var cfg agentConfig
	if err := json.Unmarshal([]byte(cm.Data["config.json"]), &cfg); err != nil {
		t.Fatalf("config.json: %v", err)
	}
	if cfg.Model.BaseURL != "http://gw.example/v1" || cfg.Model.APIKeyEnv != "" {
		t.Fatalf("gateway model = %+v", cfg.Model)
	}
	foundEnv, foundLease := false, false
	for _, e := range dep.Spec.Template.Spec.Containers[0].Env {
		if e.Name == leaseTokenFileEnv && e.Value == leaseTokenPath {
			foundEnv = true
		}
	}
	for _, v := range dep.Spec.Template.Spec.Volumes {
		if v.Name == "lease" && v.Secret != nil && v.Secret.SecretName == "wp-gw-lease-demo" {
			foundLease = true
		}
	}
	if !foundEnv || !foundLease {
		t.Fatalf("gateway lease env=%v volume=%v", dep.Spec.Template.Spec.Containers[0].Env, dep.Spec.Template.Spec.Volumes)
	}
	if _, err := Render(cin, Options{PullerImage: opts.PullerImage, RuntimeImage: opts.RuntimeImage}); err == nil || !strings.Contains(err.Error(), "adapters.customAgent.gatewayEndpoint") {
		t.Fatalf("custom gateway missing endpoint error = %v", err)
	}
}

func keysOf(m map[string]Child) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
