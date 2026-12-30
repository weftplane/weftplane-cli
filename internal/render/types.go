package render

import (
	"encoding/json"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// Input types mirror the C4 API (agents.weftplane.io/v1alpha1) as consumed by
// the Operator adapters. Unknown fields are rejected by strict decoding.

const (
	GroupVersion = "agents.weftplane.io/v1alpha1"
	KindRelease  = "AgentRelease"
	KindDef      = "AgentDefinition"
	KindSkill    = "AgentSkill"
	KindPrompt   = "AgentPrompt"
	KindMCP      = "MCPArtifact"
)

type ArtifactRef struct {
	Repository string `json:"repository"`
	Digest     string `json:"digest"`
	Version    string `json:"version,omitempty"`
	Path       string `json:"path,omitempty"`
}

type ObjectDigestRef struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
}

type PinnedRef struct {
	Ref ObjectDigestRef `json:"ref"`
}

type SecretKeyRef struct {
	Name string `json:"name"`
	Key  string `json:"key"`
}

type ConfigMapKeyRef struct {
	Name string `json:"name"`
	Key  string `json:"key"`
}

type LocalObjectRef struct {
	Name string `json:"name"`
}

type ValueSource struct {
	Value        string        `json:"value,omitempty"`
	SecretKeyRef *SecretKeyRef `json:"secretKeyRef,omitempty"`
}

type ModelProfile struct {
	Provider        string            `json:"provider"`
	Model           string            `json:"model"`
	BaseURL         string            `json:"baseUrl,omitempty"`
	Parameters      map[string]string `json:"parameters,omitempty"`
	APIKeySecretRef *SecretKeyRef     `json:"apiKeySecretRef,omitempty"`
}

type Instructions struct {
	Inline       *string          `json:"inline,omitempty"`
	ConfigMapRef *ConfigMapKeyRef `json:"configMapRef,omitempty"`
	ArtifactRef  *ArtifactRef     `json:"artifactRef,omitempty"`
}

type ToolRef struct {
	MCPRef LocalObjectRef `json:"mcpRef"`
	Tools  []string       `json:"tools,omitempty"`
}

type SubAgentRef struct {
	Name string `json:"name"`
}

type AgentDefinitionRuntime struct {
	Adapter string `json:"adapter,omitempty"`
}

type AgentDefinitionSpec struct {
	Description  string                 `json:"description,omitempty"`
	ModelProfile ModelProfile           `json:"modelProfile"`
	Instructions Instructions           `json:"instructions"`
	Tools        []ToolRef              `json:"tools,omitempty"`
	Skills       []PinnedRef            `json:"skills,omitempty"`
	Prompts      []PinnedRef            `json:"prompts,omitempty"`
	SubAgents    []SubAgentRef          `json:"subAgents,omitempty"`
	InputSchema  *runtime.RawExtension  `json:"inputSchema,omitempty"`
	OutputSchema *runtime.RawExtension  `json:"outputSchema,omitempty"`
	Runtime      AgentDefinitionRuntime `json:"runtime,omitempty"`
}

type AgentDefinition struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              AgentDefinitionSpec `json:"spec"`
	Status            json.RawMessage     `json:"status,omitempty"`
}

type RuntimeSpec struct {
	Adapter            string                        `json:"adapter,omitempty"`
	Replicas           *int32                        `json:"replicas,omitempty"`
	Resources          *corev1.ResourceRequirements  `json:"resources,omitempty"`
	ImagePullSecrets   []corev1.LocalObjectReference `json:"imagePullSecrets,omitempty"`
	ServiceAccountName string                        `json:"serviceAccountName,omitempty"`
}

type AgentReleaseSpec struct {
	Artifact      ArtifactRef            `json:"artifact"`
	DefinitionRef *LocalObjectRef        `json:"definitionRef,omitempty"`
	Runtime       RuntimeSpec            `json:"runtime,omitempty"`
	Values        map[string]ValueSource `json:"values,omitempty"`
}

type AgentRelease struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              AgentReleaseSpec `json:"spec"`
	Status            json.RawMessage  `json:"status,omitempty"`
}

type InlineSkill struct {
	Procedure string   `json:"procedure"`
	Examples  []string `json:"examples,omitempty"`
}

type AgentSkillSource struct {
	Inline   *InlineSkill `json:"inline,omitempty"`
	Artifact *ArtifactRef `json:"artifact,omitempty"`
}

type ParameterDef struct {
	Name        string `json:"name"`
	Type        string `json:"type,omitempty"`
	Description string `json:"description,omitempty"`
	Required    bool   `json:"required,omitempty"`
}

type AgentSkillSpec struct {
	Description   string           `json:"description,omitempty"`
	Source        AgentSkillSource `json:"source"`
	RequiredTools []string         `json:"requiredTools,omitempty"`
	Parameters    []ParameterDef   `json:"parameters,omitempty"`
}

type AgentSkill struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              AgentSkillSpec  `json:"spec"`
	Status            json.RawMessage `json:"status,omitempty"`
}

type PromptTemplate struct {
	Name     string `json:"name"`
	Template string `json:"template"`
}

type InlinePrompt struct {
	Templates []PromptTemplate `json:"templates"`
}

type AgentPromptSource struct {
	Inline   *InlinePrompt `json:"inline,omitempty"`
	Artifact *ArtifactRef  `json:"artifact,omitempty"`
}

type ModelHints struct {
	Provider      string `json:"provider,omitempty"`
	ContextWindow int32  `json:"contextWindow,omitempty"`
}

type AgentPromptSpec struct {
	Description string            `json:"description,omitempty"`
	Source      AgentPromptSource `json:"source"`
	Variables   []ParameterDef    `json:"variables,omitempty"`
	ModelHints  *ModelHints       `json:"modelHints,omitempty"`
}

type AgentPrompt struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              AgentPromptSpec `json:"spec"`
	Status            json.RawMessage `json:"status,omitempty"`
}

type MCPImageSource struct {
	Repository string           `json:"repository"`
	Digest     string           `json:"digest"`
	Command    []string         `json:"command,omitempty"`
	Args       []string         `json:"args,omitempty"`
	Port       int32            `json:"port"`
	ArgsFrom   *ConfigMapKeyRef `json:"args_from,omitempty"`
}

type MCPRemoteSource struct {
	URL string `json:"url"`
}

type MCPStdioSource struct {
	Command []string `json:"command,omitempty"`
	Args    []string `json:"args,omitempty"`
}

type MCPSource struct {
	Image  *MCPImageSource  `json:"image,omitempty"`
	Remote *MCPRemoteSource `json:"remote,omitempty"`
	Stdio  *MCPStdioSource  `json:"stdio,omitempty"`
}

type MCPTool struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

type HeaderSource struct {
	Name         string       `json:"name"`
	SecretKeyRef SecretKeyRef `json:"secretKeyRef"`
}

type MCPExpose struct {
	Service bool `json:"service"`
}

type MCPArtifactSpec struct {
	Source       MCPSource                    `json:"source"`
	Transport    string                       `json:"transport"`
	Description  string                       `json:"description,omitempty"`
	Capabilities []string                     `json:"capabilities,omitempty"`
	Tools        []MCPTool                    `json:"tools,omitempty"`
	HeadersFrom  []HeaderSource               `json:"headersFrom,omitempty"`
	Resources    *corev1.ResourceRequirements `json:"resources,omitempty"`
	Expose       *MCPExpose                   `json:"expose,omitempty"`
}

type MCPArtifact struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`
	Spec              MCPArtifactSpec `json:"spec"`
	Status            json.RawMessage `json:"status,omitempty"`
}

// Input is the loaded, reference-checked render input (one release plus its
// same-namespace dependencies).
type Input struct {
	Release    *AgentRelease
	Definition *AgentDefinition
	SubDefs    map[string]*AgentDefinition
	Skills     map[string]*AgentSkill
	Prompts    map[string]*AgentPrompt
	MCPServers []MCPArtifact
	ConfigMaps map[string]*corev1.ConfigMap
}
