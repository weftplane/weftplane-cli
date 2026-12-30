package render

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

const (
	a2aContainerPort  = 8080
	a2aServicePort    = 80
	leaseSecretPrefix = "wp-gw-lease-"
	leaseTokenKey     = "token"
	leaseMountPath    = "/var/run/wfp/lease"
	leaseTokenPath    = leaseMountPath + "/" + leaseTokenKey
	leaseTokenFileEnv = "WFP_GATEWAY_TOKEN_FILE"
)

func leaseSecretName(releaseName string) string {
	return leaseSecretPrefix + strings.TrimSpace(releaseName)
}

type agentConfig struct {
	Name                 string            `json:"name,omitempty"`
	Description          string            `json:"description,omitempty"`
	URL                  string            `json:"url,omitempty"`
	Instructions         string            `json:"instructions,omitempty"`
	InstructionsArtifact *ArtifactRef      `json:"instructions_artifact,omitempty"`
	OutputSchema         json.RawMessage   `json:"output_schema,omitempty"`
	Model                modelConfig       `json:"model"`
	MCPServers           []mcpServerConfig `json:"mcp_servers,omitempty"`
	Skills               []skillConfig     `json:"skills,omitempty"`
	Prompts              []promptConfig    `json:"prompts,omitempty"`
	Values               map[string]string `json:"values,omitempty"`
	ValuesSecretEnv      map[string]string `json:"values_secret_env,omitempty"`
}

type modelConfig struct {
	Provider  string            `json:"provider"`
	Model     string            `json:"model"`
	BaseURL   string            `json:"base_url,omitempty"`
	APIKeyEnv string            `json:"api_key_env,omitempty"`
	Params    map[string]string `json:"parameters,omitempty"`
}

type mcpServerConfig struct {
	Name      string            `json:"name"`
	Transport string            `json:"transport"`
	URL       string            `json:"url,omitempty"`
	Command   []string          `json:"command,omitempty"`
	Args      []string          `json:"args,omitempty"`
	Headers   map[string]string `json:"headers,omitempty"`
	Tools     []string          `json:"tools,omitempty"`
}

type skillConfig struct {
	Name          string   `json:"name"`
	Digest        string   `json:"digest,omitempty"`
	Procedure     string   `json:"procedure,omitempty"`
	Examples      []string `json:"examples,omitempty"`
	RequiredTools []string `json:"required_tools,omitempty"`
}

type promptConfig struct {
	Name      string            `json:"name"`
	Templates map[string]string `json:"templates,omitempty"`
	Variables []string          `json:"variables,omitempty"`
}

type pullEntry struct {
	Repository string `json:"repository"`
	Digest     string `json:"digest"`
	Dest       string `json:"dest"`
}

func checkPinned(name, img string) error {
	repo, digest, ok := strings.Cut(img, "@")
	bad := fmt.Errorf("custom-agent %s image must be name@sha256:<64 hex>, got %q", name, img)
	if !ok || repo == "" || !strings.HasPrefix(digest, "sha256:") || len(digest) != len("sha256:")+64 {
		return bad
	}
	for _, r := range digest[len("sha256:"):] {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return bad
		}
	}
	return nil
}

func renderCustomAgent(in *Input, opts Options) ([]Child, error) {
	if err := checkPinned("puller", opts.PullerImage); err != nil {
		return nil, err
	}
	if err := checkPinned("runtime", opts.RuntimeImage); err != nil {
		return nil, err
	}
	main := customUnit{
		Release:    in.Release,
		Definition: in.Definition,
		Skills:     in.Skills,
		Prompts:    in.Prompts,
		MCPServers: in.MCPServers,
		Values:     in.Release.Spec.Values,
	}
	children, err := renderCustomUnit(main, opts)
	if err != nil {
		return nil, err
	}
	names := make([]string, 0, len(in.SubDefs))
	for name := range in.SubDefs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		kids, err := renderCustomUnit(customUnit{
			Release:    in.Release,
			Definition: in.SubDefs[name],
			Skills:     in.Skills,
			Prompts:    in.Prompts,
			MCPServers: in.MCPServers,
			Suffix:     "-sub-" + name,
		}, opts)
		if err != nil {
			return nil, fmt.Errorf("sub-agent %q: %w", name, err)
		}
		children = append(children, kids...)
	}
	return children, nil
}

type customUnit struct {
	Release    *AgentRelease
	Definition *AgentDefinition
	Skills     map[string]*AgentSkill
	Prompts    map[string]*AgentPrompt
	MCPServers []MCPArtifact
	Values     map[string]ValueSource
	Suffix     string
}

func renderCustomUnit(u customUnit, opts Options) ([]Child, error) {
	if u.Definition == nil {
		return nil, fmt.Errorf("definition is required for custom-agent rendering")
	}
	replicas := int32(1)
	if u.Release.Spec.Runtime.Replicas != nil {
		replicas = *u.Release.Spec.Runtime.Replicas
	}
	base := "wp-" + u.Release.Name + u.Suffix
	cfg, env, pulls, gateway, err := buildCustomConfig(u, opts)
	if err != nil {
		return nil, err
	}
	cfg.Name = u.Definition.Name
	cfg.Description = u.Definition.Spec.Description
	cfg.URL = "http://" + base + "." + u.Release.Namespace + ".svc"
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		return nil, fmt.Errorf("marshal agent config: %w", err)
	}
	pullBytes, err := json.Marshal(pulls)
	if err != nil {
		return nil, fmt.Errorf("marshal pull manifest: %w", err)
	}
	cmData := map[string]string{
		"config.json": string(cfgBytes),
		"pull.json":   string(pullBytes),
	}
	if cfg.Instructions != "" {
		cmData["instructions"] = cfg.Instructions
	}
	if len(cfg.OutputSchema) > 0 {
		cmData["output-schema.json"] = string(cfg.OutputSchema)
	}
	cm := &corev1.ConfigMap{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "ConfigMap"},
		ObjectMeta: metav1.ObjectMeta{Name: base + "-cfg", Namespace: u.Release.Namespace, Labels: customUnitLabels()},
		Data:       cmData,
	}
	dep := &appsv1.Deployment{
		TypeMeta:   metav1.TypeMeta{APIVersion: "apps/v1", Kind: "Deployment"},
		ObjectMeta: metav1.ObjectMeta{Name: base, Namespace: u.Release.Namespace, Labels: customUnitLabels()},
		Spec: appsv1.DeploymentSpec{
			Replicas: &replicas,
			Selector: &metav1.LabelSelector{MatchLabels: customSelectorLabels(u.Release, u.Suffix)},
			Template: corev1.PodTemplateSpec{
				ObjectMeta: metav1.ObjectMeta{Labels: customSelectorLabels(u.Release, u.Suffix)},
				Spec:       customPodSpec(u, opts, base, env, gateway),
			},
		},
	}
	svc := &corev1.Service{
		TypeMeta:   metav1.TypeMeta{APIVersion: "v1", Kind: "Service"},
		ObjectMeta: metav1.ObjectMeta{Name: base, Namespace: u.Release.Namespace, Labels: customUnitLabels()},
		Spec: corev1.ServiceSpec{
			Type:     corev1.ServiceTypeClusterIP,
			Selector: customSelectorLabels(u.Release, u.Suffix),
			Ports: []corev1.ServicePort{{
				Name:       "a2a",
				Protocol:   corev1.ProtocolTCP,
				Port:       a2aServicePort,
				TargetPort: intstr.FromInt32(a2aContainerPort),
			}},
		},
	}
	return []Child{cm, dep, svc}, nil
}

func customUnitLabels() map[string]string {
	return map[string]string{
		"app.kubernetes.io/managed-by": "weftplane-operator",
		"agents.weftplane.io/kind":     "agent",
	}
}

func customSelectorLabels(r *AgentRelease, suffix string) map[string]string {
	return map[string]string{
		"app.kubernetes.io/managed-by": "weftplane-operator",
		"agents.weftplane.io/release":  r.Name + suffix,
	}
}

func envName(prefix, key string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(prefix + key) {
		switch {
		case r >= 'A' && r <= 'Z' || r >= '0' && r <= '9':
			b.WriteRune(r)
		case b.Len() > 0:
			b.WriteByte('_')
		}
	}
	if name := strings.Trim(b.String(), "_"); name != "" {
		return name
	}
	return "WP_UNNAMED"
}

func buildCustomConfig(u customUnit, opts Options) (agentConfig, []corev1.EnvVar, []pullEntry, bool, error) {
	var (
		cfg     agentConfig
		env     []corev1.EnvVar
		pulls   []pullEntry
		gateway bool
	)
	def := u.Definition
	profile := def.Spec.ModelProfile
	cfg.Model = modelConfig{
		Provider: profile.Provider,
		Model:    profile.Model,
		BaseURL:  profile.BaseURL,
		Params:   profile.Parameters,
	}
	if profile.Provider == "Gateway" {
		endpoint := strings.TrimSpace(opts.GatewayEndpoint)
		if endpoint == "" {
			return cfg, env, pulls, gateway, fmt.Errorf("provider Gateway requires the chart value adapters.customAgent.gatewayEndpoint, which is unset; the operator will not guess an endpoint (§5.3 rule 1)")
		}
		if profile.APIKeySecretRef != nil {
			return cfg, env, pulls, gateway, fmt.Errorf("provider Gateway holds provider keys at the Gateway (D10); drop ModelProfile.apiKeySecretRef or declare the provider directly")
		}
		if profile.BaseURL != "" {
			return cfg, env, pulls, gateway, fmt.Errorf("provider Gateway routes through the chart-configured gatewayEndpoint; ModelProfile.baseUrl would be silently dropped")
		}
		cfg.Model.BaseURL = endpoint
		env = append(env, corev1.EnvVar{Name: leaseTokenFileEnv, Value: leaseTokenPath})
		gateway = true
	} else if profile.APIKeySecretRef != nil {
		cfg.Model.APIKeyEnv = "WP_API_KEY"
		env = append(env, corev1.EnvVar{
			Name: "WP_API_KEY",
			ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: profile.APIKeySecretRef.Name},
				Key:                  profile.APIKeySecretRef.Key,
			}},
		})
	}
	art := u.Release.Spec.Artifact
	pulls = append(pulls, pullEntry{Repository: art.Repository, Digest: art.Digest, Dest: "agent/"})

	switch {
	case def.Spec.Instructions.Inline != nil:
		cfg.Instructions = *def.Spec.Instructions.Inline
	case def.Spec.Instructions.ArtifactRef != nil:
		ref := *def.Spec.Instructions.ArtifactRef
		cfg.InstructionsArtifact = &ref
		pulls = append(pulls, pullEntry{Repository: ref.Repository, Digest: ref.Digest, Dest: "instructions/" + ref.Path})
	default:
		return cfg, env, pulls, gateway, fmt.Errorf("instructions configMapRef must be resolved to inline by the controller before Define")
	}

	if def.Spec.OutputSchema != nil {
		raw, err := json.Marshal(def.Spec.OutputSchema)
		if err != nil {
			return cfg, env, pulls, gateway, fmt.Errorf("marshal output schema: %w", err)
		}
		cfg.OutputSchema = raw
	}

	mcpByName := make(map[string]MCPArtifact, len(u.MCPServers))
	for _, m := range u.MCPServers {
		mcpByName[m.Name] = m
	}
	for _, tr := range def.Spec.Tools {
		m, ok := mcpByName[tr.MCPRef.Name]
		if !ok {
			return cfg, env, pulls, gateway, fmt.Errorf("referenced MCPArtifact %q not pre-fetched", tr.MCPRef.Name)
		}
		mc, mcpEnv, err := customMCPConfig(m, tr.Tools)
		if err != nil {
			return cfg, env, pulls, gateway, err
		}
		env = append(env, mcpEnv...)
		cfg.MCPServers = append(cfg.MCPServers, mc)
	}

	for _, pr := range def.Spec.Skills {
		skill := u.Skills[pr.Ref.Name]
		if skill == nil {
			return cfg, env, pulls, gateway, fmt.Errorf("referenced AgentSkill %q not pre-fetched", pr.Ref.Name)
		}
		sc := skillConfig{Name: pr.Ref.Name, Digest: pr.Ref.Digest, RequiredTools: skill.Spec.RequiredTools}
		if inline := skill.Spec.Source.Inline; inline != nil {
			sc.Procedure = inline.Procedure
			sc.Examples = inline.Examples
		} else if art := skill.Spec.Source.Artifact; art != nil {
			pulls = append(pulls, pullEntry{Repository: art.Repository, Digest: art.Digest, Dest: "skills/" + pr.Ref.Name})
		}
		cfg.Skills = append(cfg.Skills, sc)
	}

	for _, pr := range def.Spec.Prompts {
		p := u.Prompts[pr.Ref.Name]
		if p == nil {
			return cfg, env, pulls, gateway, fmt.Errorf("referenced AgentPrompt %q not pre-fetched", pr.Ref.Name)
		}
		pc := promptConfig{Name: pr.Ref.Name}
		if inline := p.Spec.Source.Inline; inline != nil {
			pc.Templates = map[string]string{}
			for _, t := range inline.Templates {
				pc.Templates[t.Name] = t.Template
			}
			for _, v := range p.Spec.Variables {
				pc.Variables = append(pc.Variables, v.Name)
			}
		}
		cfg.Prompts = append(cfg.Prompts, pc)
	}

	cfg.Values = map[string]string{}
	cfg.ValuesSecretEnv = map[string]string{}
	keys := make([]string, 0, len(u.Values))
	for k := range u.Values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		vs := u.Values[k]
		switch {
		case vs.SecretKeyRef != nil:
			name := envName("WP_VALUE_", k)
			cfg.ValuesSecretEnv[k] = name
			env = append(env, corev1.EnvVar{
				Name: name,
				ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
					LocalObjectReference: corev1.LocalObjectReference{Name: vs.SecretKeyRef.Name},
					Key:                  vs.SecretKeyRef.Key,
				}},
			})
		case vs.Value != "":
			cfg.Values[k] = vs.Value
		default:
			return cfg, env, pulls, gateway, fmt.Errorf("value %q has neither value nor secretKeyRef", k)
		}
	}
	return cfg, env, pulls, gateway, nil
}

func customMCPConfig(m MCPArtifact, allowlist []string) (mcpServerConfig, []corev1.EnvVar, error) {
	out := mcpServerConfig{Name: m.Name, Transport: m.Spec.Transport, Tools: allowlist}
	var env []corev1.EnvVar
	switch {
	case m.Spec.Source.Image != nil:
		out.URL = fmt.Sprintf("%s.%s.svc:%d", m.Name, m.Namespace, m.Spec.Source.Image.Port)
	case m.Spec.Source.Remote != nil:
		out.URL = m.Spec.Source.Remote.URL
	case m.Spec.Source.Stdio != nil:
		out.Command = m.Spec.Source.Stdio.Command
		out.Args = m.Spec.Source.Stdio.Args
	default:
		return out, env, fmt.Errorf("MCPArtifact %q has no source", m.Name)
	}
	for i, h := range m.Spec.HeadersFrom {
		envVar := envName("WP_MCP_"+m.Name+"_", fmt.Sprintf("%d_%s", i, h.Name))
		if out.Headers == nil {
			out.Headers = map[string]string{}
		}
		out.Headers[h.Name] = envVar
		env = append(env, corev1.EnvVar{
			Name: envVar,
			ValueFrom: &corev1.EnvVarSource{SecretKeyRef: &corev1.SecretKeySelector{
				LocalObjectReference: corev1.LocalObjectReference{Name: h.SecretKeyRef.Name},
				Key:                  h.SecretKeyRef.Key,
			}},
		})
	}
	return out, env, nil
}

func customPodSpec(u customUnit, opts Options, base string, env []corev1.EnvVar, gateway bool) corev1.PodSpec {
	rt := u.Release.Spec.Runtime
	pod := corev1.PodSpec{
		AutomountServiceAccountToken: boolPtr(false),
		SecurityContext: &corev1.PodSecurityContext{
			RunAsNonRoot: boolPtr(true),
			RunAsUser:    int64Ptr(65532),
			SeccompProfile: &corev1.SeccompProfile{
				Type: corev1.SeccompProfileTypeRuntimeDefault,
			},
		},
		ImagePullSecrets: rt.ImagePullSecrets,
		Volumes: []corev1.Volume{
			{Name: "bundle", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
			{Name: "cfg", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
				LocalObjectReference: corev1.LocalObjectReference{Name: base + "-cfg"},
			}}},
			{Name: "tmp", VolumeSource: corev1.VolumeSource{EmptyDir: &corev1.EmptyDirVolumeSource{}}},
		},
		InitContainers: []corev1.Container{{
			Name:  "bundle-pull",
			Image: opts.PullerImage,
			Args:  []string{"--manifest", "/cfg/pull.json", "--dest", "/bundle"},
			VolumeMounts: []corev1.VolumeMount{
				{Name: "bundle", MountPath: "/bundle"},
				{Name: "cfg", MountPath: "/cfg", ReadOnly: true},
			},
			SecurityContext: containerSecurity(),
		}},
		Containers: []corev1.Container{{
			Name:  "agent",
			Image: opts.RuntimeImage,
			Env:   env,
			Args:  []string{"--config", "/cfg/config.json", "--bundle", "/bundle"},
			Ports: []corev1.ContainerPort{{
				Name:          "a2a",
				ContainerPort: a2aContainerPort,
				Protocol:      corev1.ProtocolTCP,
			}},
			VolumeMounts: []corev1.VolumeMount{
				{Name: "bundle", MountPath: "/bundle"},
				{Name: "cfg", MountPath: "/cfg", ReadOnly: true},
				{Name: "tmp", MountPath: "/tmp"},
			},
			SecurityContext: containerSecurity(),
		}},
	}
	if gateway {
		leaseVolume := corev1.Volume{Name: "lease", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{
			SecretName: leaseSecretName(u.Release.Name),
			Items:      []corev1.KeyToPath{{Key: leaseTokenKey, Path: leaseTokenKey}},
		}}}
		pod.Volumes = append(pod.Volumes, leaseVolume)
		pod.Containers[0].VolumeMounts = append(pod.Containers[0].VolumeMounts,
			corev1.VolumeMount{Name: "lease", MountPath: leaseMountPath, ReadOnly: true})
	}
	if rt.ServiceAccountName != "" && rt.ServiceAccountName != "default" {
		pod.ServiceAccountName = rt.ServiceAccountName
	}
	if rt.Resources != nil {
		pod.Containers[0].Resources = *rt.Resources
	}
	return pod
}

func containerSecurity() *corev1.SecurityContext {
	return &corev1.SecurityContext{
		AllowPrivilegeEscalation: boolPtr(false),
		ReadOnlyRootFilesystem:   boolPtr(true),
		Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
	}
}

func boolPtr(b bool) *bool { return &b }

func int64Ptr(i int64) *int64 { return &i }
