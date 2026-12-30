package render

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	k8syaml "k8s.io/apimachinery/pkg/util/yaml"
)

var (
	digestRe      = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	secretShapeRe = regexp.MustCompile(`(^|[_-])(password|passwd|secret|token|api[_-]?key|private[_-]?key|credential|access[_-]?key)([_-]|$)`)
	nameRe        = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
)

// LoadOptions configures LoadFile.
type LoadOptions struct {
	ValuesFile string
}

// LoadFile reads the release manifest and optional values file and builds the
// reference-checked Input.
func LoadFile(releasePath string, opts LoadOptions) (*Input, error) {
	releaseData, err := os.ReadFile(releasePath)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", releasePath, err)
	}
	var valuesData []byte
	if opts.ValuesFile != "" {
		valuesData, err = os.ReadFile(opts.ValuesFile)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", opts.ValuesFile, err)
		}
	}
	return Parse(releaseData, valuesData)
}

// Parse builds Input from raw manifest bytes (YAML stream or JSON; a List or
// KindList is flattened) and optional values-file bytes (direct map).
func Parse(releaseData, valuesData []byte) (*Input, error) {
	raws, err := flattenDocuments(releaseData)
	if err != nil {
		return nil, err
	}
	type decoded struct {
		kind string
		obj  any
	}
	all := make([]decoded, 0, len(raws))
	var release *AgentRelease
	for _, raw := range raws {
		kind, obj, err := decodeObject(raw)
		if err != nil {
			return nil, err
		}
		all = append(all, decoded{kind: kind, obj: obj})
		if kind == KindRelease {
			if release != nil {
				return nil, fmt.Errorf("multiple AgentRelease objects found; render expects one")
			}
			release = obj.(*AgentRelease)
		}
	}
	if release == nil {
		return nil, fmt.Errorf("no AgentRelease object found in input")
	}
	if strings.TrimSpace(release.Name) == "" {
		return nil, fmt.Errorf("AgentRelease metadata.name is required")
	}
	if err := validateName("AgentRelease.metadata.name", release.Name); err != nil {
		return nil, err
	}
	if strings.TrimSpace(release.Namespace) == "" {
		release.Namespace = "default"
	}
	ns := release.Namespace

	seen := map[string]bool{}
	for _, d := range all {
		meta := objectMeta(d.obj)
		if meta == nil {
			continue
		}
		if meta.Name == "" {
			return nil, fmt.Errorf("%s metadata.name is required", d.kind)
		}
		if err := validateName(d.kind+" metadata.name", meta.Name); err != nil {
			return nil, err
		}
		if meta.Namespace == "" {
			meta.Namespace = ns
		}
		if meta.Namespace != ns {
			return nil, fmt.Errorf("%s %q namespace %q must match AgentRelease namespace %q", d.kind, meta.Name, meta.Namespace, ns)
		}
		if d.kind == KindRelease {
			continue
		}
		key := d.kind + "/" + meta.Name
		if seen[key] {
			return nil, fmt.Errorf("duplicate %s %q in input", d.kind, meta.Name)
		}
		seen[key] = true
	}

	defs := map[string]*AgentDefinition{}
	skills := map[string]*AgentSkill{}
	prompts := map[string]*AgentPrompt{}
	mcps := map[string]*MCPArtifact{}
	cms := map[string]*corev1.ConfigMap{}
	for _, d := range all {
		switch d.kind {
		case KindRelease:
		case KindDef:
			obj := d.obj.(*AgentDefinition)
			defs[obj.Name] = obj
		case KindSkill:
			obj := d.obj.(*AgentSkill)
			skills[obj.Name] = obj
		case KindPrompt:
			obj := d.obj.(*AgentPrompt)
			prompts[obj.Name] = obj
		case KindMCP:
			obj := d.obj.(*MCPArtifact)
			mcps[obj.Name] = obj
		case "ConfigMap":
			obj := d.obj.(*corev1.ConfigMap)
			cms[obj.Name] = obj
		}
	}

	if release.Spec.DefinitionRef == nil || strings.TrimSpace(release.Spec.DefinitionRef.Name) == "" {
		return nil, fmt.Errorf("AgentRelease spec.definitionRef is required (bundle-embedded definitions are not supported locally)")
	}
	if err := validateArtifactRef("spec.artifact", release.Spec.Artifact); err != nil {
		return nil, err
	}
	mainDef := defs[release.Spec.DefinitionRef.Name]
	if mainDef == nil {
		return nil, fmt.Errorf("agentdefinition %q not found in input", release.Spec.DefinitionRef.Name)
	}
	mainCopy := cloneDefinition(mainDef)
	if err := resolveInstructions(mainCopy, cms); err != nil {
		return nil, err
	}

	subDefs := map[string]*AgentDefinition{}
	subRefs := make([]string, 0, len(mainCopy.Spec.SubAgents))
	for _, sa := range mainCopy.Spec.SubAgents {
		if strings.TrimSpace(sa.Name) == "" {
			return nil, fmt.Errorf("agentdefinition %q subAgents[].name is required", mainCopy.Name)
		}
		sub := defs[sa.Name]
		if sub == nil {
			return nil, fmt.Errorf("sub-agent agentdefinition %q not found in input", sa.Name)
		}
		subCopy := cloneDefinition(sub)
		if err := resolveInstructions(subCopy, cms); err != nil {
			return nil, fmt.Errorf("sub-agent %q: %w", sa.Name, err)
		}
		subDefs[sa.Name] = subCopy
		subRefs = append(subRefs, sa.Name)
	}
	sort.Strings(subRefs)

	usedDefs := []*AgentDefinition{mainCopy}
	for _, name := range subRefs {
		usedDefs = append(usedDefs, subDefs[name])
	}
	usedSkills := map[string]*AgentSkill{}
	usedPrompts := map[string]*AgentPrompt{}
	usedMCPs := map[string]MCPArtifact{}
	for _, def := range usedDefs {
		for _, tr := range def.Spec.Tools {
			name := tr.MCPRef.Name
			if name == "" {
				return nil, fmt.Errorf("agentdefinition %q tools[].mcpRef.name is required", def.Name)
			}
			m := mcps[name]
			if m == nil {
				return nil, fmt.Errorf("mcpartifact %q not found in input", name)
			}
			usedMCPs[name] = *m
		}
		for _, pr := range def.Spec.Skills {
			name := pr.Ref.Name
			s := skills[name]
			if s == nil {
				return nil, fmt.Errorf("agentskill %q not found in input", name)
			}
			if s.Spec.Source.Artifact != nil {
				if err := validateArtifactRef(fmt.Sprintf("skills[%q].source.artifact", name), *s.Spec.Source.Artifact); err != nil {
					return nil, err
				}
			}
			usedSkills[name] = s
		}
		for _, pr := range def.Spec.Prompts {
			name := pr.Ref.Name
			p := prompts[name]
			if p == nil {
				return nil, fmt.Errorf("agentprompt %q not found in input", name)
			}
			if p.Spec.Source.Artifact != nil {
				if err := validateArtifactRef(fmt.Sprintf("prompts[%q].source.artifact", name), *p.Spec.Source.Artifact); err != nil {
					return nil, err
				}
			}
			usedPrompts[name] = p
		}
		if err := validateModelProfile(def); err != nil {
			return nil, fmt.Errorf("agentdefinition %q: %w", def.Name, err)
		}
	}
	mcpList := make([]MCPArtifact, 0, len(usedMCPs))
	for name := range usedMCPs {
		mcpList = append(mcpList, usedMCPs[name])
		if m := usedMCPs[name]; m.Spec.Source.Image != nil {
			if err := validateArtifactRef(fmt.Sprintf("mcpartifact %q image", name), ArtifactRef{Repository: m.Spec.Source.Image.Repository, Digest: m.Spec.Source.Image.Digest}); err != nil {
				return nil, err
			}
		}
	}
	sort.Slice(mcpList, func(i, j int) bool { return mcpList[i].Name < mcpList[j].Name })

	values := map[string]ValueSource{}
	for k, v := range release.Spec.Values {
		values[k] = v
	}
	if valuesData != nil {
		fileValues, err := parseValuesFile(valuesData)
		if err != nil {
			return nil, err
		}
		for k, v := range fileValues {
			values[k] = v
		}
	}
	if err := validateValues(values); err != nil {
		return nil, err
	}
	if len(values) == 0 {
		values = nil
	}
	release.Spec.Values = values

	return &Input{
		Release:    release,
		Definition: mainCopy,
		SubDefs:    subDefs,
		Skills:     usedSkills,
		Prompts:    usedPrompts,
		MCPServers: mcpList,
		ConfigMaps: cms,
	}, nil
}

func validateName(field, name string) error {
	if len(name) > 253 || !nameRe.MatchString(name) {
		return fmt.Errorf("%s %q is not a valid DNS-1123 subdomain", field, name)
	}
	return nil
}

func validateArtifactRef(field string, ref ArtifactRef) error {
	if ref.Repository == "" {
		return fmt.Errorf("%s.repository is required", field)
	}
	if len(ref.Digest) > 253 {
		return fmt.Errorf("%s.digest must be sha256:<64 hex>", field)
	}
	if !digestRe.MatchString(ref.Digest) {
		return fmt.Errorf("%s.digest must be sha256:<64 hex>, got %q", field, ref.Digest)
	}
	if strings.Contains(ref.Path, "..") {
		return fmt.Errorf("%s.path must not contain '..'", field)
	}
	return nil
}

func validateModelProfile(def *AgentDefinition) error {
	p := def.Spec.ModelProfile
	if strings.TrimSpace(p.Provider) == "" {
		return fmt.Errorf("spec.modelProfile.provider is required")
	}
	if strings.TrimSpace(p.Model) == "" {
		return fmt.Errorf("spec.modelProfile.model is required")
	}
	for k := range p.Parameters {
		if secretShapeRe.MatchString(strings.ToLower(k)) {
			return fmt.Errorf("modelProfile.parameters must not contain secret-shaped key %q (D10)", k)
		}
	}
	if p.APIKeySecretRef != nil {
		if p.APIKeySecretRef.Name == "" || p.APIKeySecretRef.Key == "" {
			return fmt.Errorf("modelProfile.apiKeySecretRef.name and .key are required")
		}
	}
	return nil
}

func validateValues(values map[string]ValueSource) error {
	if len(values) > 128 {
		return fmt.Errorf("spec.values supports at most 128 entries")
	}
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		vs := values[k]
		switch {
		case vs.SecretKeyRef != nil:
			if vs.Value != "" {
				return fmt.Errorf("value %q: exactly one of value or secretKeyRef is required (D10)", k)
			}
			if vs.SecretKeyRef.Name == "" || vs.SecretKeyRef.Key == "" {
				return fmt.Errorf("value %q: secretKeyRef.name and .key are required", k)
			}
		case vs.Value != "":
			if secretShapeRe.MatchString(strings.ToLower(k)) {
				return fmt.Errorf("secret-shaped value key %q must use secretKeyRef, not a literal value (D10)", k)
			}
		default:
			return fmt.Errorf("value %q has neither value nor secretKeyRef", k)
		}
	}
	return nil
}

func parseValuesFile(data []byte) (map[string]ValueSource, error) {
	out := map[string]ValueSource{}
	raws, err := decodeDocuments(data)
	if err != nil {
		return nil, fmt.Errorf("values file: %w", err)
	}
	if len(raws) == 0 {
		return out, nil
	}
	if len(raws) > 1 {
		return nil, fmt.Errorf("values file must contain a single document")
	}
	var entries map[string]json.RawMessage
	if err := json.Unmarshal(raws[0], &entries); err != nil {
		return nil, fmt.Errorf("values file must be a map of value names: %w", err)
	}
	keys := make([]string, 0, len(entries))
	for k := range entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		raw := bytes.TrimSpace(entries[k])
		if len(raw) == 0 {
			return nil, fmt.Errorf("values file key %q has no value", k)
		}
		if raw[0] == '"' {
			var s string
			if err := json.Unmarshal(raw, &s); err != nil {
				return nil, fmt.Errorf("values file key %q: %w", k, err)
			}
			out[k] = ValueSource{Value: s}
			continue
		}
		var entry fileValueSource
		if err := decodeStrict(raw, &entry); err != nil {
			return nil, fmt.Errorf("values file key %q: %w", k, err)
		}
		var vs ValueSource
		if entry.Value != nil {
			vs.Value = *entry.Value
		}
		vs.SecretKeyRef = entry.SecretKeyRef
		if (entry.Value != nil) == (entry.SecretKeyRef != nil) {
			return nil, fmt.Errorf("values file key %q: exactly one of value or secretKeyRef is required (D10)", k)
		}
		if entry.Value != nil && *entry.Value == "" {
			return nil, fmt.Errorf("value %q has neither value nor secretKeyRef", k)
		}
		out[k] = vs
	}
	return out, nil
}

type fileValueSource struct {
	Value        *string       `json:"value"`
	SecretKeyRef *SecretKeyRef `json:"secretKeyRef"`
}

func resolveInstructions(def *AgentDefinition, cms map[string]*corev1.ConfigMap) error {
	in := def.Spec.Instructions
	count := 0
	if in.Inline != nil {
		count++
	}
	if in.ConfigMapRef != nil {
		count++
	}
	if in.ArtifactRef != nil {
		count++
	}
	if count != 1 {
		return fmt.Errorf("instructions: exactly one of inline, configMapRef, artifactRef is required")
	}
	if in.ArtifactRef != nil {
		return validateArtifactRef("instructions.artifactRef", *in.ArtifactRef)
	}
	if in.ConfigMapRef == nil {
		return nil
	}
	ref := in.ConfigMapRef
	if ref.Name == "" || ref.Key == "" {
		return fmt.Errorf("instructions.configMapRef.name and .key are required")
	}
	cm := cms[ref.Name]
	if cm == nil {
		return fmt.Errorf("instructions configmap %q not found in input", ref.Name)
	}
	text, ok := cm.Data[ref.Key]
	if !ok {
		return fmt.Errorf("instructions configmap %q has no key %q", ref.Name, ref.Key)
	}
	def.Spec.Instructions = Instructions{Inline: &text}
	return nil
}

func cloneDefinition(d *AgentDefinition) *AgentDefinition {
	c := *d
	return &c
}

func decodeDocuments(data []byte) ([]json.RawMessage, error) {
	dec := k8syaml.NewYAMLOrJSONDecoder(bytes.NewReader(data), 4096)
	var docs []json.RawMessage
	for {
		var raw json.RawMessage
		err := dec.Decode(&raw)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parse manifest: %w", err)
		}
		trimmed := bytes.TrimSpace(raw)
		if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
			continue
		}
		docs = append(docs, raw)
	}
	return docs, nil
}

type listEnvelope struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Metadata   json.RawMessage   `json:"metadata"`
	Items      []json.RawMessage `json:"items"`
}

func flattenDocuments(data []byte) ([]json.RawMessage, error) {
	docs, err := decodeDocuments(data)
	if err != nil {
		return nil, err
	}
	var out []json.RawMessage
	for _, raw := range docs {
		var env struct {
			APIVersion string `json:"apiVersion"`
			Kind       string `json:"kind"`
		}
		if err := json.Unmarshal(raw, &env); err != nil {
			return nil, fmt.Errorf("manifest document must be an object: %w", err)
		}
		if !strings.HasSuffix(env.Kind, "List") {
			out = append(out, raw)
			continue
		}
		var list listEnvelope
		if err := decodeStrict(raw, &list); err != nil {
			return nil, fmt.Errorf("%s: %w", env.Kind, err)
		}
		itemKind := strings.TrimSuffix(env.Kind, "List")
		if env.Kind == "List" {
			itemKind = ""
		}
		for i, item := range list.Items {
			var itemEnv struct {
				APIVersion string `json:"apiVersion"`
				Kind       string `json:"kind"`
			}
			if err := json.Unmarshal(item, &itemEnv); err != nil {
				return nil, fmt.Errorf("%s items[%d]: %w", env.Kind, i, err)
			}
			if itemEnv.Kind == "" && itemKind != "" {
				var m map[string]json.RawMessage
				if err := json.Unmarshal(item, &m); err != nil {
					return nil, fmt.Errorf("%s items[%d]: %w", env.Kind, i, err)
				}
				kb, _ := json.Marshal(itemKind)
				m["kind"] = kb
				if itemEnv.APIVersion == "" {
					ab, _ := json.Marshal(env.APIVersion)
					m["apiVersion"] = ab
				}
				b, err := json.Marshal(m)
				if err != nil {
					return nil, fmt.Errorf("%s items[%d]: %w", env.Kind, i, err)
				}
				item = b
			}
			out = append(out, item)
		}
	}
	return out, nil
}

func decodeStrict(raw []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return fmt.Errorf("unexpected trailing JSON value")
		}
		return err
	}
	return nil
}

func decodeObject(raw []byte) (string, any, error) {
	var env struct {
		APIVersion string `json:"apiVersion"`
		Kind       string `json:"kind"`
	}
	if err := json.Unmarshal(raw, &env); err != nil {
		return "", nil, fmt.Errorf("manifest object: %w", err)
	}
	if env.Kind == "" {
		return "", nil, fmt.Errorf("manifest object is missing kind")
	}
	switch env.Kind {
	case KindRelease:
		obj := &AgentRelease{}
		if err := decodeStrict(raw, obj); err != nil {
			return "", nil, fmt.Errorf("AgentRelease: %w", err)
		}
		if obj.APIVersion != GroupVersion {
			return "", nil, fmt.Errorf("AgentRelease apiVersion must be %s, got %q", GroupVersion, obj.APIVersion)
		}
		return KindRelease, obj, nil
	case KindDef:
		obj := &AgentDefinition{}
		if err := decodeStrict(raw, obj); err != nil {
			return "", nil, fmt.Errorf("AgentDefinition: %w", err)
		}
		if obj.APIVersion != GroupVersion {
			return "", nil, fmt.Errorf("AgentDefinition apiVersion must be %s, got %q", GroupVersion, obj.APIVersion)
		}
		return KindDef, obj, nil
	case KindSkill:
		obj := &AgentSkill{}
		if err := decodeStrict(raw, obj); err != nil {
			return "", nil, fmt.Errorf("AgentSkill: %w", err)
		}
		if obj.APIVersion != GroupVersion {
			return "", nil, fmt.Errorf("AgentSkill apiVersion must be %s, got %q", GroupVersion, obj.APIVersion)
		}
		return KindSkill, obj, nil
	case KindPrompt:
		obj := &AgentPrompt{}
		if err := decodeStrict(raw, obj); err != nil {
			return "", nil, fmt.Errorf("AgentPrompt: %w", err)
		}
		if obj.APIVersion != GroupVersion {
			return "", nil, fmt.Errorf("AgentPrompt apiVersion must be %s, got %q", GroupVersion, obj.APIVersion)
		}
		return KindPrompt, obj, nil
	case KindMCP:
		obj := &MCPArtifact{}
		if err := decodeStrict(raw, obj); err != nil {
			return "", nil, fmt.Errorf("MCPArtifact: %w", err)
		}
		if obj.APIVersion != GroupVersion {
			return "", nil, fmt.Errorf("MCPArtifact apiVersion must be %s, got %q", GroupVersion, obj.APIVersion)
		}
		return KindMCP, obj, nil
	case "ConfigMap":
		obj := &corev1.ConfigMap{}
		if err := decodeStrict(raw, obj); err != nil {
			return "", nil, fmt.Errorf("ConfigMap: %w", err)
		}
		if obj.APIVersion != "v1" {
			return "", nil, fmt.Errorf("ConfigMap apiVersion must be v1, got %q", obj.APIVersion)
		}
		return "ConfigMap", obj, nil
	default:
		return "", nil, fmt.Errorf("unsupported object kind %q in render input", env.Kind)
	}
}

func objectMeta(obj any) *metav1.ObjectMeta {
	switch o := obj.(type) {
	case *AgentRelease:
		return &o.ObjectMeta
	case *AgentDefinition:
		return &o.ObjectMeta
	case *AgentSkill:
		return &o.ObjectMeta
	case *AgentPrompt:
		return &o.ObjectMeta
	case *MCPArtifact:
		return &o.ObjectMeta
	case *corev1.ConfigMap:
		return &o.ObjectMeta
	}
	return nil
}
