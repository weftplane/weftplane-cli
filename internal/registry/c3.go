package registry

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
)

type author struct {
	Name  string `json:"name"`
	Email string `json:"email,omitempty"`
}

type modelRequirements struct {
	Providers        []string `json:"providers,omitempty"`
	MinContextTokens int64    `json:"minContextTokens,omitempty"`
	Capabilities     []string `json:"capabilities,omitempty"`
}

type references struct {
	Tools     []Referral `json:"tools,omitempty"`
	MCP       []Referral `json:"mcp,omitempty"`
	Skills    []Referral `json:"skills,omitempty"`
	Prompts   []Referral `json:"prompts,omitempty"`
	SubAgents []Referral `json:"subAgents,omitempty"`
}

type agentIO struct {
	Input  json.RawMessage `json:"input,omitempty"`
	Output json.RawMessage `json:"output,omitempty"`
}

type evals struct {
	Datasets []json.RawMessage `json:"datasets,omitempty"`
	Suites   []json.RawMessage `json:"suites,omitempty"`
}

type agentSpec struct {
	Name               string             `json:"name"`
	Version            string             `json:"version"`
	Description        string             `json:"description,omitempty"`
	License            string             `json:"license,omitempty"`
	Authors            []author           `json:"authors,omitempty"`
	Labels             []string           `json:"labels,omitempty"`
	Model              *modelRequirements `json:"model,omitempty"`
	References         *references        `json:"references,omitempty"`
	IO                 *agentIO           `json:"io,omitempty"`
	InstructionsDigest string             `json:"instructionsDigest"`
	Evals              *evals             `json:"evals,omitempty"`
	Annotations        map[string]string  `json:"annotations,omitempty"`
}

type mcpTransport struct {
	Type     string   `json:"type"`
	Endpoint string   `json:"endpoint,omitempty"`
	Command  []string `json:"command,omitempty"`
}

type mcpTool struct {
	Name        string          `json:"name"`
	Description string          `json:"description,omitempty"`
	InputSchema json.RawMessage `json:"inputSchema,omitempty"`
}

type mcpSpec struct {
	Name         string            `json:"name"`
	Version      string            `json:"version"`
	Description  string            `json:"description,omitempty"`
	License      string            `json:"license,omitempty"`
	Authors      []author          `json:"authors,omitempty"`
	Labels       []string          `json:"labels,omitempty"`
	Transport    *mcpTransport     `json:"transport"`
	Capabilities []string          `json:"capabilities,omitempty"`
	Tools        []mcpTool         `json:"tools,omitempty"`
	Container    string            `json:"container,omitempty"`
	Annotations  map[string]string `json:"annotations,omitempty"`
}

type skillSpec struct {
	Name          string            `json:"name"`
	Version       string            `json:"version"`
	Description   string            `json:"description,omitempty"`
	License       string            `json:"license,omitempty"`
	Labels        []string          `json:"labels,omitempty"`
	Procedure     string            `json:"procedure,omitempty"`
	Examples      []json.RawMessage `json:"examples,omitempty"`
	RequiredTools []Referral        `json:"requiredTools,omitempty"`
	Annotations   map[string]string `json:"annotations,omitempty"`
}

type promptVariable struct {
	Name     string `json:"name"`
	Type     string `json:"type,omitempty"`
	Required bool   `json:"required,omitempty"`
	Default  any    `json:"default,omitempty"`
}

type promptTemplate struct {
	Name      string           `json:"name"`
	Body      string           `json:"body"`
	Variables []promptVariable `json:"variables,omitempty"`
}

type temperatureRange struct {
	Min float64 `json:"min,omitempty"`
	Max float64 `json:"max,omitempty"`
}

type modelHints struct {
	Providers   []string          `json:"providers,omitempty"`
	Temperature *temperatureRange `json:"temperature,omitempty"`
}

type promptSpec struct {
	Name        string            `json:"name"`
	Version     string            `json:"version"`
	Description string            `json:"description,omitempty"`
	License     string            `json:"license,omitempty"`
	Labels      []string          `json:"labels,omitempty"`
	Templates   []promptTemplate  `json:"templates"`
	ModelHints  *modelHints       `json:"modelHints,omitempty"`
	Tests       []json.RawMessage `json:"tests,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
}

type validatedDescriptor struct {
	Type    string
	Name    string
	Version string
	Agent   *agentSpec
	MCP     *mcpSpec
	Skill   *skillSpec
	Prompt  *promptSpec
}

type fieldError struct {
	Field  string
	Detail string
}

func (e fieldError) Error() string { return e.Field + ": " + e.Detail }

type validationErrors struct {
	errs []fieldError
}

func (v *validationErrors) addf(field, format string, args ...any) {
	v.errs = append(v.errs, fieldError{Field: field, Detail: fmt.Sprintf(format, args...)})
}

func (v *validationErrors) err() error {
	if len(v.errs) == 0 {
		return nil
	}
	var b strings.Builder
	for i, fe := range v.errs {
		if i > 0 {
			b.WriteString("; ")
		}
		b.WriteString(fe.Error())
	}
	return fmt.Errorf("%s", b.String())
}

func parseDescriptor(raw []byte, want string) (*validatedDescriptor, error) {
	if len(raw) > MaxDescriptorBytes {
		return nil, fmt.Errorf("descriptor %d bytes exceeds %d limit", len(raw), MaxDescriptorBytes)
	}
	var envelope struct {
		SchemaVersion *int            `json:"schemaVersion"`
		Type          *string         `json:"type"`
		Spec          json.RawMessage `json:"spec"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&envelope); err != nil {
		return nil, fmt.Errorf("descriptor envelope rejected: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("descriptor contains trailing data")
	}
	v := &validationErrors{}
	if envelope.SchemaVersion == nil {
		v.addf("schemaVersion", "schemaVersion is required")
	} else if *envelope.SchemaVersion != 1 {
		v.addf("schemaVersion", "schemaVersion %d unsupported, want 1", *envelope.SchemaVersion)
	}
	if envelope.Type == nil {
		v.addf("type", "type is required")
		return nil, v.err()
	}
	got := *envelope.Type
	if !ValidType(got) {
		v.addf("type", "unknown type %q", got)
		return nil, v.err()
	}
	if got != want {
		v.addf("type", "descriptor type %q does not match requested %q", got, want)
		return nil, v.err()
	}
	if len(envelope.Spec) == 0 {
		v.addf("spec", "spec is required")
	}
	if envelope.SchemaVersion == nil || *envelope.SchemaVersion != 1 {
		return nil, v.err()
	}
	d := &validatedDescriptor{Type: got}
	switch got {
	case "agent":
		var spec agentSpec
		if err := decodeSpec(envelope.Spec, &spec, v); err != nil {
			return nil, err
		}
		d.Agent = &spec
		d.Name, d.Version = spec.Name, spec.Version
		validateAgent(&spec, v)
	case "mcp":
		var spec mcpSpec
		if err := decodeSpec(envelope.Spec, &spec, v); err != nil {
			return nil, err
		}
		d.MCP = &spec
		d.Name, d.Version = spec.Name, spec.Version
		validateMCP(&spec, v)
	case "skill":
		var spec skillSpec
		if err := decodeSpec(envelope.Spec, &spec, v); err != nil {
			return nil, err
		}
		d.Skill = &spec
		d.Name, d.Version = spec.Name, spec.Version
		validateSkill(&spec, v)
	case "prompt":
		var spec promptSpec
		if err := decodeSpec(envelope.Spec, &spec, v); err != nil {
			return nil, err
		}
		d.Prompt = &spec
		d.Name, d.Version = spec.Name, spec.Version
		validatePrompt(&spec, v)
	}
	if err := v.err(); err != nil {
		return nil, err
	}
	return d, nil
}

func decodeSpec(raw json.RawMessage, out any, v *validationErrors) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		v.addf("spec", "strict-schema: %s", err)
		return v.err()
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		v.addf("spec", "strict-schema: trailing data")
		return v.err()
	}
	return nil
}

func validateCommon(v *validationErrors, name, version string, labels []string, annotations map[string]string) {
	if err := validateName(name); err != nil {
		v.addf("name", "%s", err)
	}
	if err := validateVersion(version); err != nil {
		v.addf("version", "%s", err)
	}
	if err := validateLabels(labels); err != nil {
		v.addf("labels", "%s", err)
	}
	if err := validateAnnotations(annotations); err != nil {
		v.addf("annotations", "%s", err)
	}
}

func validateAgent(a *agentSpec, v *validationErrors) {
	validateCommon(v, a.Name, a.Version, a.Labels, a.Annotations)
	if err := validateDigest(a.InstructionsDigest); err != nil {
		v.addf("instructionsDigest", "agent descriptors carry the digest of the instructions layer: %s", err)
	}
	if a.IO != nil {
		for _, f := range []struct {
			name string
			doc  json.RawMessage
		}{{"io.input", a.IO.Input}, {"io.output", a.IO.Output}} {
			if len(f.doc) > MaxJSONSchema {
				v.addf(f.name, "JSON Schema exceeds %d bytes", MaxJSONSchema)
			}
		}
	}
	if a.References != nil {
		all := append(append(append(append(a.References.Tools, a.References.MCP...), a.References.Skills...), a.References.Prompts...), a.References.SubAgents...)
		if len(all) > MaxReferrals {
			v.addf("references", "%d referrals exceed the %d cap", len(all), MaxReferrals)
			return
		}
		for i := range a.References.Tools {
			validateReferral(v, fmt.Sprintf("references.tools[%d]", i), "tool", a.References.Tools[i], true)
		}
		for i := range a.References.MCP {
			validateReferral(v, fmt.Sprintf("references.mcp[%d]", i), "mcp", a.References.MCP[i], false)
		}
		for i := range a.References.Skills {
			validateReferral(v, fmt.Sprintf("references.skills[%d]", i), "skill", a.References.Skills[i], false)
		}
		for i := range a.References.Prompts {
			validateReferral(v, fmt.Sprintf("references.prompts[%d]", i), "prompt", a.References.Prompts[i], false)
		}
		for i := range a.References.SubAgents {
			validateReferral(v, fmt.Sprintf("references.subAgents[%d]", i), "subAgent", a.References.SubAgents[i], false)
		}
	}
}

func validateReferral(v *validationErrors, field, kind string, r Referral, nameOnly bool) {
	if r.Kind != kind {
		v.addf(field+".kind", "referral kind %q does not match bucket %q", r.Kind, kind)
	}
	if kind == "tool" {
		if r.Name == "" || strings.ContainsFunc(r.Name, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			v.addf(field+".name", "tool names must be non-empty and control-char-free")
		}
		if r.Digest != "" {
			v.addf(field+".digest", "tools are capabilities, not artifacts: digests are not accepted")
		}
		return
	}
	if err := validateName(r.Name); err != nil {
		v.addf(field+".name", "%s", err)
	}
	if r.Version == "" && r.Digest == "" && !nameOnly {
		v.addf(field, "referral needs a version or digest")
	}
	if r.Version != "" {
		if err := validateVersion(r.Version); err != nil {
			v.addf(field+".version", "%s", err)
		}
	}
	if r.Digest != "" {
		if r.Digest == "sha256:external" {
			v.addf(field+".digest", "the sha256:external sentinel is never accepted from publishers")
		} else if err := validateDigest(r.Digest); err != nil {
			v.addf(field+".digest", "%s", err)
		}
	}
}

func validateMCP(m *mcpSpec, v *validationErrors) {
	validateCommon(v, m.Name, m.Version, m.Labels, m.Annotations)
	if m.Transport == nil {
		v.addf("transport", "transport is required")
	} else {
		switch m.Transport.Type {
		case "stdio":
			if len(m.Transport.Command) == 0 {
				v.addf("transport.command", "stdio transport needs a command")
			}
		case "sse", "streamable-http":
			if m.Transport.Endpoint == "" {
				v.addf("transport.endpoint", "%s transport needs an endpoint", m.Transport.Type)
			}
		default:
			v.addf("transport.type", "transport must be stdio, sse, or streamable-http")
		}
	}
	for i, t := range m.Tools {
		if t.Name == "" {
			v.addf(fmt.Sprintf("tools[%d].name", i), "tool name is required")
		}
		if len(t.InputSchema) > MaxJSONSchema {
			v.addf(fmt.Sprintf("tools[%d].inputSchema", i), "JSON Schema exceeds %d bytes", MaxJSONSchema)
		}
	}
}

func validateSkill(s *skillSpec, v *validationErrors) {
	validateCommon(v, s.Name, s.Version, s.Labels, s.Annotations)
	for i, r := range s.RequiredTools {
		validateReferral(v, fmt.Sprintf("requiredTools[%d]", i), "tool", r, true)
	}
}

func validatePrompt(p *promptSpec, v *validationErrors) {
	validateCommon(v, p.Name, p.Version, p.Labels, p.Annotations)
	if len(p.Templates) == 0 {
		v.addf("templates", "at least one template is required")
	}
	for i, t := range p.Templates {
		if t.Name == "" {
			v.addf(fmt.Sprintf("templates[%d].name", i), "template name is required")
		}
		if t.Body == "" {
			v.addf(fmt.Sprintf("templates[%d].body", i), "template body is required")
		}
		for j, variable := range t.Variables {
			if variable.Name == "" {
				v.addf(fmt.Sprintf("templates[%d].variables[%d].name", i, j), "variable name is required")
			}
		}
	}
}

var (
	semverRe      = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$`)
	digestRe      = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	labelRe       = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	annotationRe  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
	channelNameRe = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
)

func validateName(name string) error {
	if len(name) < 3 || len(name) > 63 {
		return fmt.Errorf("invalid name %q: must be 3-63 characters", name)
	}
	if !nameRe.MatchString(name) {
		return fmt.Errorf("invalid name %q: must match [a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", name)
	}
	return nil
}

func validateVersion(version string) error {
	if strings.HasPrefix(version, "v") {
		return fmt.Errorf("invalid version %q: must not carry a leading 'v'", version)
	}
	if !semverRe.MatchString(version) {
		return fmt.Errorf("invalid version %q: not SemVer 2.0.0", version)
	}
	return nil
}

func validateDigest(d string) error {
	if !digestRe.MatchString(d) {
		return fmt.Errorf("invalid digest %q: want sha256:<64 hex chars>", d)
	}
	return nil
}

func validateLabels(labels []string) error {
	if len(labels) > MaxLabels {
		return fmt.Errorf("too many labels: %d > %d", len(labels), MaxLabels)
	}
	for _, l := range labels {
		if len(l) > MaxLabelLength || !labelRe.MatchString(l) {
			return fmt.Errorf("invalid label %q", l)
		}
	}
	return nil
}

func validateAnnotations(annotations map[string]string) error {
	for k, val := range annotations {
		if !annotationRe.MatchString(k) {
			return fmt.Errorf("invalid annotation key %q: must be reverse-DNS", k)
		}
		if len(val) > MaxAnnotationValue {
			return fmt.Errorf("annotation %q value exceeds %d bytes", k, MaxAnnotationValue)
		}
	}
	return nil
}

func validateChannelName(name string) error {
	for _, r := range []string{"latest", "stable", "alpha", "beta"} {
		if name == r {
			return nil
		}
	}
	if !channelNameRe.MatchString(name) {
		return fmt.Errorf("invalid channel name %q: must be reserved or match [a-z0-9-]{1,32}", name)
	}
	return nil
}

func (d *validatedDescriptor) referrals() []Referral {
	if d.Agent == nil || d.Agent.References == nil {
		return nil
	}
	r := d.Agent.References
	out := make([]Referral, 0, len(r.Tools)+len(r.MCP)+len(r.Skills)+len(r.Prompts)+len(r.SubAgents))
	out = append(out, r.Tools...)
	out = append(out, r.MCP...)
	out = append(out, r.Skills...)
	out = append(out, r.Prompts...)
	out = append(out, r.SubAgents...)
	return out
}
