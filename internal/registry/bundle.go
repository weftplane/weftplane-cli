// Package registry implements push-plan execution and bundle assembly per
// the C3 artifact specification (docs/design-registry.md §3.3–§3.5, §7.3).
package registry

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/weftplane/weftplane-cli/internal/oci"
	"gopkg.in/yaml.v3"
)

// Media types per C3 §3.4/§3.5 — strict allowlist; unknown layer types are a
// validation error, not a warning.
const (
	MTManifest    = "application/vnd.oci.image.manifest.v1+json"
	MTReadme      = "application/vnd.weftplane.readme.v1+markdown"
	MTLicense     = "application/vnd.weftplane.license.v1+text"
	MTAgentInstr  = "application/vnd.weftplane.agent.instructions.v1+markdown"
	MTAgentEvals  = "application/vnd.weftplane.agent.evals.v1+json"
	MTSkillAssets = "application/vnd.weftplane.skill.assets.v1+tar"

	// Descriptor and layer hard limits (§3.4/§3.5, reject on exceed).
	MaxDescriptorBytes = 1 << 20
	MaxInstructions    = 256 << 10
	MaxReadme          = 512 << 10
	MaxLicense         = 256 << 10
	MaxEvals           = 4 << 20
	MaxAssets          = 8 << 20
	MaxJSONSchema      = 256 << 10
	MaxTotalBytes      = 256 << 20
	MaxLabels          = 20
	MaxLabelLength     = 63
	MaxReferrals       = 100
	MaxSchemaBytes     = 256 << 10
	MaxAnnotationValue = 1 << 10
	MaxLayerCount      = 8
)

// BundleFile is the publisher source: the C3 descriptor (schemaVersion/type/
// spec) plus layer file references and requested channels.
type BundleFile struct {
	SchemaVersion int               `yaml:"schemaVersion"`
	Type          string            `yaml:"type"`
	Spec          json.RawMessage   `yaml:"-"`
	Raw           map[string]any    `yaml:",inline"`
	Layers        map[string]string `yaml:"layers"`
	Channels      []string          `yaml:"channels"`
}

// Bundle is the assembled, digest-computed artifact ready for push.
type Bundle struct {
	Type           string
	Name           string
	Version        string
	Descriptor     []byte // config blob (the descriptor JSON)
	ConfigMT       string
	Layers         []BundleLayer
	Channels       []string
	Manifest       []byte
	ManifestDigest string
	Referrals      []Referral
	TotalSize      int64
	Warnings       []string // e.g. secret-shaped descriptor keys (§7.3)
}

// BundleLayer is one layer with its content in memory.
type BundleLayer struct {
	MediaType string
	Data      []byte
	Digest    string
}

// Referral is the C3 referral object (Registry §5.1).
type Referral struct {
	Kind    string `json:"kind"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Digest  string `json:"digest,omitempty"`
}

// LoadBundle reads BUNDLE.yaml and assembles the C3 artifact: descriptor JSON
// (config blob) + layers per §3.5, computing digests and running local
// pre-checks (§6.2 stage 1).
func LoadBundle(path string) (*Bundle, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := validateBundleKeys(doc); err != nil {
		return nil, err
	}
	b := &Bundle{}
	b.Type, _ = doc["type"].(string)
	if !ValidType(b.Type) {
		return nil, fmt.Errorf("type %q is not one of agent|mcp|skill|prompt", b.Type)
	}
	sv := 0
	switch v := doc["schemaVersion"].(type) {
	case int:
		sv = v
	case float64:
		sv = int(v)
	}
	if sv != 1 {
		return nil, fmt.Errorf("unsupported bundle schemaVersion %v (want 1)", doc["schemaVersion"])
	}
	if rawCh, ok := doc["channels"]; ok {
		ch, ok := rawCh.([]any)
		if !ok {
			return nil, fmt.Errorf("channels must be a list of strings")
		}
		seen := map[string]bool{}
		for i, c := range ch {
			s, ok := c.(string)
			if !ok {
				return nil, fmt.Errorf("channels[%d] must be a string", i)
			}
			if err := validateChannelName(s); err != nil {
				return nil, err
			}
			if !seen[s] {
				seen[s] = true
				b.Channels = append(b.Channels, s)
			}
		}
	}

	spec := map[string]any{}
	if rawSpec, ok := doc["spec"]; ok {
		s, ok := rawSpec.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("spec must be a mapping")
		}
		for _, k := range specKeys {
			if _, mixed := doc[k]; mixed {
				return nil, fmt.Errorf("bundle mixes spec with top-level descriptor field %q", k)
			}
		}
		spec = s
	} else {
		for _, k := range specKeys {
			if v, ok := doc[k]; ok {
				spec[k] = v
			}
		}
	}

	layerFiles := map[string]any{}
	if rawLayers, ok := doc["layers"]; ok && rawLayers != nil {
		m, ok := rawLayers.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("layers must be a mapping")
		}
		layerFiles = m
	}
	type layerMetaInfo struct {
		mediaType string
		limit     int64
	}
	layerMeta := map[string]layerMetaInfo{
		"readme":  {MTReadme, MaxReadme},
		"license": {MTLicense, MaxLicense},
	}
	switch b.Type {
	case "agent":
		layerMeta["instructions"] = layerMetaInfo{MTAgentInstr, MaxInstructions}
		layerMeta["evals"] = layerMetaInfo{MTAgentEvals, MaxEvals}
	case "skill":
		layerMeta["assets"] = layerMetaInfo{MTSkillAssets, MaxAssets}
	}
	layerKeys := sortedKeys(layerFiles)
	for _, k := range layerKeys {
		if _, ok := layerMeta[k]; !ok {
			return nil, fmt.Errorf("layers.%s is not an allowed layer for %s artifacts", k, b.Type)
		}
	}

	base := filepath.Dir(path)
	var instrDigest string
	var totalLayerBytes int64
	for _, key := range []string{"readme", "license", "instructions", "evals", "assets"} {
		meta, ok := layerMeta[key]
		if !ok {
			continue
		}
		f, err := layerPath(layerFiles, key)
		if err != nil {
			return nil, err
		}
		if f == "" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(base, f))
		if err != nil {
			return nil, fmt.Errorf("read layers.%s %q: %w", key, f, err)
		}
		if int64(len(data)) > meta.limit {
			return nil, fmt.Errorf("%s layer %d bytes exceeds %d limit", key, len(data), meta.limit)
		}
		if meta.mediaType == MTSkillAssets {
			if err := oci.ValidateTarEntries(data); err != nil {
				return nil, fmt.Errorf("layers.assets: %w", err)
			}
		}
		sum := sha256.Sum256(data)
		dgst := "sha256:" + hex.EncodeToString(sum[:])
		if meta.mediaType == MTAgentInstr {
			instrDigest = dgst
		}
		b.Layers = append(b.Layers, BundleLayer{MediaType: meta.mediaType, Data: data, Digest: dgst})
		totalLayerBytes += int64(len(data))
	}
	if b.Type == "agent" {
		if instrDigest == "" {
			return nil, fmt.Errorf("agent bundle requires an instructions layer (layers.instructions)")
		}
		if rawDigest, ok := spec["instructionsDigest"]; ok {
			s, ok := rawDigest.(string)
			if !ok {
				return nil, fmt.Errorf("spec.instructionsDigest must be a string")
			}
			if s != instrDigest {
				return nil, fmt.Errorf("spec.instructionsDigest %q does not match instructions layer digest %q", s, instrDigest)
			}
		} else {
			spec["instructionsDigest"] = instrDigest
		}
	}
	if len(b.Layers) > MaxLayerCount {
		return nil, fmt.Errorf("layer count %d exceeds %d limit", len(b.Layers), MaxLayerCount)
	}
	if totalLayerBytes > MaxTotalBytes {
		return nil, fmt.Errorf("total layer size %d bytes exceeds %d limit", totalLayerBytes, MaxTotalBytes)
	}
	b.Warnings = secretShapedKeys(spec)

	// Descriptor JSON (config blob): envelope schemaVersion + type + spec (§3.4).
	// These exact bytes are both session-create's descriptor and the config blob.
	descJSON, err := json.Marshal(map[string]any{"schemaVersion": 1, "type": b.Type, "spec": spec})
	if err != nil {
		return nil, err
	}
	if len(descJSON) > MaxDescriptorBytes {
		return nil, fmt.Errorf("descriptor %d bytes exceeds %d limit", len(descJSON), MaxDescriptorBytes)
	}
	d, err := parseDescriptor(descJSON, b.Type)
	if err != nil {
		return nil, fmt.Errorf("descriptor: %w", err)
	}
	b.Name = d.Name
	b.Version = d.Version
	b.Referrals = d.referrals()
	b.Descriptor = descJSON
	b.ConfigMT = "application/vnd.weftplane." + b.Type + ".v1+json"
	return b, nil
}

var specKeys = []string{
	"name", "version", "description", "license", "authors", "labels", "model",
	"references", "io", "instructionsDigest", "evals", "annotations", "transport",
	"capabilities", "tools", "container", "procedure", "examples", "requiredTools",
	"templates", "modelHints", "tests",
}

func validateBundleKeys(doc map[string]any) error {
	allowed := map[string]bool{"schemaVersion": true, "type": true, "spec": true, "layers": true, "channels": true}
	for _, k := range specKeys {
		allowed[k] = true
	}
	for _, k := range sortedKeys(doc) {
		if !allowed[k] {
			return fmt.Errorf("unknown bundle field %q", k)
		}
	}
	return nil
}

func layerPath(layerFiles map[string]any, key string) (string, error) {
	v, ok := layerFiles[key]
	if !ok {
		return "", nil
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("layers.%s must be a file path string", key)
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return "", fmt.Errorf("layers.%s must be a non-empty file path", key)
	}
	return s, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// BuildManifest assembles the OCI image manifest (§3.4): config = descriptor,
// layers per §3.5, annotations per the C3 table. Call after LoadBundle; the
// manifest is pushed LAST (push order rule).
func (b *Bundle) BuildManifest(workspace string) ([]byte, error) {
	cfgDesc := oci.Descriptor(b.ConfigMT, b.Descriptor)
	layers := make([]map[string]any, 0, len(b.Layers))
	total := cfgDesc.Size
	for _, l := range b.Layers {
		desc := oci.Descriptor(l.MediaType, l.Data)
		total += desc.Size
		layers = append(layers, map[string]any{
			"mediaType": desc.MediaType,
			"digest":    desc.Digest,
			"size":      desc.Size,
		})
	}
	b.TotalSize = total
	annotations := map[string]string{
		"org.opencontainers.image.created": nowFunc().UTC().Format(time.RFC3339),
		"org.opencontainers.image.version": b.Version,
		"io.weftplane.name":                b.Name,
		"io.weftplane.type":                b.Type,
	}
	if workspace != "" {
		annotations["io.weftplane.workspace"] = workspace
	}
	for k, v := range annotations {
		if len(v) > MaxAnnotationValue {
			return nil, fmt.Errorf("annotation %s value exceeds %d limit", k, MaxAnnotationValue)
		}
	}
	mf := map[string]any{
		"schemaVersion": 2,
		"mediaType":     MTManifest,
		"config": map[string]any{
			"mediaType": cfgDesc.MediaType,
			"digest":    cfgDesc.Digest,
			"size":      cfgDesc.Size,
		},
		"layers":      layers,
		"annotations": annotations,
	}
	data, err := json.Marshal(mf)
	if err != nil {
		return nil, err
	}
	b.Manifest = data
	b.ManifestDigest = oci.DigestOf(data)
	return data, nil
}

// AddReferralReportAnnotation sets io.weftplane.referral-report on the
// manifest (digest of the report blob, §3.4).
func (b *Bundle) AddReferralReportAnnotation(reportDigest string) error {
	var mf map[string]any
	if err := json.Unmarshal(b.Manifest, &mf); err != nil {
		return err
	}
	ann, _ := mf["annotations"].(map[string]string)
	if ann == nil {
		ann = map[string]string{}
	}
	ann["io.weftplane.referral-report"] = reportDigest
	mf["annotations"] = ann
	data, err := json.Marshal(mf)
	if err != nil {
		return err
	}
	b.Manifest = data
	b.ManifestDigest = oci.DigestOf(data)
	return nil
}

// LayerSpecs returns the pushed-blob report for the manifest PUT (C2 #6).
func (b *Bundle) LayerSpecs() []LayerSpecOut {
	cfg := oci.Descriptor(b.ConfigMT, b.Descriptor)
	out := []LayerSpecOut{{Digest: string(cfg.Digest), Size: cfg.Size, MediaType: cfg.MediaType}}
	for _, l := range b.Layers {
		d := oci.Descriptor(l.MediaType, l.Data)
		out = append(out, LayerSpecOut{Digest: string(d.Digest), Size: d.Size, MediaType: d.MediaType})
	}
	return out
}

// LayerSpecOut mirrors coreclient.LayerSpec to avoid an import cycle.
type LayerSpecOut struct {
	Digest    string
	Size      int64
	MediaType string
}

func extractReferrals(spec map[string]any) []Referral {
	refs, _ := spec["references"].(map[string]any)
	if refs == nil {
		return nil
	}
	var out []Referral
	for kind, list := range refs {
		arr, ok := list.([]any)
		if !ok {
			continue
		}
		for _, e := range arr {
			m, ok := e.(map[string]any)
			if !ok {
				continue
			}
			r := Referral{Kind: kind}
			r.Name, _ = m["name"].(string)
			r.Version, _ = m["version"].(string)
			r.Digest, _ = m["digest"].(string)
			if r.Name != "" {
				out = append(out, r)
			}
		}
	}
	return out
}

// secretShapedKeys flags descriptor fields whose keys match the Registry
// §7.3 secret-shaped key set (case-insensitive, recursive through arrays).
func secretShapedKeys(spec map[string]any) []string {
	secretishKeys := []string{"password", "token", "apikey", "privatekey", "credentials"}
	var found []string
	var walk func(prefix string, node any)
	walk = func(prefix string, node any) {
		switch n := node.(type) {
		case map[string]any:
			for _, k := range sortedKeys(n) {
				child := k
				if prefix != "" {
					child = prefix + "." + k
				}
				for _, s := range secretishKeys {
					if strings.EqualFold(k, s) {
						found = append(found, child)
						break
					}
				}
				walk(child, n[k])
			}
		case []any:
			for i, v := range n {
				walk(fmt.Sprintf("%s[%d]", prefix, i), v)
			}
		}
	}
	walk("", spec)
	return found
}

var nameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func ValidType(t string) bool {
	switch t {
	case "agent", "mcp", "skill", "prompt":
		return true
	}
	return false
}

func str(v any) string {
	s, _ := v.(string)
	return strings.TrimSpace(s)
}
