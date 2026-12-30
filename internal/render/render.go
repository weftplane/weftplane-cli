package render

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// DefaultHarnessName is the Operator chart default kagent Harness.
const DefaultHarnessName = "weftplane-default"

// Child is one rendered Kubernetes object.
type Child interface {
	runtime.Object
	metav1.Object
}

// Options carry the Operator chart-provided images/endpoints the adapters need.
type Options struct {
	PullerImage     string
	RuntimeImage    string
	HarnessName     string
	GatewayEndpoint string
}

// ChildRef is one entry of the deterministic digest-set (§5.5).
type ChildRef struct {
	Kind      string `json:"kind" yaml:"kind"`
	Name      string `json:"name" yaml:"name"`
	Namespace string `json:"namespace" yaml:"namespace"`
	Digest    string `json:"digest" yaml:"digest"`
}

// Result is the deterministic render outcome.
type Result struct {
	Adapter   string     `json:"adapter" yaml:"adapter"`
	Release   string     `json:"release" yaml:"release"`
	Namespace string     `json:"namespace" yaml:"namespace"`
	DigestSet string     `json:"digestSet" yaml:"digestSet"`
	Children  []ChildRef `json:"children" yaml:"children"`
	Objects   []Child    `json:"-" yaml:"-"`
}

// Render selects the release runtime adapter and renders all children.
func Render(in *Input, opts Options) (*Result, error) {
	if in == nil || in.Release == nil {
		return nil, fmt.Errorf("render input missing release")
	}
	adapter := in.Release.Spec.Runtime.Adapter
	if adapter == "" {
		adapter = "kagent"
	}
	var (
		children []Child
		err      error
	)
	switch adapter {
	case "custom-agent":
		children, err = renderCustomAgent(in, opts)
	case "kagent":
		if runtimeShapeExplicitlySet(&in.Release.Spec.Runtime) {
			return nil, fmt.Errorf("adapter %q does not render the spec.runtime workload shape (replicas/resources/imagePullSecrets/serviceAccountName); the release sets a non-default shape that would be dropped", adapter)
		}
		if opts.HarnessName == "" {
			opts.HarnessName = DefaultHarnessName
		}
		children, err = renderKagent(in, opts)
	default:
		return nil, fmt.Errorf("no adapter registered for runtime: %q", adapter)
	}
	if err != nil {
		return nil, err
	}
	SortChildren(children)
	refs, set, err := DigestSet(children)
	if err != nil {
		return nil, err
	}
	return &Result{
		Adapter:   adapter,
		Release:   in.Release.Name,
		Namespace: in.Release.Namespace,
		DigestSet: set,
		Children:  refs,
		Objects:   children,
	}, nil
}

// SortChildren orders rendered children by GVK+namespace+name.
func SortChildren(children []Child) {
	sort.SliceStable(children, func(i, j int) bool {
		return gvkKey(children[i]) < gvkKey(children[j])
	})
}

// DigestSet computes per-child digests and the joined digest-set value. Digest
// input is the Go JSON encoding of each child, matching the Operator's §5.5
// canonicalization.
func DigestSet(children []Child) ([]ChildRef, string, error) {
	type entry struct {
		ref       ChildRef
		canonical string
		sortKey   string
	}
	entries := make([]entry, 0, len(children))
	for _, obj := range children {
		b, err := json.Marshal(obj)
		if err != nil {
			return nil, "", fmt.Errorf("canonicalize %T: %w", obj, err)
		}
		sum := sha256.Sum256(b)
		gvk := obj.GetObjectKind().GroupVersionKind()
		entries = append(entries, entry{
			ref: ChildRef{
				Kind:      gvk.Kind,
				Name:      obj.GetName(),
				Namespace: obj.GetNamespace(),
				Digest:    "sha256:" + hex.EncodeToString(sum[:]),
			},
			canonical: string(b),
			sortKey:   gvkKey(obj),
		})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].sortKey < entries[j].sortKey })
	h := sha256.New()
	refs := make([]ChildRef, 0, len(entries))
	for _, e := range entries {
		refs = append(refs, e.ref)
		h.Write([]byte(e.canonical))
		h.Write([]byte{0})
	}
	return refs, "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func gvkKey(obj Child) string {
	gvk := obj.GetObjectKind().GroupVersionKind()
	return gvk.String() + "/" + obj.GetNamespace() + "/" + obj.GetName()
}

func runtimeShapeExplicitlySet(rt *RuntimeSpec) bool {
	if rt == nil {
		return false
	}
	if rt.Replicas != nil && *rt.Replicas != 1 {
		return true
	}
	if rt.Resources != nil {
		return true
	}
	if len(rt.ImagePullSecrets) > 0 {
		return true
	}
	return rt.ServiceAccountName != "" && rt.ServiceAccountName != "default"
}
