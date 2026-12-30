package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	sigsyaml "sigs.k8s.io/yaml"

	"github.com/weftplane/weftplane-cli/internal/output"
	"github.com/weftplane/weftplane-cli/internal/render"
)

const devApplyWarning = "warning: dev apply bypasses Core — no RBAC, no policy, no audit (REST-only exception); never use against shared clusters"

type renderOpts struct {
	File            string
	ValuesFile      string
	OutputDir       string
	Stdout          bool
	PullerImage     string
	RuntimeImage    string
	HarnessName     string
	GatewayEndpoint string
	Kubeconfig      string
	KubeContext     string
}

func newRenderCmd() *cobra.Command {
	o := &renderOpts{HarnessName: render.DefaultHarnessName}
	cmd := &cobra.Command{
		Use:   "render",
		Short: "Render an AgentRelease manifest locally (child manifests + digest-set)",
		Long: `Render an AgentRelease and its referenced C4 objects (AgentDefinition,
AgentSkill, AgentPrompt, MCPArtifact, ConfigMaps) with the local render
engine. This verb is pure local: it never talks to Core or a cluster.

The deterministic child digest-set is emitted as the summary result; use
--stdout for a multi-document YAML stream or --output-dir to write one YAML
per child plus a digest-set file.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return RunLocal(func(rt *Runtime) error { return runRender(rt, o) })
		},
	}
	addRenderInputFlags(cmd, o)
	cmd.Flags().StringVar(&o.OutputDir, "output-dir", "", "write one YAML manifest per child plus a digest-set file to DIR")
	cmd.Flags().BoolVar(&o.Stdout, "stdout", false, "write rendered child manifests as a multi-document YAML stream to stdout")
	return cmd
}

func addRenderInputFlags(cmd *cobra.Command, o *renderOpts) {
	cmd.Flags().StringVarP(&o.File, "file", "f", "", "AgentRelease manifest (YAML/JSON; may include referenced C4 objects and ConfigMaps; '-' for stdin)")
	cmd.Flags().StringVar(&o.ValuesFile, "values-file", "", "optional values file overlaying spec.values (map of value|secretKeyRef entries)")
	cmd.Flags().StringVar(&o.PullerImage, "puller-image", "", "custom-agent bundle-puller image (digest-pinned name@sha256:<64 hex>)")
	cmd.Flags().StringVar(&o.RuntimeImage, "runtime-image", "", "custom-agent runtime image (digest-pinned name@sha256:<64 hex>)")
	cmd.Flags().StringVar(&o.HarnessName, "harness-name", render.DefaultHarnessName, "kagent Harness name the rendered Agent binds to")
	cmd.Flags().StringVar(&o.GatewayEndpoint, "gateway-endpoint", "", "OpenAI-compatible Gateway endpoint for ModelProfile provider Gateway")
}

func runRender(rt *Runtime, o *renderOpts) error {
	if strings.TrimSpace(o.File) == "" {
		return errors.New("--file is required")
	}
	if o.Stdout && o.OutputDir != "" {
		return errors.New("--stdout and --output-dir are mutually exclusive")
	}
	res, err := renderFromOpts(o)
	if err != nil {
		return err
	}
	if o.OutputDir != "" {
		return writeRenderDir(o.OutputDir, res)
	}
	if o.Stdout {
		return writeManifests(rt.Out.Out, res)
	}
	return output.EmitResult(rt.Out, func(w io.Writer) error {
		rows := make([][]string, 0, len(res.Children))
		for _, c := range res.Children {
			rows = append(rows, []string{c.Kind, c.Name, c.Namespace, c.Digest})
		}
		t := &output.Table{Headers: []string{"KIND", "NAME", "NAMESPACE", "DIGEST"}, Rows: rows}
		if err := t.WriteTo(rt.Out, w); err != nil {
			return err
		}
		_, err := fmt.Fprintf(w, "digest-set: %s\n", res.DigestSet)
		return err
	}, res)
}

func renderFromOpts(o *renderOpts) (*render.Result, error) {
	if strings.TrimSpace(o.File) == "" {
		return nil, errors.New("--file is required")
	}
	if o.File == "-" && o.ValuesFile == "-" {
		return nil, errors.New("--file and --values-file cannot both read stdin")
	}
	releaseData, err := readRenderFile(o.File)
	if err != nil {
		return nil, err
	}
	var valuesData []byte
	if o.ValuesFile != "" {
		valuesData, err = readRenderFile(o.ValuesFile)
		if err != nil {
			return nil, err
		}
	}
	in, err := render.Parse(releaseData, valuesData)
	if err != nil {
		return nil, err
	}
	res, err := render.Render(in, render.Options{
		PullerImage:     o.PullerImage,
		RuntimeImage:    o.RuntimeImage,
		HarnessName:     o.HarnessName,
		GatewayEndpoint: o.GatewayEndpoint,
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

func readRenderFile(path string) ([]byte, error) {
	if path == "-" {
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			return nil, fmt.Errorf("read stdin: %w", err)
		}
		return b, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return b, nil
}

func childYAML(res *render.Result) ([]byte, error) {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "# digest-set: %s\n", res.DigestSet)
	for i, obj := range res.Objects {
		if i > 0 {
			buf.WriteString("---\n")
		}
		b, err := sigsyaml.Marshal(obj)
		if err != nil {
			return nil, fmt.Errorf("marshal %s %s: %w", obj.GetObjectKind().GroupVersionKind().Kind, obj.GetName(), err)
		}
		buf.Write(b)
		if len(b) > 0 && b[len(b)-1] != '\n' {
			buf.WriteByte('\n')
		}
	}
	return buf.Bytes(), nil
}

func writeManifests(w io.Writer, res *render.Result) error {
	b, err := childYAML(res)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

func writeRenderDir(dir string, res *render.Result) error {
	if err := ensureEmptyOrMissingDir(dir); err != nil {
		return err
	}
	for _, obj := range res.Objects {
		kind := strings.ToLower(obj.GetObjectKind().GroupVersionKind().Kind)
		name := fmt.Sprintf("%s-%s.yaml", kind, obj.GetName())
		b, err := sigsyaml.Marshal(obj)
		if err != nil {
			return fmt.Errorf("marshal %s %s: %w", kind, obj.GetName(), err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			return fmt.Errorf("write %s: %w", name, err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "digest-set"), []byte(res.DigestSet+"\n"), 0o644); err != nil {
		return fmt.Errorf("write digest-set file: %w", err)
	}
	return nil
}

func ensureEmptyOrMissingDir(dir string) error {
	fi, err := os.Stat(dir)
	switch {
	case err == nil:
		if !fi.IsDir() {
			return fmt.Errorf("output path %s is not a directory", dir)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		if len(entries) > 0 {
			return fmt.Errorf("output directory %s is not empty", dir)
		}
	case os.IsNotExist(err):
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	default:
		return err
	}
	return nil
}

func newDevCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:    "dev",
		Short:  "Local development helpers (REST-only exception; never for shared clusters)",
		Hidden: true,
	}
	cmd.AddCommand(newDevApplyCmd())
	return cmd
}

func newDevApplyCmd() *cobra.Command {
	o := &renderOpts{HarnessName: render.DefaultHarnessName}
	cmd := &cobra.Command{
		Use:   "apply",
		Short: "Render locally and server-side apply to a kubeconfig context",
		Long: `Render an AgentRelease manifest with the local render engine and apply the
children with kubectl server-side apply (field manager weftplane-operator).

This is the local-development REST-only exception: it bypasses Core, RBAC,
policy, and audit. Never use it against shared clusters.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return RunLocal(func(rt *Runtime) error { return runDevApply(rt, o) })
		},
	}
	addRenderInputFlags(cmd, o)
	cmd.Flags().StringVar(&o.Kubeconfig, "kubeconfig", "", "kubeconfig path for the target cluster (kubectl default otherwise)")
	cmd.Flags().StringVar(&o.KubeContext, "kube-context", "", "kubeconfig context to use")
	return cmd
}

func runDevApply(rt *Runtime, o *renderOpts) error {
	// The exception warning is unconditional (stderr even under --quiet/json).
	if rt.Out != nil && rt.Out.ErrOut != nil {
		fmt.Fprintln(rt.Out.ErrOut, devApplyWarning)
	} else {
		fmt.Fprintln(os.Stderr, devApplyWarning)
	}
	if strings.TrimSpace(o.File) == "" {
		return errors.New("--file is required")
	}
	res, err := renderFromOpts(o)
	if err != nil {
		return err
	}
	manifests, err := childYAML(res)
	if err != nil {
		return err
	}
	args := make([]string, 0, 9)
	if o.KubeContext != "" {
		args = append(args, "--context", o.KubeContext)
	}
	args = append(args, "apply", "--server-side", "--field-manager=weftplane-operator", "--force-conflicts", "-f", "-")
	out, err := runKubectl(o.Kubeconfig, manifests, args...)
	if err != nil {
		return err
	}
	if len(out) > 0 && rt.Out != nil && !rt.Out.Quiet && rt.Out.Out != nil {
		if _, err := rt.Out.Out.Write(out); err != nil {
			return err
		}
	}
	return nil
}
