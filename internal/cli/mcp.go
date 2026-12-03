package cli

// C-3 mcp deploy: the caller-supplied source block rides the deploy body —
// core does not derive it from the registry (the descriptor's container
// field is repo:tag free text and carries no digest). The resolved
// descriptor supplies the defaults; flags override field-by-field.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/weftplane/weftplane-cli/internal/coreclient"
	"github.com/weftplane/weftplane-cli/internal/oci"
	"github.com/weftplane/weftplane-cli/internal/output"
)

// mcpDescriptor is the MCPSpec block of the registry descriptor — the
// fields the source block defaults come from.
type mcpDescriptor struct {
	Transport *struct {
		Type     string   `json:"type"`
		Endpoint string   `json:"endpoint,omitempty"`
		Command  []string `json:"command,omitempty"`
	} `json:"transport"`
	Capabilities []string             `json:"capabilities,omitempty"`
	Tools        []coreclient.MCPTool `json:"tools,omitempty"`
	Container    string               `json:"container,omitempty"`
	Description  string               `json:"description,omitempty"`
}

// runMCPDeploy deploys a type=mcp artifact: resolve the ref (core pins the
// descriptor bundle digest+repo server-side as provenance), fetch the
// descriptor for the source defaults, resolve the image digest for image
// sources, and POST the spec. 201 renders the MCP shape; 202 is the §6.4
// park seam pointing at `wftctl approvals`.
func runMCPDeploy(rt *Runtime, ctx context.Context, ws string, ref *Ref, o deployOpts) error {
	if o.Name == "" {
		o.Name = ref.Name // spec default, same as the agent path
	}
	// §5.2 rule 4 best-effort: the catalog is the only
	// existence signal — no MCPArtifact list/get route — so a hit
	// means a PUBLISHED artifact with this name is being re-deployed, not
	// necessarily a deployed release. Search errors warn + proceed
	// (availability over ceremony; admission still gates the write). It
	// fires before any registry traffic so a refusal costs nothing.
	published, err := mcpPublished(rt, ctx, ws, o.Name)
	if err != nil {
		fmt.Fprintf(rt.Out.ErrOut, "warning: could not check for a published mcp artifact named %s (%v); continuing\n", o.Name, err)
	} else if published {
		if err := confirmWrite(rt, o.Yes, fmt.Sprintf("an mcp artifact named %s is published; re-deploy creates a new revision — continue? [y/N] ", o.Name)); err != nil {
			return err
		}
	}
	rr, _, err := rt.Client.Resolve(ctx, ws, ref.Type, ref.Name, ref.Version, ref.Digest, ref.Channel)
	if err != nil {
		return PrintProblem(rt, err)
	}
	art, ares, err := rt.Client.Artifact(ctx, rr.ArtifactID)
	if err != nil {
		return PrintProblem(rt, err)
	}
	_ = DegradedCheck(rt, ares)
	var d mcpDescriptor
	if len(art.Descriptor) > 0 {
		if err := json.Unmarshal(art.Descriptor, &d); err != nil {
			return exitErr(output.ExitError, fmt.Errorf("parse mcp descriptor: %w", err))
		}
	}

	chosen := 0
	for _, v := range []string{o.Image, o.Remote, o.Stdio} {
		if v != "" {
			chosen++
		}
	}
	if chosen > 1 {
		return exitErr(output.ExitError, errors.New("--image, --remote, --stdio are mutually exclusive"))
	}

	spec := coreclient.MCPArtifactSpec{
		Transport:    o.Transport,
		Description:  o.Description,
		Capabilities: o.Capabilities,
	}
	if spec.Transport == "" && d.Transport != nil {
		spec.Transport = d.Transport.Type
	}
	if len(spec.Capabilities) == 0 {
		spec.Capabilities = d.Capabilities
	}
	if spec.Description == "" {
		spec.Description = d.Description
	}
	spec.Tools = d.Tools

	defaultHost := hostOfRef(rr.Repo)
	switch {
	case o.Image != "" || (chosen == 0 && d.Container != ""):
		imgRef := o.Image
		if imgRef == "" {
			imgRef = d.Container
		}
		// A bare path:tag rides the bundle's own registry host; the digest
		// is resolved from the tag (verified content, not a header echo).
		full, err := oci.QualifyImageRef(imgRef, defaultHost)
		if err != nil {
			return exitErr(output.ExitError, err)
		}
		repoPath, _, err := oci.SplitImageRef(full)
		if err != nil {
			return exitErr(output.ExitError, err)
		}
		pr, err := oci.ParseRef(repoPath)
		if err != nil {
			return exitErr(output.ExitError, err)
		}
		a, err := oci.AmbientAuth(pr.Host)
		if err != nil {
			return exitErr(output.ExitError, err)
		}
		dg, err := oci.FetchImageDigest(ctx, imgRef, defaultHost, a)
		if err != nil {
			return exitErr(output.ExitError, fmt.Errorf("resolve image %s: %w", imgRef, err))
		}
		spec.Source.Image = &coreclient.MCPImageSource{
			Repository: repoPath,
			Digest:     dg,
			Command:    o.Command,
			Args:       o.Args,
			Port:       int32(o.Port),
		}
	case o.Remote != "" || (chosen == 0 && d.Transport != nil && d.Transport.Endpoint != ""):
		u := o.Remote
		if u == "" {
			u = d.Transport.Endpoint
		}
		spec.Source.Remote = &coreclient.MCPRemoteSource{URL: u}
	case o.Stdio != "" || (chosen == 0 && d.Transport != nil && len(d.Transport.Command) > 0):
		cmd := []string{o.Stdio}
		if o.Stdio == "" && d.Transport != nil {
			cmd = d.Transport.Command
		}
		spec.Source.Stdio = &coreclient.MCPStdioSource{Command: cmd, Args: o.Args}
	default:
		return exitErr(output.ExitError, errors.New("no mcp source: pass --image, --remote, or --stdio (the descriptor carries none)"))
	}

	req := coreclient.DeployRequest{
		Project:  o.Project,
		Name:     o.Name,
		Artifact: deployArtifact(ref),
		MCP:      &spec,
	}
	rel, parked, hres, err := rt.Client.CreateReleaseMCP(ctx, ws, req, coreclient.UUIDv7())
	if err != nil {
		return PrintProblem(rt, err)
	}
	if parked != nil {
		parkedNote(rt, parked)
		return nil
	}
	if rt.Out.Machine() {
		return output.EmitResult(rt.Out, nil, json.RawMessage(hres.Body))
	}
	outf(rt, "create   mcp release %s in %s … accepted\n", rel.Name, o.Namespace)
	pin := rel.Artifact.Digest
	if pin == "" {
		pin = rel.Artifact.DescriptorDigest
	}
	outf(rt, "resolved %s → %s (write-time)\n", ref, shortDigest(pin))
	switch {
	case spec.Source.Image != nil:
		outf(rt, "source   image %s@%s\n", spec.Source.Image.Repository, shortDigest(spec.Source.Image.Digest))
	case spec.Source.Remote != nil:
		outf(rt, "source   remote %s (referenced, never deployed)\n", spec.Source.Remote.URL)
	default:
		argv := append(append([]string{}, spec.Source.Stdio.Command...), spec.Source.Stdio.Args...)
		outf(rt, "source   stdio %s\n", strings.Join(argv, " "))
	}
	outf(rt, "transport %s — endpoint appears once the operator reports status\n", spec.Transport)
	policyLineMCP(rt, rel)
	outfln(rt, "note: MCP releases have no revision history — update by re-deploying the source block; scale is agent-runtime-only")
	return nil
}

// policyLineMCP renders the pre-check outcome from the MCP render's
// verification block (§6.4).
func policyLineMCP(rt *Runtime, rel *coreclient.MCPRelease) {
	line := "policy   allowed"
	if id, _ := rel.Artifact.Verification["decisionId"].(string); id != "" {
		line += " — decision " + id
	} else if rel.ID != "" {
		line += " — audit " + rel.ID
	}
	outfln(rt, line+" (pre-check; admission is authoritative)")
}

// parkedNote renders the 202 awaiting_approval body (shared by deploy and
// rollback): the write succeeded and the named decision gates resume.
func parkedNote(rt *Runtime, p *coreclient.DeployParked) {
	if rt.Out.Machine() {
		_ = output.EmitResult(rt.Out, nil, p)
		return
	}
	outfln(rt, "parked   awaiting approval — decision %s", p.DecisionID)
	if len(p.RuleIDs) > 0 {
		outfln(rt, "rules    %s", strings.Join(p.RuleIDs, ", "))
	}
	outfln(rt, "review   `wftctl approvals list`, then `wftctl approvals decide %s --approve` (or --deny)", p.DecisionID)
}

// mcpPublished reports whether an mcp artifact named name exists in the
// workspace catalog (exact match on one page).
func mcpPublished(rt *Runtime, ctx context.Context, ws, name string) (bool, error) {
	page, _, err := rt.Client.Search(ctx, coreclient.SearchParams{
		Workspace: ws, Type: "mcp", Query: name, Limit: 25,
	})
	if err != nil {
		return false, err
	}
	for _, it := range page.Results {
		if it.Name == name {
			return true, nil
		}
	}
	return false, nil
}

// mcpNotFoundNote explains a release-verb 404 when the name is a published
// mcp artifact: scale/rollback are agent-release-only by contract. Stderr
// only — stdout stays for the problem object.
func mcpNotFoundNote(rt *Runtime, ctx context.Context, ws, refArg, nsFlag string, err error) {
	var ce *coreclient.Error
	if !errors.As(err, &ce) || ce.Problem == nil || ce.Problem.Status != http.StatusNotFound {
		return
	}
	_, name, perr := parseReleaseRef(refArg, nsFlag)
	if perr != nil {
		return
	}
	if published, serr := mcpPublished(rt, ctx, ws, name); serr == nil && published {
		fmt.Fprintf(rt.Out.ErrOut, "note: %s is a published mcp artifact — MCP releases have no revision history (rollback = re-deploy the previous source block) and scale is agent-runtime-only\n", name)
	}
}

// hostOfRef returns the host component of a "<host>/<path>" repo string.
func hostOfRef(repo string) string {
	if i := strings.Index(repo, "/"); i >= 0 {
		return repo[:i]
	}
	return ""
}
