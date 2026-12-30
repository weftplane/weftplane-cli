package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/weftplane/weftplane-cli/internal/coreclient"
	"github.com/weftplane/weftplane-cli/internal/oci"
	"github.com/weftplane/weftplane-cli/internal/output"
	"github.com/weftplane/weftplane-cli/internal/registry"
	"github.com/weftplane/weftplane-cli/internal/verify"
)

// Poll-loop seams (tests inject short waits).
var (
	nowFunc   = time.Now
	sleepFunc = func(d time.Duration) { time.Sleep(d) }
)

func newSearchCmd() *cobra.Command {
	var (
		labels   []string
		curation string
		sig      string
		limit    int
		cursor   string
	)
	cmd := &cobra.Command{
		Use:   "search {agent|mcp|skill|prompt} [query]",
		Short: "Workspace-scoped catalog search with facet footer",
		Args:  cobra.RangeArgs(1, 2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return Run(func(rt *Runtime) error {
				if err := requireServer(rt); err != nil {
					return err
				}
				if _, err := requireCredentials(rt); err != nil {
					return err
				}
				typ := args[0]
				if !validType(typ) {
					return exitErr(output.ExitError, fmt.Errorf("type %q must be agent|mcp|skill|prompt", typ))
				}
				query := ""
				if len(args) == 2 {
					query = args[1]
				}
				res, raw, err := rt.Client.Search(context.Background(), coreclient.SearchParams{
					Workspace: rt.Settings.Workspace,
					Query:     query, Type: typ, Curation: curation,
					Labels: labels, Sig: sig, Limit: limit, Cursor: cursor,
				})
				if err != nil {
					return PrintProblem(rt, err)
				}
				_ = DegradedCheck(rt, raw)
				return output.EmitResult(rt.Out, func(_ io.Writer) error {
					return renderSearch(rt, res)
				}, res)
			})
		},
	}
	cmd.Flags().StringArrayVar(&labels, "label", nil, "label filter k=v (repeatable)")
	cmd.Flags().StringVar(&curation, "curation", "", "community|reviewed|verified|featured")
	cmd.Flags().StringVar(&sig, "sig", "", "verified — only artifacts with verified signatures")
	cmd.Flags().IntVar(&limit, "limit", 0, "page size (max 100)")
	cmd.Flags().StringVar(&cursor, "cursor", "", "opaque pagination cursor")
	return cmd
}

func renderSearch(rt *Runtime, res *coreclient.SearchResult) error {
	t := &output.Table{Headers: []string{"NAME", "TYPE", "CURATION", "SIG", "VERSION", "WORKSPACE"}}
	for _, it := range res.Results {
		ver := ""
		if it.Latest != nil {
			ver = it.Latest.Version
		}
		ws := rt.Settings.Workspace
		if ws == "" {
			ws = it.WorkspaceID
		}
		t.Rows = append(t.Rows, []string{it.Name, it.Type, it.Curation, it.CosignStatus, ver, ws})
	}
	if err := t.WriteTo(rt.Out, rt.Out.Out); err != nil {
		return err
	}
	// Registry facets are a fixed-key block; the footer wants group→counts.
	// sigVerified is a scalar (not a curation value) so it rides as its own
	// group rather than colliding with the §4.3 "verified" curation status.
	facets := map[string]map[string]int{}
	if f := res.Facets; f != nil {
		for g, vals := range map[string]map[string]int{
			"type": f.Types, "curation": f.Curations, "label": f.Labels,
		} {
			if len(vals) > 0 {
				facets[g] = vals
			}
		}
		if f.SigVerified > 0 {
			facets["sig"] = map[string]int{"verified": f.SigVerified}
		}
	}
	return output.FacetFooter(rt.Out.Out, facets)
}

func newInspectCmd() *cobra.Command {
	var (
		doVerify bool
		keyPath  string
		offline  bool
		rootsDir string
		identity []string
		showSBOM bool
		sbomDiff bool
		diffFrom string
	)
	cmd := &cobra.Command{
		Use:   "inspect <type>/<name>[@selector]",
		Short: "Artifact detail; --verify checks the catalog's cosign verdict (exit 0/1/2)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return Run(func(rt *Runtime) error {
				if err := requireServer(rt); err != nil {
					return err
				}
				if _, err := requireCredentials(rt); err != nil {
					return err
				}
				ref, err := ParseRef(args[0])
				if err != nil {
					return exitErr(output.ExitError, err)
				}
				return runInspect(rt, ref, inspectOpts{
					verify: doVerify, key: keyPath, offline: offline, roots: rootsDir,
					identity: identity, showSBOM: showSBOM, sbomDiff: sbomDiff, diffFrom: diffFrom,
				})
			})
		},
	}
	cmd.Flags().BoolVar(&doVerify, "verify", false, "check the catalog's cosign verdict (0 verified / 1 failed / 2 unsigned)")
	cmd.Flags().StringVar(&keyPath, "key", "", "PEM public key for offline verification")
	cmd.Flags().BoolVar(&offline, "offline", false, "verify with no network beyond the backend")
	cmd.Flags().StringVar(&rootsDir, "roots", "", "override directory for Fulcio/Rekor roots")
	cmd.Flags().StringArrayVar(&identity, "identity", nil, "SAN/issuer matcher: san=<regex> or issuer=<regex> (repeatable)")
	cmd.Flags().BoolVar(&showSBOM, "show-sbom", false, "print the SPDX 2.3 SBOM for the target version")
	cmd.Flags().BoolVar(&sbomDiff, "sbom-diff", false, "diff the SBOM against the previous version (or --sbom-diff-from)")
	cmd.Flags().StringVar(&diffFrom, "sbom-diff-from", "", "override the diff baseline version")
	return cmd
}

type inspectOpts struct {
	verify   bool
	key      string
	offline  bool
	roots    string
	identity []string
	showSBOM bool
	sbomDiff bool
	diffFrom string
}

// catalogUUID resolves a type/name ref to the catalog's UUID address: the
// detail and verification routes are UUID-keyed (openapi artifactId format:
// uuid), while the CLI speaks type/name — the search proxy is the lookup.
func catalogUUID(ctx context.Context, rt *Runtime, ref *Ref) (string, error) {
	res, _, err := rt.Client.Search(ctx, coreclient.SearchParams{
		Workspace: rt.Settings.Workspace,
		Query:     ref.Name, Type: ref.Type,
	})
	if err != nil {
		return "", PrintProblem(rt, err)
	}
	for _, it := range res.Results {
		if it.Name == ref.Name {
			return it.ID, nil
		}
	}
	return "", exitErr(output.ExitError, fmt.Errorf("%s not found in the catalog", ref))
}

func runInspect(rt *Runtime, ref *Ref, o inspectOpts) error {
	ctx := context.Background()
	id, err := catalogUUID(ctx, rt, ref)
	if err != nil {
		return err
	}
	art, raw, err := rt.Client.Artifact(ctx, id)
	if err != nil {
		return PrintProblem(rt, err)
	}
	_ = DegradedCheck(rt, raw)
	target := pickVersion(art.Versions, ref)
	if target == nil {
		return exitErr(output.ExitError, fmt.Errorf("no version of %s matches the requested selector", ref))
	}

	err = output.EmitResult(rt.Out, func(_ io.Writer) error {
		t := &output.Table{Headers: []string{"FIELD", "VALUE"}}
		add := func(k, v string) { t.Rows = append(t.Rows, []string{k, v}) }
		add("name", art.Type+"/"+art.Name)
		add("version", target.Version)
		add("digest", target.Digest)
		if art.Curation != nil && art.Curation.Status != "" {
			add("curation", art.Curation.Status)
		}
		if target.PolicyState != "" {
			add("policy-state", target.PolicyState)
		}
		if art.WorkspaceID != "" {
			add("workspace", art.WorkspaceID)
		}
		if art.Description != "" {
			add("description", art.Description)
		}
		for _, r := range art.Referrals {
			add("referral", referralCell(r))
		}
		return t.WriteTo(rt.Out, rt.Out.Out)
	}, art)
	if err != nil {
		return err
	}
	if o.showSBOM {
		return showSBOMFor(rt, ref, id, target.Version, "")
	}
	if o.sbomDiff {
		base := o.diffFrom
		if base == "" && len(art.Versions) > 1 {
			// Versions are newest-first (C2 #3): the previous version is the
			// next row after the target.
			for i, v := range art.Versions {
				if v.Version == target.Version && i+1 < len(art.Versions) {
					base = art.Versions[i+1].Version
				}
			}
		}
		if base == "" {
			fmt.Fprintf(rt.Out.ErrOut, "sbom: not present for %s (no previous version to diff)\n", ref)
			return nil
		}
		return showSBOMFor(rt, ref, id, target.Version, base)
	}
	if !o.verify {
		return nil
	}
	// The --key leg (§7.1 path 4) verifies the actual .sig referrer bundle
	// fetched from the backend repo; the metadata leg (no --key) reads the
	// Registry's publish-time verdict — advisory context (§6.3).
	if o.key != "" {
		return verifyReferrerBundle(rt, ref, target, o)
	}
	if o.offline || o.roots != "" || len(o.identity) > 0 {
		fmt.Fprintln(rt.Out.ErrOut, "error: --offline/--roots/--identity require --key: they parameterize the referrer-bundle leg, not the metadata verdict")
		return exitErr(output.ExitError, nil)
	}

	// Verification metadata leg (Registry §7.1 hooks) — advisory context
	// (§6.3). The passthrough carries verdicts, not the sigstore bundle; the
	// metadata verdict is authoritative here.
	meta, err := rt.Client.ArtifactVerification(ctx, id, target.Version)
	if err != nil {
		return PrintProblem(rt, err)
	}
	status := ""
	if meta.Cosign != nil {
		status = meta.Cosign.Status
	}
	switch {
	case status == "" || status == "unsigned":
		// Exit 2 with the actionable pointer at the metadata endpoint (§5.4);
		// exit 2 is never used for anything else.
		fmt.Fprintf(rt.Out.ErrOut, "this artifact is unsigned — verification metadata: %s/versions/%s/verification\n", output.Sanitize(ref.ArtifactID()), output.Sanitize(target.Version))
		return exitErr(output.ExitUnsigned, nil)
	case status == "verified":
		fmt.Fprintf(rt.Out.ErrOut, "verified (cosign metadata %s)\n", output.Sanitize(meta.VerifiedAt))
		return nil
	default: // untrusted | error — a failed verification, exit 1
		fmt.Fprintf(rt.Out.ErrOut, "verification failed (cosign status %s)\n", output.Sanitize(status))
		return exitErr(output.ExitError, nil)
	}
}

func referralCell(r coreclient.Referral) string {
	cell := r.Kind + "/" + r.Name
	if r.Digest != "" {
		return cell + "@" + r.Digest
	}
	if r.Version != "" {
		return cell + "@" + r.Version
	}
	return cell
}

// pickVersion resolves the selector against the version list (newest-first,
// C2 #3).
func pickVersion(vs []coreclient.VersionDTO, ref *Ref) *coreclient.VersionDTO {
	for i := range vs {
		if ref.Version != "" && vs[i].Version == ref.Version {
			return &vs[i]
		}
		if ref.Digest != "" && vs[i].Digest == ref.Digest {
			return &vs[i]
		}
		if ref.Channel != "" {
			for _, c := range vs[i].Channels {
				if c == ref.Channel {
					return &vs[i]
				}
			}
		}
	}
	if ref.Version == "" && ref.Digest == "" && ref.Channel == "" && len(vs) > 0 {
		return &vs[0]
	}
	return nil
}

func unsignedReferrerLine(tag, repo string) string {
	return fmt.Sprintf("this artifact is unsigned — no %s referrer in %s\n", output.Sanitize(tag), output.Sanitize(repo))
}

func writeVerifyLines(w io.Writer, lines []string) {
	for _, line := range lines {
		fmt.Fprintln(w, output.Sanitize(line))
	}
}

// verifyReferrerBundle runs the §7.1 path-4 leg: fetch the .sig referrer
// bundle from the backend repo (pull credentials mint the repo; the bundle
// blob digest is verified on read) and verify it offline against the
// version digest. Exit 0/1/2 is the verdict (§6.2).
func verifyReferrerBundle(rt *Runtime, ref *Ref, target *coreclient.VersionDTO, o inspectOpts) error {
	ctx := context.Background()
	cred, err := rt.Client.PullCredentials(ctx, coreclient.PullCredentialsRequest{
		Type: ref.Type, Name: ref.Name, Version: target.Version,
	})
	if err != nil {
		return PrintProblem(rt, err)
	}
	tag, err := registry.ReferrerTag(target.Digest, registry.SigSuffix)
	if err != nil {
		return exitErr(output.ExitError, err)
	}
	bundle, err := oci.FetchReferrerBundle(ctx, cred.Repo, tag, &oci.Auth{Username: cred.Username, Secret: cred.Secret})
	if err != nil {
		if errors.Is(err, oci.ErrReferrerMissing) {
			fmt.Fprint(rt.Out.ErrOut, unsignedReferrerLine(tag, cred.Repo))
			return exitErr(output.ExitUnsigned, nil)
		}
		return exitErr(output.ExitError, err)
	}
	res, err := verify.Verify(ctx, verify.Options{
		ManifestDigest: target.Digest,
		Bundle:         bundle,
		KeyPath:        o.key,
		RootsDir:       o.roots,
		// §7.1 path 4 is offline by definition: the only network is the
		// referrer fetch itself (S6).
		Offline: true,
	})
	if err != nil {
		return err
	}
	writeVerifyLines(rt.Out.ErrOut, res.Lines)
	switch res.Outcome {
	case verify.Verified:
		return nil
	case verify.Failed:
		return exitErr(output.ExitError, nil)
	default:
		return exitErr(output.ExitUnsigned, nil)
	}
}

// fetchBlobDigest fetches a backend-stored blob BY DIGEST (§6.3): pull
// credentials mint the repo hint from the ref, and platform-managed mode
// carries no username/secret — the OCI client then pulls anonymously.
func fetchBlobDigest(ctx context.Context, rt *Runtime, ref *Ref, version, digest string) ([]byte, error) {
	cred, err := rt.Client.PullCredentials(ctx, coreclient.PullCredentialsRequest{
		Type: ref.Type, Name: ref.Name, Version: version,
	})
	if err != nil {
		return nil, PrintProblem(rt, err)
	}
	return oci.FetchBlob(ctx, cred.Repo, digest, &oci.Auth{Username: cred.Username, Secret: cred.Secret})
}

// --- SBOM display/diff (§6.3). Absence is a recorded fact: print and
// continue, never fail (§7.1). ---

type spdxPackage struct {
	Name        string `json:"name"`
	VersionInfo string `json:"versionInfo"`
	SPDXID      string `json:"SPDXID"`
}

type spdxDoc struct {
	Packages []spdxPackage `json:"packages"`
}

func showSBOMFor(rt *Runtime, ref *Ref, artifactID, version, from string) error {
	ctx := context.Background()
	sbom, err := fetchSBOM(rt, ctx, ref, artifactID, version)
	if err != nil {
		return err
	}
	if sbom == nil {
		fmt.Fprintf(rt.Out.ErrOut, "sbom: not present for %s@%s\n", output.Sanitize(ref.ArtifactID()), output.Sanitize(version))
		return nil
	}
	if from == "" {
		return output.EmitResult(rt.Out, func(_ io.Writer) error {
			return renderSPDXPackages(rt, sbom)
		}, sbom)
	}
	prev, err := fetchSBOM(rt, ctx, ref, artifactID, from)
	if err != nil {
		return err
	}
	if prev == nil {
		fmt.Fprintf(rt.Out.ErrOut, "sbom: not present for %s@%s\n", output.Sanitize(ref.ArtifactID()), output.Sanitize(from))
		return nil
	}
	if rt.Out.Machine() {
		return output.EmitResult(rt.Out, func(_ io.Writer) error { return nil }, map[string]any{
			"target": version, "baseline": from, "sbom": sbom, "sbom_baseline": prev,
		})
	}
	return renderSBOMDiff(rt, version, sbom, from, prev)
}

// fetchSBOM pulls the SBOM attestation by digest (verification.sbom.digest,
// §7.6). Absence is a recorded fact: nil, never an error.
func fetchSBOM(rt *Runtime, ctx context.Context, ref *Ref, artifactID, version string) (json.RawMessage, error) {
	meta, err := rt.Client.ArtifactVerification(ctx, artifactID, version)
	if err != nil {
		return nil, PrintProblem(rt, err)
	}
	if meta.SBOM == nil || meta.SBOM.Digest == "" {
		return nil, nil
	}
	data, err := fetchBlobDigest(ctx, rt, ref, version, meta.SBOM.Digest)
	if err != nil {
		return nil, err
	}
	return json.RawMessage(data), nil
}

func renderSPDXPackages(rt *Runtime, raw json.RawMessage) error {
	var d spdxDoc
	_ = json.Unmarshal(raw, &d)
	t := &output.Table{Headers: []string{"PACKAGE", "VERSION"}}
	for _, p := range d.Packages {
		t.Rows = append(t.Rows, []string{p.Name, p.VersionInfo})
	}
	return t.WriteTo(rt.Out, rt.Out.Out)
}

// renderSBOMDiff renders the added/removed/changed package table (§6.3).
func renderSBOMDiff(rt *Runtime, vA string, rawA json.RawMessage, vB string, rawB json.RawMessage) error {
	var da, db spdxDoc
	_ = json.Unmarshal(rawA, &da)
	_ = json.Unmarshal(rawB, &db)
	inA, inB := map[string]string{}, map[string]string{}
	for _, p := range da.Packages {
		inA[p.Name] = p.VersionInfo
	}
	for _, p := range db.Packages {
		inB[p.Name] = p.VersionInfo
	}
	t := &output.Table{Headers: []string{"CHANGE", "PACKAGE", "VERSIONS (" + vB + " -> " + vA + ")"}}
	for _, p := range da.Packages {
		vb, ok := inB[p.Name]
		switch {
		case !ok:
			t.Rows = append(t.Rows, []string{"added", p.Name, "(absent) -> " + p.VersionInfo})
		case vb != p.VersionInfo:
			t.Rows = append(t.Rows, []string{"changed", p.Name, vb + " -> " + p.VersionInfo})
		}
	}
	for _, p := range db.Packages {
		if _, ok := inA[p.Name]; !ok {
			t.Rows = append(t.Rows, []string{"removed", p.Name, p.VersionInfo + " -> (absent)"})
		}
	}
	return t.WriteTo(rt.Out, rt.Out.Out)
}

func newPullCmd() *cobra.Command {
	var outputDir string
	cmd := &cobra.Command{
		Use:   "pull <type>/<name>[@selector]",
		Short: "Resolve to a digest and pull manifest+layers direct from the backend",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return Run(func(rt *Runtime) error {
				if err := requireServer(rt); err != nil {
					return err
				}
				if _, err := requireCredentials(rt); err != nil {
					return err
				}
				ref, err := ParseRef(args[0])
				if err != nil {
					return exitErr(output.ExitError, err)
				}
				ctx := context.Background()
				resolved, raw, err := rt.Client.Resolve(ctx, rt.Settings.Workspace, ref.Type, ref.Name, ref.Version, ref.Digest, ref.Channel)
				if err != nil {
					return PrintProblem(rt, err)
				}
				_ = DegradedCheck(rt, raw)
				// The resolved digest is printed next to the input (§5.1).
				fmt.Fprintf(rt.Out.ErrOut, "resolved %s -> %s (repo %s)\n", output.Sanitize(ref.String()), output.Sanitize(resolved.Digest), output.Sanitize(resolved.Repo))
				if resolved.PolicyState == "pending" {
					fmt.Fprintln(rt.Out.ErrOut, "warning: policy_state=pending — committed while the Gate pre-check was unavailable; deploy and curation are blocked until a publish decision exists")
				}
				dir := outputDir
				if dir == "" {
					dir = "./" + ref.Type + "/" + ref.Name
				}
				cred, err := rt.Client.PullCredentials(ctx, coreclient.PullCredentialsRequest{
					Type: ref.Type, Name: ref.Name, Digest: resolved.Digest,
				})
				if err != nil {
					return PrintProblem(rt, err)
				}
				if err := oci.PullToFiles(ctx, resolved.Repo, resolved.Digest, &oci.Auth{Username: cred.Username, Secret: cred.Secret}, dir); err != nil {
					return exitErr(output.ExitError, err)
				}
				fmt.Fprintf(rt.Out.ErrOut, "pulled to %s (digest %s)\n", output.Sanitize(dir), output.Sanitize(resolved.Digest))
				return nil
			})
		},
	}
	cmd.Flags().StringVar(&outputDir, "output-dir", "", "target directory (default ./<type>/<name>)")
	return cmd
}

func newPublishCmd() *cobra.Command {
	var (
		file       string
		sign       bool
		signKey    string
		sbomFile   string
		provenance string
		dryRun     bool
		yes        bool
	)
	cmd := &cobra.Command{
		Use:   "publish {agent|mcp|skill|prompt} --file BUNDLE.yaml",
		Short: "Publish a bundle through the Core-orchestrated two-phase flow",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return Run(func(rt *Runtime) error {
				if err := requireServer(rt); err != nil {
					return err
				}
				if _, err := requireCredentials(rt); err != nil {
					return err
				}
				typ := args[0]
				if !validType(typ) {
					return exitErr(output.ExitError, fmt.Errorf("type %q must be agent|mcp|skill|prompt", typ))
				}
				if file == "" {
					return exitErr(output.ExitError, errors.New("--file is required"))
				}
				return runPublish(rt, publishOpts{
					typeName: typ, file: file, sign: sign, signKey: signKey,
					sbom: sbomFile, provenance: provenance,
					dryRun: dryRun, yes: yes,
				})
			})
		},
	}
	cmd.Flags().StringVarP(&file, "file", "f", "", "bundle YAML (descriptor + layer file refs)")
	cmd.Flags().BoolVar(&sign, "sign", false, "sign the manifest with cosign (--sign-key PATH for offline signing; keyless is an interactive flow)")
	cmd.Flags().StringVar(&signKey, "sign-key", "", "cosign private key PATH (never a body); passphrase via COSIGN_PASSWORD")
	cmd.Flags().StringVar(&sbomFile, "sbom", "", "SPDX 2.3 SBOM file to attach as an attestation")
	cmd.Flags().StringVar(&provenance, "provenance", "", "SLSA v1.0 provenance file to attach as an attestation")
	cmd.Flags().BoolVar(&dryRun, "dry-run", false, "validate and resolve referrals only; render the report and exit")
	cmd.Flags().BoolVar(&yes, "yes", false, "skip the confirmation prompt")
	return cmd
}

type publishOpts struct {
	typeName   string
	file       string
	sign       bool
	signKey    string
	sbom       string
	provenance string
	dryRun     bool
	yes        bool
}

// runPublish implements the §6.2 flow: build → Core session create (+ push
// plan) → direct OCI push (config → layers → manifest LAST) → Core manifest
// report → Core /publishes (Gate pre-check → Registry commit, synchronous 201).
func runPublish(rt *Runtime, o publishOpts) error {
	ctx := context.Background()
	ws := rt.Settings.Workspace
	if ws == "" {
		return exitErr(output.ExitError, fmt.Errorf("no workspace in context %q — pass --workspace", rt.Settings.Context))
	}

	// Stage 1: build — descriptor + layers, digests, local pre-checks.
	b, err := registry.LoadBundle(o.file)
	if err != nil {
		return exitErr(output.ExitError, err)
	}
	if b.Type != o.typeName {
		return exitErr(output.ExitError, fmt.Errorf("bundle type %q does not match command argument %q", b.Type, o.typeName))
	}
	if len(b.Warnings) > 0 {
		// Secret-shaped descriptor keys fail publish (Registry §7.3) — refuse
		// locally rather than round-trip.
		for _, k := range b.Warnings {
			fmt.Fprintf(rt.Out.ErrOut, "error: descriptor field %q matches a secret-shaped key — remove it from the bundle\n", k)
		}
		return exitErr(output.ExitError, errors.New("descriptor contains secret-shaped fields"))
	}
	if _, err := b.BuildManifest(ws); err != nil {
		return exitErr(output.ExitError, err)
	}
	stage(rt, "bundle built", fmt.Sprintf("descriptor %d B, %d layers, %d B total", len(b.Descriptor), len(b.Layers), b.TotalSize))

	if !o.yes && isTTY() {
		fmt.Fprintf(rt.Out.ErrOut, "publish %s@%s to workspace %s? [y/N] ", b.Name, b.Version, ws)
		var ans string
		if _, err := fmt.Scanln(&ans); err != nil {
			ans = ""
		}
		ans = strings.TrimSpace(strings.ToLower(ans))
		if ans != "y" && ans != "yes" {
			return exitErr(output.ExitError, errors.New("aborted"))
		}
	}

	// Stage 2: session create → validation report + push plan (via Core).
	resp, err := rt.Client.CreatePublishSession(ctx, ws, b.Type, b.Name, b.Version, b.Descriptor, b.Channels)
	if err != nil {
		return printPublishError(rt, err)
	}
	sessionID := resp.Session.ID
	committed := false
	if sessionID != "" {
		defer func() {
			if committed {
				return
			}
			cancelCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, _ = rt.Client.CancelPublishSession(cancelCtx, ws, sessionID)
		}()
	}
	if resp.Report != nil && len(resp.Report.Referrals) > 0 {
		var rr output.ReferralReport
		if json.Unmarshal(resp.Report.Referrals, &rr) == nil && len(rr.References) > 0 {
			if err := output.RenderReferralReport(rt.Out, &rr); err != nil {
				return err
			}
		}
	}
	if resp.Session.State == "failed" {
		return exitErr(output.ExitError, errors.New("validation failed"))
	}
	stage(rt, "validating", "shape ok, referrals resolved")
	if o.dryRun {
		return nil
	}
	if resp.PushPlan == nil {
		return exitErr(output.ExitError, errors.New("publish session returned no push plan"))
	}
	pp := resp.PushPlan
	if _, err := oci.ParseRef(pp.Repo); err != nil {
		return exitErr(output.ExitError, fmt.Errorf("push plan repo %q: %w", pp.Repo, err))
	}
	// Platform-managed backends mint no push credentials (§3.2): the plan
	// names the repo and the OCI client pushes anonymously.
	auth := &oci.Auth{}

	// Stage 3: direct push — config blob, layer blobs, manifest LAST (C3
	// push order; a tag never resolves to a partial artifact), then tag. The
	// config blob is the exact descriptor byte slice sent at session create.
	if _, err := oci.PushBlob(ctx, pp.Repo, b.ConfigMT, b.Descriptor, auth); err != nil {
		return exitErr(output.ExitError, fmt.Errorf("push config: %w", err))
	}
	for _, l := range b.Layers {
		if _, err := oci.PushBlob(ctx, pp.Repo, l.MediaType, l.Data, auth); err != nil {
			return exitErr(output.ExitError, fmt.Errorf("push layer %s: %w", l.MediaType, err))
		}
		if len(l.Data) > 1<<20 {
			stage(rt, "pushed", fmt.Sprintf("%s (%d B)", l.MediaType, len(l.Data)))
		}
	}
	if _, err := oci.PushManifest(ctx, pp.Repo, registry.MTManifest, b.Manifest, auth); err != nil {
		return exitErr(output.ExitError, fmt.Errorf("push manifest: %w", err))
	}
	if _, err := oci.PushManifestTag(ctx, pp.Repo, registry.MTManifest, b.Manifest, pp.VersionTag, auth); err != nil {
		return exitErr(output.ExitError, fmt.Errorf("tag %s: %w", pp.VersionTag, err))
	}
	stage(rt, "pushed", fmt.Sprintf("%s:%s (staged)", pp.Repo, pp.VersionTag))

	// --sign: cosign signature over the manifest digest pushed as a .sig
	// referrer (§7.6). Keyless needs an interactive OIDC flow; --sign-key is
	// the offline path.
	if o.sign && o.signKey == "" {
		return exitErr(output.ExitError, errors.New("--sign without --sign-key requires an interactive keyless flow; use --sign-key PATH"))
	}
	if o.signKey != "" {
		env, err := registry.SignManifest(b.ManifestDigest, pp.Repo+":"+pp.VersionTag, o.signKey)
		if err != nil {
			return exitErr(output.ExitError, err)
		}
		if err := pushReferrer(rt, ctx, pp, auth, b, env, registry.MTSig, registry.ATSig, registry.SigSuffix); err != nil {
			return err
		}
		stage(rt, "signed", "cosign simple-signing envelope (.sig referrer)")
	}
	attachments := []struct {
		file, mediaType, artifactType, suffix, label string
	}{
		{o.sbom, registry.MTSBOM, registry.ATSBOM, registry.AttSuffix, "sbom"},
		{o.provenance, registry.MTProv, registry.ATProv, registry.AttSuffix, "provenance"},
	}
	for _, a := range attachments {
		if a.file == "" {
			continue
		}
		content, err := os.ReadFile(a.file)
		if err != nil {
			return exitErr(output.ExitError, fmt.Errorf("read %s: %w", a.label, err))
		}
		if err := pushReferrer(rt, ctx, pp, auth, b, content, a.mediaType, a.artifactType, a.suffix); err != nil {
			return err
		}
		stage(rt, "pushed", a.label+" attached as referrer")
	}

	// Stage 4: report the pushed manifest to the Registry session through
	// Core (workspace-scoped); the response is the validated session.
	sess, err := rt.Client.ReportManifest(ctx, ws, resp.Session.ID, b.ManifestDigest)
	if err != nil {
		return printPublishError(rt, err)
	}
	if sess.State != "" && sess.State != "validated" {
		return exitErr(output.ExitError, fmt.Errorf("publish session %s is %q after manifest report (want validated)", resp.Session.ID, sess.State))
	}
	stage(rt, "validated", "manifest reconciled, session validated")

	// Stage 5: Core runs Gate's publish pre-check and commits through
	// Registry synchronously, returning 201 even when policyPending=true.
	// Core accepts both a bare session ID and <sessionId>#<manifestDigest>;
	// the digest form pins the exact manifest Core commits.
	stagingRef := resp.Session.ID
	if md := firstNonEmpty(sess.ManifestDigest, b.ManifestDigest); md != "" {
		stagingRef += "#" + md
	}
	res, err := rt.Client.PublishArtifact(ctx, ws, b.Type, stagingRef, b.Version)
	if err != nil {
		return printPublishError(rt, err)
	}
	committed = true
	dgst := publishDigest(res, b.ManifestDigest)
	stage(rt, "committed", dgst)
	if res.PolicyPending || res.PolicyState == "pending" {
		fmt.Fprintln(rt.Out.ErrOut, "warning: policyPending=true — committed while the Gate pre-check was unavailable; deploy and curation are blocked until a publish decision exists")
	}
	if rt.Out.Machine() {
		out := publishOutput{
			SessionID:     firstNonEmpty(res.SessionID, resp.Session.ID),
			ArtifactID:    res.ArtifactID,
			VersionID:     res.VersionID,
			Version:       firstNonEmpty(res.Version, b.Version),
			Digest:        dgst,
			ReleaseDigest: res.ReleaseDigest,
			PolicyState:   res.PolicyState,
			PolicyPending: res.PolicyPending,
			DecisionID:    res.DecisionID,
			Verification:  res.Verification,
			Validation:    res.Validation,
		}
		return output.EmitResult(rt.Out, func(io.Writer) error { return nil }, out)
	}
	fmt.Fprintf(rt.Out.ErrOut, "published %s@%s (digest %s)\n", output.Sanitize(b.Name), output.Sanitize(b.Version), output.Sanitize(dgst))
	validation, _ := decodePublishValidation(res.Validation)
	if tags := publishChannelTags(validation.Channels, resp, b.Channels); len(tags) > 0 {
		fmt.Fprintf(rt.Out.ErrOut, "channel tags: %s\n", output.Sanitize(strings.Join(tags, ", ")))
	}
	if vsum := summarizePublishValidation(validation); vsum != "" {
		fmt.Fprintf(rt.Out.ErrOut, "validation: %s\n", output.Sanitize(vsum))
	}
	if vsum := summarizePublishVerification(res.Verification); vsum != "" {
		fmt.Fprintf(rt.Out.ErrOut, "verification: %s\n", output.Sanitize(vsum))
	}
	fmt.Fprintln(rt.Out.ErrOut, "policy state: wftctl inspect "+b.Type+"/"+b.Name+"@"+b.Version)
	return nil
}

type publishOutput struct {
	SessionID     string          `json:"sessionId"`
	ArtifactID    string          `json:"artifactId"`
	VersionID     string          `json:"versionId"`
	Version       string          `json:"version"`
	Digest        string          `json:"digest"`
	ReleaseDigest string          `json:"releaseDigest,omitempty"`
	PolicyState   string          `json:"policyState"`
	PolicyPending bool            `json:"policyPending"`
	DecisionID    string          `json:"decisionId,omitempty"`
	Verification  json.RawMessage `json:"verification,omitempty"`
	Validation    json.RawMessage `json:"validation,omitempty"`
}

// publishDigest prefers Core's releaseDigest, falling back to digest and then
// the manifest digest computed locally.
func publishDigest(res *coreclient.PublishResponse, manifestDigest string) string {
	return firstNonEmpty(res.ReleaseDigest, res.Digest, manifestDigest)
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

type publishValidation struct {
	Referrals *struct {
		Status   string `json:"status"`
		Failures int    `json:"failures"`
	} `json:"referrals,omitempty"`
	Labels   []string `json:"labels,omitempty"`
	Channels []string `json:"channels,omitempty"`
}

func decodePublishValidation(raw json.RawMessage) (publishValidation, bool) {
	var v publishValidation
	if len(raw) == 0 || string(raw) == "null" {
		return v, false
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return publishValidation{}, false
	}
	return v, true
}

func publishChannelTags(fromValidation []string, resp *coreclient.PublishSessionResp, bundleChannels []string) []string {
	sources := [][]string{fromValidation}
	if resp != nil {
		if resp.Report != nil {
			sources = append(sources, resp.Report.Channels)
		}
		if resp.PushPlan != nil {
			sources = append(sources, resp.PushPlan.Channels)
		}
	}
	sources = append(sources, bundleChannels)
	seen := map[string]bool{}
	var tags []string
	for _, src := range sources {
		for _, channel := range src {
			if channel == "" {
				continue
			}
			tag := "channel-" + channel
			if seen[tag] {
				continue
			}
			seen[tag] = true
			tags = append(tags, tag)
		}
	}
	return tags
}

func summarizePublishValidation(v publishValidation) string {
	var parts []string
	if v.Referrals != nil && v.Referrals.Status != "" {
		part := "referrals " + v.Referrals.Status
		if v.Referrals.Failures > 0 {
			part += fmt.Sprintf(" (%d failures)", v.Referrals.Failures)
		}
		parts = append(parts, part)
	}
	if len(v.Labels) > 0 {
		parts = append(parts, "labels "+strings.Join(v.Labels, ","))
	}
	return strings.Join(parts, " · ")
}

func summarizePublishVerification(raw json.RawMessage) string {
	if len(raw) == 0 || strings.TrimSpace(string(raw)) == "null" {
		return ""
	}
	var v struct {
		Status string `json:"status"`
		Cosign *struct {
			Status string `json:"status"`
		} `json:"cosign"`
		SBOM *struct {
			Digest string `json:"digest"`
		} `json:"sbom"`
		Provenance *struct {
			Digest string `json:"digest"`
			Status string `json:"status"`
		} `json:"provenance"`
		Scan *struct {
			Critical *int `json:"critical"`
			High     *int `json:"high"`
		} `json:"scan"`
		VerifiedAt string `json:"verifiedAt"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		return ""
	}
	var parts []string
	if v.Cosign != nil && v.Cosign.Status != "" {
		parts = append(parts, "cosign "+v.Cosign.Status)
	}
	if v.SBOM != nil {
		if v.SBOM.Digest != "" {
			parts = append(parts, "sbom present")
		} else {
			parts = append(parts, "sbom absent")
		}
	}
	if v.Provenance != nil {
		switch {
		case v.Provenance.Status != "":
			parts = append(parts, "provenance "+v.Provenance.Status)
		case v.Provenance.Digest != "":
			parts = append(parts, "provenance present")
		}
	}
	if v.Scan != nil && (v.Scan.Critical != nil || v.Scan.High != nil) {
		critical, high := 0, 0
		if v.Scan.Critical != nil {
			critical = *v.Scan.Critical
		}
		if v.Scan.High != nil {
			high = *v.Scan.High
		}
		parts = append(parts, fmt.Sprintf("scan: %d critical, %d high", critical, high))
	}
	if v.VerifiedAt != "" {
		parts = append(parts, "verifiedAt "+v.VerifiedAt)
	}
	if len(parts) == 0 && v.Status != "" {
		parts = append(parts, v.Status)
	}
	return strings.Join(parts, " · ")
}

// pushReferrer pushes one content blob plus its referrer manifest under the
// referrers tag scheme (subject = the artifact manifest).
func pushReferrer(rt *Runtime, ctx context.Context, pp *coreclient.PushPlan, auth *oci.Auth, b *registry.Bundle, content []byte, mediaType, artifactType, suffix string) error {
	// The referrer manifest's config is the OCI empty descriptor — a real
	// registry rejects the manifest unless its config blob is present.
	mt, blob := registry.EmptyConfigBlob()
	if _, err := oci.PushBlob(ctx, pp.Repo, mt, blob, auth); err != nil {
		return exitErr(output.ExitError, fmt.Errorf("push referrer config: %w", err))
	}
	if _, err := oci.PushBlob(ctx, pp.Repo, mediaType, content, auth); err != nil {
		return exitErr(output.ExitError, fmt.Errorf("push referrer blob: %w", err))
	}
	mf, err := registry.AttestationManifest(artifactType, mediaType, content, b.ManifestDigest, int64(len(b.Manifest)))
	if err != nil {
		return exitErr(output.ExitError, err)
	}
	tag, err := registry.ReferrerTag(b.ManifestDigest, suffix)
	if err != nil {
		return exitErr(output.ExitError, err)
	}
	if _, err := oci.PushManifestTag(ctx, pp.Repo, registry.MTManifest, mf, tag, auth); err != nil {
		return exitErr(output.ExitError, fmt.Errorf("push referrer %s: %w", tag, err))
	}
	return nil
}

// stage prints a §6.2-style progress stage (human output only).
func stage(rt *Runtime, name, detail string) {
	if rt.Out.Machine() {
		return
	}
	fmt.Fprintf(rt.Out.ErrOut, "  * %-12s %s\n", output.Sanitize(name), output.Sanitize(detail))
}
