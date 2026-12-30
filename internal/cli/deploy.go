package cli

// Deploy verbs (design-cli §6.4) bound to Core's C1 spec: the CLI
// passes the artifact selector (exactly one of digest|version|channel) and
// Core resolves it at write time (422 unpinned on failure). The
// digest is echoed from the 201 response (§5.1: full digest next to what the
// user typed). Rollback POSTs a new revision of the same release (never
// in-place).

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"github.com/weftplane/weftplane-cli/internal/coreclient"
	"github.com/weftplane/weftplane-cli/internal/output"
)

// secretShapePredicate is the published operator §4.1 predicate, verbatim
// from weftplane-operator api/v1alpha1/common.go.
const secretShapePredicate = `(^|[_-])(password|passwd|secret|token|api[_-]?key|private[_-]?key|credential|access[_-]?key)([_-]|$)`

var secretShapeRe = regexp.MustCompile(secretShapePredicate)

var digestRe = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

// outf/outfln write human progress lines (§6.4) to stdout; callers gate on
// !rt.Out.Machine() so machine output stays object-only.
func outf(rt *Runtime, format string, args ...any) {
	fmt.Fprintf(rt.Out.Out, format, args...)
}

func outfln(rt *Runtime, format string, args ...any) {
	fmt.Fprintf(rt.Out.Out, format+"\n", args...)
}

// parseReleaseRef parses a release reference [namespace/]name (§5.1); the
// -n/--namespace flag fills an absent namespace. There is no silent default:
// without either the verb exits 1 with an actionable message.
func parseReleaseRef(s, nsFlag string) (string, string, error) {
	ns, name := "", s
	if i := strings.IndexByte(s, '/'); i >= 0 {
		ns, name = s[:i], s[i+1:]
	}
	if name == "" {
		return "", "", fmt.Errorf("release reference %q must be [namespace/]name", s)
	}
	if ns == "" {
		ns = nsFlag
	}
	if ns == "" {
		return "", "", fmt.Errorf("no namespace: use <namespace>/%s or pass -n/--namespace", name)
	}
	return ns, name, nil
}

// confirmWrite enforces §5.2 rule 4: destructive verbs require confirmation;
// non-interactive runs must pass --yes explicitly (scripts must be explicit).
func confirmWrite(rt *Runtime, yes bool, prompt string) error {
	if yes {
		return nil
	}
	if !stdinIsTTY() {
		return exitErr(output.ExitError, errors.New("refusing without confirmation; pass --yes for non-interactive runs"))
	}
	fmt.Fprint(rt.Out.ErrOut, prompt)
	var ans string
	if _, err := fmt.Scanln(&ans); err != nil {
		ans = ""
	}
	ans = strings.ToLower(strings.TrimSpace(ans))
	if ans != "y" && ans != "yes" {
		return exitErr(output.ExitError, errors.New("aborted"))
	}
	return nil
}

// loadValues reads the --values-file YAML into the spec ValueSource wire
// shape: scalar values pass through as data; {secretKeyRef: {name, key}}
// maps to the secret reference. Keys matching the published secret-shape
// predicate warn once when carrying a literal — best-effort defense (the
// hard check is enforced server-side; §7 the file passes through semantically unmodified).
func loadValues(rt *Runtime, path string) (map[string]coreclient.ValueSource, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var raw map[string]any
	if err := yaml.Unmarshal(b, &raw); err != nil {
		return nil, fmt.Errorf("values file %s: %w", path, err)
	}
	out := make(map[string]coreclient.ValueSource, len(raw))
	for k, v := range raw {
		if m, ok := v.(map[string]any); ok {
			if ref, ok := m["secretKeyRef"].(map[string]any); ok {
				name, _ := ref["name"].(string)
				key, _ := ref["key"].(string)
				out[k] = coreclient.ValueSource{SecretKeyRef: &coreclient.SecretKeyRef{Name: name, Key: key}}
				continue
			}
		}
		if s, ok := v.(string); ok {
			out[k] = coreclient.ValueSource{Value: s}
		} else {
			b, _ := yaml.Marshal(v)
			out[k] = coreclient.ValueSource{Value: strings.TrimRight(string(b), "\n")}
		}
		if secretShapeRe.MatchString(k) {
			fmt.Fprintf(rt.Out.ErrOut, "warning: values key %q matches the secret-shape predicate; literal secrets are rejected (D10) — use secretKeyRef\n", k)
		}
	}
	return out, nil
}

func shortDigest(d string) string {
	if len(d) > len("sha256:")+12 {
		return d[:len("sha256:")+12] + "…"
	}
	return d
}

// workspaceOrErr guards the workspace path segment.
func workspaceOrErr(rt *Runtime) (string, error) {
	ws := rt.Settings.Workspace
	if ws == "" {
		return "", exitErr(output.ExitError, errors.New("no workspace configured (wftctl context set <name> workspace=… or --workspace)"))
	}
	return ws, nil
}

// waitDeadline is the §5.2 rule 3 --wait budget: 5m default; an explicit
// global --timeout overrides it (§5.1: --wait verbs default --timeout none
// per-request; the flag carries the deadline instead).
func waitDeadline(flagsTimeoutSet bool) time.Duration {
	if flagsTimeoutSet {
		return flags.Timeout
	}
	return 5 * time.Minute
}

type deployOpts struct {
	Namespace  string
	Project    string
	Name       string
	Cluster    string
	ValuesFile string
	Replicas   int
	Wait       bool
	Yes        bool
	TimeoutSet bool
	// C-3 mcp source block: flags override the descriptor field-by-field.
	Image        string
	Remote       string
	Stdio        string
	Command      []string
	Args         []string
	Port         int
	Transport    string
	Description  string
	Capabilities []string
}

func newDeployCmd() *cobra.Command {
	o := deployOpts{}
	cmd := &cobra.Command{
		Use:   "deploy <type>/<name>[@selector] --namespace NS",
		Short: "Deploy an artifact via Core — Core resolves the selector to a digest; type=mcp carries a --image/--remote/--stdio source block",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			o.TimeoutSet = cmd.Flags().Changed("timeout")
			return Run(func(rt *Runtime) error {
				return runDeploy(rt, cmd.Context(), args[0], o)
			})
		},
	}
	cmd.Flags().StringVarP(&o.Namespace, "namespace", "n", "", "target namespace for confirmation and addressing")
	cmd.Flags().StringVarP(&o.Project, "project", "p", "", "project (defaults to the namespace)")
	cmd.Flags().StringVar(&o.Name, "name", "", "release name (defaults to the artifact name)")
	cmd.Flags().StringVar(&o.Cluster, "cluster", "", "target cluster for agent releases (passed unchanged as target.cluster; Core currently rejects non-empty values with 422 validation-failed because placement routing is not yet implemented; deploy mcp --cluster is refused locally)")
	cmd.Flags().StringVar(&o.ValuesFile, "values-file", "", "values file (secretKeyRef passthrough; secret-shaped literal keys warn)")
	cmd.Flags().IntVar(&o.Replicas, "replicas", -1, "replicas 0..99 (spec bounds)")
	cmd.Flags().BoolVar(&o.Wait, "wait", false, "poll describe until Ready=True or timeout")
	cmd.Flags().BoolVar(&o.Yes, "yes", false, "skip the confirmation prompt")
	cmd.Flags().StringVar(&o.Image, "image", "", "mcp: container image <host>/path:tag (the CLI resolves the digest from the tag)")
	cmd.Flags().StringVar(&o.Remote, "remote", "", "mcp: remote HTTPS endpoint (referenced, never deployed)")
	cmd.Flags().StringVar(&o.Stdio, "stdio", "", "mcp: stdio command resolved inside the agent's pod")
	cmd.Flags().StringArrayVar(&o.Args, "arg", nil, "mcp: args for --image/--stdio (repeatable)")
	cmd.Flags().StringArrayVar(&o.Command, "command", nil, "mcp: entrypoint override for --image (repeatable)")
	cmd.Flags().IntVar(&o.Port, "port", 0, "mcp: container port for --image (absent = CRD default 8080)")
	cmd.Flags().StringVar(&o.Transport, "transport", "", "mcp: transport stdio|sse|streamable-http (defaults from the descriptor)")
	cmd.Flags().StringVar(&o.Description, "description", "", "mcp: description override")
	cmd.Flags().StringSliceVar(&o.Capabilities, "capability", nil, "mcp: capabilities from tools|resources|prompts|sampling|roots (repeatable)")
	return cmd
}

// deployArtifact converts the parsed ref into the spec exactly-one-of
// artifact (digest | version | channel).
func deployArtifact(ref *Ref) coreclient.DeployArtifact {
	a := coreclient.DeployArtifact{Type: ref.Type, Name: ref.Name}
	switch {
	case ref.Digest != "":
		a.Digest = ref.Digest
	case ref.Version != "":
		a.Version = ref.Version
	default:
		a.Channel = ref.Channel
	}
	return a
}

func runDeploy(rt *Runtime, ctx context.Context, refArg string, o deployOpts) error {
	if err := requireServer(rt); err != nil {
		return err
	}
	ws, err := workspaceOrErr(rt)
	if err != nil {
		return err
	}
	if o.Namespace == "" {
		return exitErr(output.ExitError, errors.New("no namespace: pass --namespace"))
	}
	ref, err := ParseRef(refArg)
	if err != nil {
		return exitErr(output.ExitError, err)
	}
	if o.Project == "" {
		o.Project = o.Namespace
	}
	// C-3: type=mcp deploys carry a caller-supplied source block and have no
	// agent runtime — the agent-release knobs are refused up front (scale is
	// a no-op on MCPArtifact; --wait has no describe route to poll).
	if ref.Type == "mcp" {
		switch {
		case o.Replicas >= 0:
			return exitErr(output.ExitError, errors.New("--replicas applies to agent releases only: MCP releases have no runtime to scale"))
		case o.ValuesFile != "":
			return exitErr(output.ExitError, errors.New("--values-file applies to agent releases only: MCP deploys carry a source block, not values"))
		case o.Cluster != "":
			return exitErr(output.ExitError, errors.New("--cluster applies to agent releases only: MCP routing is the operator's runtime decision"))
		case o.Wait:
			return exitErr(output.ExitError, errors.New("--wait is unavailable for mcp deploys: there is no describe route to poll"))
		}
		return runMCPDeploy(rt, ctx, ws, ref, o)
	}
	relName := o.Name
	if relName == "" {
		relName = ref.Name
	}

	var rep *int32
	if o.Replicas >= 0 {
		if rep, err = coreclient.ParseReplicas(fmt.Sprint(o.Replicas)); err != nil {
			return exitErr(output.ExitError, err)
		}
	}
	var values map[string]coreclient.ValueSource
	if o.ValuesFile != "" {
		if values, err = loadValues(rt, o.ValuesFile); err != nil {
			return exitErr(output.ExitError, err)
		}
	}

	// Destructive over an existing release (§5.2 rule 4): re-deploying the
	// same release name writes a new revision — confirm first.
	if existing := findDeployed(rt, ctx, ws, o.Namespace, relName); existing {
		tgt := "namespace " + o.Namespace
		if o.Cluster != "" {
			tgt += " (cluster " + o.Cluster + ")"
		}
		prompt := fmt.Sprintf("release %s already exists in %s; deploy %s → new revision in %s? [y/N] ", relName, o.Namespace, ref, tgt)
		if err := confirmWrite(rt, o.Yes, prompt); err != nil {
			return err
		}
	}

	req := coreclient.DeployRequest{
		Project:  o.Project,
		Name:     relName,
		Artifact: deployArtifact(ref),
		Values:   values,
	}
	if o.Cluster != "" || rep != nil {
		req.Target = &coreclient.DeployTarget{Cluster: o.Cluster, Replicas: rep}
	}
	rel, parked, _, err := rt.Client.CreateRelease(ctx, ws, req, coreclient.UUIDv7())
	if err != nil {
		return PrintProblem(rt, err)
	}
	if parked != nil {
		parkedNote(rt, parked)
		return nil
	}

	if !rt.Out.Machine() {
		outf(rt, "create   release %s in %s … accepted\n", rel.Name, o.Namespace)
		outf(rt, "resolved %s → %s (write-time)\n", ref, rel.Artifact.Digest)
		policyLine(rt, rel)
	}
	if o.Wait {
		rel, elapsed, err := waitForReady(rt, ctx, ws, o.Namespace, rel.Name, waitDeadline(o.TimeoutSet))
		if err != nil {
			return err
		}
		if !rt.Out.Machine() {
			replicas := readyReplicas(rep, rel)
			outf(rt, "ready in %.1fs — %s adapter, %d/%d replicas\n", elapsed, adapterOf(rel), replicas, replicas)
		}
	}
	if rt.Out.Machine() {
		return output.EmitResult(rt.Out, nil, rel)
	}
	outf(rt, "release: %s · digest %s (full above)\n", rel.Name, shortDigest(rel.Artifact.Digest))
	return nil
}

// findDeployed reports whether a release named relName exists in ns
// (client-side namespace filter — the spec list has no namespace param).
func findDeployed(rt *Runtime, ctx context.Context, ws, ns, relName string) bool {
	page, _, err := rt.Client.ListReleases(ctx, ws, "", 0)
	if err != nil {
		return false
	}
	for _, r := range page.Items {
		if r.Namespace == ns && r.Name == relName {
			return true
		}
	}
	return false
}

// policyLine renders the pre-check outcome (§6.4): the release id is the
// decision/audit linkage Core generated; admission remains authoritative.
func policyLine(rt *Runtime, rel *coreclient.Release) {
	line := "policy   allowed"
	switch {
	case rel.Artifact.Verification != nil && rel.Artifact.Verification.DecisionID != "":
		line += " — decision " + rel.Artifact.Verification.DecisionID
	case rel.ID != "":
		line += " — audit " + rel.ID
	}
	outfln(rt, line+" (pre-check; admission is authoritative)")
}

func adapterOf(rel *coreclient.Release) string {
	if rel.Runtime.Adapter != "" {
		return rel.Runtime.Adapter
	}
	return "kagent"
}

func readyReplicas(requested *int32, rel *coreclient.Release) int32 {
	if requested != nil {
		return *requested
	}
	if rel.Runtime.Replicas != nil {
		return *rel.Runtime.Replicas
	}
	return 1
}

// waitForReady polls describe (C4 conditions) at 2 s→10 s backoff (§5.2 rule
// 3) until Ready=True or the deadline; condition transitions render as they
// change. Timeout → exit 1 with the last observed conditions.
func waitForReady(rt *Runtime, ctx context.Context, ws, ns, name string, deadline time.Duration) (*coreclient.Release, float64, error) {
	at := nowFunc().Add(deadline)
	start := nowFunc()
	delay := 2 * time.Second
	last := ""
	var lastRel *coreclient.Release
	for {
		d, _, err := rt.Client.DescribeRelease(ctx, ws, ns, name)
		if err == nil {
			lastRel = &d.Release
			if !rt.Out.Machine() {
				if line := waitLine(lastRel); line != last {
					outfln(rt, line)
					last = line
				}
			}
			if c := lastRel.ReadyCondition(); c != nil && c.Status == "True" {
				return lastRel, nowFunc().Sub(start).Seconds(), nil
			}
		}
		if !nowFunc().Before(at) {
			if lastRel == nil {
				return nil, 0, exitErr(output.ExitError, fmt.Errorf("timeout waiting for release %s/%s to become Ready", ns, name))
			}
			if !rt.Out.Machine() {
				fmt.Fprintf(rt.Out.ErrOut, "error: timeout waiting for release %s/%s to become Ready\n", ns, name)
				for _, c := range lastRel.Conditions {
					fmt.Fprintf(rt.Out.ErrOut, "  %s=%s (%s)\n", c.Type, c.Status, c.Reason)
				}
			}
			return lastRel, nowFunc().Sub(start).Seconds(), exitErr(output.ExitError, errors.New("timeout waiting for Ready"))
		}
		sleepFunc(delay)
		delay *= 2
		if delay > 10*time.Second {
			delay = 10 * time.Second
		}
	}
}

func waitLine(rel *coreclient.Release) string {
	status, reason := "Unknown", ""
	if c := rel.ReadyCondition(); c != nil {
		status, reason = c.Status, c.Reason
	}
	line := fmt.Sprintf("wait     Ready=%s", status)
	if reason != "" {
		line += " (" + reason + ")"
	}
	return line
}

type scaleOpts struct {
	Namespace  string
	Replicas   int
	Wait       bool
	TimeoutSet bool
}

func newScaleCmd() *cobra.Command {
	o := scaleOpts{}
	cmd := &cobra.Command{
		Use:   "scale <release> --replicas N",
		Short: "Scale a release (PATCH replicas; new revision, digest pin immutable) — agent releases only, MCP has no runtime",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			o.TimeoutSet = cmd.Flags().Changed("timeout")
			return Run(func(rt *Runtime) error {
				return runScale(rt, cmd.Context(), args[0], o)
			})
		},
	}
	cmd.Flags().StringVarP(&o.Namespace, "namespace", "n", "", "release namespace")
	cmd.Flags().IntVar(&o.Replicas, "replicas", -1, "replicas 0..99 (required)")
	cmd.Flags().BoolVar(&o.Wait, "wait", false, "poll describe until Ready=True or timeout")
	return cmd
}

func runScale(rt *Runtime, ctx context.Context, refArg string, o scaleOpts) error {
	if err := requireServer(rt); err != nil {
		return err
	}
	ws, err := workspaceOrErr(rt)
	if err != nil {
		return err
	}
	ns, name, err := parseReleaseRef(refArg, o.Namespace)
	if err != nil {
		return exitErr(output.ExitError, err)
	}
	if o.Replicas < 0 {
		return exitErr(output.ExitError, errors.New("--replicas is required (0..99)"))
	}
	rep, err := coreclient.ParseReplicas(fmt.Sprint(o.Replicas))
	if err != nil {
		return exitErr(output.ExitError, err)
	}
	rel, _, err := rt.Client.PatchRelease(ctx, ws, ns, name, coreclient.ReleasePatch{Replicas: rep})
	if err != nil {
		mcpNotFoundNote(rt, ctx, ws, refArg, o.Namespace, err)
		return PrintProblem(rt, err)
	}
	if !rt.Out.Machine() {
		outf(rt, "scaled   %s/%s → replicas %d (new revision, digest pin immutable)\n", ns, name, o.Replicas)
	}
	if o.Wait {
		rel, elapsed, err := waitForReady(rt, ctx, ws, ns, name, waitDeadline(o.TimeoutSet))
		if err != nil {
			return err
		}
		if !rt.Out.Machine() {
			replicas := readyReplicas(rep, rel)
			outf(rt, "ready in %.1fs — %s adapter, %d/%d replicas\n", elapsed, adapterOf(rel), replicas, replicas)
		}
	}
	if rt.Out.Machine() {
		return output.EmitResult(rt.Out, nil, rel)
	}
	return nil
}

type rollbackOpts struct {
	Namespace string
	ToVersion string
	ToDigest  string
	Revision  int
	DryRun    bool
	Yes       bool
	Project   string
}

func newRollbackCmd() *cobra.Command {
	o := rollbackOpts{}
	cmd := &cobra.Command{
		Use:   "rollback <release> [--to-version V | --to-digest D | --revision R]",
		Short: "New revision from a previous digest (never in-place; agent releases — MCP rolls back by re-deploying the source block)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return Run(func(rt *Runtime) error {
				return runRollback(rt, cmd.Context(), args[0], o)
			})
		},
	}
	cmd.Flags().StringVarP(&o.Namespace, "namespace", "n", "", "release namespace")
	cmd.Flags().StringVar(&o.ToVersion, "to-version", "", "target version from the timeline")
	cmd.Flags().StringVar(&o.ToDigest, "to-digest", "", "target digest")
	cmd.Flags().IntVar(&o.Revision, "revision", 0, "Nth prior release revision from the timeline")
	cmd.Flags().BoolVar(&o.DryRun, "dry-run", false, "print the would-be release and exit")
	cmd.Flags().BoolVar(&o.Yes, "yes", false, "skip the confirmation prompt")
	cmd.Flags().StringVarP(&o.Project, "project", "p", "", "project (defaults to the namespace)")
	return cmd
}

func runRollback(rt *Runtime, ctx context.Context, refArg string, o rollbackOpts) error {
	if err := requireServer(rt); err != nil {
		return err
	}
	ws, err := workspaceOrErr(rt)
	if err != nil {
		return err
	}
	ns, name, err := parseReleaseRef(refArg, o.Namespace)
	if err != nil {
		return exitErr(output.ExitError, err)
	}
	chosen := 0
	for _, v := range []bool{o.ToVersion != "", o.ToDigest != "", o.Revision > 0} {
		if v {
			chosen++
		}
	}
	if chosen > 1 {
		return exitErr(output.ExitError, errors.New("--to-version, --to-digest, --revision are mutually exclusive"))
	}

	// Contract pin: an mcp-named rollback terminates HERE, at
	// this 404 — it must never fall through to a POST on the shared deploy
	// route, which would mint a fresh artifact disguised as a rollback.
	cur, _, err := rt.Client.GetRelease(ctx, ws, ns, name)
	if err != nil {
		mcpNotFoundNote(rt, ctx, ws, refArg, o.Namespace, err)
		return PrintProblem(rt, err)
	}
	lineage, err := timeline(rt, ctx, ws, ns, cur)
	if err != nil {
		return err
	}
	target, desc, err := pickRollbackTarget(cur, lineage, o)
	if err != nil {
		return exitErr(output.ExitError, err)
	}
	project := o.Project
	if project == "" {
		project = cur.Project
		if project == "" {
			project = ns
		}
	}
	req := rollbackRequest(cur, &target, project)
	if !rt.Out.Machine() {
		outf(rt, "rollback %s/%s → %s (%s)\n", ns, name, target.Artifact.Digest, desc)
	}
	if o.DryRun {
		if rt.Out.Machine() {
			return output.EmitResult(rt.Out, nil, req)
		}
		outfln(rt, "dry-run: no changes made")
		return nil
	}
	if err := confirmWrite(rt, o.Yes, fmt.Sprintf("rollback %s/%s → %s in namespace %s? [y/N] ", ns, name, target.Artifact.Digest, ns)); err != nil {
		return err
	}
	rel, parked, _, err := rt.Client.CreateRelease(ctx, ws, *req, coreclient.UUIDv7())
	if err != nil {
		return PrintProblem(rt, err)
	}
	if parked != nil {
		parkedNote(rt, parked)
		return nil
	}
	if rt.Out.Machine() {
		return output.EmitResult(rt.Out, nil, rel)
	}
	outf(rt, "create   release %s in %s … accepted\n", rel.Name, ns)
	policyLine(rt, rel)
	outfln(rt, "note: new revision of %s — the prior digest remains in the history", rel.Name)
	return nil
}

// timeline returns cur's artifact lineage in ns, newest first (Core's
// release timeline via GET /releases; namespace narrowing is
// client-side — the spec list has no namespace parameter).
func timeline(rt *Runtime, ctx context.Context, ws, ns string, cur *coreclient.Release) ([]coreclient.Release, error) {
	var items []coreclient.Release
	cursor := ""
	for {
		page, _, err := rt.Client.ListReleases(ctx, ws, cursor, 0)
		if err != nil {
			return nil, PrintProblem(rt, err)
		}
		items = append(items, page.Items...)
		if page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	var lineage []coreclient.Release
	for _, r := range items {
		if r.Namespace == ns && r.Artifact.Repository == cur.Artifact.Repository {
			lineage = append(lineage, r)
			// Superseded pins ride Core's release history (§5.2 rule 4):
			// merge them in so --to-digest/--to-version/--revision reach
			// digests no release object currently pins. Entries carry no
			// conditions, so the bare-previous path still only selects
			// live releases.
			for _, h := range r.History {
				if h.Repository != "" && h.Repository != cur.Artifact.Repository {
					continue
				}
				lineage = append(lineage, coreclient.Release{
					Name:      r.Name,
					Namespace: r.Namespace,
					Workspace: r.Workspace,
					Project:   r.Project,
					Artifact: coreclient.ReleaseArtifact{
						Type:       h.Type,
						Name:       h.Name,
						Digest:     h.Digest,
						Repository: h.Repository,
						Version:    h.Version,
					},
					Revision:  h.Revision,
					CreatedAt: h.RecordedAt,
				})
			}
		}
	}
	sort.Slice(lineage, func(i, j int) bool {
		ti, tj := lineage[i].CreatedAt, lineage[j].CreatedAt
		if ti != tj {
			return ti > tj
		}
		return lineage[i].Revision > lineage[j].Revision
	})
	return lineage, nil
}

// pickRollbackTarget resolves the target from the timeline (§6.4): explicit
// --to-version/--to-digest/--revision, or bare = the immediately previous
// ready revision; the caller prints which one was chosen (desc).
func pickRollbackTarget(cur *coreclient.Release, lineage []coreclient.Release, o rollbackOpts) (coreclient.Release, string, error) {
	switch {
	case o.ToDigest != "":
		if !digestRe.MatchString(o.ToDigest) {
			return coreclient.Release{}, "", fmt.Errorf("--to-digest %q must be sha256:[a-f0-9]{64}", o.ToDigest)
		}
		for _, r := range lineage {
			if r.Artifact.Digest == o.ToDigest {
				return r, "digest from timeline", nil
			}
		}
		fake := *cur
		fake.Artifact.Digest = o.ToDigest
		return fake, "digest not in timeline", nil
	case o.ToVersion != "":
		for _, r := range lineage {
			if r.Artifact.Version == o.ToVersion {
				return r, "version " + o.ToVersion + " from timeline", nil
			}
		}
		return coreclient.Release{}, "", fmt.Errorf("no release with version %s in the timeline", o.ToVersion)
	case o.Revision > 0:
		idx := -1
		for i, r := range lineage {
			if r.Revision == cur.Revision {
				idx = i
				break
			}
		}
		if idx < 0 {
			return coreclient.Release{}, "", errors.New("current release not found in the timeline")
		}
		if idx+o.Revision >= len(lineage) {
			return coreclient.Release{}, "", fmt.Errorf("revision %d exceeds the timeline (%d prior revisions)", o.Revision, len(lineage)-idx-1)
		}
		return lineage[idx+o.Revision], fmt.Sprintf("revision %d prior", o.Revision), nil
	default:
		for _, r := range lineage {
			if r.Revision == cur.Revision {
				continue
			}
			if c := r.ReadyCondition(); c != nil && c.Status == "True" {
				return r, "previous ready revision", nil
			}
		}
		return coreclient.Release{}, "", errors.New("no previous ready release in the timeline")
	}
}

// rollbackRequest builds the new-revision POST from the target timeline
// entry: same release name, the target digest. Values are not part of the
// C1 Release view, so they cannot be restored from the timeline (spec gap);
// Core applies the release's standing values.
func rollbackRequest(cur, target *coreclient.Release, project string) *coreclient.DeployRequest {
	req := &coreclient.DeployRequest{
		Project: project,
		Name:    cur.Name,
		Artifact: coreclient.DeployArtifact{
			Type:   cur.Artifact.Type,
			Name:   cur.Artifact.Name,
			Digest: target.Artifact.Digest,
		},
	}
	if target.Runtime.Replicas != nil {
		rep := *target.Runtime.Replicas
		req.Target = &coreclient.DeployTarget{Replicas: &rep}
	}
	return req
}
