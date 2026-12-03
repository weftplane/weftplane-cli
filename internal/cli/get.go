package cli

// get agents|deployments (design-cli §6.4): agents lists releases via Core
// rendering the C4 printer columns (§5.3). deployments would project
// status.children[] + endpoint — the C1 Release view does not
// carry children or endpoint, so it renders the release-level deployment
// facts instead (spec gap).

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/weftplane/weftplane-cli/internal/coreclient"
	"github.com/weftplane/weftplane-cli/internal/output"
)

type getOpts struct {
	Namespace   string
	AllProjects bool
}

func newGetCmd() *cobra.Command {
	get := &cobra.Command{
		Use:   "get {agents|deployments}",
		Short: "List releases or their deployment facts",
		Args:  cobra.ExactArgs(1),
	}

	o := getOpts{}
	get.PersistentFlags().StringVarP(&o.Namespace, "namespace", "n", "", "narrow to one namespace (client-side)")
	get.PersistentFlags().BoolVar(&o.AllProjects, "all-projects", false, "list across all namespaces")

	get.RunE = func(cmd *cobra.Command, args []string) error {
		return Run(func(rt *Runtime) error {
			switch args[0] {
			case "agents":
				_, err := runGetAgents(rt, cmd.Context(), o)
				return err
			case "deployments":
				_, err := runGetDeployments(rt, cmd.Context(), o)
				return err
			default:
				return exitErr(output.ExitError, errors.New("unknown resource: get agents|deployments"))
			}
		})
	}
	return get
}

// listReleases follows the cursor pagination and narrows client-side —
// the spec list endpoint has no namespace parameter.
func listReleases(rt *Runtime, ctx context.Context, o getOpts) ([]coreclient.Release, error) {
	if err := requireServer(rt); err != nil {
		return nil, err
	}
	ws, err := workspaceOrErr(rt)
	if err != nil {
		return nil, err
	}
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
	if o.Namespace != "" && !o.AllProjects {
		var filtered []coreclient.Release
		for _, r := range items {
			if r.Namespace == o.Namespace {
				filtered = append(filtered, r)
			}
		}
		items = filtered
	}
	sort.Slice(items, func(i, j int) bool {
		if items[i].Namespace != items[j].Namespace {
			return items[i].Namespace < items[j].Namespace
		}
		return items[i].Name < items[j].Name
	})
	return items, nil
}

func runGetAgents(rt *Runtime, ctx context.Context, o getOpts) ([]coreclient.Release, error) {
	items, err := listReleases(rt, ctx, o)
	if err != nil {
		return nil, err
	}
	if rt.Out.Machine() {
		return items, output.EmitResult(rt.Out, nil, items)
	}
	if len(items) == 0 {
		outfln(rt, "no releases found")
		return nil, nil
	}
	t := &output.Table{Headers: []string{"NAME", "NAMESPACE", "ARTIFACT", "VERSION", "ADAPTER", "READY", "AGE"}}
	for _, r := range items {
		status := "Unknown"
		if c := r.ReadyCondition(); c != nil {
			status = c.Status
		}
		t.Rows = append(t.Rows, []string{
			r.Name,
			r.Namespace,
			r.Artifact.Repository + "@" + shortHex(r.Artifact.Digest),
			r.Artifact.Version,
			adapterOf(&r),
			status,
			ageOf(r.CreatedAt),
		})
		// §5.3: the full digest renders one line below in interactive mode.
		if rt.Out.IsTTY {
			outfln(rt, "  digest %s", r.Artifact.Digest)
		}
	}
	return nil, t.WriteTo(rt.Out, rt.Out.Out)
}

// deployRow is one get-deployments row: the release-level deployment facts
// C1 exposes (the children/endpoint projection is not representable
// until Core surfaces CR status).
type deployRow struct {
	Release   string `json:"release"`
	Namespace string `json:"namespace"`
	Artifact  string `json:"artifact"`
	Digest    string `json:"digest"`
	Adapter   string `json:"adapter"`
	Revision  int64  `json:"revision"`
}

func runGetDeployments(rt *Runtime, ctx context.Context, o getOpts) ([]deployRow, error) {
	items, err := listReleases(rt, ctx, o)
	if err != nil {
		return nil, err
	}
	var rows []deployRow
	for _, r := range items {
		rows = append(rows, deployRow{
			Release: r.Name, Namespace: r.Namespace,
			Artifact: r.Artifact.Repository, Digest: r.Artifact.Digest,
			Adapter: adapterOf(&r), Revision: r.Revision,
		})
	}
	if rt.Out.Machine() {
		return rows, output.EmitResult(rt.Out, nil, rows)
	}
	if len(rows) == 0 {
		outfln(rt, "no releases found")
		return nil, nil
	}
	t := &output.Table{Headers: []string{"RELEASE", "NAMESPACE", "ARTIFACT", "DIGEST", "ADAPTER", "REVISION"}}
	for _, r := range rows {
		t.Rows = append(t.Rows, []string{r.Release, r.Namespace, r.Artifact, r.Digest, r.Adapter, fmt.Sprint(r.Revision)})
	}
	return nil, t.WriteTo(rt.Out, rt.Out.Out)
}

// shortHex renders the 12-hex short digest (§5.3 floor).
func shortHex(digest string) string {
	const p = "sha256:"
	if !strings.HasPrefix(digest, p) || len(digest) < len(p)+12 {
		return digest
	}
	return digest[len(p) : len(p)+12]
}

// ageOf renders a deterministic relative age from the server timestamp.
func ageOf(ts string) string {
	if ts == "" {
		return "-"
	}
	t, err := time.Parse(time.RFC3339, ts)
	if err != nil {
		return "-"
	}
	d := nowFunc().Sub(t)
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 24*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	case d < 365*24*time.Hour:
		return fmt.Sprintf("%dd", int(d.Hours()/24))
	default:
		return fmt.Sprintf("%dy", int(d.Hours()/(365*24)))
	}
}
