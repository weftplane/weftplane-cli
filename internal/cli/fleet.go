package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/weftplane/weftplane-cli/internal/coreclient"
	"github.com/weftplane/weftplane-cli/internal/output"
)

func newFleetCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "fleet",
		Short: "Inspect AgentFleet rollouts and abort a rollout through Core",
	}
	cmd.AddCommand(newFleetStatusCmd(), newFleetAbortCmd())
	return cmd
}

func newFleetStatusCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "status [name]",
		Short: "Show AgentFleet rollout status (all fleets, or one fleet with per-cluster progress)",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := ""
			if len(args) == 1 {
				name = strings.TrimSpace(args[0])
				if name == "" {
					return exitErr(output.ExitError, errors.New("fleet name is required"))
				}
			}
			return Run(func(rt *Runtime) error {
				return runFleetStatus(rt, cmd.Context(), name)
			})
		},
	}
}

func runFleetStatus(rt *Runtime, ctx context.Context, name string) error {
	if err := requireServer(rt); err != nil {
		return err
	}
	ws, err := workspaceOrErr(rt)
	if err != nil {
		return err
	}
	if name == "" {
		list, err := rt.Client.ListFleets(ctx, ws)
		if err != nil {
			return PrintProblem(rt, err)
		}
		return output.EmitResult(rt.Out, func(w io.Writer) error {
			t := &output.Table{Headers: []string{"NAME", "NAMESPACE", "RELEASE", "GENERATION", "OBSERVED", "PLACED", "ROLLOUT"}}
			for _, f := range list.Items {
				t.Rows = append(t.Rows, []string{
					f.Name,
					f.Namespace,
					f.ReleaseRef.Name,
					strconv.FormatInt(f.Generation, 10),
					strconv.FormatInt(f.Status.ObservedGeneration, 10),
					fleetPlaced(f.Status.Conditions),
					fleetRollout(f.Status.Conditions),
				})
			}
			if err := t.WriteTo(rt.Out, w); err != nil {
				return err
			}
			return writeFleetListFooter(w, list)
		}, list)
	}

	f, err := rt.Client.GetFleet(ctx, ws, name)
	if err != nil {
		return PrintProblem(rt, err)
	}
	return output.EmitResult(rt.Out, func(w io.Writer) error {
		return renderFleetDetail(w, rt.Out, f)
	}, f)
}

func newFleetAbortCmd() *cobra.Command {
	var rollback, yes bool
	cmd := &cobra.Command{
		Use:   "abort <name> [--rollback] [--yes]",
		Short: "Abort an AgentFleet rollout through Core (optionally reverting already-shipped clusters)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			name := strings.TrimSpace(args[0])
			if name == "" {
				return exitErr(output.ExitError, errors.New("fleet name is required"))
			}
			return Run(func(rt *Runtime) error {
				return runFleetAbort(rt, cmd.Context(), name, rollback, yes)
			})
		},
	}
	cmd.Flags().BoolVar(&rollback, "rollback", false, "also request reverting clusters already shipped to the previous revision")
	cmd.Flags().BoolVar(&yes, "yes", false, "skip the confirmation prompt")
	return cmd
}

func runFleetAbort(rt *Runtime, ctx context.Context, name string, rollback, yes bool) error {
	if err := requireServer(rt); err != nil {
		return err
	}
	ws, err := workspaceOrErr(rt)
	if err != nil {
		return err
	}
	displayName := output.Sanitize(name)
	if !rt.Out.Machine() {
		action := "cancel pending rollout waves"
		if rollback {
			action += "; revert already-shipped clusters to the previous revision"
		}
		outfln(rt, "abort fleet %s: %s (rollback=%t)", displayName, action, rollback)
	}
	if err := confirmWrite(rt, yes, fmt.Sprintf("abort fleet %s (rollback=%t)? [y/N] ", displayName, rollback)); err != nil {
		return err
	}
	f, err := rt.Client.AbortFleet(ctx, ws, name, rollback)
	if err != nil {
		return PrintProblem(rt, err)
	}
	if rt.Out.Machine() {
		return output.EmitResult(rt.Out, nil, f)
	}
	outfln(rt, "aborted fleet %s (rollback=%t)", displayName, rollback)
	return renderFleetDetail(rt.Out.Out, rt.Out, f)
}

func writeFleetListFooter(w io.Writer, list *coreclient.FleetList) error {
	cursor := "none"
	if list.NextCursor != nil && *list.NextCursor != "" {
		cursor = output.Sanitize(*list.NextCursor)
	}
	_, err := fmt.Fprintf(w, "total: %d · next cursor: %s\n", list.TotalEstimate, cursor)
	return err
}

func renderFleetDetail(w io.Writer, o *output.Options, f *coreclient.Fleet) error {
	fmt.Fprintf(w, "fleet: %s\n", output.Sanitize(f.Name))
	fmt.Fprintf(w, "namespace: %s\n", output.Sanitize(f.Namespace))
	fmt.Fprintf(w, "release: %s\n", output.Sanitize(f.ReleaseRef.Name))
	fmt.Fprintf(w, "generation: %d (observed %d)\n", f.Generation, f.Status.ObservedGeneration)
	if f.Status.DecisionID != "" {
		fmt.Fprintf(w, "decision: %s\n", output.Sanitize(f.Status.DecisionID))
	}
	fmt.Fprintf(w, "placed: %s\n", output.Sanitize(fleetPlaced(f.Status.Conditions)))
	fmt.Fprintf(w, "rollout: %s\n", output.Sanitize(fleetRollout(f.Status.Conditions)))
	if len(f.Annotations) > 0 {
		fmt.Fprintln(w, "annotations:")
		type annotation struct{ key, value string }
		annotations := make([]annotation, 0, len(f.Annotations))
		for k, v := range f.Annotations {
			annotations = append(annotations, annotation{output.Sanitize(k), output.Sanitize(v)})
		}
		sort.Slice(annotations, func(i, j int) bool {
			if annotations[i].key != annotations[j].key {
				return annotations[i].key < annotations[j].key
			}
			return annotations[i].value < annotations[j].value
		})
		for _, a := range annotations {
			fmt.Fprintf(w, "  %s: %s\n", a.key, a.value)
		}
	}
	fmt.Fprintln(w, "per-cluster:")
	if len(f.Status.PerCluster) == 0 {
		fmt.Fprintln(w, "(none)")
		return nil
	}
	t := &output.Table{Headers: []string{"CLUSTER", "REVISION", "WAVE", "CONDITION", "ACK AGE"}}
	for _, pc := range f.Status.PerCluster {
		t.Rows = append(t.Rows, []string{
			pc.Cluster,
			strconv.FormatInt(pc.Revision, 10),
			// Core's Fleet view exposes no wave index; deriving one would
			// duplicate Fleet's planner client-side.
			"-",
			fleetConditions(pc.Conditions),
			fleetAckAge(pc.Conditions),
		})
	}
	return t.WriteTo(o, w)
}

func fleetPlaced(conds []coreclient.FleetCondition) string {
	c := findFleetCondition(conds, "Placed")
	if c == nil {
		return "-"
	}
	if c.Reason != "" {
		return c.Status + " (" + c.Reason + ")"
	}
	return c.Status
}

func fleetRollout(conds []coreclient.FleetCondition) string {
	c := findFleetCondition(conds, "RolloutAborted")
	if c == nil {
		return "-"
	}
	switch c.Status {
	case "True":
		return "aborted"
	case "False":
		return "active"
	default:
		return strings.ToLower(c.Status)
	}
}

func findFleetCondition(conds []coreclient.FleetCondition, typ string) *coreclient.FleetCondition {
	for i := range conds {
		if conds[i].Type == typ {
			return &conds[i]
		}
	}
	return nil
}

// fleetConditions condenses relayed agent conditions to one line. Duplicate
// condition types collapse to the worst status (False > Unknown > True) while
// retaining first-seen order.
func fleetConditions(conds []coreclient.FleetCondition) string {
	if len(conds) == 0 {
		return "-"
	}
	type picked struct {
		typ    string
		status string
		reason string
		rank   int
	}
	var order []string
	chosen := make(map[string]picked, len(conds))
	for _, c := range conds {
		rank := 1
		switch c.Status {
		case "False":
			rank = 3
		case "Unknown":
			rank = 2
		}
		cur, ok := chosen[c.Type]
		if !ok {
			order = append(order, c.Type)
		}
		if !ok || rank >= cur.rank {
			chosen[c.Type] = picked{typ: c.Type, status: c.Status, reason: c.Reason, rank: rank}
		}
	}
	parts := make([]string, 0, len(order))
	for _, typ := range order {
		p := chosen[typ]
		cell := p.typ + "=" + p.status
		if p.reason != "" {
			cell += " (" + p.reason + ")"
		}
		parts = append(parts, cell)
	}
	return strings.Join(parts, ", ")
}

func fleetAckAge(conds []coreclient.FleetCondition) string {
	var latest time.Time
	found := false
	for _, c := range conds {
		if c.LastTransitionTime == "" {
			continue
		}
		t, err := time.Parse(time.RFC3339, c.LastTransitionTime)
		if err != nil {
			continue
		}
		if !found || t.After(latest) {
			latest, found = t, true
		}
	}
	if !found {
		return "-"
	}
	if now := nowFunc(); latest.After(now) {
		return "0s"
	}
	return ageOf(latest.UTC().Format(time.RFC3339))
}
