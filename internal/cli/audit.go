package cli

// audit is the CLI view over Core's hash-chained decision log
// (design-core §4.2): self-serve workspace audit via
// GET /v1/workspaces/{workspace}/audit. `audit get` has no core route (the
// contract exposes no per-event read) and stays on the Lens-pending path.

import (
	"context"
	"errors"
	"io"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/weftplane/weftplane-cli/internal/coreclient"
	"github.com/weftplane/weftplane-cli/internal/lensclient"
	"github.com/weftplane/weftplane-cli/internal/output"
)

func newAuditCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "audit",
		Short: "Audit views over Core's hash-chained log",
	}
	cmd.AddCommand(newAuditListCmd(), newAuditGetCmd())
	return cmd
}

type auditListOpts struct {
	Actor  string
	Kind   string
	Since  string
	Until  string
	Limit  int
	Cursor string
}

func newAuditListCmd() *cobra.Command {
	o := auditListOpts{}
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the workspace audit log",
		RunE: func(cmd *cobra.Command, args []string) error {
			return Run(func(rt *Runtime) error {
				return runAuditList(rt, cmd.Context(), o)
			})
		},
	}
	cmd.Flags().StringVar(&o.Actor, "actor", "", "filter by acting principal (client-side)")
	cmd.Flags().StringVar(&o.Kind, "kind", "", "filter by event kind (core action, e.g. release.create)")
	cmd.Flags().StringVar(&o.Since, "since", "", "events after this RFC3339 time")
	cmd.Flags().StringVar(&o.Until, "until", "", "events before this RFC3339 time (client-side)")
	cmd.Flags().IntVar(&o.Limit, "limit", 0, "maximum events to return")
	cmd.Flags().StringVar(&o.Cursor, "cursor", "", "resume from a previous page's nextCursor")
	return cmd
}

func runAuditList(rt *Runtime, ctx context.Context, o auditListOpts) error {
	if err := requireServer(rt); err != nil {
		return err
	}
	ws, err := workspaceOrErr(rt)
	if err != nil {
		return err
	}
	var all []coreclient.AuditEntry
	cursor := o.Cursor
	for {
		remaining := 0
		if o.Limit > 0 {
			remaining = o.Limit - len(all)
			if remaining <= 0 {
				break
			}
		}
		page, _, err := rt.Client.QueryWorkspaceAudit(ctx, ws, coreclient.AuditQueryOpts{
			Action: o.Kind, Since: o.Since, Cursor: cursor, Limit: remaining,
		})
		if err != nil {
			return PrintProblem(rt, err)
		}
		all = append(all, page.Items...)
		// An explicit --cursor resumes exactly one page; otherwise follow
		// the chain to the limit (or exhaustion).
		if o.Cursor != "" || page.NextCursor == "" {
			break
		}
		cursor = page.NextCursor
	}
	// The spec query has no actor/until parameters — those filter the
	// fetched pages client-side (same precedent as release namespace
	// narrowing).
	var items []coreclient.AuditEntry
	for _, e := range all {
		if o.Actor != "" && e.ActorDisplay != o.Actor && e.ActorType != o.Actor {
			continue
		}
		if o.Until != "" && !before(o.Until, e.Time) {
			continue
		}
		items = append(items, e)
	}
	return output.EmitResult(rt.Out, func(w io.Writer) error {
		return renderAuditList(rt, items)
	}, &coreclient.AuditList{Items: items})
}

// before reports whether an RFC3339 stamp is strictly before the cutoff,
// falling back to a string compare when either side is not parseable.
func before(cutoff, stamp string) bool {
	c, err1 := time.Parse(time.RFC3339, cutoff)
	s, err2 := time.Parse(time.RFC3339, stamp)
	if err1 != nil || err2 != nil {
		return stamp < cutoff
	}
	return s.Before(c)
}

func renderAuditList(rt *Runtime, items []coreclient.AuditEntry) error {
	rows := make([][]string, 0, len(items))
	for _, e := range items {
		rows = append(rows, []string{
			e.Time,
			auditActor(e),
			e.Action,
			auditResource(e),
			e.Outcome,
		})
	}
	t := &output.Table{
		Headers: []string{"TIME", "ACTOR", "ACTION", "RESOURCE", "OUTCOME"},
		Rows:    rows,
	}
	return t.WriteTo(rt.Out, rt.Out.Out)
}

func auditActor(e coreclient.AuditEntry) string {
	if e.ActorDisplay != "" {
		return e.ActorDisplay
	}
	return e.ActorType
}

func auditResource(e coreclient.AuditEntry) string {
	parts := make([]string, 0, 2)
	for _, v := range []string{e.ResourceType, e.ResourceID} {
		if v != "" {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, "/")
}

func newAuditGetCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "get <event-id>",
		Short: "Show one audit event",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return Run(func(rt *Runtime) error {
				return runAuditPending(rt, lensclient.Query{EventID: args[0]})
			})
		},
	}
}

func runAuditPending(rt *Runtime, q lensclient.Query) error {
	if err := requireServer(rt); err != nil {
		return err
	}
	ws, err := workspaceOrErr(rt)
	if err != nil {
		return err
	}
	q.Workspace = ws
	if q.EventID != "" {
		_, err = lensclient.QueryEvent(q)
	} else {
		_, err = lensclient.QueryEvents(q)
	}
	if !errors.Is(err, lensclient.ErrContractPending) {
		return err
	}
	return exitErr(output.ExitError, lensclient.ErrContractPending)
}
