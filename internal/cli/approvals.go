package cli

// approvals is the §5.2 inbox + decision surface (design-cli §6.7): list the
// workspace's pending approval requests, decide one. Wire contract is the
// C6 proxy: GET /v1/approvals and POST
// /v1/approvals/{id}/decision with {decision: approve|deny, note}.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/weftplane/weftplane-cli/internal/coreclient"
	"github.com/weftplane/weftplane-cli/internal/output"
)

func newApprovalsCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "approvals",
		Short: "Approval inbox and decisions",
	}
	cmd.AddCommand(newApprovalsListCmd(), newApprovalsDecideCmd())
	return cmd
}

type approvalsListOpts struct {
	Status    string
	Kind      string
	Namespace string
	Name      string
	PageSize  int
}

func newApprovalsListCmd() *cobra.Command {
	o := approvalsListOpts{}
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List the workspace approval inbox",
		RunE: func(cmd *cobra.Command, args []string) error {
			return Run(func(rt *Runtime) error {
				return runApprovalsList(rt, cmd.Context(), o)
			})
		},
	}
	cmd.Flags().StringVar(&o.Status, "status", "", "filter by status: pending|approved|denied|expired|void")
	cmd.Flags().StringVar(&o.Kind, "kind", "", "subject kind filter (e.g. deployment)")
	cmd.Flags().StringVar(&o.Namespace, "namespace", "", "subject namespace filter")
	cmd.Flags().StringVar(&o.Name, "name", "", "subject name filter")
	cmd.Flags().IntVar(&o.PageSize, "page-size", 0, "page size (1..100)")
	return cmd
}

func runApprovalsList(rt *Runtime, ctx context.Context, o approvalsListOpts) error {
	if err := requireServer(rt); err != nil {
		return err
	}
	ws, err := workspaceOrErr(rt)
	if err != nil {
		return err
	}
	opts := coreclient.ApprovalListOpts{
		Status:      o.Status,
		SubjectKind: o.Kind,
		SubjectNs:   o.Namespace,
		SubjectName: o.Name,
		PageSize:    o.PageSize,
	}
	var page *coreclient.ApprovalListPage
	cursor := ""
	for {
		page, _, err = rt.Client.ListApprovals(ctx, ws, opts, cursor)
		if err != nil {
			return PrintProblem(rt, err)
		}
		if page.NextPageToken == "" {
			break
		}
		cursor = page.NextPageToken
	}
	return output.EmitResult(rt.Out, func(w io.Writer) error {
		return renderApprovalList(rt, page.Approvals)
	}, page)
}

func renderApprovalList(rt *Runtime, items []coreclient.Approval) error {
	rows := make([][]string, 0, len(items))
	for _, a := range items {
		rows = append(rows, []string{
			a.ID,
			a.Status,
			approvalSubject(a),
			a.RequestedBy,
			a.ExpiresAt,
		})
	}
	t := &output.Table{
		Headers: []string{"ID", "STATUS", "SUBJECT", "REQUESTED BY", "EXPIRES"},
		Rows:    rows,
	}
	return t.WriteTo(rt.Out, rt.Out.Out)
}

func approvalSubject(a coreclient.Approval) string {
	parts := make([]string, 0, 3)
	for _, v := range []string{a.SubjectKind, a.SubjectNs, a.SubjectName} {
		if v != "" {
			parts = append(parts, v)
		}
	}
	return strings.Join(parts, "/")
}

type approvalsDecideOpts struct {
	Approve bool
	Deny    bool
	Reason  string
	Yes     bool
}

func newApprovalsDecideCmd() *cobra.Command {
	o := approvalsDecideOpts{}
	cmd := &cobra.Command{
		Use:   "decide <approval-id> --approve | --deny [--reason NOTE]",
		Short: "Approve or deny a pending approval request",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return Run(func(rt *Runtime) error {
				return runApprovalsDecide(rt, cmd.Context(), args[0], o)
			})
		},
	}
	cmd.Flags().BoolVar(&o.Approve, "approve", false, "approve the request")
	cmd.Flags().BoolVar(&o.Deny, "deny", false, "deny the request")
	cmd.Flags().StringVar(&o.Reason, "reason", "", "decision note (recorded verbatim)")
	cmd.Flags().BoolVar(&o.Yes, "yes", false, "skip the confirmation prompt")
	return cmd
}

func runApprovalsDecide(rt *Runtime, ctx context.Context, id string, o approvalsDecideOpts) error {
	if err := requireServer(rt); err != nil {
		return err
	}
	if o.Approve == o.Deny {
		return exitErr(output.ExitError, errors.New("pass exactly one of --approve or --deny"))
	}
	ws, err := workspaceOrErr(rt)
	if err != nil {
		return err
	}
	decision := "deny"
	verb := "deny"
	if o.Approve {
		decision, verb = "approve", "approve"
	}
	if err := confirmWrite(rt, o.Yes, fmt.Sprintf("%s approval %s%s? [y/N] ", verb, id, reasonSuffix(o.Reason))); err != nil {
		return err
	}
	ap, _, err := rt.Client.DecideApproval(ctx, ws, id, decision, o.Reason)
	if err != nil {
		return PrintProblem(rt, err)
	}
	if !rt.Out.Machine() {
		line := fmt.Sprintf("%s %s — status %s", verb, id, ap.Status)
		if ap.DecidedAt != "" {
			line += " at " + ap.DecidedAt
		}
		outfln(rt, "%s", line)
		for _, d := range ap.Decisions {
			outfln(rt, "  %s by %s", d.Decision, d.By)
		}
		return nil
	}
	return output.EmitResult(rt.Out, nil, ap)
}

func reasonSuffix(reason string) string {
	if reason == "" {
		return ""
	}
	r := reason
	if len(r) > 40 {
		r = r[:40] + "…"
	}
	return " (" + r + ")"
}
