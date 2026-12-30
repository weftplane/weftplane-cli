package cli

// dashboard is the observability view (design-cli §6.7): Lens
// query verbs over ConnectRPC (design-lens §5.4, contract vendored from
// weftplane-lens). Cursors are opaque — passed through
// verbatim, never parsed or validated client-side; scope denials are the
// server's error body surfaced verbatim (no client-side scope logic).
// QueryErrorRate is internal-class (sa/fleet allowlist) and deliberately
// unreachable from these verbs. Link mode (--link --view) mints a short-lived
// Console deep link through Core POST /v1/workspaces/{workspace}/dashboard/links;
// the token is printed once as opaque output, never parsed or stored, and
// verbose logging redacts credential-shaped values.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"connectrpc.com/connect"

	v1 "github.com/weftplane/weftplane-cli/internal/lensclient/lensv1"
	"github.com/weftplane/weftplane-cli/internal/output"
)

const dashboardLinkViews = "/lens/traces, /lens/usage, /lens/cost, /lens/reconciliation, /lens/deploy-events"

// dashboardOpenBrowser is a test seam; the browser launch is best-effort.
var dashboardOpenBrowser = openBrowser

func newDashboardCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "dashboard",
		Short: "Token usage, cost, trace and reconciliation views over the Lens query API",
	}
	o := &lensOpts{}
	registerLensWindowFlags(cmd, o)
	cmd.Flags().StringSliceVar(&o.GroupBy, "group-by", nil, "rollup dimension: project|release|day|model (repeatable; the cost route ignores model)")
	var link bool
	var view string
	cmd.Flags().BoolVar(&link, "link", false, "mint a short-lived Console deep link instead of querying Lens")
	cmd.Flags().StringVar(&view, "view", "", "allowlisted Console view path for --link: "+dashboardLinkViews)
	cmd.RunE = func(c *cobra.Command, args []string) error {
		if link {
			if len(args) > 1 {
				return exitErr(output.ExitError, errors.New("dashboard --link accepts at most one view"))
			}
			if len(args) == 1 {
				if view != "" {
					return exitErr(output.ExitError, errors.New("specify the view once: use --view or the positional argument"))
				}
				view = args[0]
			}
			if strings.TrimSpace(view) == "" {
				return exitErr(output.ExitError, fmt.Errorf("--view is required with --link (allowlisted views: %s)", dashboardLinkViews))
			}
			return Run(func(rt *Runtime) error {
				return runDashboardLink(rt, c.Context(), view)
			})
		}
		if view != "" {
			return exitErr(output.ExitError, errors.New("--view requires --link"))
		}
		if len(args) > 0 {
			return exitErr(output.ExitError, errors.New("unexpected arguments (use dashboard --link --view <view> for link mode)"))
		}
		return Run(func(rt *Runtime) error {
			return runDashboardOverview(rt, c.Context(), o)
		})
	}
	cmd.AddCommand(
		newDashboardUsageCmd(),
		newDashboardCostCmd(),
		newDashboardTracesCmd(),
		newDashboardTraceCmd(),
		newDashboardReconciliationCmd(),
	)
	return cmd
}

func runDashboardLink(rt *Runtime, ctx context.Context, view string) error {
	if err := requireServer(rt); err != nil {
		return err
	}
	ws, err := workspaceOrErr(rt)
	if err != nil {
		return err
	}
	link, err := rt.Client.CreateDashboardLink(ctx, ws, view)
	if err != nil {
		return PrintProblem(rt, err)
	}
	err = output.EmitResult(rt.Out, func(w io.Writer) error {
		linkURL := link.URL
		if linkURL == "" {
			linkURL = "-"
		}
		t := &output.Table{Headers: []string{"WORKSPACE", "VIEW", "EXPIRES", "URL", "TOKEN"}}
		t.Rows = [][]string{{link.Workspace, link.View, link.ExpiresAt, linkURL, link.Token}}
		return t.WriteTo(rt.Out, w)
	}, link)
	if err != nil {
		return err
	}
	if rt.Out.IsTTY && !rt.Out.Machine() && link.URL != "" {
		_ = dashboardOpenBrowser(link.URL)
	}
	return nil
}

// lensOpts carries the shared Lens query flags; each verb registers the
// subset its request message actually has.
type lensOpts struct {
	Since         string
	Until         string
	Project       string
	ReleaseDigest string
	ReleaseRef    string
	Name          string
	StatusCode    int32
	GroupBy       []string
	Limit         int32
	Cursor        string
}

func registerLensWindowFlags(cmd *cobra.Command, o *lensOpts) {
	cmd.Flags().StringVar(&o.Since, "since", "", "window start, RFC3339 (ts >= start)")
	cmd.Flags().StringVar(&o.Until, "until", "", "window end, RFC3339 (ts < end)")
	cmd.Flags().Int32Var(&o.Limit, "limit", 0, "maximum rows (server page size when 0)")
	cmd.Flags().StringVar(&o.Cursor, "cursor", "", "resume from a previous page's nextPageToken (one page)")
}

func newDashboardUsageCmd() *cobra.Command {
	o := &lensOpts{}
	cmd := &cobra.Command{
		Use:   "usage",
		Short: "Deduped token usage records or rollups (precedence view)",
		RunE: func(c *cobra.Command, _ []string) error {
			return Run(func(rt *Runtime) error { return runDashboardUsage(rt, c.Context(), o) })
		},
	}
	registerLensWindowFlags(cmd, o)
	cmd.Flags().StringVar(&o.Project, "project", "", "filter by project id")
	cmd.Flags().StringVar(&o.ReleaseDigest, "release-digest", "", "filter by release digest")
	cmd.Flags().StringSliceVar(&o.GroupBy, "group-by", nil, "rollup dimension: project|release|day|model (repeatable)")
	return cmd
}

func newDashboardCostCmd() *cobra.Command {
	o := &lensOpts{}
	cmd := &cobra.Command{
		Use:   "cost",
		Short: "Cost-attribution rollups (unpriced rows are excluded, never zeroed)",
		RunE: func(c *cobra.Command, _ []string) error {
			return Run(func(rt *Runtime) error { return runDashboardCost(rt, c.Context(), o) })
		},
	}
	registerLensWindowFlags(cmd, o)
	cmd.Flags().StringVar(&o.Project, "project", "", "filter by project id")
	cmd.Flags().StringSliceVar(&o.GroupBy, "group-by", nil, "rollup dimension: project|release|day (repeatable; model is dropped server-side)")
	return cmd
}

func newDashboardTracesCmd() *cobra.Command {
	o := &lensOpts{}
	cmd := &cobra.Command{
		Use:   "traces",
		Short: "Filter spans by time range, release, name, status or model",
		RunE: func(c *cobra.Command, _ []string) error {
			return Run(func(rt *Runtime) error { return runDashboardTraces(rt, c.Context(), o) })
		},
	}
	registerLensWindowFlags(cmd, o)
	cmd.Flags().StringVar(&o.Project, "project", "", "filter by project id")
	cmd.Flags().StringVar(&o.ReleaseDigest, "release-digest", "", "filter by release digest")
	cmd.Flags().StringVar(&o.ReleaseRef, "release-ref", "", "filter by release ref")
	cmd.Flags().StringVar(&o.Name, "name", "", "filter by span name")
	cmd.Flags().Int32Var(&o.StatusCode, "status-code", 0, "filter by OTLP status code (1 ok, 2 error)")
	return cmd
}

func newDashboardTraceCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "trace <trace-id>",
		Short: "Full span tree for one trace, ordered by (ts, span id)",
		Args:  cobra.ExactArgs(1),
		RunE: func(c *cobra.Command, args []string) error {
			return Run(func(rt *Runtime) error { return runDashboardTrace(rt, c.Context(), args[0]) })
		},
	}
}

func newDashboardReconciliationCmd() *cobra.Command {
	o := &lensOpts{}
	cmd := &cobra.Command{
		Use:   "reconciliation",
		Short: "Per-release estimated vs provider-reported token deltas",
		RunE: func(c *cobra.Command, _ []string) error {
			return Run(func(rt *Runtime) error { return runDashboardReconciliation(rt, c.Context(), o) })
		},
	}
	registerLensWindowFlags(cmd, o)
	cmd.Flags().StringVar(&o.ReleaseDigest, "release-digest", "", "filter by release digest")
	return cmd
}

// requireLens resolves the workspace and refuses an unconfigured Lens
// endpoint with the fix, never a silent empty result.
func requireLens(rt *Runtime) (string, error) {
	if err := requireServer(rt); err != nil {
		return "", err
	}
	ws, err := workspaceOrErr(rt)
	if err != nil {
		return "", err
	}
	if rt.Lens == nil {
		fmt.Fprintln(rt.Out.ErrOut, "error: no lens endpoint configured — set lens-url on the context (wftctl context set <name> lens-url=…) or WEFTPLANE_LENS_URL")
		return "", exitErr(output.ExitError, nil)
	}
	return ws, nil
}

// parseWindow converts --since/--until to the half-open TimeRange bounds;
// an unset bound stays open.
func parseWindow(rt *Runtime, o *lensOpts) (*v1.TimeRange, error) {
	var start, end *timestamppb.Timestamp
	if o.Since != "" {
		t, err := time.Parse(time.RFC3339, o.Since)
		if err != nil {
			fmt.Fprintln(rt.Out.ErrOut, "error: invalid --since:", err)
			return nil, exitErr(output.ExitError, nil)
		}
		start = timestamppb.New(t)
	}
	if o.Until != "" {
		t, err := time.Parse(time.RFC3339, o.Until)
		if err != nil {
			fmt.Fprintln(rt.Out.ErrOut, "error: invalid --until:", err)
			return nil, exitErr(output.ExitError, nil)
		}
		end = timestamppb.New(t)
	}
	if start == nil && end == nil {
		return nil, nil
	}
	return &v1.TimeRange{Start: start, End: end}, nil
}

var groupByValues = map[string]v1.GroupBy{
	"project": v1.GroupBy_GROUP_BY_PROJECT,
	"release": v1.GroupBy_GROUP_BY_RELEASE,
	"day":     v1.GroupBy_GROUP_BY_DAY,
	"model":   v1.GroupBy_GROUP_BY_MODEL,
}

func groupByEnum(rt *Runtime, vs []string) ([]v1.GroupBy, error) {
	if len(vs) == 0 {
		return nil, nil
	}
	out := make([]v1.GroupBy, 0, len(vs))
	for _, v := range vs {
		g, ok := groupByValues[v]
		if !ok {
			fmt.Fprintf(rt.Out.ErrOut, "error: invalid --group-by %q (valid: project, release, day, model)\n", v)
			return nil, exitErr(output.ExitError, nil)
		}
		out = append(out, g)
	}
	return out, nil
}

func optString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// lensPayload adapts a generated response to the machine payload: protojson
// camelCase is the wire contract (design-lens §5.4) — encoding/json on the
// generated structs would emit the snake protobuf tags. The protojson bytes
// are re-shaped through a map (json and yaml both; int64s stay as the
// proto3-JSON decimal strings).
func lensPayload(msg proto.Message) (any, error) {
	b, err := protojson.Marshal(msg)
	if err != nil {
		return nil, err
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, err
	}
	return v, nil
}

func runDashboardOverview(rt *Runtime, ctx context.Context, o *lensOpts) error {
	ws, err := requireLens(rt)
	if err != nil {
		return err
	}
	tr, err := parseWindow(rt, o)
	if err != nil {
		return err
	}
	groups, err := groupByEnum(rt, o.GroupBy)
	if err != nil {
		return err
	}
	// The overview renders one page per section: the two endpoints mint
	// independent cursors, so full scans belong to the explicit verbs.
	usage, err := rt.Lens.QueryTokenUsage(ctx, &v1.QueryTokenUsageRequest{
		Workspace: ws, ProjectId: optString(o.Project), ReleaseDigest: o.ReleaseDigest,
		TimeRange: tr, GroupBy: groups, PageSize: o.Limit,
	})
	if err != nil {
		return printLensProblem(rt, err)
	}
	cost, err := rt.Lens.QueryCostRollup(ctx, &v1.QueryCostRollupRequest{
		Workspace: ws, ProjectId: optString(o.Project),
		TimeRange: tr, GroupBy: groups, PageSize: o.Limit,
	})
	if err != nil {
		return printLensProblem(rt, err)
	}
	return emitOverview(rt, usage, cost)
}

func emitOverview(rt *Runtime, usage *v1.QueryTokenUsageResponse, cost *v1.QueryCostRollupResponse) error {
	up, err := lensPayload(usage)
	if err != nil {
		return err
	}
	cp, err := lensPayload(cost)
	if err != nil {
		return err
	}
	return output.EmitResult(rt.Out, func(w io.Writer) error {
		if err := renderUsage(rt, usage); err != nil {
			return err
		}
		outfln(rt, "cost:")
		return renderCost(rt, cost)
	}, map[string]any{"usage": up, "cost": cp})
}

// runDashboardUsage pages the usage route: --limit caps the accumulated
// rows, an explicit --cursor resumes exactly one page, and otherwise the
// opaque nextPageToken chain is followed to exhaustion.
func runDashboardUsage(rt *Runtime, ctx context.Context, o *lensOpts) error {
	ws, err := requireLens(rt)
	if err != nil {
		return err
	}
	tr, err := parseWindow(rt, o)
	if err != nil {
		return err
	}
	groups, err := groupByEnum(rt, o.GroupBy)
	if err != nil {
		return err
	}
	acc := &v1.QueryTokenUsageResponse{}
	token := o.Cursor
	for {
		remaining := int32(0)
		if o.Limit > 0 {
			remaining = o.Limit - int32(len(acc.Records)+len(acc.Groups))
			if remaining <= 0 {
				break
			}
		}
		page, err := rt.Lens.QueryTokenUsage(ctx, &v1.QueryTokenUsageRequest{
			Workspace: ws, ProjectId: optString(o.Project), ReleaseDigest: o.ReleaseDigest,
			TimeRange: tr, GroupBy: groups, PageSize: remaining, PageToken: token,
		})
		if err != nil {
			return printLensProblem(rt, err)
		}
		acc.Records = append(acc.Records, page.Records...)
		acc.Groups = append(acc.Groups, page.Groups...)
		if o.Cursor != "" || page.NextPageToken == "" {
			break
		}
		token = page.NextPageToken
	}
	payload, err := lensPayload(acc)
	if err != nil {
		return err
	}
	return output.EmitResult(rt.Out, func(w io.Writer) error { return renderUsage(rt, acc) }, payload)
}

func runDashboardCost(rt *Runtime, ctx context.Context, o *lensOpts) error {
	ws, err := requireLens(rt)
	if err != nil {
		return err
	}
	tr, err := parseWindow(rt, o)
	if err != nil {
		return err
	}
	groups, err := groupByEnum(rt, o.GroupBy)
	if err != nil {
		return err
	}
	acc := &v1.QueryCostRollupResponse{}
	token := o.Cursor
	for {
		remaining := int32(0)
		if o.Limit > 0 {
			remaining = o.Limit - int32(len(acc.Groups))
			if remaining <= 0 {
				break
			}
		}
		page, err := rt.Lens.QueryCostRollup(ctx, &v1.QueryCostRollupRequest{
			Workspace: ws, ProjectId: optString(o.Project),
			TimeRange: tr, GroupBy: groups, PageSize: remaining, PageToken: token,
		})
		if err != nil {
			return printLensProblem(rt, err)
		}
		acc.Groups = append(acc.Groups, page.Groups...)
		if o.Cursor != "" || page.NextPageToken == "" {
			break
		}
		token = page.NextPageToken
	}
	payload, err := lensPayload(acc)
	if err != nil {
		return err
	}
	return output.EmitResult(rt.Out, func(w io.Writer) error { return renderCost(rt, acc) }, payload)
}

func runDashboardTraces(rt *Runtime, ctx context.Context, o *lensOpts) error {
	ws, err := requireLens(rt)
	if err != nil {
		return err
	}
	tr, err := parseWindow(rt, o)
	if err != nil {
		return err
	}
	acc := &v1.QueryTracesResponse{}
	token := o.Cursor
	for {
		remaining := int32(0)
		if o.Limit > 0 {
			remaining = o.Limit - int32(len(acc.Spans))
			if remaining <= 0 {
				break
			}
		}
		page, err := rt.Lens.QueryTraces(ctx, &v1.QueryTracesRequest{
			Workspace: ws, TimeRange: tr, ReleaseDigest: o.ReleaseDigest, ReleaseRef: o.ReleaseRef,
			Name: o.Name, StatusCode: optInt32(o.StatusCode), ProjectId: optString(o.Project),
			PageSize: remaining, PageToken: token,
		})
		if err != nil {
			return printLensProblem(rt, err)
		}
		acc.Spans = append(acc.Spans, page.Spans...)
		if o.Cursor != "" || page.NextPageToken == "" {
			break
		}
		token = page.NextPageToken
	}
	payload, err := lensPayload(acc)
	if err != nil {
		return err
	}
	return output.EmitResult(rt.Out, func(w io.Writer) error { return renderSpans(rt, acc.Spans, false) }, payload)
}

func runDashboardTrace(rt *Runtime, ctx context.Context, traceID string) error {
	ws, err := requireLens(rt)
	if err != nil {
		return err
	}
	resp, err := rt.Lens.GetTrace(ctx, &v1.GetTraceRequest{Workspace: ws, TraceId: traceID})
	if err != nil {
		return printLensProblem(rt, err)
	}
	payload, err := lensPayload(resp)
	if err != nil {
		return err
	}
	return output.EmitResult(rt.Out, func(w io.Writer) error { return renderSpans(rt, resp.Spans, true) }, payload)
}

func runDashboardReconciliation(rt *Runtime, ctx context.Context, o *lensOpts) error {
	ws, err := requireLens(rt)
	if err != nil {
		return err
	}
	tr, err := parseWindow(rt, o)
	if err != nil {
		return err
	}
	acc := &v1.QueryReconciliationResponse{}
	token := o.Cursor
	for {
		remaining := int32(0)
		if o.Limit > 0 {
			remaining = o.Limit - int32(len(acc.Rows))
			if remaining <= 0 {
				break
			}
		}
		page, err := rt.Lens.QueryReconciliation(ctx, &v1.QueryReconciliationRequest{
			Workspace: ws, ReleaseDigest: optString(o.ReleaseDigest), TimeRange: tr,
			PageSize: remaining, PageToken: token,
		})
		if err != nil {
			return printLensProblem(rt, err)
		}
		acc.Rows = append(acc.Rows, page.Rows...)
		if o.Cursor != "" || page.NextPageToken == "" {
			break
		}
		token = page.NextPageToken
	}
	payload, err := lensPayload(acc)
	if err != nil {
		return err
	}
	return output.EmitResult(rt.Out, func(w io.Writer) error { return renderReconciliation(rt, acc.Rows) }, payload)
}

func optInt32(v int32) *int32 {
	if v == 0 {
		return nil
	}
	return &v
}

// printLensProblem surfaces a failed Lens call (§5.3): the connect error
// message carries the RFC 9457 problem type verbatim (design-lens §5.4) —
// no client-side scope interpretation. Table mode goes to stderr like
// RenderProblem; machine mode emits the parsed error on stdout.
func printLensProblem(rt *Runtime, err error) error {
	var ce *connect.Error
	if !errors.As(err, &ce) {
		return err
	}
	if rt.Out.Machine() {
		if err := output.EmitResult(rt.Out, func(io.Writer) error { return nil },
			map[string]any{"code": ce.Code().String(), "message": ce.Message()}); err != nil {
			return err
		}
	} else if _, err := fmt.Fprintf(rt.Out.ErrOut, "error: lens %s: %s\n", ce.Code(), ce.Message()); err != nil {
		return err
	}
	return exitErr(output.ExitError, err)
}

func renderUsage(rt *Runtime, resp *v1.QueryTokenUsageResponse) error {
	outfln(rt, "token usage:")
	t := &output.Table{}
	if len(resp.GetGroups()) > 0 {
		t.Headers = []string{"PROJECT", "RELEASE", "DAY", "MODEL", "IN", "OUT", "RECORDS"}
		for _, g := range resp.GetGroups() {
			t.Rows = append(t.Rows, []string{
				dimOr(g.GetProjectId()), dimOr(g.GetReleaseDigest()), g.GetDay(), g.GetModel(),
				strconv.FormatInt(g.GetTokensIn(), 10), strconv.FormatInt(g.GetTokensOut(), 10),
				strconv.FormatInt(g.GetRecords(), 10),
			})
		}
	} else {
		t.Headers = []string{"RELEASE", "MODEL", "IN", "OUT", "SOURCE", "EVENT TIME"}
		for _, r := range resp.GetRecords() {
			t.Rows = append(t.Rows, []string{
				r.GetReleaseName(), r.GetModel(),
				strconv.FormatInt(r.GetTokensIn(), 10), strconv.FormatInt(r.GetTokensOut(), 10),
				r.GetTokenSource(), protoTS(r.GetEventTime()),
			})
		}
	}
	return t.WriteTo(rt.Out, rt.Out.Out)
}

func renderCost(rt *Runtime, resp *v1.QueryCostRollupResponse) error {
	t := &output.Table{Headers: []string{"PROJECT", "RELEASE", "DAY", "COST", "RECORDS"}}
	for _, g := range resp.GetGroups() {
		t.Rows = append(t.Rows, []string{
			dimOr(g.GetProjectId()), dimOr(g.GetReleaseDigest()), g.GetDay(),
			fmt.Sprintf("%d %s", g.GetCostMicros(), g.GetCurrency()),
			strconv.FormatInt(g.GetRecords(), 10),
		})
	}
	return t.WriteTo(rt.Out, rt.Out.Out)
}

func renderSpans(rt *Runtime, spans []*v1.Span, withParent bool) error {
	t := &output.Table{}
	if withParent {
		t.Headers = []string{"SPAN", "PARENT", "NAME", "STATUS", "DURATION", "TS"}
	} else {
		t.Headers = []string{"TRACE", "SPAN", "NAME", "STATUS", "DURATION", "TS"}
	}
	for _, s := range spans {
		row := []string{
			s.GetTraceId(), s.GetSpanId(), s.GetName(),
			statusName(s.GetStatusCode()), durationMs(s.GetDurationNs()), protoTS(s.GetTs()),
		}
		if withParent {
			row[0] = s.GetSpanId()
			row[1] = s.GetParentSpanId()
		}
		t.Rows = append(t.Rows, row)
	}
	return t.WriteTo(rt.Out, rt.Out.Out)
}

func renderReconciliation(rt *Runtime, rows []*v1.ReconciliationRow) error {
	t := &output.Table{Headers: []string{"RELEASE", "REPORTED IN", "ESTIMATED IN", "DELTA IN", "REPORTED OUT", "ESTIMATED OUT", "DELTA OUT", "CALLS R/E"}}
	for _, r := range rows {
		t.Rows = append(t.Rows, []string{
			r.GetReleaseDigest(),
			strconv.FormatInt(r.GetProviderReportedTokensIn(), 10),
			strconv.FormatInt(r.GetEstimatedTokensIn(), 10),
			strconv.FormatInt(r.GetProviderReportedTokensIn()-r.GetEstimatedTokensIn(), 10),
			strconv.FormatInt(r.GetProviderReportedTokensOut(), 10),
			strconv.FormatInt(r.GetEstimatedTokensOut(), 10),
			strconv.FormatInt(r.GetProviderReportedTokensOut()-r.GetEstimatedTokensOut(), 10),
			fmt.Sprintf("%d/%d", r.GetProviderReportedCalls(), r.GetEstimatedCalls()),
		})
	}
	return t.WriteTo(rt.Out, rt.Out.Out)
}

// statusName renders the OTLP span status code; anything but the two
// known values renders numerically.
func statusName(c int32) string {
	switch c {
	case 1:
		return "ok"
	case 2:
		return "error"
	default:
		return strconv.FormatInt(int64(c), 10)
	}
}

// durationMs renders span duration as whole milliseconds (client-side
// rendering only — the wire carries duration_ns verbatim).
func durationMs(ns int64) string {
	return strconv.FormatInt(ns/1_000_000, 10) + "ms"
}

func protoTS(t *timestamppb.Timestamp) string {
	if t == nil {
		return ""
	}
	return t.AsTime().UTC().Format(time.RFC3339)
}

// dimOr labels an absent group dimension so an un-grouped rollup row does
// not render as an entirely blank identity.
func dimOr(v string) string {
	if v == "" {
		return "(all)"
	}
	return v
}
