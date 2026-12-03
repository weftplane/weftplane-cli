package cli

// Golden tests for the dashboard verbs (design-cli §6.7): ConnectRPC against
// a stub LensQuery (contract vendored from weftplane-lens), bodies
// in protojson camelCase — the wire contract (design-lens §5.4).

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// dashboardEnv extends goldenEnv with the Lens endpoint and query token (env
// path only — the token is never a context field, §4.2).
func dashboardEnv(t *testing.T, dir, server, lensURL string) func() {
	t.Helper()
	restore := goldenEnv(t, dir, server)
	r1 := setEnv(t, "WEFTPLANE_LENS_URL", lensURL)
	r2 := setEnv(t, "WEFTPLANE_LENS_TOKEN", "lens_golden_token_0123456789abcdef")
	return func() { r1(); r2(); restore() }
}

const (
	dashProc         = "/weftplane.lens.v1.LensQuery/"
	dashUsageRecords = `{"records":[{"workspaceId":"ws-a","releaseName":"demo","releaseDigest":"sha256:abc123def456","model":"gpt-5","tokensIn":"120","tokensOut":"30","tokenSource":"usage_record","eventTime":"2026-11-20T12:00:00Z"}]}`
	dashUsagePage1   = `{"records":[{"workspaceId":"ws-a","releaseName":"demo","model":"gpt-5","tokensIn":"10","tokensOut":"2","tokenSource":"usage_record","eventTime":"2026-11-20T12:00:00Z"},{"workspaceId":"ws-a","releaseName":"demo","model":"gpt-5","tokensIn":"20","tokensOut":"4","tokenSource":"span","eventTime":"2026-11-20T12:01:00Z"}],"nextPageToken":"tok-1"}`
	dashUsageGroups  = `{"groups":[{"releaseDigest":"sha256:abc123def456","day":"2026-11-20","tokensIn":"150","tokensOut":"45","records":"2"}]}`
	dashCostGroups   = `{"groups":[{"releaseDigest":"sha256:abc123def456","day":"2026-11-20","costMicros":"4200","currency":"USD","records":"3"}]}`
	dashSpans        = `{"spans":[{"traceId":"tr-1","spanId":"sp-1","name":"llm.call","statusCode":2,"statusMessage":"boom","durationNs":"1500000","ts":"2026-11-20T12:00:00Z","model":"gpt-5"}]}`
	dashSpanTree     = `{"spans":[{"traceId":"tr-1","spanId":"sp-1","parentSpanId":"","name":"llm.session","statusCode":1,"durationNs":"2000000","ts":"2026-11-20T12:00:00Z"},{"traceId":"tr-1","spanId":"sp-2","parentSpanId":"sp-1","name":"llm.call","statusCode":2,"statusMessage":"boom","durationNs":"1500000","ts":"2026-11-20T12:00:00.100Z"}]}`
	dashReconRows    = `{"rows":[{"releaseDigest":"sha256:abc123def456","providerReportedTokensIn":"1000","estimatedTokensIn":"950","providerReportedTokensOut":"400","estimatedTokensOut":"380","providerReportedCalls":"10","estimatedCalls":"10"}]}`
)

// stubLens is stubCore for lens procedures: one route (method POST implied by
// Connect unary) matched by procedure suffix.
func stubLens(t *testing.T, proc, body string) *httptest.Server {
	t.Helper()
	return stubCore(t, route{method: "POST", prefix: dashProc + proc, status: 200, body: body})
}

// TestGoldenDashboardOverview: the bare parent renders one page of usage
// (records mode) and one of cost (grouped by release) — no interleaved
// cursors, so no --cursor on the overview.
func TestGoldenDashboardOverview(t *testing.T) {
	dir := t.TempDir()
	lens := stubCore(t,
		route{method: "POST", prefix: dashProc + "QueryTokenUsage", status: 200, body: dashUsageRecords},
		route{method: "POST", prefix: dashProc + "QueryCostRollup", status: 200, body: dashCostGroups},
	)
	restore := dashboardEnv(t, dir, lens.URL, lens.URL)
	defer restore()
	runGolden(t, "dashboard/overview", []string{"dashboard"}, dir)
}

func TestGoldenDashboardUsageGroups(t *testing.T) {
	dir := t.TempDir()
	lens := stubLens(t, "QueryTokenUsage", dashUsageGroups)
	restore := dashboardEnv(t, dir, lens.URL, lens.URL)
	defer restore()
	runGolden(t, "dashboard/usage-groups", []string{"dashboard", "usage", "--group-by=release,day"}, dir)
}

func TestGoldenDashboardUsageJSON(t *testing.T) {
	dir := t.TempDir()
	lens := stubLens(t, "QueryTokenUsage", dashUsageRecords)
	restore := dashboardEnv(t, dir, lens.URL, lens.URL)
	defer restore()
	runGolden(t, "dashboard/usage-json", []string{"-o", "json", "dashboard", "usage"}, dir)
}

// TestGoldenDashboardUsagePaged: auto-paging follows the opaque token chain
// to --limit; page 2 must arrive with the page-1 token and a shrunken
// pageSize.
func TestGoldenDashboardUsagePaged(t *testing.T) {
	dir := t.TempDir()
	var requests []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		requests = append(requests, string(b))
		w.Header().Set("Content-Type", "application/json")
		if strings.Contains(string(b), `"pageToken"`) {
			if !strings.Contains(string(b), `"pageToken":"tok-1"`) {
				t.Errorf("page 2 token mismatch: %s", b)
			}
			_, _ = io.WriteString(w, dashUsageRecords)
			return
		}
		_, _ = io.WriteString(w, dashUsagePage1)
	}))
	t.Cleanup(srv.Close)
	restore := dashboardEnv(t, dir, srv.URL, srv.URL)
	defer restore()
	runGolden(t, "dashboard/usage-paged", []string{"dashboard", "usage", "--limit=3"}, dir)
	if len(requests) != 2 {
		t.Errorf("expected 2 page requests, got %d", len(requests))
	}
}

// TestGoldenDashboardUsageCursor: an explicit --cursor resumes exactly one
// page — no follow-up request even though nextPageToken is present.
func TestGoldenDashboardUsageCursor(t *testing.T) {
	dir := t.TempDir()
	n := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		b, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(b), `"pageToken":"tok-7"`) {
			t.Errorf("cursor not passed through verbatim: %s", b)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, dashUsagePage1)
	}))
	t.Cleanup(srv.Close)
	restore := dashboardEnv(t, dir, srv.URL, srv.URL)
	defer restore()
	runGolden(t, "dashboard/usage-cursor", []string{"dashboard", "usage", "--cursor=tok-7"}, dir)
	if n != 1 {
		t.Errorf("expected exactly 1 request with --cursor, got %d", n)
	}
}

func TestGoldenDashboardCostEmpty(t *testing.T) {
	dir := t.TempDir()
	lens := stubLens(t, "QueryCostRollup", `{}`)
	restore := dashboardEnv(t, dir, lens.URL, lens.URL)
	defer restore()
	runGolden(t, "dashboard/cost-empty", []string{"dashboard", "cost"}, dir)
}

func TestGoldenDashboardTraces(t *testing.T) {
	dir := t.TempDir()
	lens := stubLens(t, "QueryTraces", dashSpans)
	restore := dashboardEnv(t, dir, lens.URL, lens.URL)
	defer restore()
	runGolden(t, "dashboard/traces", []string{"dashboard", "traces", "--status-code=2", "--name=llm.call"}, dir)
}

func TestGoldenDashboardTraceGet(t *testing.T) {
	dir := t.TempDir()
	lens := stubLens(t, "GetTrace", dashSpanTree)
	restore := dashboardEnv(t, dir, lens.URL, lens.URL)
	defer restore()
	runGolden(t, "dashboard/trace-get", []string{"dashboard", "trace", "tr-1"}, dir)
}

func TestGoldenDashboardReconciliation(t *testing.T) {
	dir := t.TempDir()
	lens := stubLens(t, "QueryReconciliation", dashReconRows)
	restore := dashboardEnv(t, dir, lens.URL, lens.URL)
	defer restore()
	runGolden(t, "dashboard/reconciliation", []string{"dashboard", "reconciliation", "--release-digest=sha256:abc123def456"}, dir)
}

// TestGoldenDashboardForbidden: a scope denial is the server's error
// verbatim (design-lens §5.4) — code + message, no client-side scope logic.
func TestGoldenDashboardForbidden(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, route{method: "POST", prefix: dashProc + "QueryCostRollup", status: 403,
		body: `{"code":"permission_denied","message":"scope lens:cost:query denied (https://weftplane.io/problems/scope-denied)"}`})
	restore := dashboardEnv(t, dir, core.URL, core.URL)
	defer restore()
	runGolden(t, "dashboard/forbidden", []string{"dashboard", "cost"}, dir)
}

func TestGoldenDashboardBadWindow(t *testing.T) {
	dir := t.TempDir()
	lens := stubLens(t, "QueryTokenUsage", dashUsageRecords)
	restore := dashboardEnv(t, dir, lens.URL, lens.URL)
	defer restore()
	runGolden(t, "dashboard/bad-window", []string{"dashboard", "usage", "--since=not-a-time"}, dir)
}
