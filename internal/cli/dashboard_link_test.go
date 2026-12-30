package cli

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/weftplane/weftplane-cli/internal/output"
	"github.com/weftplane/weftplane-cli/internal/store"
)

func TestGoldenDashboardLinkTable(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, route{method: http.MethodPost, prefix: "/v1/workspaces/ws-a/dashboard/links", status: http.StatusCreated, body: fixture("dashboard_link.json")})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "dashboard/link", []string{"dashboard", "--link", "--view", "/lens/cost"}, dir)
}

func TestGoldenDashboardLinkJSON(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, route{method: http.MethodPost, prefix: "/v1/workspaces/ws-a/dashboard/links", status: http.StatusCreated, body: fixture("dashboard_link.json")})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "dashboard/link-json", []string{"-o", "json", "dashboard", "--link", "--view", "/lens/cost"}, dir)
}

func TestGoldenDashboardLinkYAMLPositionalViewNoURL(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, route{method: http.MethodPost, prefix: "/v1/workspaces/ws-a/dashboard/links", status: http.StatusCreated, body: fixture("dashboard_link_no_url.json")})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "dashboard/link-yaml", []string{"-o", "yaml", "dashboard", "--link", "/lens/usage"}, dir)
}

func TestDashboardLinkRequestContract(t *testing.T) {
	dir := t.TempDir()
	var method, path, body, contentType, idem, auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		method, path = r.Method, r.URL.Path
		body = string(raw)
		contentType = r.Header.Get("Content-Type")
		idem = r.Header.Get("Idempotency-Key")
		auth = r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, fixture("dashboard_link.json"))
	}))
	t.Cleanup(srv.Close)
	restore := goldenEnv(t, dir, srv.URL)
	defer restore()

	stdout, stderr, errText, code := captureRunErr(t, []string{"dashboard", "--link", "--view", "/lens/cost"})
	if code != 0 {
		t.Fatalf("exit = %d, want 0; stdout=%s stderr=%s err=%s", code, stdout, stderr, errText)
	}
	if method != http.MethodPost || path != "/v1/workspaces/ws-a/dashboard/links" {
		t.Fatalf("request = %s %s", method, path)
	}
	if body != `{"view":"/lens/cost"}` {
		t.Fatalf("body = %s", body)
	}
	if contentType != "application/json" || idem == "" || auth != "Bearer "+goldenToken {
		t.Fatalf("content-type=%q idem=%q auth=%q", contentType, idem, auth)
	}
	if strings.Contains(stderr, "eyJ") {
		t.Fatalf("unexpected token in stderr: %s", stderr)
	}
}

func TestDashboardLinkViewFlagValidation(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, route{method: http.MethodPost, prefix: "/v1/workspaces/ws-a/dashboard/links", status: http.StatusCreated, body: fixture("dashboard_link.json")})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()

	cases := []struct {
		name string
		args []string
		want string
	}{
		{name: "link requires view", args: []string{"dashboard", "--link"}, want: "--view is required with --link"},
		{name: "view requires link", args: []string{"dashboard", "--view", "/lens/cost"}, want: "--view requires --link"},
		{name: "duplicate view", args: []string{"dashboard", "--link", "--view", "/lens/cost", "/lens/usage"}, want: "specify the view once"},
		{name: "too many positions", args: []string{"dashboard", "--link", "/lens/cost", "/lens/usage"}, want: "at most one view"},
		{name: "unexpected args", args: []string{"dashboard", "extra"}, want: "unexpected arguments"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stdout, stderr, errText, code := captureRunErr(t, tc.args)
			if code != 1 {
				t.Fatalf("exit = %d, want 1; stdout=%s stderr=%s err=%s", code, stdout, stderr, errText)
			}
			if !strings.Contains(errText, tc.want) {
				t.Fatalf("error = %q, want %q", errText, tc.want)
			}
		})
	}
}

func TestDashboardLinkProblemResponses(t *testing.T) {
	cases := []struct {
		name   string
		args   []string
		status int
		slug   string
		title  string
		detail string
	}{
		{name: "400 invalid view", args: []string{"dashboard", "--link", "--view", "/lens/bogus"}, status: http.StatusBadRequest, slug: "validation-failed", title: "Validation failed", detail: "view must be one of /lens/traces, /lens/usage, /lens/cost, /lens/reconciliation, /lens/deploy-events"},
		{name: "401 unauthenticated", args: []string{"dashboard", "--link", "--view", "/lens/cost"}, status: http.StatusUnauthorized, slug: "unauthenticated", title: "Unauthenticated", detail: "missing bearer token"},
		{name: "403 forbidden", args: []string{"dashboard", "--link", "--view", "/lens/cost"}, status: http.StatusForbidden, slug: "forbidden", title: "Forbidden", detail: "workspace read required"},
		{name: "503 signing unavailable", args: []string{"dashboard", "--link", "--view", "/lens/cost"}, status: http.StatusServiceUnavailable, slug: "signing-unavailable", title: "Signing unavailable", detail: "dashboard link signing key unavailable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			body := `{"type":"https://weftplane.io/problems/` + tc.slug + `","title":"` + tc.title + `","status":` + strconv.Itoa(tc.status) + `,"detail":"` + tc.detail + `"}`
			core := stubCore(t, route{method: http.MethodPost, prefix: "/v1/workspaces/ws-a/dashboard/links", status: tc.status, body: body})
			restore := goldenEnv(t, dir, core.URL)
			defer restore()
			stdout, stderr, errText, code := captureRunErr(t, tc.args)
			if code != 1 {
				t.Fatalf("exit = %d, want 1; stdout=%s stderr=%s err=%s", code, stdout, stderr, errText)
			}
			if !strings.Contains(stderr, tc.title+" ["+tc.slug+"]") || !strings.Contains(stderr, tc.detail) {
				t.Fatalf("stderr = %q, want %q and %q", stderr, tc.title+" ["+tc.slug+"]", tc.detail)
			}
			if errText != "" {
				t.Fatalf("rendered problem must not be repeated by main: %q", errText)
			}
		})
	}
}

func TestDashboardLinkProblemJSONPassThrough(t *testing.T) {
	dir := t.TempDir()
	body := `{"type":"https://weftplane.io/problems/signing-unavailable","title":"Signing unavailable","status":503,"detail":"dashboard link signing key unavailable"}`
	core := stubCore(t, route{method: http.MethodPost, prefix: "/v1/workspaces/ws-a/dashboard/links", status: http.StatusServiceUnavailable, body: body})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	stdout, _, errText, code := captureRunErr(t, []string{"-o", "json", "dashboard", "--link", "--view", "/lens/cost"})
	if code != 1 || errText != "" {
		t.Fatalf("exit=%d err=%q stdout=%s", code, errText, stdout)
	}
	if !strings.Contains(stdout, `"type": "https://weftplane.io/problems/signing-unavailable"`) || !strings.Contains(stdout, `"status": 503`) {
		t.Fatalf("stdout problem = %s", stdout)
	}
}

func TestDashboardLinkBrowserOpensOnlyOnTTYTable(t *testing.T) {
	oldOpen := dashboardOpenBrowser
	t.Cleanup(func() { dashboardOpenBrowser = oldOpen })
	var opened []string
	dashboardOpenBrowser = func(target string) error {
		opened = append(opened, target)
		return nil
	}
	linkBody := fixture("dashboard_link.json")
	var link struct {
		Token string `json:"token"`
		URL   string `json:"url"`
	}
	if err := json.Unmarshal([]byte(linkBody), &link); err != nil {
		t.Fatal(err)
	}
	handler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, linkBody)
	}

	t.Run("tty table opens link", func(t *testing.T) {
		opened = nil
		rt, out, _ := iamTestRuntime(t, handler, output.FormatTable, true)
		if err := runDashboardLink(rt, context.Background(), "/lens/cost"); err != nil {
			t.Fatal(err)
		}
		if len(opened) != 1 || opened[0] != link.URL {
			t.Fatalf("opened = %v, want %q", opened, link.URL)
		}
		if !strings.Contains(out.String(), link.Token) || !strings.Contains(out.String(), link.URL) || !strings.Contains(out.String(), "2026-11-18T00:05:00Z") {
			t.Fatalf("table output = %s", out.String())
		}
	})

	t.Run("tty json does not open link", func(t *testing.T) {
		opened = nil
		rt, out, _ := iamTestRuntime(t, handler, output.FormatJSON, true)
		if err := runDashboardLink(rt, context.Background(), "/lens/cost"); err != nil {
			t.Fatal(err)
		}
		if len(opened) != 0 {
			t.Fatalf("machine output opened browser: %v", opened)
		}
		if !strings.Contains(out.String(), link.Token) {
			t.Fatalf("json output = %s", out.String())
		}
	})

	t.Run("non-tty table does not open link", func(t *testing.T) {
		opened = nil
		rt, _, _ := iamTestRuntime(t, handler, output.FormatTable, false)
		if err := runDashboardLink(rt, context.Background(), "/lens/cost"); err != nil {
			t.Fatal(err)
		}
		if len(opened) != 0 {
			t.Fatalf("non-tty output opened browser: %v", opened)
		}
	})
}

func TestDashboardLinkVerboseRedactsTokenInLogs(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, route{method: http.MethodPost, prefix: "/v1/workspaces/ws-a/dashboard/links", status: http.StatusCreated, body: fixture("dashboard_link.json")})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()

	var link struct {
		Token string `json:"token"`
		URL   string `json:"url"`
	}
	if err := json.Unmarshal([]byte(fixture("dashboard_link.json")), &link); err != nil {
		t.Fatal(err)
	}
	stdout, stderr, code := captureRun(t, []string{"-vv", "dashboard", "--link", "--view", "/lens/cost"})
	if code != 0 {
		t.Fatalf("exit = %d; stdout=%s stderr=%s", code, stdout, stderr)
	}
	if !strings.Contains(stdout, link.Token) || !strings.Contains(stdout, link.URL) {
		t.Fatalf("link output missing token/url: %s", stdout)
	}
	if strings.Contains(stderr, link.Token) || store.ContainsCredential(stderr) {
		t.Fatalf("verbose log leaked link token:\n%s", stderr)
	}
	if !strings.Contains(stderr, "eyJhbGciOiJF…") {
		t.Fatalf("verbose log missing redacted prefix:\n%s", stderr)
	}
}
