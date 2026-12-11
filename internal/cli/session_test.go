package cli

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/weftplane/weftplane-cli/internal/coreclient"
	"github.com/weftplane/weftplane-cli/internal/output"
	"github.com/weftplane/weftplane-cli/internal/store"
)

// fakeFileInfo lets tests script os.Stdin's device type without a real TTY.
type fakeFileInfo struct{ mode os.FileMode }

func (f fakeFileInfo) Name() string       { return "stdin" }
func (f fakeFileInfo) Size() int64        { return 0 }
func (f fakeFileInfo) Mode() os.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return false }
func (f fakeFileInfo) Sys() any           { return nil }

// TestReadSecretDecisionKeysOnStdin pins the N-6 regression: the
// ReadPassword-vs-pipe decision keys on STDIN's device type. stdout being a
// TTY (the old isTTY() check) must not route a piped stdin into
// term.ReadPassword — that fails with an ioctl error on `echo tok | wftctl
// login --bootstrap-token` run from a terminal.
func TestReadSecretDecisionKeysOnStdin(t *testing.T) {
	old := stdinStat
	defer func() { stdinStat = old }()

	stdinStat = func() (os.FileInfo, error) { return fakeFileInfo{mode: 0o600 | os.ModeCharDevice}, nil }
	if !stdinIsTTY() {
		t.Fatal("char-device stdin not detected")
	}
	stdinStat = func() (os.FileInfo, error) { return fakeFileInfo{mode: 0o600}, nil }
	if stdinIsTTY() {
		t.Fatal("pipe stdin treated as a TTY")
	}
	stdinStat = func() (os.FileInfo, error) { return nil, errors.New("no stat") }
	if stdinIsTTY() {
		t.Fatal("stat failure treated as a TTY")
	}
}

func TestReadSecretPipeStdinEndToEnd(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "stdin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("tok-abc\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	oldStdin := os.Stdin
	os.Stdin = f
	t.Cleanup(func() { os.Stdin = oldStdin })

	tok, err := readSecret(&Runtime{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(tok) != "tok-abc" {
		t.Fatalf("token = %q", tok)
	}
}

// With stdin faked as a char device, readSecret must take the
// echo-suppressed path — which errors on a non-terminal fd (all platforms)
// rather than silently reading the file.
func TestReadSecretTTYBranchAttemptsEchoSuppressedRead(t *testing.T) {
	old := stdinStat
	defer func() { stdinStat = old }()
	stdinStat = func() (os.FileInfo, error) { return fakeFileInfo{mode: os.ModeCharDevice}, nil }

	f, err := os.CreateTemp(t.TempDir(), "stdin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("tok-abc\n"); err != nil {
		t.Fatal(err)
	}
	oldStdin := os.Stdin
	os.Stdin = f
	t.Cleanup(func() { os.Stdin = oldStdin })

	if _, err := readSecret(&Runtime{}); err == nil {
		t.Fatal("expected echo-suppressed read to fail on a non-terminal fd")
	}
}

// bootstrapFakeCore serves the IAM routes runBootstrapChecklist touches;
// script toggles the adopt/fail scenarios.
type bootstrapFakeCore struct {
	wsStatus    int
	projStatus  int
	binding     bool // existing workspace admin binding for the PA principal
	bindingPOST int  // count of binding-grant POSTs
}

func (f *bootstrapFakeCore) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		conflict := func(title string) {
			w.WriteHeader(http.StatusConflict)
			fmt.Fprintf(w, `{"type":"conflict","title":%q,"status":409}`, title)
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/workspaces":
			if f.wsStatus == http.StatusConflict {
				conflict("Workspace name already exists")
				return
			}
			w.WriteHeader(http.StatusCreated)
			fmt.Fprint(w, `{"id":"0191-ws","name":"default","status":"active"}`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/workspaces/default/projects":
			if f.projStatus == http.StatusConflict {
				conflict("Project name already exists")
				return
			}
			w.WriteHeader(http.StatusCreated)
			fmt.Fprint(w, `{"id":"0191-proj","name":"default","namespace":"wp-default-default","status":"active"}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/whoami":
			fmt.Fprint(w, `{"principal":{"type":"user","id":"0191-usr"}}`)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/workspaces/default/role_bindings":
			if f.binding {
				fmt.Fprint(w, `{"items":[{"id":"0191-bnd","scope":"workspace","role":{"name":"admin"},"subject":{"type":"user","id":"0191-usr"}}]}`)
				return
			}
			fmt.Fprint(w, `{"items":[]}`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/workspaces/default/role_bindings":
			f.bindingPOST++
			w.WriteHeader(http.StatusCreated)
			fmt.Fprint(w, `{"id":"0191-bnd","scope":"workspace","role":{"name":"admin"},"subject":{"type":"user","id":"0191-usr"}}`)
		default:
			http.NotFound(w, r)
		}
	})
}

// The checklist EXECUTES §7.5 with the PA session: create workspace default,
// project default in it, grant the admin binding; every step is
// create-or-adopt and a present binding is skipped, not re-POSTed.
func TestRunBootstrapChecklistCreatesThenAdopts(t *testing.T) {
	f := &bootstrapFakeCore{}
	srv := httptest.NewServer(f.handler())
	defer srv.Close()
	c := coreclient.New(srv.URL)

	report, done, err := runBootstrapChecklist(context.Background(), c)
	if err != nil || done != 3 || len(report) != 3 {
		t.Fatalf("report=%v done=%d err=%v", report, done, err)
	}
	if !strings.Contains(report[0], "workspace default: created") ||
		!strings.Contains(report[1], "project default") ||
		!strings.Contains(report[2], "created") {
		t.Fatalf("report = %v", report)
	}
	if f.bindingPOST != 1 {
		t.Fatalf("binding POSTs = %d", f.bindingPOST)
	}

	// Re-run (fresh token, same server state now conflicting): adopt, skip.
	f.wsStatus, f.projStatus, f.binding = http.StatusConflict, http.StatusConflict, true
	report, done, err = runBootstrapChecklist(context.Background(), c)
	if err != nil || done != 3 {
		t.Fatalf("adopt: report=%v done=%d err=%v", report, done, err)
	}
	if !strings.Contains(report[0], "exists, adopting") || !strings.Contains(report[1], "exists, adopting") ||
		!strings.Contains(report[2], "exists") {
		t.Fatalf("adopt report = %v", report)
	}
	if f.bindingPOST != 1 {
		t.Fatalf("existing binding must not be re-POSTed: %d", f.bindingPOST)
	}
}

// A step failure stops the checklist at that step (index = completed count)
// and surfaces the step context in the error.
func TestRunBootstrapChecklistFailsAtStep(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	_, done, err := runBootstrapChecklist(context.Background(), coreclient.New(srv.URL))
	if done != 0 || err == nil || !strings.Contains(err.Error(), "create workspace default") {
		t.Fatalf("done=%d err=%v", done, err)
	}
}

// recordingStore captures Save calls (the persistence seam for login tests).
type recordingStore struct {
	saved map[string]*store.Credentials
	err   error
}

func (f *recordingStore) Load(ctx string) (*store.Credentials, error) {
	c, ok := f.saved[ctx]
	if !ok {
		return nil, store.ErrNotFound
	}
	return c, nil
}

func (f *recordingStore) Save(ctx string, c *store.Credentials) error {
	if f.err != nil {
		return f.err
	}
	if f.saved == nil {
		f.saved = map[string]*store.Credentials{}
	}
	f.saved[ctx] = c
	return nil
}

func (f *recordingStore) Wipe(ctx string) error { delete(f.saved, ctx); return nil }

// mintBody is the §5.3 SessionCreated body with a sid-carrying access JWT
// (resolve() recovers the session id from it) and a refresh token — Core
// mints a FULL refreshable PA session (handlers_auth.go writeSession).
func mintBody() string {
	sid := base64.RawURLEncoding.EncodeToString([]byte(`{"sid":"sess-1"}`))
	return fmt.Sprintf(`{"accessToken":"h.%s.s","refreshToken":"wfp_srt_test","tokenType":"bearer","expiresAt":"2030-01-01T00:00:00Z","principal":{"type":"user","id":"0191-usr","displayName":"bootstrap-admin"}}`, sid)
}

// bootstrapLoginServer layers the mint + revoke-counting routes over the
// checklist fake.
func bootstrapLoginServer(f *bootstrapFakeCore, revokes *int) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/auth/bootstrap/session":
			fmt.Fprint(w, mintBody())
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/auth/sessions/"):
			*revokes++
			w.WriteHeader(http.StatusNoContent)
		default:
			f.handler().ServeHTTP(w, r)
		}
	}))
}

func swapStdin(t *testing.T, s string) {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stdin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = f
	t.Cleanup(func() { os.Stdin = old })
}

func captureStderr(t *testing.T) func() string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = f
	return func() string {
		os.Stderr = old
		b, _ := os.ReadFile(f.Name())
		return string(b)
	}
}

// On checklist success the PA session is persisted like any login and is
// NOT revoked — it is the working admin credential in clusters without an
// IdP (Core mints a refresh token; there is no api-token mint to fall back
// to).
func TestBootstrapLoginPersistsAdminSession(t *testing.T) {
	t.Setenv("WEFTPLANE_TOKEN", "")
	f := &bootstrapFakeCore{}
	revokes := 0
	srv := bootstrapLoginServer(f, &revokes)
	defer srv.Close()
	fake := &recordingStore{}
	rt := &Runtime{Settings: &store.Settings{Server: srv.URL, Context: "dev"}, Store: fake}

	swapStdin(t, "tok-abc\n")
	done := captureStderr(t)
	if err := runBootstrapLogin(rt, "", "", false); err != nil {
		t.Fatalf("err = %v", err)
	}
	out := done()
	if revokes != 0 {
		t.Fatalf("admin session must not be revoked: %d revokes", revokes)
	}
	c := fake.saved["dev"]
	if c == nil || c.RefreshToken != "wfp_srt_test" || c.SessionID != "sess-1" || c.Username != "bootstrap-admin" {
		t.Fatalf("saved = %+v", c)
	}
	if !strings.Contains(out, "admin session stored") {
		t.Fatalf("output = %s", out)
	}
}

// On a checklist step failure the session is STILL persisted (manual
// completion is impossible without a stored credential) and the exit is
// non-zero.
func TestBootstrapLoginPersistsOnChecklistFailure(t *testing.T) {
	t.Setenv("WEFTPLANE_TOKEN", "")
	revokes := 0
	srv := bootstrapLoginServer(&bootstrapFakeCore{}, &revokes)
	// Override the checklist routes after construction: every checklist call
	// 500s (workspace create fails at step 1).
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/auth/bootstrap/session":
			fmt.Fprint(w, mintBody())
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/v1/auth/sessions/"):
			revokes++
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
	defer srv.Close()
	fake := &recordingStore{}
	rt := &Runtime{Settings: &store.Settings{Server: srv.URL, Context: "dev"}, Store: fake}

	swapStdin(t, "tok-abc\n")
	done := captureStderr(t)
	err := runBootstrapLogin(rt, "", "", false)
	out := done()
	var ec *ExitCoder
	if !errors.As(err, &ec) || ec.Code != output.ExitError {
		t.Fatalf("err = %v", err)
	}
	if revokes != 0 {
		t.Fatalf("admin session must not be revoked: %d revokes", revokes)
	}
	if fake.saved["dev"] == nil {
		t.Fatal("session not persisted on checklist failure")
	}
	if !strings.Contains(out, "Remaining bootstrap checklist") || !strings.Contains(out, "the admin session is stored") {
		t.Fatalf("output = %s", out)
	}
}

// The ErrNoKeyring guidance rides the shared saveSession path.
func TestBootstrapLoginNoKeyringGuidance(t *testing.T) {
	t.Setenv("WEFTPLANE_TOKEN", "")
	srv := bootstrapLoginServer(&bootstrapFakeCore{}, new(int))
	defer srv.Close()
	rt := &Runtime{
		Settings: &store.Settings{Server: srv.URL, Context: "dev"},
		Store:    &recordingStore{err: store.ErrNoKeyring},
	}

	swapStdin(t, "tok-abc\n")
	done := captureStderr(t)
	err := runBootstrapLogin(rt, "", "", false)
	_ = done()
	if err == nil || !strings.Contains(err.Error(), "no OS keyring available") {
		t.Fatalf("err = %v", err)
	}
}

// A save failure must not leave the PA session dangling with no local
// handle: the CLI revokes it best-effort (DELETE attempted) and says so.
func TestBootstrapLoginRevokesWhenSaveFails(t *testing.T) {
	t.Setenv("WEFTPLANE_TOKEN", "")
	f := &bootstrapFakeCore{}
	revokes := 0
	srv := bootstrapLoginServer(f, &revokes)
	defer srv.Close()
	rt := &Runtime{
		Settings: &store.Settings{Server: srv.URL, Context: "dev"},
		Store:    &recordingStore{err: store.ErrNoKeyring},
	}

	swapStdin(t, "tok-abc\n")
	done := captureStderr(t)
	err := runBootstrapLogin(rt, "", "", false)
	out := done()
	var ec *ExitCoder
	if !errors.As(err, &ec) || ec.Code != output.ExitError {
		t.Fatalf("err = %v", err)
	}
	if revokes != 1 {
		t.Fatalf("save-failure path must revoke the PA session: %d DELETEs", revokes)
	}
	if !strings.Contains(out, "the bootstrap session was revoked") {
		t.Fatalf("output = %s", out)
	}
}
