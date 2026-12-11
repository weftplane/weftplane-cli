package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	"github.com/weftplane/weftplane-cli/internal/coreclient"
	"github.com/weftplane/weftplane-cli/internal/output"
	"github.com/weftplane/weftplane-cli/internal/store"
)

func runCmd(name string, args ...string) error {
	return exec.Command(name, args...).Run()
}

// DefaultClientID is the OAuth client_id wftctl presents to the IdP.
const DefaultClientID = "wftctl"

// GroupCaveat is the design-core §6.1 residual surfaced by the CLI:
// group claims are evaluated at session creation only (§6.1).
const GroupCaveat = "IdP-group membership takes effect at your next login — access changes mid-session do not apply until re-login"

// ReuseKillMessage is the D-core §7.1 family-kill message (§6.1).
const ReuseKillMessage = "your session was revoked (refresh token reuse detected) — all sessions in this family were logged out; re-run wftctl login"

func newLoginCmd() *cobra.Command {
	var (
		browser        bool
		bootstrapToken bool
		fromCluster    bool
		issuer         string
		printCode      bool
		namespace      string
		kubeconfig     string
	)
	cmd := &cobra.Command{
		Use:   "login",
		Short: "Log in to a Core context (device flow by default)",
		Long: `Log in to a Core context.

Default: RFC 8628 device flow with the client-side hardening behaviors
enforced (verbatim anti-phishing notice, device-code lifetime ≤ 15 min
refused at > 900 s, plaintext-store warning on every use).

--browser: authorization-code + PKCE S256 over a loopback-ephemeral redirect
(same-machine UX). --bootstrap-token: first-run platform-admin bootstrap —
the token is read from stdin or prompt, never argv. --from-cluster: the
same bootstrap login, but the one-time token is read from the platform's
weftplane-core-bootstrap Secret via kubectl (never printed). Use exactly
one token source.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return Run(func(rt *Runtime) error {
				if err := requireServer(rt); err != nil {
					return err
				}
				if fromCluster && bootstrapToken {
					return exitErr(output.ExitError, errors.New("use exactly one token source: --from-cluster or --bootstrap-token/stdin"))
				}
				if fromCluster && (browser || printCode) {
					return exitErr(output.ExitError, errors.New("--from-cluster cannot be combined with --browser/--print-code (bootstrap tokens do not use an IdP)"))
				}
				// Auto-create the context when a server was supplied by flag/env
				// and no context exists yet; never disturb existing contexts.
				if err := ensureLoginContext(rt); err != nil {
					return err
				}
				return runLogin(rt, loginOpts{
					browser: browser, bootstrap: bootstrapToken, fromCluster: fromCluster,
					issuer: issuer, printCode: printCode,
					namespace: namespace, kubeconfig: kubeconfig,
				})
			})
		},
	}
	cmd.Flags().BoolVar(&browser, "browser", false, "authorize via browser + PKCE loopback instead of device flow")
	cmd.Flags().BoolVar(&bootstrapToken, "bootstrap-token", false, "first-run admin bootstrap; the token is read from stdin or prompt (never argv)")
	cmd.Flags().BoolVar(&fromCluster, "from-cluster", false, "read the bootstrap token from the weftplane-core-bootstrap Secret via kubectl (never printed)")
	cmd.Flags().StringVar(&namespace, "namespace", "weftplane-system", "namespace holding the weftplane-core-bootstrap Secret (--from-cluster)")
	cmd.Flags().StringVar(&kubeconfig, "kubeconfig", "", "kubeconfig path for kubectl (--from-cluster)")
	cmd.Flags().StringVar(&issuer, "issuer", "", "override the context's OIDC issuer")
	cmd.Flags().BoolVar(&printCode, "print-code", false, "print the device approval screen without opening a browser (SSH/headless)")
	return cmd
}

type loginOpts struct {
	browser     bool
	bootstrap   bool
	fromCluster bool
	issuer      string
	printCode   bool
	namespace   string
	kubeconfig  string
}

// ensureLoginContext creates the context named by --context (default
// "default") when --server or WEFTPLANE_SERVER supplied a server and no such
// context exists. Existing contexts are never modified. It also normalizes
// an empty resolved context name to "default" so the session persists under a
// real context instead of the empty string.
func ensureLoginContext(rt *Runtime) error {
	if flags.Server == "" && os.Getenv("WEFTPLANE_SERVER") == "" {
		return nil
	}
	name := rt.Settings.Context
	if name == "" {
		switch {
		case flags.ContextName != "":
			name = flags.ContextName
		case os.Getenv("WEFTPLANE_CONTEXT") != "":
			name = os.Getenv("WEFTPLANE_CONTEXT")
		default:
			name = "default"
		}
	}
	if ctx, ok := rt.Config.Contexts[name]; ok {
		// Never store credentials for server B under a context that points at
		// server A: the session would be silently mislabeled and later
		// refreshes would target the wrong Core.
		if srv := rt.Settings.Server; srv != "" && ctx.Server != srv {
			return exitErr(output.ExitError, fmt.Errorf("context %q already points at %q, not %q — create a new context instead: wftctl context set <new-name> server=%s && wftctl login --context <new-name>", name, ctx.Server, srv, srv))
		}
		rt.Settings.Context = name
		return nil
	}
	srv := rt.Settings.Server
	if srv == "" {
		return nil
	}
	ctx := store.Context{Server: srv, Workspace: "default", Store: "keyring"}
	if err := updateConfig(func(cfg *store.Config) error {
		if _, ok := cfg.Contexts[name]; ok {
			return nil
		}
		cfg.Contexts[name] = ctx
		if cfg.CurrentContext == "" {
			cfg.CurrentContext = name
		}
		return nil
	}); err != nil {
		return err
	}
	rt.Config.Contexts[name] = ctx
	if rt.Config.CurrentContext == "" {
		rt.Config.CurrentContext = name
	}
	rt.Settings.Context = name
	if rt.Settings.Workspace == "" {
		rt.Settings.Workspace = "default"
	}
	return nil
}

func runLogin(rt *Runtime, o loginOpts) error {
	s := rt.Settings
	iss := o.issuer
	if iss == "" {
		iss = s.Issuer
	}

	// Bootstrap login needs no issuer: the one-time token is the credential —
	// issuer is the device/PKCE flows' requirement.
	if o.bootstrap || o.fromCluster {
		token := ""
		if o.fromCluster {
			t, err := bootstrapTokenFromCluster(o.kubeconfig, o.namespace)
			if err != nil {
				return err
			}
			token = t
		}
		return runBootstrapLogin(rt, iss, token, o.fromCluster)
	}

	if iss == "" {
		return exitErr(output.ExitError, fmt.Errorf("no issuer configured for context %q — set issuer in config or pass --issuer", s.Context))
	}

	httpc := rt.Client.HTTP
	sb := newSyncBuffer()
	var idToken string
	var err error
	if o.browser {
		// pkceWithFallback already falls back to device flow on loopback
		// bind failure (§6.1 rule 6 — never a weaker downgrade).
		idToken, err = pkceWithFallback(context.Background(), httpc, iss, s, sb, o.printCode)
	} else {
		idToken, err = DeviceFlow(context.Background(), httpc, iss, DefaultClientID, o.printCode, sb, s.Context, s.Server)
	}
	if err != nil {
		return err
	}

	c := coreclient.New(s.Server)
	c.SetTimeout(flags.Timeout)
	c.Context = s.Context
	st, err := c.CreateSession(context.Background(), idToken)
	if err != nil {
		return PrintProblem(rt, err)
	}
	if err := saveSession(rt, st); err != nil {
		return err
	}
	fmt.Fprintf(sb, "\nLogged in as %s (context '%s')\n", st.Username, s.Context)
	fmt.Fprintln(sb, GroupCaveat)
	fmt.Fprint(os.Stderr, sb.String())
	return nil
}

// pkceWithFallback runs the --browser flow; on loopback bind failure it falls
// back to device flow with a notice — never a downgrade weaker than device
// flow (§6.1 rule 6).
func pkceWithFallback(ctx context.Context, httpc *http.Client, iss string, s *store.Settings, sb *syncBuffer, printCode bool) (string, error) {
	idToken, err := PKCELogin(ctx, httpc, iss, DefaultClientID, sb)
	if err == nil {
		return idToken, nil
	}
	if !errIs(err, errBindFailed) {
		return "", err
	}
	fmt.Fprintln(sb, "notice: could not bind a loopback listener; falling back to device flow")
	return DeviceFlow(ctx, httpc, iss, DefaultClientID, printCode, sb, s.Context, s.Server)
}

func errIs(err, target error) bool {
	for err != nil {
		if err == target {
			return true
		}
		type unwrappable interface{ Unwrap() error }
		u, ok := err.(unwrappable)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

func saveSession(rt *Runtime, st *coreclient.SessionTokens) error {
	if os.Getenv("WEFTPLANE_TOKEN") != "" {
		return exitErr(output.ExitError, fmt.Errorf("WEFTPLANE_TOKEN is set; unset it to run an interactive login"))
	}
	if rt.Store == nil {
		return exitErr(output.ExitError, fmt.Errorf("no context configured — run wftctl login from a configured context or set WEFTPLANE_SERVER and context first"))
	}
	// The api-token path never persists; interactive login persists per §4.2.
	if err := rt.Store.Save(rt.Settings.Context, &store.Credentials{
		RefreshToken: st.RefreshToken,
		AccessToken:  st.AccessToken,
		Username:     st.Username,
		SessionID:    st.SessionID,
	}); err != nil {
		if err == store.ErrNoKeyring {
			return exitErr(output.ExitError, fmt.Errorf("no OS keyring available; opt in to the plaintext store (wftctl config set store plaintext) or use WEFTPLANE_TOKEN"))
		}
		return err
	}
	return nil
}

// bootstrapChecklist is the §7.5 first-run checklist as equivalent REST
// calls, printed for manual completion when a step fails. The CLI has no
// `iam` verb group; the Core routes below are the authoritative surface
// (design-core §5.2), or use the Console.
var bootstrapChecklist = []string{
	`create workspace: curl -fsS -X POST "$WEFTPLANE_SERVER/v1/workspaces" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{"name":"default"}'`,
	`create project: curl -fsS -X POST "$WEFTPLANE_SERVER/v1/workspaces/default/projects" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{"name":"default"}'`,
	`grant admin: curl -fsS -X POST "$WEFTPLANE_SERVER/v1/workspaces/default/role_bindings" -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{"scope":"workspace","role":{"name":"admin"},"subject":{"type":"user","id":"<user-uuid>"}}'`,
}

// runBootstrapLogin implements the bootstrap-token login (§6.1): token via
// stdin or prompt only (§7 argv hygiene). The PA session EXECUTES the
// first-run checklist (Core §7.5: workspace default, project default, admin
// binding for the bootstrap admin) and is then persisted like any login —
// Core mints a full refreshable session, and it is the working admin
// credential in clusters without an IdP (§4.2); wftctl logout revokes it.
// The bootstrap token itself remains single-use. On a step failure the
// session is still persisted so the remaining steps stay completable
// manually; a persistence failure revokes the session best-effort — it
// would otherwise dangle with no local handle.
func runBootstrapLogin(rt *Runtime, iss, token string, fromCluster bool) error {
	if !fromCluster {
		fmt.Fprintln(os.Stderr, "Bootstrap login: paste the bootstrap token (input not echoed):")
		t, err := readSecret(rt)
		if err != nil {
			return err
		}
		token = strings.TrimSpace(t)
	}
	if token == "" {
		return exitErr(output.ExitError, fmt.Errorf("no bootstrap token provided"))
	}
	// The platform bootstrap token is single-use: if the credential store
	// cannot persist the resulting session, fail BEFORE redemption rather
	// than burn the token and dangle an unstorable session.
	if rt.Store != nil && rt.Settings.Store == "keyring" {
		if _, err := rt.Store.Load(rt.Settings.Context); err != nil && !errors.Is(err, store.ErrNotFound) {
			return exitErr(output.ExitError, fmt.Errorf("credential store unavailable (%v) — the bootstrap token is single-use and would be consumed before the session could be stored; opt in to the plaintext store (wftctl config set store plaintext) or fix the OS keyring, then retry with a fresh token", err))
		}
	}
	s := rt.Settings
	c := coreclient.New(s.Server)
	c.SetTimeout(flags.Timeout)
	st, err := c.BootstrapSession(context.Background(), token)
	if err != nil {
		if statusOf(err) == http.StatusUnauthorized {
			// Keep the problem+json rendering (it carries the request id) and
			// add the actionable token-path guidance (§6.1/§7.5).
			perr := PrintProblem(rt, err)
			fmt.Fprintln(os.Stderr, "the bootstrap token is invalid, expired, or already redeemed (for example by the Console) — platform bootstrap tokens are single-use and cannot be re-minted with :rotate-token (that mints an agent token); re-mint via GitOps (core.bootstrap.existingSecret with a fresh wfp_boot_… value, then roll Core) or log in with OIDC/browser")
			return perr
		}
		return PrintProblem(rt, err)
	}
	// Execute the §7.5 checklist with the PA session. Every step is
	// create-or-adopt so a re-run (fresh token) stays idempotent.
	pc := coreclient.New(s.Server)
	pc.SetTimeout(flags.Timeout)
	pc.APIToken = st.AccessToken
	report, done, cerr := runBootstrapChecklist(context.Background(), pc)

	// Persist the session on both paths (§4.2): it is the working admin
	// credential afterwards — manual completion after a step failure is
	// impossible without it.
	if perr := saveSession(rt, st); perr != nil {
		// A session that failed to persist would dangle with no local
		// handle — revoke it best-effort so nothing lingers unrevocably.
		revoked := false
		if st.SessionID != "" {
			dc := coreclient.New(s.Server)
			dc.SetTimeout(flags.Timeout)
			dc.APIToken = st.AccessToken
			revoked = dc.RevokeSession(context.Background(), st.SessionID) == nil
		}
		if revoked {
			fmt.Fprintf(os.Stderr, "warning: could not store credentials (%v) — the bootstrap session was revoked; re-run bootstrap with a fresh token\n", perr)
		} else {
			fmt.Fprintf(os.Stderr, "warning: could not store credentials (%v) — the bootstrap session has no local handle and was not revoked\n", perr)
		}
		if cerr == nil {
			return perr
		}
	}

	// The bootstrap checklist guarantees workspace default exists once step 1
	// completed; record it as the context's workspace when unset so later
	// verbs resolve without --workspace.
	if done >= 1 {
		persistDefaultWorkspace(rt)
	}

	if cerr != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", cerr)
		fmt.Fprintln(os.Stderr, "\nRemaining bootstrap checklist:")
		for i := done; i < len(bootstrapChecklist); i++ {
			fmt.Fprintf(os.Stderr, "  %d. %s\n", i+1, bootstrapChecklist[i])
		}
		fmt.Fprintln(os.Stderr, "the admin session is stored — complete the remaining steps manually")
		return exitErr(output.ExitError, fmt.Errorf("bootstrap checklist failed at step %d of %d", done+1, len(bootstrapChecklist)))
	}

	for _, line := range report {
		fmt.Fprintf(os.Stderr, "  %s\n", line)
	}
	fmt.Fprintln(os.Stderr, "bootstrap complete; admin session stored — wftctl whoami to verify, wftctl logout to end it")
	return nil
}

// runBootstrapChecklist executes the §7.5 first-run checklist with the PA
// session: workspace default, project default in it, and the workspace-scoped
// admin binding for the bootstrap admin (the PA session's own principal —
// Core §7.5 mints subject bootstrap-admin). It returns the per-step report
// and the count of completed steps (the failure index for the caller).
func runBootstrapChecklist(ctx context.Context, c *coreclient.Client) ([]string, int, error) {
	const wsName, projName = "default", "default"
	report := make([]string, 0, 3)

	if _, err := c.CreateWorkspace(ctx, wsName); err != nil {
		if statusOf(err) != http.StatusConflict {
			return report, 0, fmt.Errorf("create workspace %s: %w", wsName, err)
		}
		report = append(report, fmt.Sprintf("workspace %s: exists, adopting", wsName))
	} else {
		report = append(report, fmt.Sprintf("workspace %s: created", wsName))
	}

	if _, err := c.CreateProject(ctx, wsName, projName); err != nil {
		if statusOf(err) != http.StatusConflict {
			return report, 1, fmt.Errorf("create project %s in workspace %s: %w", projName, wsName, err)
		}
		report = append(report, fmt.Sprintf("project %s (workspace %s): exists, adopting", projName, wsName))
	} else {
		report = append(report, fmt.Sprintf("project %s (workspace %s): created", projName, wsName))
	}

	// The binding subject is the bootstrap admin itself: resolve its uuid
	// from the PA session's own principal (Core requires a uuid subject).
	w, err := c.Whoami(ctx)
	if err != nil {
		return report, 2, fmt.Errorf("resolve bootstrap admin subject: %w", err)
	}
	bindings, err := c.WorkspaceRoleBindings(ctx, wsName)
	if err != nil {
		return report, 2, fmt.Errorf("list role bindings in workspace %s: %w", wsName, err)
	}
	for _, b := range bindings {
		if b.Scope == "workspace" && b.Role.Name == "admin" &&
			b.Subject.Type == w.Principal.Type && b.Subject.ID == w.Principal.ID {
			report = append(report, fmt.Sprintf("role binding admin for user:bootstrap-admin (workspace:%s): exists", wsName))
			return report, 3, nil
		}
	}
	if _, err := c.GrantWorkspaceRoleBinding(ctx, wsName, "admin", w.Principal.Type, w.Principal.ID); err != nil {
		return report, 2, fmt.Errorf("grant role admin to user:bootstrap-admin in workspace %s: %w", wsName, err)
	}
	report = append(report, fmt.Sprintf("role binding admin for user:bootstrap-admin (workspace:%s): created", wsName))
	return report, 3, nil
}

// persistDefaultWorkspace writes workspace "default" into the current
// context when the context has none. A config-write failure is a warning,
// not a login failure — the session is already stored.
func persistDefaultWorkspace(rt *Runtime) {
	if rt.Settings.Workspace != "" {
		return
	}
	name := rt.Settings.Context
	if name == "" {
		return
	}
	err := updateConfig(func(cfg *store.Config) error {
		ctx, ok := cfg.Contexts[name]
		if !ok || ctx.Workspace != "" {
			return nil
		}
		ctx.Workspace = "default"
		cfg.Contexts[name] = ctx
		return nil
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not record workspace default in config: %v\n", err)
		return
	}
	rt.Settings.Workspace = "default"
}

// statusOf extracts the HTTP status from a coreclient problem error
// (0 when the error carries no problem body).
func statusOf(err error) int {
	var ce *coreclient.Error
	if errors.As(err, &ce) && ce.Problem != nil {
		return ce.Problem.Status
	}
	return 0
}

// stdinStat is a seam for tests.
var stdinStat = func() (os.FileInfo, error) { return os.Stdin.Stat() }

// stdinIsTTY reports whether stdin is a character device (N-6): echo
// suppression applies to stdin, so this — not isTTY(), which stats stdout —
// decides the ReadPassword-vs-pipe path in readSecret.
func stdinIsTTY() bool {
	fi, err := stdinStat()
	return err == nil && (fi.Mode()&os.ModeCharDevice) != 0
}

func readSecret(rt *Runtime) (string, error) {
	if !stdinIsTTY() {
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			return "", err
		}
		return string(b), nil
	}
	fmt.Fprint(os.Stderr, "> ")
	// Echo disabled (L-1): the prompt claims "input not echoed", so the TTY
	// path must not show the token while it is typed. Pipe path reads as
	// before — there is no terminal to silence.
	pw, err := term.ReadPassword(int(os.Stdin.Fd()))
	if err != nil {
		return "", err
	}
	return string(pw), nil
}

func newLogoutCmd() *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "logout [--all]",
		Short: "Revoke the current session (or all sessions) and wipe stored credentials",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return Run(func(rt *Runtime) error {
				if err := requireServer(rt); err != nil {
					return err
				}
				creds, err := requireCredentials(rt)
				if err != nil {
					return err
				}
				c := rt.Client
				if creds.AccessToken != "" && os.Getenv("WEFTPLANE_TOKEN") == "" {
					c.APIToken = creds.AccessToken
				}
				if all {
					n, err := revokeAllSessions(c)
					if err != nil {
						return PrintProblem(rt, err)
					}
					fmt.Fprintf(os.Stderr, "revoked %d sessions\n", n)
				} else {
					// The JWT sid claim is the only current-session marker
					// (§5.3: the list has no server-side current flag).
					id := creds.SessionID
					if id == "" {
						return exitErr(output.ExitError, fmt.Errorf("no current session id known — pass an explicit id (wftctl sessions list)"))
					}
					if err := c.RevokeSession(context.Background(), id); err != nil {
						return PrintProblem(rt, err)
					}
				}
				if os.Getenv("WEFTPLANE_TOKEN") == "" && rt.Store != nil {
					if err := rt.Store.Wipe(rt.Settings.Context); err != nil {
						return err
					}
				}
				fmt.Fprintln(os.Stderr, "logged out")
				return nil
			})
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "revoke every session of the principal")
	return cmd
}

func newWhoamiCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "whoami",
		Short: "Show the current principal, bindings, quotas, and feature flags",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return Run(func(rt *Runtime) error {
				if err := requireServer(rt); err != nil {
					return err
				}
				if _, err := requireCredentials(rt); err != nil {
					return err
				}
				w, err := rt.Client.Whoami(context.Background())
				if err != nil {
					return PrintProblem(rt, err)
				}
				return output.EmitResult(rt.Out, func(_ io.Writer) error {
					t := &output.Table{Headers: []string{"PRINCIPAL", "TYPE"}}
					t.Rows = append(t.Rows, []string{principalLabel(w.Principal), w.Principal.Type})
					return t.WriteTo(rt.Out, rt.Out.Out)
				}, w)
			})
		},
	}
}

func newSessionsCmd() *cobra.Command {
	c := &cobra.Command{Use: "sessions", Short: "List or revoke your sessions"}
	c.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List your active sessions",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return Run(func(rt *Runtime) error {
				if err := requireServer(rt); err != nil {
					return err
				}
				if _, err := requireCredentials(rt); err != nil {
					return err
				}
				sessions, err := rt.Client.ListSessions(context.Background(), "", 0)
				if err != nil {
					return PrintProblem(rt, err)
				}
				return output.EmitResult(rt.Out, func(w io.Writer) error {
					t := &output.Table{Headers: []string{"ID", "CREATED", "LAST SEEN", "AGENT"}}
					for _, s := range sessions.Items {
						t.Rows = append(t.Rows, []string{s.ID, s.CreatedAt, s.LastRefreshedAt, sessionAgent(s)})
					}
					return t.WriteTo(rt.Out, w)
				}, sessions)
			})
		},
	})
	revoke := &cobra.Command{
		Use:   "revoke {<id>|--all}",
		Short: "Revoke a session by id, or all of them",
		RunE: func(cmd *cobra.Command, args []string) error {
			return Run(func(rt *Runtime) error {
				if err := requireServer(rt); err != nil {
					return err
				}
				if _, err := requireCredentials(rt); err != nil {
					return err
				}
				all, _ := cmd.Flags().GetBool("all")
				if all {
					n, err := revokeAllSessions(rt.Client)
					if err != nil {
						return PrintProblem(rt, err)
					}
					fmt.Fprintf(os.Stderr, "revoked %d sessions\n", n)
					return nil
				}
				if len(args) != 1 {
					return exitErr(output.ExitError, fmt.Errorf("usage: wftctl sessions revoke {<id>|--all}"))
				}
				if err := rt.Client.RevokeSession(context.Background(), args[0]); err != nil {
					return PrintProblem(rt, err)
				}
				fmt.Fprintf(os.Stderr, "revoked session %s\n", args[0])
				return nil
			})
		},
	}
	revoke.Flags().Bool("all", false, "revoke every session")
	c.AddCommand(revoke)
	return c
}

// revokeAllSessions walks the cursor envelope and revokes every session
// of the calling principal (§5.2 list is own-only).
func revokeAllSessions(c *coreclient.Client) (int, error) {
	n := 0
	cursor := ""
	for {
		page, err := c.ListSessions(context.Background(), cursor, 0)
		if err != nil {
			return n, err
		}
		for _, s := range page.Items {
			if err := c.RevokeSession(context.Background(), s.ID); err != nil {
				return n, err
			}
			n++
		}
		if page.NextCursor == "" {
			return n, nil
		}
		cursor = page.NextCursor
	}
}

// principalLabel prefers the human name, then email, then the UUID.
func principalLabel(p coreclient.Principal) string {
	for _, c := range []string{p.DisplayName, p.Email, p.ID} {
		if c != "" {
			return c
		}
	}
	return ""
}

// sessionAgent renders the AGENT column: the device label, falling back to
// the client kind (§5.3 Session).
func sessionAgent(s coreclient.Session) string {
	if s.DeviceLabel != "" {
		return s.DeviceLabel
	}
	return s.Client
}
