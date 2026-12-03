package cli

import (
	"context"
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
		issuer         string
		printCode      bool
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
the token is read from stdin or prompt, never argv.`,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return Run(func(rt *Runtime) error {
				if err := requireServer(rt); err != nil {
					return err
				}
				return runLogin(rt, loginOpts{
					browser: browser, bootstrap: bootstrapToken,
					issuer: issuer, printCode: printCode,
				})
			})
		},
	}
	cmd.Flags().BoolVar(&browser, "browser", false, "authorize via browser + PKCE loopback instead of device flow")
	cmd.Flags().BoolVar(&bootstrapToken, "bootstrap-token", false, "first-run admin bootstrap; the token is read from stdin or prompt (never argv)")
	cmd.Flags().StringVar(&issuer, "issuer", "", "override the context's OIDC issuer")
	cmd.Flags().BoolVar(&printCode, "print-code", false, "print the device approval screen without opening a browser (SSH/headless)")
	return cmd
}

type loginOpts struct {
	browser   bool
	bootstrap bool
	issuer    string
	printCode bool
}

func runLogin(rt *Runtime, o loginOpts) error {
	s := rt.Settings
	iss := o.issuer
	if iss == "" {
		iss = s.Issuer
	}

	// Bootstrap login needs no issuer: the one-time token is the credential —
	// issuer is the device/PKCE flows' requirement.
	if o.bootstrap {
		return runBootstrapLogin(rt, iss)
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

// runBootstrapLogin implements the bootstrap-token login (§6.1): token via
// stdin or prompt only (§7 argv hygiene), PA session used exactly once,
// destroyed after the checklist; the token itself remains single-use.
func runBootstrapLogin(rt *Runtime, iss string) error {
	fmt.Fprintln(os.Stderr, "Bootstrap login: paste the bootstrap token (input not echoed):")
	token, err := readSecret(rt)
	if err != nil {
		return err
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return exitErr(output.ExitError, fmt.Errorf("no bootstrap token provided"))
	}
	s := rt.Settings
	c := coreclient.New(s.Server)
	c.SetTimeout(flags.Timeout)
	st, err := c.BootstrapSession(context.Background(), token)
	if err != nil {
		return PrintProblem(rt, err)
	}
	// Use the PA session exactly once: print the first-run checklist (Core
	// §7.5 — create the first workspace + human admin binding). The CLI
	// refuses nothing beyond what Core enforces.
	fmt.Fprintln(os.Stderr, "\nBootstrap checklist (complete with a PA session, then it is destroyed):")
	fmt.Fprintln(os.Stderr, "  1. wftctl iam workspaces create <name>            (platform scope)")
	fmt.Fprintln(os.Stderr, "  2. wftctl iam projects create <name> --workspace <ws>")
	fmt.Fprintln(os.Stderr, "  3. wftctl iam bindings grant --role admin --subject user:<id> --scope workspace:<ws>")
	fmt.Fprintln(os.Stderr, "\nAfter the checklist (or a mid-way failure) the bootstrap session is destroyed.")

	// Destroy the PA session — revoke via DELETE /v1/auth/sessions/{id} and
	// never persist it (§6.1).
	if st.SessionID != "" {
		dc := coreclient.New(s.Server)
		dc.APIToken = st.AccessToken
		_ = dc.RevokeSession(context.Background(), st.SessionID)
	}
	fmt.Fprintln(os.Stderr, "bootstrap complete; log in as your admin user: wftctl login")
	return nil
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
