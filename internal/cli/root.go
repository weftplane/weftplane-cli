// Package cli wires the C10 command tree (docs/design-cli.md §5.2): Phase 2
// verbs — session, catalog (search/inspect/pull/publish), config, meta.
package cli

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/spf13/cobra"

	"github.com/weftplane/weftplane-cli/internal/coreclient"
	"github.com/weftplane/weftplane-cli/internal/lensclient"
	"github.com/weftplane/weftplane-cli/internal/output"
	"github.com/weftplane/weftplane-cli/internal/store"
)

// Flags are the global flags (§5.1); they apply to every verb.
type Flags struct {
	ContextName string
	Workspace   string
	Server      string
	Output      string
	NoColor     bool
	Quiet       bool
	Verbose     int
	Timeout     time.Duration
	Insecure    bool
	InsecureOK  bool
}

var flags Flags

// Runtime is the resolved per-run context handed to commands.
type Runtime struct {
	Settings *store.Settings
	Config   *store.Config
	Out      *output.Options
	Client   *coreclient.Client
	Lens     *lensclient.Client
	Store    store.Store
}

// ExitCoder carries the process exit code (§5.4: exactly one per run).
type ExitCoder struct {
	Code int
	Err  error
}

func (e *ExitCoder) Error() string {
	if e.Err == nil {
		return ""
	}
	return e.Err.Error()
}
func (e *ExitCoder) Unwrap() error { return e.Err }

func exitErr(code int, err error) error { return &ExitCoder{Code: code, Err: err} }

// NewRoot builds the cobra root command.
func NewRoot() *cobra.Command {
	root := &cobra.Command{
		Use:           "wftctl",
		Short:         "Weftplane command-line interface",
		Long:          "wftctl is the Weftplane platform CLI: catalog, publish, verify, and deploy verbs against Core and the Registry catalog (via Core's edge).",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	pf := root.PersistentFlags()
	pf.StringVar(&flags.ContextName, "context", "", "override current-context")
	pf.StringVar(&flags.Workspace, "workspace", "", "override the context's default workspace")
	pf.StringVar(&flags.Server, "server", "", "override the context's Core base URL")
	pf.StringVarP(&flags.Output, "output", "o", "", "output format: table|json|yaml")
	pf.BoolVar(&flags.NoColor, "no-color", false, "disable ANSI styling")
	pf.BoolVarP(&flags.Quiet, "quiet", "q", false, "errors only on stderr (never suppresses the plaintext-store warning)")
	pf.CountVarP(&flags.Verbose, "verbose", "v", "verbose output (-vv adds redacted headers)")
	pf.DurationVar(&flags.Timeout, "timeout", 30*time.Second, "per-request client timeout")
	pf.BoolVar(&flags.Insecure, "insecure", false, "skip TLS verification (requires --insecure-ok-i-know)")
	pf.BoolVar(&flags.InsecureOK, "insecure-ok-i-know", false, "companion confirmation for --insecure")

	root.AddCommand(
		newLoginCmd(),
		newLogoutCmd(),
		newWhoamiCmd(),
		newSessionsCmd(),
		newSearchCmd(),
		newInspectCmd(),
		newPullCmd(),
		newPublishCmd(),
		newDeployCmd(),
		newScaleCmd(),
		newRollbackCmd(),
		newApprovalsCmd(),
		newAuditCmd(),
		newIAMCmd(),
		newRenderCmd(),
		newDevCmd(),
		newDashboardCmd(),
		newFleetCmd(),
		newGetCmd(),
		newDescribeCmd(),
		newLogsCmd(),
		newClusterCmd(),
		newAgentCmd(),
		newConfigCmd(),
		newContextCmd(),
		newCompletionCmd(),
		newVersionCmd(),
		newUpdateCmd(),
	)
	return root
}

// resolve performs the §5.5 precedence merge and builds the runtime.
func resolve() (*Runtime, error) {
	cfg, err := store.LoadConfig()
	if err != nil {
		return nil, err
	}
	s := store.Resolve(cfg,
		flags.ContextName, flags.Server, flags.Workspace, flags.Output,
		os.Getenv("WEFTPLANE_SERVER"), os.Getenv("WEFTPLANE_WORKSPACE"),
		os.Getenv("WEFTPLANE_CONTEXT"))
	if err := output.ValidateFormat(s.Output); err != nil {
		return nil, exitErr(output.ExitError, err)
	}
	out := output.Detect(output.Format(s.Output))
	if flags.NoColor {
		out.NoColor = true
	}
	out.Quiet = flags.Quiet
	out.Verbose = flags.Verbose
	out.ErrOut = os.Stderr

	rt := &Runtime{Settings: s, Config: cfg, Out: out}
	if s.Server != "" {
		c := coreclient.New(s.Server)
		c.SetTimeout(flags.Timeout)
		c.Verbose = flags.Verbose
		c.ErrOut = os.Stderr
		c.Context = s.Context
		if tok := os.Getenv("WEFTPLANE_TOKEN"); tok != "" {
			c.APIToken = tok
		} else {
			st, err := store.NewStore(s.Store, func(msg string) {
				// The §4.2 warning is unconditional: stderr even under
				// --quiet/--output json (§4.2).
				fmt.Fprintln(os.Stderr, msg)
			})
			if err != nil {
				return nil, err
			}
			c.Store = st
			rt.Store = st
		}
		if flags.Insecure {
			if !flags.InsecureOK {
				return nil, exitErr(output.ExitError, errors.New("--insecure requires --insecure-ok-i-know"))
			}
			c.HTTP.Transport = insecureTransport()
			fmt.Fprintln(os.Stderr, "warning: TLS verification is disabled for this run (--insecure)")
		}
		rt.Client = c
	}
	if s.LensURL != "" {
		rt.Lens = lensclient.New(s.LensURL, os.Getenv("WEFTPLANE_LENS_TOKEN"), &http.Client{Timeout: flags.Timeout})
	}
	return rt, nil
}

// Run executes a command body with the resolved runtime and maps errors to
// the exit-code contract (§5.4).
func Run(fn func(rt *Runtime) error) error {
	rt, err := resolve()
	if err != nil {
		return mapExit(err)
	}
	if err := fn(rt); err != nil {
		return mapExit(err)
	}
	return nil
}

func localRuntime() (*Runtime, error) {
	format := flags.Output
	if format == "" {
		format = os.Getenv("WEFTPLANE_OUTPUT")
	}
	if format == "" {
		format = "table"
	}
	if err := output.ValidateFormat(format); err != nil {
		return nil, exitErr(output.ExitError, err)
	}
	out := output.Detect(output.Format(format))
	if flags.NoColor {
		out.NoColor = true
	}
	out.Quiet = flags.Quiet
	out.Verbose = flags.Verbose
	out.ErrOut = os.Stderr
	return &Runtime{Out: out}, nil
}

// RunLocal executes a pure-local command without loading config, credentials,
// or a server client; malformed CLI config cannot block local render/apply.
func RunLocal(fn func(rt *Runtime) error) error {
	rt, err := localRuntime()
	if err != nil {
		return mapExit(err)
	}
	if err := fn(rt); err != nil {
		return mapExit(err)
	}
	return nil
}

func mapExit(err error) error {
	var ec *ExitCoder
	if errors.As(err, &ec) {
		return ec
	}
	return exitErr(output.ExitError, err)
}

// ExitStatus maps an Execute error to the process exit code and the single
// main-style stderr line; commands that already rendered a problem return "".
func ExitStatus(err error) (int, string) {
	if err == nil {
		return output.ExitOK, ""
	}
	code := output.ExitError
	msg := err.Error()
	var ec *ExitCoder
	if errors.As(err, &ec) {
		code = ec.Code
		if ec.Err != nil {
			msg = ec.Err.Error()
		} else {
			msg = ""
		}
	}
	return code, msg
}

// PrintProblem renders a failed call per §5.3 and returns the mapped exit.
func PrintProblem(rt *Runtime, err error) error {
	var ce *coreclient.Error
	if !errors.As(err, &ce) || ce.Problem == nil {
		return err
	}
	if perr := output.RenderProblem(rt.Out, ce.Problem); perr != nil {
		return perr
	}
	return exitErr(output.ExitError, nil)
}

// requireServer guards verbs that need a Core context (§6.8): without one
// they exit 1 with the actionable message — never a hang.
func requireServer(rt *Runtime) error {
	if rt.Settings.Server == "" {
		return exitErr(output.ExitError, errors.New("no context configured — run wftctl login or set WEFTPLANE_SERVER"))
	}
	return nil
}

// requireCredentials loads credentials, mapping failure modes to actionable
// exits (§4.2: two sanctioned paths — plaintext opt-in, WEFTPLANE_TOKEN).
func requireCredentials(rt *Runtime) (*store.Credentials, error) {
	if tok := os.Getenv("WEFTPLANE_TOKEN"); tok != "" {
		return &store.Credentials{AccessToken: tok}, nil
	}
	if rt.Store == nil {
		return nil, exitErr(output.ExitError, errors.New("no credentials configured — run wftctl login or set WEFTPLANE_TOKEN"))
	}
	creds, err := rt.Store.Load(rt.Settings.Context)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrNotFound):
			return nil, exitErr(output.ExitError, fmt.Errorf("no credentials for context %q — run wftctl login or set WEFTPLANE_TOKEN", rt.Settings.Context))
		case errors.Is(err, store.ErrNoKeyring):
			return nil, exitErr(output.ExitError, errors.New("no OS keyring available; opt in to the plaintext store (wftctl config set store plaintext) or use WEFTPLANE_TOKEN"))
		}
		return nil, err
	}
	return creds, nil
}

func insecureTransport() http.RoundTripper {
	// §4.1/§7: --insecure is a credential-loss vector; resolve() has already
	// required the --insecure-ok-i-know companion.
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // user-confirmed per §4.1
	return tr
}
