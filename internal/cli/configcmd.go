package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/weftplane/weftplane-cli/internal/output"
	"github.com/weftplane/weftplane-cli/internal/store"
)

// tokenPrefix is the display-only credential prefix (D-core §7.6).
func tokenPrefix(tok string) string {
	if len(tok) <= store.PrefixLen {
		return "[REDACTED]"
	}
	return tok[:store.PrefixLen] + "…"
}

// updateConfig loads config.yaml fresh, applies mutate, and saves — the safe
// path for verbs that must not clobber concurrent edits to an already-loaded
// Config.
func updateConfig(mutate func(*store.Config) error) error {
	cfg, err := store.LoadConfig()
	if err != nil {
		return err
	}
	if err := mutate(cfg); err != nil {
		return err
	}
	return cfg.Save()
}

func newConfigCmd() *cobra.Command {
	c := &cobra.Command{Use: "config", Short: "View or edit the effective configuration"}

	c.AddCommand(&cobra.Command{
		Use:   "view",
		Short: "Print the effective configuration (never credentials — token prefix only)",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return Run(func(rt *Runtime) error {
				return output.EmitResult(rt.Out, func(_ io.Writer) error {
					cfgPath, err := store.ConfigPath()
					if err != nil {
						return err
					}
					stateHome, err := store.Home()
					if err != nil {
						return err
					}
					t := &output.Table{Headers: []string{"KEY", "VALUE"}}
					add := func(k, v string) { t.Rows = append(t.Rows, []string{k, v}) }
					add("context", rt.Settings.Context)
					add("config", cfgPath)
					add("state-home", stateHome)
					add("server", rt.Settings.Server)
					add("workspace", rt.Settings.Workspace)
					add("issuer", rt.Settings.Issuer)
					add("lens-url", rt.Settings.LensURL)
					add("output", rt.Settings.Output)
					add("store", rt.Settings.Store)
					if rt.Settings.UpdateURL == "" {
						add("update-url", "(disabled — air-gapped)")
					} else {
						add("update-url", rt.Settings.UpdateURL)
					}
					if tok := os.Getenv("WEFTPLANE_TOKEN"); tok != "" {
						add("token", tokenPrefix(tok)+" (from env)")
					}
					return t.WriteTo(rt.Out, rt.Out.Out)
				}, nil)
			})
		},
	})

	c.AddCommand(&cobra.Command{
		Use:   "path",
		Short: "Print the config file path",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := store.ConfigPath()
			if err != nil {
				return err
			}
			fmt.Println(p)
			return nil
		},
	})

	c.AddCommand(&cobra.Command{
		Use:   "set key=value…",
		Short: "Set config values (defaults.output, defaults.update-url, current-context, store)",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return Run(func(rt *Runtime) error {
				for _, kv := range args {
					k, v, ok := strings.Cut(kv, "=")
					if !ok {
						return exitErr(output.ExitError, fmt.Errorf("expected key=value, got %q", kv))
					}
					switch k {
					case "defaults.output":
						rt.Config.Defaults.Output = v
					case "defaults.update-url":
						rt.Config.Defaults.UpdateURL = &v
					case "current-context":
						if _, ok := rt.Config.Contexts[v]; v != "" && !ok {
							return exitErr(output.ExitError, fmt.Errorf("no context %q (wftctl context set %s server=… first)", v, v))
						}
						rt.Config.CurrentContext = v
					case "store":
						if v != "keyring" && v != "plaintext" {
							return exitErr(output.ExitError, fmt.Errorf("store must be keyring or plaintext, got %q", v))
						}
						name := rt.Settings.Context
						if name == "" {
							return exitErr(output.ExitError, errors.New("no current context"))
						}
						ctx := rt.Config.Contexts[name]
						ctx.Store = v
						rt.Config.Contexts[name] = ctx
					default:
						return exitErr(output.ExitError, fmt.Errorf("unknown config key %q (supported: defaults.output, defaults.update-url, current-context, store)", k))
					}
				}
				return rt.Config.Save()
			})
		},
	})

	c.AddCommand(&cobra.Command{
		Use:   "fix-permissions",
		Short: "Repair a too-open plaintext credentials file to 0600",
		RunE: func(cmd *cobra.Command, _ []string) error {
			p, err := store.CredentialsPath()
			if err != nil {
				return err
			}
			st, err := os.Stat(p)
			if err != nil {
				return err
			}
			if st.Mode().Perm()&0o077 == 0 {
				fmt.Fprintln(os.Stderr, p, "permissions already 0600")
				return nil
			}
			if err := os.Chmod(p, 0o600); err != nil {
				return err
			}
			fmt.Fprintln(os.Stderr, "repaired", p, "to 0600")
			return nil
		},
	})
	return c
}

func newContextCmd() *cobra.Command {
	c := &cobra.Command{Use: "context", Short: "Manage contexts"}

	c.AddCommand(&cobra.Command{
		Use:   "list",
		Short: "List configured contexts",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return Run(func(rt *Runtime) error {
				return output.EmitResult(rt.Out, func(_ io.Writer) error {
					t := &output.Table{Headers: []string{"NAME", "SERVER", "WORKSPACE", "STORE", "CURRENT"}}
					names := make([]string, 0, len(rt.Config.Contexts))
					for n := range rt.Config.Contexts {
						names = append(names, n)
					}
					sort.Strings(names)
					for _, n := range names {
						ctx := rt.Config.Contexts[n]
						cur := ""
						if n == rt.Config.CurrentContext {
							cur = "*"
						}
						storeKind := ctx.Store
						if storeKind == "" {
							storeKind = "keyring"
						}
						t.Rows = append(t.Rows, []string{n, ctx.Server, ctx.Workspace, storeKind, cur})
					}
					return t.WriteTo(rt.Out, rt.Out.Out)
				}, rt.Config.Contexts)
			})
		},
	})

	c.AddCommand(&cobra.Command{
		Use:   "use <name>",
		Short: "Set the current context",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return Run(func(rt *Runtime) error {
				if _, ok := rt.Config.Contexts[args[0]]; !ok {
					return exitErr(output.ExitError, fmt.Errorf("no context %q", args[0]))
				}
				rt.Config.CurrentContext = args[0]
				return rt.Config.Save()
			})
		},
	})

	c.AddCommand(&cobra.Command{
		Use:   "current",
		Short: "Print the current context name",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return Run(func(rt *Runtime) error {
				fmt.Println(rt.Settings.Context)
				return nil
			})
		},
	})

	set := &cobra.Command{
		Use:   "set <name> key=value…",
		Short: "Create or update a context (server, workspace, issuer, store, lens-url)",
		Args:  cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return Run(func(rt *Runtime) error {
				name := args[0]
				if strings.TrimSpace(name) == "" {
					return exitErr(output.ExitError, errors.New("context name must not be empty (pass a name: wftctl context set <name> server=…)"))
				}
				if name != store.SanitizeContextName(name) {
					return exitErr(output.ExitError, fmt.Errorf("context name %q contains path-hostile characters", name))
				}
				ctx, existed := rt.Config.Contexts[name]
				if ctx.Store == "" {
					ctx.Store = "keyring"
				}
				for _, kv := range args[1:] {
					k, v, ok := strings.Cut(kv, "=")
					if !ok {
						return exitErr(output.ExitError, fmt.Errorf("expected key=value, got %q", kv))
					}
					switch k {
					case "server":
						ctx.Server = v
					case "workspace":
						ctx.Workspace = v
					case "issuer":
						ctx.Issuer = v
					case "lens-url":
						ctx.LensURL = v
					case "store":
						if v != "keyring" && v != "plaintext" {
							return exitErr(output.ExitError, fmt.Errorf("store must be keyring or plaintext, got %q", v))
						}
						ctx.Store = v
					default:
						return exitErr(output.ExitError, fmt.Errorf("unknown context key %q (supported: server, workspace, issuer, store, lens-url)", k))
					}
				}
				rt.Config.Contexts[name] = ctx
				// Creating a context makes it current so a following
				// `login` targets the server just configured; updating an
				// existing context leaves the current selection alone.
				if !existed || rt.Config.CurrentContext == "" {
					rt.Config.CurrentContext = name
				}
				if err := rt.Config.Save(); err != nil {
					return err
				}
				if !existed {
					fmt.Fprintf(rt.Out.Out, "current context is now %s\n", name)
				}
				return nil
			})
		},
	}
	c.AddCommand(set)
	return c
}
