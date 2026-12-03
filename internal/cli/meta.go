package cli

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/weftplane/weftplane-cli/internal/output"
	"github.com/weftplane/weftplane-cli/internal/verify"
)

// Version/Commit are injected at build time (GoReleaser ldflags).
var (
	Version = "dev"
	Commit  = "none"
)

// ContractVersion is the C10 contract revision this binary implements (§5.7).
const ContractVersion = "c10-v1"

func newCompletionCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "completion {bash|zsh|fish|powershell}",
		Short: "Generate shell completion",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			root := cmd.Root()
			switch args[0] {
			case "bash":
				return root.GenBashCompletionV2(os.Stdout, true)
			case "zsh":
				return root.GenZshCompletion(os.Stdout)
			case "fish":
				return root.GenFishCompletion(os.Stdout, true)
			case "powershell":
				return root.GenPowerShellCompletionWithDesc(os.Stdout)
			default:
				return exitErr(output.ExitError, fmt.Errorf("unknown shell %q (want bash|zsh|fish|powershell)", args[0]))
			}
		},
	}
	return c
}

// VersionInfo is the `wftctl version` result (§5.7). Root fingerprints let
// operators audit which trust roots are compiled in (§4.3).
type VersionInfo struct {
	Version         string            `json:"version"`
	Commit          string            `json:"commit"`
	ContractVersion string            `json:"contractVersion"`
	Roots           map[string]string `json:"roots"`
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print version, commit, contract version, and embedded root fingerprints",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return Run(func(rt *Runtime) error {
				info := VersionInfo{
					Version:         Version,
					Commit:          Commit,
					ContractVersion: ContractVersion,
					Roots:           verify.EmbeddedRootFingerprints(),
				}
				return output.EmitResult(rt.Out, func(_ io.Writer) error {
					fmt.Fprintf(rt.Out.Out, "wftctl %s (commit %s, contract %s)\n", info.Version, info.Commit, info.ContractVersion)
					fmt.Fprintf(rt.Out.Out, "  fulcio: %s\n", info.Roots["fulcio"])
					fmt.Fprintf(rt.Out.Out, "  rekor:  %s\n", info.Roots["rekor"])
					return nil
				}, info)
			})
		},
	}
}

func newUpdateCmd() *cobra.Command {
	c := &cobra.Command{
		Use:   "update",
		Short: "Check for a newer wftctl release (user-initiated only — no phone-home)",
	}
	c.AddCommand(&cobra.Command{
		Use:   "check",
		Short: "Check the release feed for a newer version",
		RunE: func(cmd *cobra.Command, _ []string) error {
			return Run(func(rt *Runtime) error {
				if rt.Settings.UpdateURLDisabled() {
					fmt.Fprintln(os.Stderr, "update checks are disabled (update-url is empty)")
					return nil
				}
				latest, err := latestRelease(rt.Settings.UpdateURL)
				if err != nil {
					return exitErr(output.ExitError, fmt.Errorf("update check failed: %w", err))
				}
				if latest == "" || latest == Version || !isNewer(latest, Version) {
					fmt.Fprintf(os.Stderr, "wftctl %s is up to date\n", Version)
					return nil
				}
				fmt.Fprintf(os.Stderr, "a newer wftctl is available: %s (installed: %s)\n", latest, Version)
				return nil
			})
		},
	})
	return c
}

// latestRelease follows the releases/latest redirect (GitHub style) and
// extracts the tag from the final URL. A non-tag final URL yields "".
func latestRelease(updateURL string) (string, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, updateURL, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	final := resp.Request.URL.String()
	if i := strings.LastIndexByte(final, '/'); i >= 0 {
		return strings.TrimPrefix(final[i+1:], "v"), nil
	}
	return "", nil
}

// isNewer compares dotted numeric versions; equal or unparseable → false.
func isNewer(latest, current string) bool {
	if current == "dev" || current == "" {
		return false
	}
	l, c := versionParts(latest), versionParts(current)
	for i := 0; i < 3; i++ {
		if l[i] != c[i] {
			return l[i] > c[i]
		}
	}
	return false
}

func versionParts(v string) [3]int {
	var out [3]int
	for i, p := range strings.SplitN(strings.TrimPrefix(v, "v"), ".", 3) {
		n := 0
		for _, r := range p {
			if r < '0' || r > '9' {
				return out
			}
			n = n*10 + int(r-'0')
		}
		out[i] = n
	}
	return out
}
