// Command gencontract renders the C10 contract page (docs/contract.md) from
// the cobra command tree (design-cli §5.8): every verb, flag, output column
// set, and exit code, as a static page. Regenerate with `make
// contract-page`; CI fails on a stale page.
package main

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/weftplane/weftplane-cli/internal/cli"
)

// columnSets documents each verb's human-table columns (design-cli §5.3) —
// cobra cannot express these, so they are pinned here next to the tree walk.
var columnSets = map[string]string{
	"wftctl search":        "NAME, TYPE, CURATION, SIG, VERSION, WORKSPACE",
	"wftctl inspect":       "FIELD, VALUE",
	"wftctl whoami":        "PRINCIPAL, TYPE",
	"wftctl sessions list": "ID, CREATED, LAST SEEN, AGENT",
	"wftctl config view":   "KEY, VALUE",
	"wftctl context list":  "NAME, SERVER, WORKSPACE, STORE, CURRENT",
	"wftctl publish":       "(progress stages on stderr; final state table or problem+json)",
	"wftctl pull":          "(digest line, then files written)",
	"wftctl deploy":        "(resolve → create stages; release line or problem+json)",
	"wftctl scale":         "(scaled line, or release object; problem+json on failure)",
	"wftctl rollback":      "(rollback → create stages; release line or problem+json)",
	"wftctl get":           "agents: NAME, NAMESPACE, ARTIFACT, VERSION, ADAPTER, READY, AGE — deployments: RELEASE, NAMESPACE, ARTIFACT, DIGEST, ADAPTER, REVISION",
	"wftctl describe":      "(CR summary, conditions, events, agentdefinition)",
	"wftctl logs":          "(log lines `<ts> <line>`; NDJSON verbatim in --output json; problem+json on event:error)",
	"wftctl version":       "(VersionInfo JSON; table shows one row)",
}

func main() {
	root := cli.NewRoot()
	var b strings.Builder
	b.WriteString("# wftctl command contract (C10)\n\n")
	b.WriteString("Generated from the cobra command tree — do not edit by hand.\n")
	b.WriteString("Regenerate with `make contract-page` (design-cli §5.8).\n\n")

	b.WriteString("## Global flags\n\n")
	writeFlags(&b, root.PersistentFlags(), true)

	b.WriteString("\n## Verbs\n\n")
	var walk func(c *cobra.Command, path string)
	walk = func(c *cobra.Command, path string) {
		for _, sub := range c.Commands() {
			if sub.Hidden || sub.Name() == "help" {
				continue
			}
			p := path + " " + firstWord(sub.Use)
			b.WriteString("### `" + strings.TrimSpace(p) + "`\n\n")
			if sub.Short != "" {
				b.WriteString(sub.Short + "\n\n")
			}
			if args := strings.TrimPrefix(sub.Use, firstWord(sub.Use)); strings.TrimSpace(args) != "" {
				b.WriteString("Usage: `" + strings.TrimSpace(p) + " " + strings.TrimSpace(args) + "`\n\n")
			}
			if cols, ok := columnSets[strings.TrimSpace(p)]; ok {
				b.WriteString("Table columns (human output): " + cols + "\n\n")
			}
			writeFlags(&b, sub.NonInheritedFlags(), false)
			walk(sub, p)
		}
	}
	walk(root, "wftctl")

	b.WriteString("## Exit codes\n\n")
	b.WriteString("| Code | Meaning |\n|---|---|\n")
	b.WriteString("| 0 | Success (including `422 policy-pending` publish, which exits 0 with a warning) |\n")
	b.WriteString("| 1 | Error: RFC 9457 problem (canonical rendering), verification failed, transport failure |\n")
	b.WriteString("| 2 | `inspect --verify` result is **unsigned** (exit 2 is never used for anything else) |\n\n")

	b.WriteString("Machine output (`--output json|yaml`) never changes exit codes; `--output json`\n")
	b.WriteString("implies `--no-color`. Problems render canonically per design-cli §5.3.\n")

	if _, err := io.WriteString(os.Stdout, b.String()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func firstWord(use string) string {
	if i := strings.IndexByte(use, ' '); i >= 0 {
		return use[:i]
	}
	return use
}

func writeFlags(b *strings.Builder, fs *pflag.FlagSet, global bool) {
	var names []string
	fs.VisitAll(func(f *pflag.Flag) {
		if !f.Hidden {
			names = append(names, f.Name)
		}
	})
	if len(names) == 0 {
		return
	}
	if global {
		b.WriteString("Persistent on every verb.\n\n")
	}
	b.WriteString("| Flag | Shorthand | Type | Default | Description |\n|---|---|---|---|---|\n")
	sort.Strings(names)
	for _, n := range names {
		f := fs.Lookup(n)
		short := "-"
		if f.Shorthand != "" {
			short = "-" + f.Shorthand
		}
		usage := strings.ReplaceAll(f.Usage, "|", "\\|")
		fmt.Fprintf(b, "| --%s | %s | %s | %s | %s |\n", f.Name, short, f.Value.Type(), f.DefValue, usage)
	}
	b.WriteString("\n")
}
