// Package output implements the C10 output contract (docs/design-cli.md §5.3):
// table/json/yaml writers, NO_COLOR and TTY handling, and width-aware tables.
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// Format is the selected output format (§5.1 --output).
type Format string

const (
	FormatTable Format = "table"
	FormatJSON  Format = "json"
	FormatYAML  Format = "yaml"
)

// Options carries the per-run output settings resolved from flags/env/config.
type Options struct {
	Format  Format
	NoColor bool
	Quiet   bool
	Verbose int
	Width   int // terminal width; 0 = unbounded (non-TTY)
	IsTTY   bool
	Out     io.Writer
	ErrOut  io.Writer
}

// Detect derives TTY and color defaults for stdout. json/yaml imply --no-color.
func Detect(f Format) *Options {
	o := &Options{
		Format: f,
		Out:    os.Stdout,
		ErrOut: os.Stderr,
	}
	fi, err := os.Stdout.Stat()
	o.IsTTY = err == nil && (fi.Mode()&os.ModeCharDevice) != 0
	o.NoColor = os.Getenv("NO_COLOR") != "" || !o.IsTTY
	if f == FormatJSON || f == FormatYAML {
		o.NoColor = true
	}
	return o
}

// Machine reports whether the format is json or yaml; machine output must be
// stable for golden tests: no ANSI, no width truncation, no client-side timestamps.
func (o *Options) Machine() bool { return o.Format == FormatJSON || o.Format == FormatYAML }

// EmitResult writes the verb's result object: json/yaml emit the result object
// itself (not a wrapped envelope), table renders the human table via fn.
func EmitResult(o *Options, renderTable func(io.Writer) error, result any) error {
	switch o.Format {
	case FormatJSON:
		return emitJSON(o.Out, result)
	case FormatYAML:
		return emitYAML(o.Out, result)
	default:
		return renderTable(o.Out)
	}
}

func emitJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func emitYAML(w io.Writer, v any) error {
	b, err := yaml.Marshal(v)
	if err != nil {
		return err
	}
	_, err = w.Write(b)
	return err
}

// Field is one column of a table row.
type Field struct {
	Name  string
	Value string
}

// Table renders a stable human table. Cells wider than the column budget are
// truncated with an ellipsis; digests are never truncated below 12 hex chars
// (§5.3). Machine formats skip truncation entirely.
type Table struct {
	Headers []string
	Rows    [][]string
}

// WriteTo renders the table. Width handling: respect terminal width when known,
// else no truncation (piped/golden output is untruncated).
func (t *Table) WriteTo(o *Options, w io.Writer) error {
	if len(t.Rows) == 0 {
		return nil
	}
	widths := make([]int, len(t.Headers))
	for i, h := range t.Headers {
		widths[i] = len(h)
	}
	for _, row := range t.Rows {
		for i, c := range row {
			if i < len(widths) && len(c) > widths[i] {
				widths[i] = len(c)
			}
		}
	}
	// Shrink columns to fit the terminal when a width is known.
	if o.Width > 0 && !o.Machine() {
		shrink(widths, o.Width)
	}
	trunc := o.Width > 0 && !o.Machine()
	var b strings.Builder
	for i, c := range t.Headers {
		b.WriteString(pad(c, widths[i], false))
		if i < len(t.Headers)-1 {
			b.WriteString("  ")
		}
	}
	b.WriteString("\n")
	for _, row := range t.Rows {
		for i, c := range row {
			if i >= len(widths) {
				break
			}
			b.WriteString(pad(c, widths[i], trunc))
			if i < len(row)-1 {
				b.WriteString("  ")
			}
		}
		b.WriteString("\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// shrink reduces the widest columns proportionally so total width fits max.
func shrink(widths []int, max int) {
	total := 0
	for _, w := range widths {
		total += w
	}
	sep := 2 * (len(widths) - 1)
	if total+sep <= max {
		return
	}
	budget := max - sep
	if budget < len(widths) {
		budget = len(widths)
	}
	for total > budget {
		widest, idx := 0, -1
		for i, w := range widths {
			if w > widest {
				widest, idx = w, i
			}
		}
		if widest <= 1 {
			break
		}
		widths[idx]--
		total--
	}
}

// digestFloor is the §5.3 minimum digest rendering: "sha256:" + 12 hex.
const digestFloor = 7 + 12

func pad(s string, width int, truncate bool) string {
	if truncate && len(s) > width && width > 1 {
		// §5.3: digests are never truncated below 12 hex chars, even in a
		// narrow column — the full value is in --output json.
		if strings.HasPrefix(s, "sha256:") && len(s) >= digestFloor {
			return s[:digestFloor] + "…"
		}
		return s[:max(1, width-1)] + "…"
	}
	return s + strings.Repeat(" ", max(0, width-len([]rune(s))))
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

// FacetFooter renders the search facet footer line (§5.3):
// "facets: curation community=4 reviewed=2 · label kubernetes=7 · type agent=7".
func FacetFooter(w io.Writer, facets map[string]map[string]int) error {
	if len(facets) == 0 {
		return nil
	}
	groups := make([]string, 0, len(facets))
	for g := range facets {
		groups = append(groups, g)
	}
	sortStrings(groups)
	parts := make([]string, 0, len(groups))
	for _, g := range groups {
		vals := facets[g]
		names := make([]string, 0, len(vals))
		for n := range vals {
			names = append(names, n)
		}
		sortStrings(names)
		var b strings.Builder
		b.WriteString(g + " ")
		for i, n := range names {
			if i > 0 {
				b.WriteString(" ")
			}
			fmt.Fprintf(&b, "%s=%d", n, vals[n])
		}
		parts = append(parts, b.String())
	}
	_, err := fmt.Fprintln(w, "facets: "+strings.Join(parts, " · "))
	return err
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// DegradedBanner is the one-line banner for X-Weftplane-Degraded: catalog-only
// responses (§3.3), rendered before results; exit code unchanged.
const DegradedBanner = "warning: registry catalog is degraded (backend unreachable); results are catalog-only and digests are not re-verified against the backend"
