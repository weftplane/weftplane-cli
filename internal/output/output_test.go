package output

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

func testOpts(f Format) (*Options, *bytes.Buffer) {
	b := &bytes.Buffer{}
	return &Options{Format: f, Out: b, ErrOut: b}, b
}

func TestTableAlignment(t *testing.T) {
	o, b := testOpts(FormatTable)
	tbl := &Table{Headers: []string{"NAME", "TYPE"}, Rows: [][]string{{"demo", "agent"}, {"x", "mcp"}}}
	if err := tbl.WriteTo(o, b); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(b.String(), "\n"), "\n")
	if len(lines) != 3 {
		t.Fatalf("lines = %d", len(lines))
	}
	if !strings.HasPrefix(lines[0], "NAME  TYPE") {
		t.Fatalf("header = %q", lines[0])
	}
	// Columns align: the second column starts at the same offset in each row.
	if strings.Index(lines[1], "agent") != strings.Index(lines[2], "mcp") {
		t.Fatalf("columns misaligned: %q vs %q", lines[1], lines[2])
	}
}

func TestTableEmpty(t *testing.T) {
	o, b := testOpts(FormatTable)
	tbl := &Table{Headers: []string{"NAME"}}
	if err := tbl.WriteTo(o, b); err != nil {
		t.Fatal(err)
	}
	if b.Len() != 0 {
		t.Fatalf("empty table wrote %q", b.String())
	}
}

func TestTableTruncatesToWidth(t *testing.T) {
	o, b := testOpts(FormatTable)
	o.Width = 20
	tbl := &Table{Headers: []string{"NAME", "TYPE"}, Rows: [][]string{{"agent-demo-with-a-very-long-name", "agent"}}}
	if err := tbl.WriteTo(o, b); err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimRight(b.String(), "\n"), "\n") {
		if len([]rune(line)) > 20 {
			t.Fatalf("line exceeds width 20: %q (%d)", line, len([]rune(line)))
		}
	}
	if !strings.Contains(b.String(), "…") {
		t.Fatal("truncation did not mark with ellipsis")
	}
}

func TestTableDigestFloor(t *testing.T) {
	o, b := testOpts(FormatTable)
	o.Width = 20
	tbl := &Table{Headers: []string{"DIGEST", "NAME"}, Rows: [][]string{{"sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "agent/demo-very-long-name"}}}
	if err := tbl.WriteTo(o, b); err != nil {
		t.Fatal(err)
	}
	// §5.3: digests keep sha256:+12 hex even in a narrow column.
	if !strings.Contains(b.String(), "sha256:0123456789") {
		t.Fatalf("digest truncated below 12 hex: %q", b.String())
	}
	if !strings.Contains(b.String(), "…") {
		t.Fatal("digest row did not mark truncation")
	}
}

func TestMachineOutputNeverTruncates(t *testing.T) {
	o, b := testOpts(FormatJSON)
	o.Width = 10
	result := map[string]string{"digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}
	if err := EmitResult(o, func(w io.Writer) error { return nil }, result); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "0123456789abcdef") {
		t.Fatalf("machine output truncated: %q", b.String())
	}
}

func TestEmitResultFormats(t *testing.T) {
	result := map[string]int{"count": 2}
	table := func(w io.Writer) error { _, err := w.Write([]byte("TABLE")); return err }

	o, b := testOpts(FormatJSON)
	if err := EmitResult(o, table, result); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `"count": 2`) {
		t.Fatalf("json = %q", b.String())
	}

	o, b = testOpts(FormatYAML)
	if err := EmitResult(o, table, result); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "count: 2") {
		t.Fatalf("yaml = %q", b.String())
	}

	o, b = testOpts(FormatTable)
	if err := EmitResult(o, table, result); err != nil {
		t.Fatal(err)
	}
	if b.String() != "TABLE" {
		t.Fatalf("table = %q", b.String())
	}
}

func TestFacetFooterSorted(t *testing.T) {
	_, b := testOpts(FormatTable)
	facets := map[string]map[string]int{
		"type":     {"agent": 7, "mcp": 1},
		"curation": {"community": 4, "reviewed": 2},
		"label":    {"kubernetes": 7},
	}
	if err := FacetFooter(b, facets); err != nil {
		t.Fatal(err)
	}
	want := "facets: curation community=4 reviewed=2 · label kubernetes=7 · type agent=7 mcp=1"
	if got := strings.TrimRight(b.String(), "\n"); got != want {
		t.Fatalf("footer = %q, want %q", got, want)
	}
}

func TestFacetFooterEmpty(t *testing.T) {
	_, b := testOpts(FormatTable)
	if err := FacetFooter(b, nil); err != nil {
		t.Fatal(err)
	}
	if b.Len() != 0 {
		t.Fatalf("wrote %q", b.String())
	}
}

func TestSanitizeStripsAnsiAndControls(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{"csi color", "\x1b[31mred\x1b[0m", "red"},
		{"osc hyperlink", "\x1b]8;;https://evil.example\x07link\x1b]8;;\x07", "link"},
		{"osc st", "\x1b]0;title\x1b\\body", "body"},
		{"dcs", "\x1bPqpayload\x1b\\ok", "ok"},
		{"c0 controls", "a\nb\tc\rd\x00e\x7f", "abcde"},
		{"c1 csi", "x\u009b31my\u009b0m", "xy"},
		{"c1 osc", "x\u009d0;title\u0007y", "xy"},
		{"unicode", "héllo ✓", "héllo ✓"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Sanitize(tc.in); got != tc.want {
				t.Fatalf("Sanitize(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestTableStripsControlSequences(t *testing.T) {
	o, b := testOpts(FormatTable)
	tbl := &Table{
		Headers: []string{"NAME", "DETAIL"},
		Rows:    [][]string{{"safe\x1b[31m-name\x1b[0m", "line1\nline2\x1b]8;;https://evil\x07click"}},
	}
	if err := tbl.WriteTo(o, b); err != nil {
		t.Fatal(err)
	}
	got := b.String()
	if strings.ContainsAny(got, "\x1b\x07\r") || strings.Contains(got, "\x00") {
		t.Fatalf("table leaked control characters: %q", got)
	}
	if !strings.Contains(got, "safe-name") || !strings.Contains(got, "line1line2click") {
		t.Fatalf("sanitized values missing: %q", got)
	}
	if len(strings.Split(strings.TrimRight(got, "\n"), "\n")) != 2 {
		t.Fatalf("embedded newline split the table: %q", got)
	}
}

func TestRenderProblemSanitizesHumanOutput(t *testing.T) {
	p := &Problem{
		Type:      "https://weftplane.io/problems/bad",
		Title:     "Bad\x1b[31m title",
		Detail:    "detail\n\x1b]8;;https://evil\x07click",
		RequestID: "req\x1b[0m-1",
		Extensions: map[string]any{
			"hint": "value\x07\x1b[2J",
		},
	}
	o, b := testOpts(FormatTable)
	if err := RenderProblem(o, p); err != nil {
		t.Fatal(err)
	}
	got := b.String()
	if strings.ContainsAny(got, "\x1b\x07") {
		t.Fatalf("problem renderer leaked control characters: %q", got)
	}
	for _, want := range []string{"Bad title [bad]", "detailclick", "hint: value", "requestId: req-1"} {
		if !strings.Contains(got, want) {
			t.Fatalf("rendered problem missing %q: %q", want, got)
		}
	}

	jo, jb := testOpts(FormatTable)
	jo.Format = FormatJSON
	if err := RenderProblem(jo, p); err != nil {
		t.Fatal(err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(jb.Bytes(), &decoded); err != nil {
		t.Fatalf("json output invalid: %v", err)
	}
	if decoded["title"] != p.Title {
		t.Fatalf("machine output altered title: %q", decoded["title"])
	}
}
