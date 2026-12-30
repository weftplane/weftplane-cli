package output

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
)

// Exit codes per the C10 contract (docs/design-cli.md §5.4, generalized from
// Registry §6.2): 0 success, 1 failure, 2 completed-but-unsigned (verify only).
const (
	ExitOK    = 0
	ExitError = 1
	// ExitUnsigned is a negative trust outcome that is not an error — reserved
	// for verification (unsigned artifact).
	ExitUnsigned = 2
)

// Problem is an RFC 9457 problem+json body. Extension members
// (ruleIds, details, …) are captured in Extensions.
type Problem struct {
	Type       string         `json:"type,omitempty"`
	Title      string         `json:"title,omitempty"`
	Status     int            `json:"status,omitempty"`
	Detail     string         `json:"detail,omitempty"`
	Instance   string         `json:"instance,omitempty"`
	RequestID  string         `json:"requestId,omitempty"`
	Extensions map[string]any `json:"-"`
	// raw keeps the verbatim body for --output json pass-through (§5.3).
	raw map[string]any
}

// Slug returns the type URI's final path segment (e.g. "policy-denied").
func (p *Problem) Slug() string {
	if p.Type == "" {
		return ""
	}
	if i := strings.LastIndex(p.Type, "/"); i >= 0 {
		return p.Type[i+1:]
	}
	return p.Type
}

// RenderProblem writes the canonical problem rendering (§5.3): `title [slug]`
// on line 1, detail next, extension members indented, requestId last.
// With --output json the body is emitted verbatim on stdout and the exit code
// still applies, so CI can parse type URIs directly.
func RenderProblem(o *Options, p *Problem) error {
	if o.Format == FormatJSON {
		return emitProblemJSON(o.Out, p)
	}
	var b strings.Builder
	line1 := Sanitize(p.Title)
	if slug := Sanitize(p.Slug()); slug != "" {
		line1 += " [" + slug + "]"
	}
	fmt.Fprintf(&b, "error: %s\n", line1)
	if p.Detail != "" {
		fmt.Fprintf(&b, "  %s\n", Sanitize(p.Detail))
	}
	for _, k := range extKeys(p) {
		fmt.Fprintf(&b, "  %s: %s\n", Sanitize(k), Sanitize(extValue(p.Extensions[k])))
	}
	if p.RequestID != "" {
		fmt.Fprintf(&b, "  requestId: %s\n", Sanitize(p.RequestID))
	}
	_, err := io.WriteString(o.ErrOut, b.String())
	return err
}

func emitProblemJSON(w io.Writer, p *Problem) error {
	// Verbatim: the raw body as received, plus requestId when the response
	// carried one but the body did not.
	if raw := p.raw; raw != nil {
		if v, ok := raw["requestId"]; p.RequestID != "" && (!ok || v == nil || v == "") {
			cp := make(map[string]any, len(raw)+1)
			for k, val := range raw {
				cp[k] = val
			}
			cp["requestId"] = p.RequestID
			return emitJSON(w, cp)
		}
		return emitJSON(w, raw)
	}
	return emitJSON(w, p)
}

func extKeys(p *Problem) []string {
	keys := make([]string, 0, len(p.Extensions))
	for k := range p.Extensions {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func extValue(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case []string:
		return strings.Join(t, ", ")
	case []any:
		parts := make([]string, 0, len(t))
		for _, e := range t {
			parts = append(parts, extValue(e))
		}
		return strings.Join(parts, ", ")
	default:
		b, _ := json.Marshal(v)
		return string(b)
	}
}

// ParseProblem parses an RFC 9457 body. Non-problem JSON or plain text is
// wrapped as a synthetic problem so it is never swallowed (§5.3).
func ParseProblem(body []byte, status int) *Problem {
	var full map[string]any
	if err := json.Unmarshal(body, &full); err == nil {
		p := &Problem{Status: status, raw: full}
		if v, ok := full["type"].(string); ok {
			p.Type = v
		}
		if v, ok := full["title"].(string); ok {
			p.Title = v
		}
		if v, ok := full["detail"].(string); ok {
			p.Detail = v
		}
		if v, ok := full["instance"].(string); ok {
			p.Instance = v
		}
		// requestId is surfaced on failures; accept both the extension and a
		// header-derived value set by the caller.
		if v, ok := full["requestId"].(string); ok {
			p.RequestID = v
		}
		ext := make(map[string]any)
		for k, v := range full {
			switch k {
			case "type", "title", "status", "detail", "instance", "requestId":
				continue
			}
			ext[k] = v
		}
		if len(ext) > 0 {
			p.Extensions = ext
		}
		return p
	}
	// Unknown/text/plain error bodies render with the status and body text.
	txt := strings.TrimSpace(string(body))
	if len(txt) > 512 {
		txt = txt[:512] + "…"
	}
	return &Problem{Status: status, Title: "request failed", Detail: txt}
}
