package output

import (
	"encoding/json"
	"testing"
)

func parseJSONProblem(t *testing.T, format Format, p *Problem) map[string]any {
	t.Helper()
	o, b := testOpts(format)
	if err := RenderProblem(o, p); err != nil {
		t.Fatalf("RenderProblem: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(b.Bytes(), &got); err != nil {
		t.Fatalf("invalid json %q: %v", b.String(), err)
	}
	return got
}

func TestRenderProblemJSONAddsHeaderRequestID(t *testing.T) {
	p := ParseProblem([]byte(`{"type":"https://weftplane.io/problems/conflict","title":"Conflict","status":409,"ruleIds":["a","b"],"custom":"x"}`), 409)
	p.RequestID = "req-header-1"
	got := parseJSONProblem(t, FormatJSON, p)
	if got["requestId"] != "req-header-1" {
		t.Fatalf("requestId = %v, want header value", got["requestId"])
	}
	if got["title"] != "Conflict" || got["custom"] != "x" {
		t.Fatalf("raw fields not preserved: %v", got)
	}
	if rules, ok := got["ruleIds"].([]any); !ok || len(rules) != 2 {
		t.Fatalf("extensions not preserved: %v", got["ruleIds"])
	}
	if _, ok := p.raw["requestId"]; ok {
		t.Fatalf("raw body map was mutated: %v", p.raw)
	}
}

func TestRenderProblemJSONPreservesBodyRequestID(t *testing.T) {
	p := ParseProblem([]byte(`{"type":"https://weftplane.io/problems/conflict","title":"Conflict","requestId":"req-body"}`), 409)
	p.RequestID = "req-header"
	got := parseJSONProblem(t, FormatJSON, p)
	if got["requestId"] != "req-body" {
		t.Fatalf("requestId = %v, want body value", got["requestId"])
	}
}

func TestRenderProblemJSONFillsEmptyBodyRequestID(t *testing.T) {
	p := ParseProblem([]byte(`{"type":"https://weftplane.io/problems/conflict","title":"Conflict","requestId":""}`), 409)
	p.RequestID = "req-header"
	got := parseJSONProblem(t, FormatJSON, p)
	if got["requestId"] != "req-header" {
		t.Fatalf("requestId = %v, want header value", got["requestId"])
	}
	if v, ok := p.raw["requestId"]; !ok || v != "" {
		t.Fatalf("raw body map was mutated: %v", p.raw)
	}
}

func TestRenderProblemJSONNoRequestIDNoExtraKey(t *testing.T) {
	p := ParseProblem([]byte(`{"type":"https://weftplane.io/problems/conflict","title":"Conflict"}`), 409)
	if p.RequestID != "" {
		t.Fatalf("unexpected RequestID %q", p.RequestID)
	}
	got := parseJSONProblem(t, FormatJSON, p)
	if _, ok := got["requestId"]; ok {
		t.Fatalf("unexpected requestId key: %v", got)
	}
	if got["title"] != "Conflict" {
		t.Fatalf("raw fields not preserved: %v", got)
	}
}

func TestRenderProblemJSONStructuredProblemUnchanged(t *testing.T) {
	p := &Problem{
		Type:      "https://weftplane.io/problems/bad",
		Title:     "Bad",
		Status:    500,
		Detail:    "boom",
		RequestID: "req-hdr-2",
	}
	got := parseJSONProblem(t, FormatJSON, p)
	if got["requestId"] != "req-hdr-2" || got["title"] != "Bad" || got["detail"] != "boom" {
		t.Fatalf("structured problem json = %v", got)
	}

	plain := ParseProblem([]byte("gateway timeout"), 504)
	plain.RequestID = "req-plain-1"
	got = parseJSONProblem(t, FormatJSON, plain)
	if got["requestId"] != "req-plain-1" || got["title"] != "request failed" || got["detail"] != "gateway timeout" {
		t.Fatalf("plain-text problem json = %v", got)
	}
}
