package store

import (
	"strings"
	"testing"
)

func TestRedactTokenPrefix(t *testing.T) {
	tok := "wfp_golden_token_0123456789abcdef"
	got := Redact("token=" + tok)
	if got != "token=wfp_golden_t…" {
		t.Fatalf("Redact = %q", got)
	}
	if ContainsCredential(got) {
		t.Fatal("redacted output flagged as credential")
	}
}

func TestRedactShortTokenFullyRedacted(t *testing.T) {
	// Matched but no longer than the kept prefix: fully redacted, no suffix
	// survives (§7).
	got := Redact("token=wfp_abcde123")
	if got != "token=[REDACTED]" {
		t.Fatalf("Redact = %q, want full redaction", got)
	}
}

func TestRedactRefreshToken(t *testing.T) {
	got := Redact("refresh wfp_srt_0123456789abcdef0123456789")
	if !strings.HasPrefix(got, "refresh wfp_srt_012") || strings.Contains(got, "6789") {
		t.Fatalf("Redact = %q", got)
	}
	if ContainsCredential(got) {
		t.Fatal("redacted refresh token still flagged")
	}
}

func TestRedactJWT(t *testing.T) {
	jwt := "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ3ZnQiLCJleHAiOjk5OTk5OTk5OTl9.SflKxwRJSMeKKF2QT4fwpM"
	got := Redact("Authorization: Bearer " + jwt)
	if strings.Contains(got, "eyJzdWIi") {
		t.Fatalf("JWT body survived: %q", got)
	}
	if ContainsCredential(got) {
		t.Fatalf("redacted JWT still flagged: %q", got)
	}
}

func TestRedactAuthzAndCookie(t *testing.T) {
	if got := Redact("authorization: Bearer abc.def.ghi"); !strings.HasSuffix(got, "[REDACTED]") {
		t.Fatalf("authz = %q", got)
	}
	if got := Redact("Set-Cookie: session=xyz123; Path=/"); strings.Contains(got, "xyz123") {
		t.Fatalf("cookie = %q", got)
	}
}

func TestRedactLines(t *testing.T) {
	in := "GET /v1/search\ntoken: wfp_0123456789abcdef0123456789\nend"
	got := RedactLines(in)
	if strings.Contains(got, "wfp_0123456789abcdef0123456789") {
		t.Fatalf("token survived RedactLines: %q", got)
	}
	if !strings.HasPrefix(got, "GET /v1/search\n") || !strings.HasSuffix(got, "\nend") {
		t.Fatalf("RedactLines changed structure: %q", got)
	}
}

// TestNoLeakCorpus runs a credential-bearing corpus through Redact and asserts
// nothing detectable survives (§8 redaction fuzz seed corpus).
func TestNoLeakCorpus(t *testing.T) {
	corpus := []string{
		"wfp_0123456789abcdef0123456789abcdef",
		"wfp_srt_0123456789abcdef0123456789abcdef",
		"bearer wfp_ABCDEF0123456789",
		"authorization=wfp_zzzzzzzzzzzzzzzz",
		"eyJhbGciOiJIUzI1NiJ9.eyJhIjoxfQ.aGVsbG93b3JsZCQ",
		"Set-Cookie: wfp_session=secret1",
		"multi\nline\nwfp_0123456789abcdef0123456789\nend",
	}
	for _, s := range corpus {
		out := RedactLines(s)
		if ContainsCredential(out) {
			t.Errorf("RedactLines(%q) leaked: %q", s, out)
		}
	}
}

// TestRedactMarginPinned keeps PrefixLen and leakRe's {9,} threshold in
// lockstep: a PrefixLen bump past 12 leaves >=9 body chars after wfp_ in
// redacted output, which leakRe would then flag (N-1).
func TestRedactMarginPinned(t *testing.T) {
	if body := PrefixLen - len("wfp_"); body >= 9 {
		t.Fatalf("PrefixLen=%d leaves %d body chars after wfp_; raise leakRe's threshold to {%d,} in lockstep (N-1)", PrefixLen, body, body+1)
	}
	if ContainsCredential(Redact("wfp_" + strings.Repeat("a", 64))) {
		t.Fatal("redacted output self-flagged by ContainsCredential")
	}
}

func TestContainsCredentialDetectsLive(t *testing.T) {
	if !ContainsCredential("ok wfp_0123456789abcdef") {
		t.Fatal("missed live token")
	}
	if !ContainsCredential("x eyJaBcDEf12345678.aBcDeFgHi12345678.aBcDe") {
		t.Fatal("missed JWT")
	}
	if ContainsCredential("no secrets here") {
		t.Fatal("false positive")
	}
}

func TestRedactOpaqueLinkTokens(t *testing.T) {
	opaque := "opaque-dashboard-link-token-0123456789"
	got := Redact(`{"token":"` + opaque + `","url":"https://console.weftplane.local/link?slt=` + opaque + `"}`)
	if strings.Contains(got, opaque) || strings.Contains(got, "3456789") {
		t.Fatalf("opaque link token survived: %q", got)
	}
	if !strings.Contains(got, `"token":"opaque-dashb…"`) {
		t.Fatalf("JSON token prefix missing: %q", got)
	}
	if !strings.Contains(got, `slt=opaque-dashb…`) {
		t.Fatalf("slt query prefix missing: %q", got)
	}
	if short := Redact(`"token":"short"`); short != `"token":"[REDACTED]"` {
		t.Fatalf("short token not fully redacted: %q", short)
	}
}
