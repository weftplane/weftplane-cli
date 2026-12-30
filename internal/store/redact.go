package store

import (
	"regexp"
	"strings"
)

// Redaction patterns cover the token shapes from §7: wfp_ api tokens,
// wfp_srt_ refresh tokens, JWTs, Authorization headers, cookies. Redaction is
// centralized here — one scrubber covers logs, output, and error paths; the
// single exception is the api-tokens display-once writer (§7).
var (
	jwtRe = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{5,}`)
	wfpRe = regexp.MustCompile(`wfp_(?:srt_)?[A-Za-z0-9_-]{8,}`)
	// leakRe is ContainsCredential's detector: it requires more characters
	// after wfp_ than a redacted 12-char prefix can carry.
	leakRe   = regexp.MustCompile(`wfp_(?:srt_)?[A-Za-z0-9_-]{9,}`)
	authzRe  = regexp.MustCompile(`(?i)(authorization\s*[:=]\s*)(bearer\s+)?[A-Za-z0-9._~+/=-]+`)
	cookieRe = regexp.MustCompile(`(?i)(set-cookie\s*[:=]\s*)[^\s;]+`)
	// Opaque short-lived link tokens (dashboard links) are not necessarily
	// JWT/wfp-shaped; scrub them by field/query key so verbose logs stay safe.
	jsonTokenRe  = regexp.MustCompile(`(?i)("(?:token|access_token|refresh_token|id_token)"\s*:\s*")([^"]*)(")`)
	queryTokenRe = regexp.MustCompile(`(?i)([?&](?:slt|token|access_token)=)([^&\s#"]+)`)
)

// PrefixLen is the prefix length kept for redacted tokens (D-core §7.6:
// prefix-only logging).
const PrefixLen = 12

// Redact scrubs credential-shaped strings to their 12-char prefix. Values
// shorter than the prefix are fully redacted so no suffix survives.
func Redact(s string) string {
	s = jwtRe.ReplaceAllStringFunc(s, func(m string) string {
		return prefixOf(m)
	})
	s = wfpRe.ReplaceAllStringFunc(s, func(m string) string {
		return prefixOf(m)
	})
	s = authzRe.ReplaceAllString(s, "${1}[REDACTED]")
	s = cookieRe.ReplaceAllString(s, "${1}[REDACTED]")
	s = jsonTokenRe.ReplaceAllStringFunc(s, func(m string) string {
		parts := jsonTokenRe.FindStringSubmatch(m)
		return parts[1] + prefixOf(parts[2]) + parts[3]
	})
	s = queryTokenRe.ReplaceAllStringFunc(s, func(m string) string {
		parts := queryTokenRe.FindStringSubmatch(m)
		return parts[1] + prefixOf(parts[2])
	})
	return s
}

func prefixOf(token string) string {
	if len(token) <= PrefixLen {
		return "[REDACTED]"
	}
	return token[:PrefixLen] + "…"
}

// ContainsCredential reports whether s carries credential-shaped material —
// used by tests to assert no token leaks into any output path (§8 redaction
// fuzz). It matches only material longer than the redacted 12-char prefix, so
// Redact() output is never itself flagged: a surviving match means an
// unscrubbed token leaked.
func ContainsCredential(s string) bool {
	return jwtRe.MatchString(s) || leakRe.MatchString(s)
}

// RedactLines applies Redact per line (for multi-line output).
func RedactLines(s string) string {
	lines := strings.Split(s, "\n")
	for i := range lines {
		lines[i] = Redact(lines[i])
	}
	return strings.Join(lines, "\n")
}
