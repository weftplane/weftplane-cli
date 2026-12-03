package cli

import (
	"fmt"
	"strings"

	"github.com/weftplane/weftplane-cli/internal/coreclient"
	"github.com/weftplane/weftplane-cli/internal/output"
)

// Ref is a parsed artifact identity (§5.1): <type>/<name>[@selector] where
// selector is @<semver> (version), @sha256:… (digest), or @<channel> /
// @channel:<name>; @version:/@channel: prefixes disambiguate explicitly.
// A release reference is [namespace/]name (namespace from -n/--namespace or
// the project default).
type Ref struct {
	Type    string
	Name    string
	Version string
	Digest  string
	Channel string
}

// ParseRef parses an artifact identity string. A selector token that parses
// as SemVer 2.0.0 is a version; anything else is a channel; the
// @version:/@channel: prefix forms disambiguate explicitly (§5.1).
func ParseRef(s string) (*Ref, error) {
	typ, rest, ok := strings.Cut(s, "/")
	if !ok || !validType(typ) {
		return nil, fmt.Errorf("reference %q must be <type>/<name>[@selector] with type ∈ {agent,mcp,skill,prompt}", s)
	}
	name, sel := rest, ""
	if i := strings.IndexByte(rest, '@'); i >= 0 {
		name, sel = rest[:i], rest[i+1:]
	}
	// The colon form (name:version) is a synonym for
	// name@version; a non-semver suffix is an invalid name.
	if sel == "" && strings.Contains(name, ":") {
		_, ver, _ := strings.Cut(name, ":")
		if !isSemver(ver) {
			return nil, fmt.Errorf("reference %q has an invalid name or selector", s)
		}
		name, sel = name[:strings.LastIndexByte(name, ':')], ver
	}
	if name == "" {
		return nil, fmt.Errorf("reference %q has an empty name", s)
	}
	r := &Ref{Type: typ, Name: name}
	switch {
	case sel == "":
	case strings.HasPrefix(sel, "version:"):
		r.Version = strings.TrimPrefix(sel, "version:")
	case strings.HasPrefix(sel, "channel:"):
		r.Channel = strings.TrimPrefix(sel, "channel:")
	case strings.HasPrefix(sel, "sha256:"):
		r.Digest = sel
	case isSemver(sel):
		r.Version = sel
	default:
		r.Channel = sel
	}
	if r.Version != "" && !isSemver(r.Version) {
		return nil, fmt.Errorf("explicit version %q is not SemVer 2.0.0", r.Version)
	}
	return r, nil
}

func (r *Ref) ArtifactID() string { return r.Type + "/" + r.Name }

// String renders the ref with its selector for echo output.
func (r *Ref) String() string {
	s := r.Type + "/" + r.Name
	switch {
	case r.Digest != "":
		s += "@" + r.Digest
	case r.Version != "":
		s += "@" + r.Version
	case r.Channel != "":
		s += "@" + r.Channel
	}
	return s
}

func validType(t string) bool {
	switch t {
	case "agent", "mcp", "skill", "prompt":
		return true
	}
	return false
}

// isSemver is a pragmatic SemVer 2.0.0 check (major.minor.patch with optional
// prerelease/build). Selection semantics only need to distinguish version
// tokens from channel tokens.
func isSemver(s string) bool {
	core := s
	if i := strings.IndexAny(s, "+"); i >= 0 {
		core = s[:i]
	}
	if i := strings.IndexByte(core, '-'); i >= 0 {
		core = core[:i]
	}
	parts := strings.Split(core, ".")
	if len(parts) < 2 || len(parts) > 3 {
		return false
	}
	for _, p := range parts {
		if p == "" || !isDigits(p) {
			return false
		}
		if len(p) > 1 && p[0] == '0' {
			return false // no leading zeros
		}
	}
	return true
}

func isDigits(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return len(s) > 0
}

// DegradedCheck renders the §3.3 banner when the response carried
// X-Weftplane-Degraded: catalog-only. Exit code unchanged.
func DegradedCheck(rt *Runtime, res *coreclient.Result) error {
	if res != nil && res.Degraded == "catalog-only" {
		fmt.Fprintln(rt.Out.ErrOut, output.DegradedBanner)
	}
	return nil
}
