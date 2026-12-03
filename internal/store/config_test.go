package store

import (
	"strings"
	"testing"
)

// N-7: with no resolvable home, Home() must fail closed with an actionable
// error — never fall back to a relative ".weftplane" (state could land
// anywhere depending on cwd).
func TestHomeFailsWithoutResolvableHome(t *testing.T) {
	t.Setenv("WEFTPLANE_HOME", "")
	t.Setenv("HOME", "")

	_, err := Home()
	if err == nil || !strings.Contains(err.Error(), "cannot resolve $HOME") {
		t.Fatalf("err = %v, want cannot-resolve-$HOME failure", err)
	}
	if _, err := ConfigPath(); err == nil || !strings.Contains(err.Error(), "cannot resolve $HOME") {
		t.Fatalf("ConfigPath err = %v, want propagation", err)
	}

	t.Setenv("WEFTPLANE_HOME", t.TempDir())
	h, err := Home()
	if err != nil {
		t.Fatal(err)
	}
	if h == "" || strings.HasPrefix(h, ".") {
		t.Fatalf("home = %q", h)
	}
}

// A missing config file must still yield a usable (non-nil) Contexts map —
// `context set <name>` on a first run panics otherwise.
func TestLoadConfigMissingFileInitializesContexts(t *testing.T) {
	t.Setenv("WEFTPLANE_CONFIG", t.TempDir()+"/absent.yaml")
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Contexts == nil {
		t.Fatal("Contexts is nil for a missing config file")
	}
}
