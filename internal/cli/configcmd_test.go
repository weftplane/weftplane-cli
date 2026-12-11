package cli

// `context set` selection semantics: creating a context makes it current so
// the documented `context set` → `login` sequence targets the new server;
// updating an existing context must not steal the current selection.

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/weftplane/weftplane-cli/internal/store"
)

func TestContextSetMakesNewContextCurrent(t *testing.T) {
	const currentA = "schemaVersion: 1\ncurrent-context: a\ncontexts:\n  a:\n    server: http://srv-a\n    workspace: ws-a\n"
	const currentAWithB = "schemaVersion: 1\ncurrent-context: a\ncontexts:\n  a:\n    server: http://srv-a\n    workspace: ws-a\n  b:\n    server: http://srv-b\n    workspace: ws-b\n"
	cases := []struct {
		name          string
		initial       string
		setName       string
		wantCurrent   string
		wantWorkspace string
		wantAnnounce  bool
	}{
		{
			name:          "empty config creates current",
			initial:       "",
			setName:       "b",
			wantCurrent:   "b",
			wantWorkspace: "ws-b",
			wantAnnounce:  true,
		},
		{
			name:          "new context becomes current",
			initial:       currentA,
			setName:       "b",
			wantCurrent:   "b",
			wantWorkspace: "ws-b",
			wantAnnounce:  true,
		},
		{
			name:          "existing context leaves current unchanged",
			initial:       currentA,
			setName:       "a",
			wantCurrent:   "a",
			wantWorkspace: "ws-a2",
		},
		{
			name:          "pre-existing non-current context leaves current unchanged",
			initial:       currentAWithB,
			setName:       "b",
			wantCurrent:   "a",
			wantWorkspace: "ws-b2",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfgPath := filepath.Join(dir, "config.yaml")
			if tc.initial != "" {
				mustWrite(t, cfgPath, tc.initial)
			}
			restore := []func(){
				setEnv(t, "WEFTPLANE_HOME", dir),
				setEnv(t, "WEFTPLANE_CONFIG", cfgPath),
				setEnv(t, "WEFTPLANE_CONTEXT", ""),
			}
			t.Cleanup(func() {
				for i := len(restore) - 1; i >= 0; i-- {
					restore[i]()
				}
			})

			stdout, stderr, code := captureRun(t, []string{
				"context", "set", tc.setName,
				"server=http://srv-" + tc.setName,
				"workspace=" + tc.wantWorkspace,
			})
			if code != 0 {
				t.Fatalf("exit %d, stdout:\n%s\nstderr:\n%s", code, stdout, stderr)
			}
			announcement := "current context is now " + tc.setName
			if got := strings.Contains(stdout, announcement); got != tc.wantAnnounce {
				t.Fatalf("announcement %q present = %v, want %v; stdout:\n%s", announcement, got, tc.wantAnnounce, stdout)
			}

			cfg, err := store.LoadConfig()
			if err != nil {
				t.Fatal(err)
			}
			if cfg.CurrentContext != tc.wantCurrent {
				t.Fatalf("current-context = %q, want %q", cfg.CurrentContext, tc.wantCurrent)
			}
			got, ok := cfg.Contexts[tc.setName]
			if !ok {
				t.Fatalf("context %q not saved: %+v", tc.setName, cfg.Contexts)
			}
			if got.Workspace != tc.wantWorkspace || got.Server != "http://srv-"+tc.setName {
				t.Fatalf("context %q = %+v", tc.setName, got)
			}
		})
	}
}

func TestContextSetRejectsEmptyName(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	restore := []func(){
		setEnv(t, "WEFTPLANE_HOME", dir),
		setEnv(t, "WEFTPLANE_CONFIG", cfgPath),
		setEnv(t, "WEFTPLANE_CONTEXT", ""),
	}
	t.Cleanup(func() {
		for i := len(restore) - 1; i >= 0; i-- {
			restore[i]()
		}
	})

	_, stderr, errText, code := captureRunErr(t, []string{"context", "set", "", "server=http://srv-x"})
	if code == 0 {
		t.Fatal("expected failure for an empty context name")
	}
	if !strings.Contains(stderr+errText, "context name must not be empty") {
		t.Fatalf("error:\n%s\n%v", stderr, errText)
	}

	cfg, err := store.LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CurrentContext != "" || len(cfg.Contexts) != 0 {
		t.Fatalf("rejected name still mutated config: %+v", cfg)
	}
}
