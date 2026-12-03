package cli

// Guard: both build entrypoints must stamp the
// REAL symbol package (github.com/weftplane/weftplane-cli/internal/cli,
// meta.go Version/Commit). `-X main.Version` compiles clean and silently
// ships binaries that print "dev" forever (and an inert update check);
// the contractVersion injection targets a const, which -X cannot set.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	stampVersion = "-X github.com/weftplane/weftplane-cli/internal/cli.Version="
	stampCommit  = "github.com/weftplane/weftplane-cli/internal/cli.Commit="
)

func assertStampedLdflags(t *testing.T, name, content string) {
	t.Helper()
	if !strings.Contains(content, stampVersion) || !strings.Contains(content, stampCommit) {
		t.Errorf("%s must stamp %s and %s", name, stampVersion, stampCommit)
	}
	if strings.Contains(content, "-X main.") {
		t.Errorf("%s still injects main.* symbols — silently inert (vars live in internal/cli)", name)
	}
	if strings.Contains(content, "contractVersion=") {
		t.Errorf("%s injects contractVersion but it is a const (un-settable via ldflags)", name)
	}
}

func TestMakefileStampsInternalCLIVersion(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "Makefile"))
	if err != nil {
		t.Fatalf("read Makefile: %v", err)
	}
	assertStampedLdflags(t, "Makefile", string(b))
}

func TestGoReleaserStampsInternalCLIVersion(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", ".goreleaser.yaml"))
	if err != nil {
		t.Fatalf("read .goreleaser.yaml: %v", err)
	}
	assertStampedLdflags(t, ".goreleaser.yaml", string(b))
}
