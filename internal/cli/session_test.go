package cli

import (
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// fakeFileInfo lets tests script os.Stdin's device type without a real TTY.
type fakeFileInfo struct{ mode os.FileMode }

func (f fakeFileInfo) Name() string       { return "stdin" }
func (f fakeFileInfo) Size() int64        { return 0 }
func (f fakeFileInfo) Mode() os.FileMode  { return f.mode }
func (f fakeFileInfo) ModTime() time.Time { return time.Time{} }
func (f fakeFileInfo) IsDir() bool        { return false }
func (f fakeFileInfo) Sys() any           { return nil }

// TestReadSecretDecisionKeysOnStdin pins the N-6 regression: the
// ReadPassword-vs-pipe decision keys on STDIN's device type. stdout being a
// TTY (the old isTTY() check) must not route a piped stdin into
// term.ReadPassword — that fails with an ioctl error on `echo tok | wftctl
// login --bootstrap-token` run from a terminal.
func TestReadSecretDecisionKeysOnStdin(t *testing.T) {
	old := stdinStat
	defer func() { stdinStat = old }()

	stdinStat = func() (os.FileInfo, error) { return fakeFileInfo{mode: 0o600 | os.ModeCharDevice}, nil }
	if !stdinIsTTY() {
		t.Fatal("char-device stdin not detected")
	}
	stdinStat = func() (os.FileInfo, error) { return fakeFileInfo{mode: 0o600}, nil }
	if stdinIsTTY() {
		t.Fatal("pipe stdin treated as a TTY")
	}
	stdinStat = func() (os.FileInfo, error) { return nil, errors.New("no stat") }
	if stdinIsTTY() {
		t.Fatal("stat failure treated as a TTY")
	}
}

func TestReadSecretPipeStdinEndToEnd(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "stdin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("tok-abc\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	oldStdin := os.Stdin
	os.Stdin = f
	t.Cleanup(func() { os.Stdin = oldStdin })

	tok, err := readSecret(&Runtime{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(tok) != "tok-abc" {
		t.Fatalf("token = %q", tok)
	}
}

// With stdin faked as a char device, readSecret must take the
// echo-suppressed path — which errors on a non-terminal fd (all platforms)
// rather than silently reading the file.
func TestReadSecretTTYBranchAttemptsEchoSuppressedRead(t *testing.T) {
	old := stdinStat
	defer func() { stdinStat = old }()
	stdinStat = func() (os.FileInfo, error) { return fakeFileInfo{mode: os.ModeCharDevice}, nil }

	f, err := os.CreateTemp(t.TempDir(), "stdin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString("tok-abc\n"); err != nil {
		t.Fatal(err)
	}
	oldStdin := os.Stdin
	os.Stdin = f
	t.Cleanup(func() { os.Stdin = oldStdin })

	if _, err := readSecret(&Runtime{}); err == nil {
		t.Fatal("expected echo-suppressed read to fail on a non-terminal fd")
	}
}
