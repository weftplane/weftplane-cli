package store

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func plaintextTestStore(t *testing.T) (Store, *[]string) {
	t.Helper()
	t.Setenv("WEFTPLANE_HOME", t.TempDir())
	warns := &[]string{}
	s, err := NewStore("plaintext", func(m string) { *warns = append(*warns, m) })
	if err != nil {
		t.Fatal(err)
	}
	return s, warns
}

func TestPlaintextSaveLoadRoundTrip(t *testing.T) {
	s, warns := plaintextTestStore(t)
	err := s.Save("prod", &Credentials{RefreshToken: "wfp_srt_abc123", AccessToken: "jwt.def", Username: "vs"})
	if err != nil {
		t.Fatal(err)
	}
	if len(*warns) != 1 || (*warns)[0] != PlaintextWarning() {
		t.Fatalf("warns = %v", *warns)
	}
	// The warning names the ACTUAL path (WEFTPLANE_HOME-resolved), not a
	// hardcoded ~/.weftplane literal.
	if home := os.Getenv("WEFTPLANE_HOME"); home != "" && !strings.Contains((*warns)[0], home) {
		t.Fatalf("warning does not name the real credentials path %q: %v", home, (*warns)[0])
	}
	c, err := s.Load("prod")
	if err != nil {
		t.Fatal(err)
	}
	if c.RefreshToken != "wfp_srt_abc123" || c.Username != "vs" {
		t.Fatalf("loaded = %+v", c)
	}
	if len(*warns) != 2 {
		t.Fatalf("load did not warn: %v", *warns)
	}
	// Created 0600 (§4.2).
	cpath, err := CredentialsPath()
	if err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(cpath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("credentials mode = %04o", st.Mode().Perm())
	}
}

func TestPlaintextWipe(t *testing.T) {
	s, _ := plaintextTestStore(t)
	if err := s.Save("prod", &Credentials{RefreshToken: "wfp_srt_x"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Wipe("prod"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load("prod"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("load after wipe = %v", err)
	}
}

func TestPlaintextLoadMissing(t *testing.T) {
	s, _ := plaintextTestStore(t)
	if _, err := s.Load("nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
}

func TestPlaintextLoadWarnsOnLoosePerms(t *testing.T) {
	s, warns := plaintextTestStore(t)
	if err := s.Save("prod", &Credentials{RefreshToken: "wfp_srt_x"}); err != nil {
		t.Fatal(err)
	}
	*warns = nil
	cp, err := CredentialsPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cp, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load("prod"); err != nil {
		t.Fatal(err)
	}
	// Load must not refuse (reading widens nothing) but must warn with the
	// repair path — the next Save would be refused (N-2).
	loose := false
	for _, w := range *warns {
		if strings.Contains(w, "0644") && strings.Contains(w, "fix-permissions") {
			loose = true
		}
	}
	if !loose {
		t.Fatalf("no loose-perms warning in %v", *warns)
	}
}

func TestPlaintextRefusesLoosePerms(t *testing.T) {
	s, warns := plaintextTestStore(t)
	if err := s.Save("prod", &Credentials{RefreshToken: "wfp_srt_x"}); err != nil {
		t.Fatal(err)
	}
	*warns = nil
	cp, err := CredentialsPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(cp, 0o644); err != nil {
		t.Fatal(err)
	}
	err = s.Save("prod", &Credentials{RefreshToken: "wfp_srt_y"})
	if err == nil || !strings.Contains(err.Error(), "refusing to write credentials") || !strings.Contains(err.Error(), "fix-permissions") {
		t.Fatalf("err = %v", err)
	}
	if len(*warns) != 1 {
		t.Fatalf("refusal must still warn: %v", *warns)
	}
}

func TestPlaintextFileIsYAMLMapWithoutTokensInConfig(t *testing.T) {
	s, _ := plaintextTestStore(t)
	if err := s.Save("prod", &Credentials{RefreshToken: "wfp_srt_x", Username: "vs"}); err != nil {
		t.Fatal(err)
	}
	cp2, err := CredentialsPath()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(cp2)
	if err != nil {
		t.Fatal(err)
	}
	// Tokens live in credentials, not config.yaml (§4.2).
	cfgPath, err := ConfigPath()
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := os.ReadFile(cfgPath)
	if err == nil && strings.Contains(string(cfg), "wfp_srt") {
		t.Fatal("token leaked into config.yaml")
	}
	if !strings.Contains(string(b), "wfp_srt_x") {
		t.Fatal("credentials file did not store the token")
	}
}
