package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/zalando/go-keyring"
	"gopkg.in/yaml.v3"
)

// KeyringService is the OS keyring service name (§4.2: service=wftctl).
const KeyringService = "wftctl"

// PlaintextWarning renders the plaintext-store residual: printed on EVERY
// use of the plaintext store — not suppressible by --quiet, --output json,
// or any flag (§4.2). The path is the ACTUAL credentials location (Home()
// honors WEFTPLANE_HOME), never a hardcoded literal.
func PlaintextWarning() string {
	path, err := CredentialsPath()
	if err != nil {
		// Unresolvable $HOME: name the default location — the warning must
		// still print even when the real path cannot be derived.
		path = filepath.Join("~", ".weftplane", "credentials")
	}
	return fmt.Sprintf("warning: Weftplane credentials are stored UNENCRYPTED at %s (opted in via store: plaintext). Consider the OS keyring: wftctl config set store keyring", path)
}

var (
	// ErrNotFound is returned when the context has no stored credentials.
	ErrNotFound = errors.New("no credentials stored for context")
	// ErrNoKeyring marks environments without a Secret Service/keychain. The
	// CLI fails with an actionable message — never a silent degrade (§4.2).
	ErrNoKeyring = errors.New("no OS keyring available on this system")
)

// Credentials holds the credential material for one context (§4.2). The api
// token (wfp_, CI) is never persisted by the CLI — it arrives via
// WEFTPLANE_TOKEN only.
type Credentials struct {
	RefreshToken string // wfp_srt_… (keyring only)
	AccessToken  string // 15-min Core JWT (memory; cached per §4.2)
	Username     string
	SessionID    string // current Core session id (for logout revoke)
}

// Store abstracts the credential store so command code never sees raw token
// strings outside this layer (§3.1 layering rule 3).
type Store interface {
	Load(context string) (*Credentials, error)
	Save(context string, c *Credentials) error
	Wipe(context string) error
}

// NewStore returns the store for the configured kind. The warn callback is
// where the plaintext warning is written on every load/save (§4.2) — it is
// never suppressible.
func NewStore(kind string, warn func(string)) (Store, error) {
	switch kind {
	case "plaintext":
		return &plaintextStore{warn: warn}, nil
	default:
		return &keyringStore{}, nil
	}
}

type keyringStore struct{}

func (keyringStore) Load(context string) (*Credentials, error) {
	refresh, errR := keyring.Get(KeyringService, "refresh/"+context)
	access, errA := keyring.Get(KeyringService, "access/"+context)
	if isMissing(errR) && isMissing(errA) {
		return nil, ErrNotFound
	}
	if err := firstUnavailable(errR, errA); err != nil {
		return nil, err
	}
	user, _ := keyring.Get(KeyringService, "user/"+context)
	sess, _ := keyring.Get(KeyringService, "session/"+context)
	return &Credentials{RefreshToken: refresh, AccessToken: access, Username: user, SessionID: sess}, nil
}

func (keyringStore) Save(context string, c *Credentials) error {
	if c.RefreshToken != "" {
		if err := keyring.Set(KeyringService, "refresh/"+context, c.RefreshToken); err != nil {
			return mapKeyring(err)
		}
	}
	if c.AccessToken != "" {
		if err := keyring.Set(KeyringService, "access/"+context, c.AccessToken); err != nil {
			return mapKeyring(err)
		}
	}
	if c.Username != "" {
		if err := keyring.Set(KeyringService, "user/"+context, c.Username); err != nil {
			return mapKeyring(err)
		}
	}
	if c.SessionID != "" {
		if err := keyring.Set(KeyringService, "session/"+context, c.SessionID); err != nil {
			return mapKeyring(err)
		}
	}
	return nil
}

func (keyringStore) Wipe(context string) error {
	var firstErr error
	for _, key := range []string{"refresh/" + context, "access/" + context, "user/" + context, "session/" + context} {
		if err := keyring.Delete(KeyringService, key); err != nil && !errors.Is(err, keyring.ErrNotFound) {
			firstErr = err
		}
	}
	return firstErr
}

// isMissing reports whether the entry is simply absent.
func isMissing(err error) bool { return err != nil && errors.Is(err, keyring.ErrNotFound) }

// firstUnavailable maps a keyring-backend failure (e.g. headless Linux without
// Secret Service) to ErrNoKeyring so callers print the actionable two-path
// message instead of a raw dbus error.
func firstUnavailable(errs ...error) error {
	for _, err := range errs {
		if err == nil || errors.Is(err, keyring.ErrNotFound) {
			continue
		}
		if isUnavailable(err) {
			return ErrNoKeyring
		}
		return err
	}
	return nil
}

func mapKeyring(err error) error {
	if isUnavailable(err) {
		return ErrNoKeyring
	}
	return err
}

func isUnavailable(err error) bool {
	msg := err.Error()
	return strings.Contains(msg, "dbus") || strings.Contains(msg, "Secret Service") ||
		strings.Contains(msg, "keyring unsupported")
}

type plaintextStore struct {
	warn func(string)
}

// CredentialsPath is the plaintext credentials file (§4.2).
func CredentialsPath() (string, error) {
	home, err := Home()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "credentials"), nil
}

func (p *plaintextStore) Load(context string) (*Credentials, error) {
	p.emitWarning()
	path, err := CredentialsPath()
	if err != nil {
		return nil, err
	}
	// N-2: reading a loosened file does not widen exposure, but the next Save
	// will refuse — warn now with the repair path instead of failing later.
	if st, err := os.Stat(path); err == nil && st.Mode().Perm()&0o077 != 0 {
		if p.warn != nil {
			p.warn(fmt.Sprintf("warning: %s has mode %04o; repair with: wftctl config fix-permissions", path, st.Mode().Perm()))
		}
	}
	all, err := readAll()
	if err != nil {
		return nil, err
	}
	e, ok := all[context]
	if !ok {
		return nil, ErrNotFound
	}
	return &Credentials{RefreshToken: e["refresh_token"], AccessToken: e["access_token"], Username: e["username"]}, nil
}

func (p *plaintextStore) Save(context string, c *Credentials) error {
	p.emitWarning()
	path, err := CredentialsPath()
	if err != nil {
		return err
	}
	if st, err := os.Stat(path); err == nil {
		// Existing files with looser modes are refused (§4.2); repaired only
		// via the explicit fix-permissions path.
		if st.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("%s has mode %04o; refusing to write credentials (repair with: wftctl config fix-permissions)", path, st.Mode().Perm())
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	all, err := readAll()
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	all[context] = map[string]string{
		"refresh_token": c.RefreshToken,
		"access_token":  c.AccessToken,
		"username":      c.Username,
	}
	return writeAll(all)
}

func (p *plaintextStore) Wipe(context string) error {
	p.emitWarning()
	all, err := readAll()
	if err != nil {
		return err
	}
	delete(all, context)
	return writeAll(all)
}

func (p *plaintextStore) emitWarning() {
	if p.warn != nil {
		p.warn(PlaintextWarning())
	}
}

// The plaintext file is a flat YAML map: context -> tokens. Tokens never
// appear in config.yaml (§4.2).
func readAll() (map[string]map[string]string, error) {
	path, err := CredentialsPath()
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]map[string]string{}, nil
	}
	if err != nil {
		return nil, err
	}
	m := map[string]map[string]string{}
	if err := yaml.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return m, nil
}

func writeAll(all map[string]map[string]string) error {
	path, err := CredentialsPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := yaml.Marshal(all)
	if err != nil {
		return err
	}
	// Created 0600 (§4.2).
	return os.WriteFile(path, b, 0o600)
}
