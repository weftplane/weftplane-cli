// Package store implements the CLI's local state (docs/design-cli.md §4):
// config.yaml with contexts, credential stores (keyring default, plaintext
// opt-in), the refresh lockfile, and the centralized redaction scrubber.
package store

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// ConfigSchemaVersion is the config.yaml schemaVersion the CLI writes.
// Newer majors are refused (§4.1).
const ConfigSchemaVersion = 1

// DefaultUpdateURL is the §5.7 update-check target; air-gapped installs set
// `update-url: ""` (§4.1) which disables checks entirely.
const DefaultUpdateURL = "https://github.com/weftplane/weftplane-cli/releases/latest"

// Config is ~/.weftplane/config.yaml — the only non-credential local file the
// CLI reads/writes. Contexts never contain tokens (§4.2).
type Config struct {
	SchemaVersion  int                `yaml:"schemaVersion"`
	CurrentContext string             `yaml:"current-context"`
	Defaults       Defaults           `yaml:"defaults"`
	Contexts       map[string]Context `yaml:"contexts"`
}

// Defaults holds top-level defaults (§4.1). UpdateURL is a pointer so
// `update-url: ""` (air-gap disable) is distinguishable from an unset key.
type Defaults struct {
	Output    string  `yaml:"output"`
	UpdateURL *string `yaml:"update-url"`
}

// Context is one named server context. `insecure` is deliberately not a field:
// it exists only as the per-invocation flag pair (§4.1). LensURL is the Lens
// query API base (design-lens §5.5 consumer surface); the query token is
// NEVER a context field (§4.2 — contexts never contain tokens).
type Context struct {
	Server    string `yaml:"server"`
	Workspace string `yaml:"workspace"`
	Issuer    string `yaml:"issuer"`
	Store     string `yaml:"store"` // keyring | plaintext
	LensURL   string `yaml:"lensURL"`
}

// Home returns the state root: $WEFTPLANE_HOME or ~/.weftplane (§4.1). The
// single knob also covers XDG-style layouts. An unresolvable $HOME is an
// error — never a cwd-relative fallback (N-7: state must not scatter).
func Home() (string, error) {
	if h := os.Getenv("WEFTPLANE_HOME"); h != "" {
		return h, nil
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return "", fmt.Errorf("cannot resolve $HOME; set WEFTPLANE_HOME")
	}
	return filepath.Join(home, ".weftplane"), nil
}

// ConfigPath returns the config file path: $WEFTPLANE_CONFIG or
// $WEFTPLANE_HOME/config.yaml (§5.5).
func ConfigPath() (string, error) {
	if p := os.Getenv("WEFTPLANE_CONFIG"); p != "" {
		return p, nil
	}
	home, err := Home()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "config.yaml"), nil
}

// LoadConfig reads config.yaml. A missing file is an empty config; a newer
// schemaVersion major is refused (§4.1).
func LoadConfig() (*Config, error) {
	path, err := ConfigPath()
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &Config{SchemaVersion: ConfigSchemaVersion, Contexts: map[string]Context{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var c Config
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if c.SchemaVersion > ConfigSchemaVersion {
		return nil, fmt.Errorf("config schemaVersion %d is newer than this binary supports (%d); upgrade wftctl", c.SchemaVersion, ConfigSchemaVersion)
	}
	if c.Contexts == nil {
		c.Contexts = map[string]Context{}
	}
	return &c, nil
}

// Save writes config.yaml with mode 0600.
func (c *Config) Save() error {
	c.SchemaVersion = ConfigSchemaVersion
	b, err := yaml.Marshal(c)
	if err != nil {
		return err
	}
	path, err := ConfigPath()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

// Settings is the fully resolved per-run configuration: config defaults →
// context fields → environment → flags (§5.5, lowest→highest).
type Settings struct {
	Server    string
	Workspace string
	Issuer    string
	Store     string // keyring | plaintext (credential store kind)
	Output    string // table | json | yaml
	UpdateURL string
	Context   string
	LensURL   string // Lens query API base; token rides WEFTPLANE_LENS_TOKEN only
}

// Resolve merges all sources for the given context name (flag/env override
// precedence) and flag overrides. Flag values are the parsed cobra flags
// ("" means unset); environment variables are read here per the §5.5 table.
func Resolve(cfg *Config, contextFlag, serverFlag, workspaceFlag, outputFlag, serverEnv, workspaceEnv, contextEnv string) *Settings {
	name := cfg.CurrentContext
	for _, cand := range []string{contextEnv, contextFlag} {
		if cand != "" {
			name = cand
		}
	}
	s := &Settings{Context: name, Store: "keyring", Output: "table", UpdateURL: DefaultUpdateURL}
	if cfg.Defaults.Output != "" {
		s.Output = cfg.Defaults.Output
	}
	if cfg.Defaults.UpdateURL != nil {
		s.UpdateURL = *cfg.Defaults.UpdateURL
	}
	if ctx, ok := cfg.Contexts[name]; ok {
		s.Server = ctx.Server
		s.Workspace = ctx.Workspace
		s.Issuer = ctx.Issuer
		s.LensURL = ctx.LensURL
		if ctx.Store != "" {
			s.Store = ctx.Store
		}
	}
	// Environment (order 3).
	if v := serverEnv; v != "" {
		s.Server = v
	}
	if v := workspaceEnv; v != "" {
		s.Workspace = v
	}
	if v := os.Getenv("WEFTPLANE_OUTPUT"); v != "" {
		s.Output = v
	}
	if v := os.Getenv("WEFTPLANE_LENS_URL"); v != "" {
		s.LensURL = v
	}
	if v, ok := os.LookupEnv("WEFTPLANE_UPDATE_URL"); ok {
		s.UpdateURL = v // set "" to disable (air-gap)
	}
	// Flags (order 4).
	if serverFlag != "" {
		s.Server = serverFlag
	}
	if workspaceFlag != "" {
		s.Workspace = workspaceFlag
	}
	if outputFlag != "" {
		s.Output = outputFlag
	}
	// WEFTPLANE_TOKEN replaces credentials entirely (§4.2) — the store kind is
	// then irrelevant but recorded for -vv provenance.
	if os.Getenv("WEFTPLANE_TOKEN") != "" {
		s.Store = "env"
	}
	return s
}

// UpdateURLDisabled reports whether update checks are disabled (air-gap §5.7).
func (s *Settings) UpdateURLDisabled() bool { return s.UpdateURL == "" }

// ValidArtifactTypes are the catalog artifact types (§5.1 identity strings).
var ValidArtifactTypes = []string{"agent", "mcp", "skill", "prompt"}

// ValidArtifactType reports whether t is a catalog artifact type.
func ValidArtifactType(t string) bool {
	for _, v := range ValidArtifactTypes {
		if v == t {
			return true
		}
	}
	return false
}

// SanitizeContextName guards context keys in file paths (defense in depth).
func SanitizeContextName(name string) string {
	return strings.Map(func(r rune) rune {
		if r == '/' || r == '\\' || r == ':' {
			return '_'
		}
		return r
	}, name)
}
