package cli

// kubectl plumbing for the two D-13 kubeconfig exceptions (design-cli §6.6):
// `cluster register`/`agent install` stage the one-time bootstrap Secret and
// the platform CA, and `login --from-cluster` reads the platform bootstrap
// token. Tokens travel via stdin only — never argv, never output.

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"

	"github.com/weftplane/weftplane-cli/internal/output"
	"github.com/weftplane/weftplane-cli/internal/store"
)

// kubectlRun is the exec seam: kubeconfig is prepended when set, stdin is
// optional (used for `apply -f -`). Tests replace it with a recorder.
var kubectlRun = func(kubeconfig string, stdin []byte, args ...string) (stdout, stderr []byte, err error) {
	argv := make([]string, 0, len(args)+2)
	if kubeconfig != "" {
		argv = append(argv, "--kubeconfig", kubeconfig)
	}
	argv = append(argv, args...)
	cmd := exec.Command("kubectl", argv...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	err = cmd.Run()
	return out.Bytes(), errb.Bytes(), err
}

var kubectlLookPath = exec.LookPath

// kubectlAvailable maps a missing kubectl binary to an actionable exit.
func kubectlAvailable() error {
	if _, err := kubectlLookPath("kubectl"); err != nil {
		return exitErr(output.ExitError, errors.New("kubectl not found on PATH — install kubectl (cluster bootstrap needs it) or run this step manually"))
	}
	return nil
}

// runKubectl runs one kubectl invocation, wrapping failures with the
// redacted stderr (a kubectl diagnostic never carries our token, but the
// centralized scrubber keeps the invariant unconditional).
func runKubectl(kubeconfig string, stdin []byte, args ...string) ([]byte, error) {
	if err := kubectlAvailable(); err != nil {
		return nil, err
	}
	out, errb, err := kubectlRun(kubeconfig, stdin, args...)
	if err != nil {
		msg := strings.TrimSpace(string(errb))
		if msg == "" {
			msg = err.Error()
		}
		return nil, fmt.Errorf("kubectl %s failed: %s", strings.Join(args, " "), store.Redact(msg))
	}
	return out, nil
}

// ensureNamespace makes the agent install namespace exist before staging the
// bootstrap material. `kubectl get namespace` is the existence probe: only a
// NotFound falls through to a create (a racing AlreadyExists is success);
// any other probe failure keeps its real cause.
func ensureNamespace(kubeconfig, namespace string) error {
	if _, err := runKubectl(kubeconfig, nil, "get", "namespace", namespace); err != nil {
		low := strings.ToLower(err.Error())
		if !strings.Contains(low, "notfound") && !strings.Contains(low, "not found") {
			return fmt.Errorf("get namespace %s: %w", namespace, err)
		}
		if _, err := runKubectl(kubeconfig, nil, "create", "namespace", namespace); err != nil {
			low := strings.ToLower(err.Error())
			if strings.Contains(low, "alreadyexists") || strings.Contains(low, "already exists") {
				return nil
			}
			return fmt.Errorf("create namespace %s: %w", namespace, err)
		}
	}
	return nil
}

// kubeSecret is the `kubectl get secret -o json` shape (data values are
// base64 in the API).
type kubeSecret struct {
	Data map[string]string `json:"data"`
}

// readKubeSecretKey reads one base64 data key from a Secret. A missing
// Secret/key yields an actionable exit, never a raw kubectl dump.
func readKubeSecretKey(kubeconfig, namespace, name, key string) (string, error) {
	// Check the binary first: the NotFound mapping below matches on "not
	// found" text, which would otherwise misreport a missing kubectl as a
	// missing Secret.
	if err := kubectlAvailable(); err != nil {
		return "", err
	}
	out, err := runKubectl(kubeconfig, nil, "-n", namespace, "get", "secret", name, "-o", "json")
	if err != nil {
		low := strings.ToLower(err.Error())
		if strings.Contains(low, "notfound") || strings.Contains(low, "not found") {
			return "", exitErr(output.ExitError, fmt.Errorf("Secret %s not found in namespace %s — check the platform install or pass --namespace", name, namespace))
		}
		return "", err
	}
	var s kubeSecret
	if err := json.Unmarshal(out, &s); err != nil {
		return "", fmt.Errorf("parse Secret %s/%s: %w", namespace, name, err)
	}
	raw, ok := s.Data[key]
	if !ok || raw == "" {
		return "", exitErr(output.ExitError, fmt.Errorf("Secret %s/%s has no %q key", namespace, name, key))
	}
	b, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		return "", fmt.Errorf("decode Secret %s/%s key %q: %w", namespace, name, key, err)
	}
	return string(b), nil
}

// bootstrapTokenFromCluster reads the platform bootstrap token for
// `login --from-cluster` (Secret weftplane-core-bootstrap, key token). The
// token is returned in memory only; callers must never print it.
func bootstrapTokenFromCluster(kubeconfig, namespace string) (string, error) {
	tok, err := readKubeSecretKey(kubeconfig, namespace, "weftplane-core-bootstrap", "token")
	if err != nil {
		return "", err
	}
	tok = strings.TrimSpace(tok)
	if tok == "" {
		return "", exitErr(output.ExitError, fmt.Errorf("Secret %s/weftplane-core-bootstrap carries an empty token", namespace))
	}
	return tok, nil
}
