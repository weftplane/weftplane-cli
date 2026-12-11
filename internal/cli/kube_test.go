package cli

// ensureNamespace via the kubectlRun seam: the existence probe, the
// create-on-miss path, the racing-AlreadyExists success, and error
// propagation.

import (
	"errors"
	"strings"
	"testing"
)

func TestEnsureNamespace(t *testing.T) {
	const nsErr = `Error from server (NotFound): namespaces "wp-demo" not found`
	cases := []struct {
		name         string
		getErr       error
		getStderr    string
		createErr    error
		createStderr string
		wantErr      string
		wantCalls    []string
	}{
		{
			name:      "existing namespace only probes",
			wantCalls: []string{"get namespace wp-demo"},
		},
		{
			name:      "missing namespace creates it",
			getErr:    errors.New("exit status 1"),
			getStderr: nsErr,
			wantCalls: []string{"get namespace wp-demo", "create namespace wp-demo"},
		},
		{
			name:         "racing AlreadyExists is success",
			getErr:       errors.New("exit status 1"),
			getStderr:    nsErr,
			createErr:    errors.New("exit status 1"),
			createStderr: `Error from server (AlreadyExists): namespaces "wp-demo" already exists`,
			wantCalls:    []string{"get namespace wp-demo", "create namespace wp-demo"},
		},
		{
			name:         "other create error propagates",
			getErr:       errors.New("exit status 1"),
			getStderr:    nsErr,
			createErr:    errors.New("exit status 1"),
			createStderr: `Error from server (Forbidden): namespaces is forbidden`,
			wantErr:      "create namespace wp-demo",
			wantCalls:    []string{"get namespace wp-demo", "create namespace wp-demo"},
		},
		{
			name:      "forbidden probe keeps its cause and skips create",
			getErr:    errors.New("exit status 1"),
			getStderr: `Error from server (Forbidden): namespaces "wp-demo" is forbidden`,
			wantErr:   "get namespace wp-demo",
			wantCalls: []string{"get namespace wp-demo"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kube := fakeKubectl(t, func(_ []byte, args []string) (string, string, error) {
				switch strings.Join(args, " ") {
				case "get namespace wp-demo":
					if tc.getErr != nil {
						return "", tc.getStderr, tc.getErr
					}
					return "namespace/wp-demo\n", "", nil
				case "create namespace wp-demo":
					if tc.createErr != nil {
						return "", tc.createStderr, tc.createErr
					}
					return "namespace/wp-demo created\n", "", nil
				}
				return "", "unexpected", errors.New("unexpected kubectl invocation")
			})

			err := ensureNamespace("/tmp/target.kubeconfig", "wp-demo")
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("err = %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want substring %q", err, tc.wantErr)
			}

			var got []string
			for _, c := range *kube {
				if c.Kubeconfig != "/tmp/target.kubeconfig" {
					t.Fatalf("kubeconfig = %q", c.Kubeconfig)
				}
				got = append(got, strings.Join(c.Args, " "))
			}
			if strings.Join(got, "|") != strings.Join(tc.wantCalls, "|") {
				t.Fatalf("calls = %v, want %v", got, tc.wantCalls)
			}
		})
	}
}
