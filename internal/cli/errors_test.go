package cli

import (
	"bytes"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/weftplane/weftplane-cli/internal/coreclient"
	"github.com/weftplane/weftplane-cli/internal/output"
)

func TestSummarizeErrorMappings(t *testing.T) {
	cases := []struct {
		name string
		p    *output.Problem
		want []string
	}{
		{
			name: "policy denied with rules",
			p: &output.Problem{
				Type:       "https://weftplane.io/problems/policy-denied",
				Status:     http.StatusUnprocessableEntity,
				Extensions: map[string]any{"ruleIds": []any{"signature-required", "scan-critical-zero"}},
			},
			want: []string{"policy rules", "signature-required", "scan-critical-zero", "request an exception"},
		},
		{
			name: "policy denied without rules",
			p: &output.Problem{
				Type:   "https://weftplane.io/problems/policy-denied",
				Status: http.StatusUnprocessableEntity,
			},
			want: []string{"publish blocked by workspace policy", "ruleIds"},
		},
		{
			name: "validation failed",
			p: &output.Problem{
				Type:   "https://weftplane.io/problems/validation-failed",
				Status: http.StatusUnprocessableEntity,
			},
			want: []string{"validation failed", "--dry-run"},
		},
		{
			name: "conflict",
			p: &output.Problem{
				Type:   "https://weftplane.io/problems/conflict",
				Status: http.StatusConflict,
			},
			want: []string{"conflict", "immutable", "spec.version"},
		},
		{
			name: "forbidden",
			p: &output.Problem{
				Type:   "https://weftplane.io/problems/forbidden",
				Status: http.StatusForbidden,
			},
			want: []string{"forbidden", "artifact.publish"},
		},
		{
			name: "policy precheck unavailable",
			p: &output.Problem{
				Type:   "https://weftplane.io/problems/policy-precheck-unavailable",
				Status: http.StatusServiceUnavailable,
			},
			want: []string{"policy pre-check unavailable", "fail-closed", "nothing was committed"},
		},
		{
			name: "other 503",
			p: &output.Problem{
				Type:   "https://weftplane.io/problems/service-unavailable",
				Status: http.StatusServiceUnavailable,
			},
			want: []string{"service unavailable", "dependency did not answer", "nothing was committed", "retry with backoff"},
		},
		{
			name: "quota",
			p: &output.Problem{
				Type:   "https://weftplane.io/problems/quota-exceeded",
				Status: http.StatusTooManyRequests,
			},
			want: []string{"quota exceeded"},
		},
		{
			name: "session missing",
			p: &output.Problem{
				Type:   "https://weftplane.io/problems/not-found",
				Status: http.StatusNotFound,
			},
			want: []string{"session not found or expired"},
		},
		{
			name: "unmapped server error",
			p: &output.Problem{
				Type:   "https://weftplane.io/problems/internal",
				Status: http.StatusInternalServerError,
			},
			want: nil,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := summarizeError(c.p)
			for _, w := range c.want {
				if !strings.Contains(got, w) {
					t.Fatalf("summarizeError = %q, want substring %q", got, w)
				}
			}
			if len(c.want) == 0 && got != "" {
				t.Fatalf("summarizeError = %q, want empty", got)
			}
		})
	}
	if got := summarizeError(nil); got != "" {
		t.Fatalf("nil problem = %q", got)
	}
}

func TestStringList(t *testing.T) {
	if got := stringList("one"); len(got) != 1 || got[0] != "one" {
		t.Fatalf("string = %v", got)
	}
	if got := stringList([]string{"a", "b"}); len(got) != 2 || got[1] != "b" {
		t.Fatalf("[]string = %v", got)
	}
	if got := stringList([]any{"a", 3, "", "b"}); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("[]any = %v", got)
	}
	if got := stringList(nil); got != nil {
		t.Fatalf("nil = %v", got)
	}
}

func TestPublishDigestPrefersReleaseDigest(t *testing.T) {
	if got := publishDigest(&coreclient.PublishResponse{Digest: "sha256:digest", ReleaseDigest: "sha256:release"}, "sha256:manifest"); got != "sha256:release" {
		t.Fatalf("releaseDigest preference = %q", got)
	}
	if got := publishDigest(&coreclient.PublishResponse{Digest: "sha256:digest"}, "sha256:manifest"); got != "sha256:digest" {
		t.Fatalf("digest fallback = %q", got)
	}
	if got := publishDigest(&coreclient.PublishResponse{}, "sha256:manifest"); got != "sha256:manifest" {
		t.Fatalf("manifest fallback = %q", got)
	}
}

func TestProblemNotRepeatedByMainRendering(t *testing.T) {
	out, errOut := &bytes.Buffer{}, &bytes.Buffer{}
	rt := testRuntime(out, errOut)
	err := PrintProblem(rt, &coreclient.Error{Problem: &output.Problem{
		Type:       "https://weftplane.io/problems/forbidden",
		Title:      "Forbidden",
		Status:     http.StatusForbidden,
		Detail:     "missing permission",
		RequestID:  "req-1",
		Extensions: map[string]any{"requiredRole": "workspace-admin"},
	}})
	code, msg := ExitStatus(err)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	var mainErr bytes.Buffer
	if msg != "" {
		fmt.Fprintln(&mainErr, "error:", msg)
	}
	if mainErr.Len() != 0 {
		t.Fatalf("main would duplicate the rendered problem: %q", mainErr.String())
	}
	if n := strings.Count(errOut.String(), "error:"); n != 1 {
		t.Fatalf("stderr should have exactly one error line, got %d:\n%s", n, errOut.String())
	}
	if !strings.Contains(errOut.String(), "missing permission") {
		t.Fatalf("problem detail missing: %q", errOut.String())
	}
}

func TestPublishProblemNotRepeatedByMainRendering(t *testing.T) {
	out, errOut := &bytes.Buffer{}, &bytes.Buffer{}
	rt := testRuntime(out, errOut)
	err := printPublishError(rt, &coreclient.Error{Problem: &output.Problem{
		Type:       "https://weftplane.io/problems/policy-denied",
		Title:      "Policy denied",
		Status:     http.StatusUnprocessableEntity,
		Extensions: map[string]any{"ruleIds": []any{"signature-required"}},
	}})
	code, msg := ExitStatus(err)
	if code != 1 {
		t.Fatalf("exit code = %d, want 1", code)
	}
	var mainErr bytes.Buffer
	if msg != "" {
		fmt.Fprintln(&mainErr, "error:", msg)
	}
	if mainErr.Len() != 0 {
		t.Fatalf("main would duplicate the rendered problem: %q", mainErr.String())
	}
	if n := strings.Count(errOut.String(), "error:"); n != 1 {
		t.Fatalf("stderr should have exactly one error line, got %d:\n%s", n, errOut.String())
	}
}
