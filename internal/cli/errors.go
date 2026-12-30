package cli

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/weftplane/weftplane-cli/internal/coreclient"
	"github.com/weftplane/weftplane-cli/internal/output"
)

// summarizeError maps publish problem+json slugs/statuses to actionable hints.
func summarizeError(p *output.Problem) string {
	if p == nil {
		return ""
	}
	slug := p.Slug()
	switch {
	case p.Status == http.StatusUnprocessableEntity && slug == "policy-denied":
		if rules := stringList(p.Extensions["ruleIds"]); len(rules) > 0 {
			return "publish blocked by workspace policy rules (" + strings.Join(rules, ", ") + "); remediate them or request an exception, then retry"
		}
		return "publish blocked by workspace policy; fix the listed ruleIds or request an exception, then retry"
	case p.Status == http.StatusUnprocessableEntity:
		return "publish validation failed: fix the bundle or manifest issue above (run wftctl publish --dry-run for local pre-checks), then retry"
	case p.Status == http.StatusConflict:
		return "publish conflict: version tags are immutable or the staging session is not in the required state; bump spec.version or rebuild the session and retry"
	case p.Status == http.StatusForbidden:
		return "forbidden: the current principal lacks artifact.publish permission on this workspace; ask a workspace admin to grant artifact.publish or artifact.admin"
	case p.Status == http.StatusServiceUnavailable && slug == "policy-precheck-unavailable":
		return "policy pre-check unavailable: Gate is unreachable and the workspace is fail-closed, so nothing was committed; retry once Gate is healthy or ask an admin about workspace publish policy settings"
	case p.Status == http.StatusServiceUnavailable:
		return "publish service unavailable: a dependency did not answer and nothing was committed; retry with backoff and check Registry/Core health"
	case p.Status == http.StatusTooManyRequests:
		return "publish quota exceeded: free workspace quota or raise the publish quota, then retry"
	case p.Status == http.StatusNotFound:
		return "publish session not found or expired; rebuild the bundle and rerun publish"
	}
	return ""
}

func stringList(v any) []string {
	switch t := v.(type) {
	case string:
		if t == "" {
			return nil
		}
		return []string{t}
	case []string:
		return t
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s, ok := e.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func printPublishError(rt *Runtime, err error) error {
	var ce *coreclient.Error
	if !errors.As(err, &ce) || ce.Problem == nil {
		return err
	}
	if perr := output.RenderProblem(rt.Out, ce.Problem); perr != nil {
		return perr
	}
	if hint := summarizeError(ce.Problem); hint != "" && !rt.Out.Machine() {
		fmt.Fprintf(rt.Out.ErrOut, "  hint: %s\n", output.Sanitize(hint))
	}
	return exitErr(output.ExitError, nil)
}
