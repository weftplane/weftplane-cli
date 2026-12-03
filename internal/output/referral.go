package output

import (
	"fmt"
)

// ReferralReport mirrors weftplane.referral-report.v1 (Registry §5.1).
type ReferralReport struct {
	Schema     string        `json:"schema"`
	Status     string        `json:"status"`
	CheckedAt  string        `json:"checked_at"`
	Workspace  string        `json:"workspace"`
	References []ReferralRow `json:"references"`
	Failures   int           `json:"failures"`
}

// ReferralRow is one reference entry of the validation report (Registry
// spec.ReferralReportEntry wire keys).
type ReferralRow struct {
	Index           int            `json:"index"`
	Kind            string         `json:"kind"`
	Name            string         `json:"name"`
	Requested       map[string]any `json:"requested"`
	Status          string         `json:"status"`
	ResolvedVersion string         `json:"resolvedVersion,omitempty"`
	ResolvedDigest  string         `json:"resolvedDigest,omitempty"`
	Detail          string         `json:"detail,omitempty"`
}

// ReferralStatusColor classes per §5.3: resolved=ok,
// missing/missing-version/digest-mismatch/tombstoned=red, external=dim.
func ReferralStatusOK(status string) bool {
	return status == "resolved" || status == "external"
}

// RenderReferralReport renders the report as a table (§5.3): columns
// #, KIND, NAME, REQUESTED, STATUS, RESOLVED DIGEST or DETAIL.
func RenderReferralReport(o *Options, r *ReferralReport) error {
	t := &Table{Headers: []string{"#", "KIND", "NAME", "REQUESTED", "STATUS", "RESOLVED DIGEST/DETAIL"}}
	for _, ref := range r.References {
		requested := formatRequested(ref.Requested)
		tail := ref.ResolvedDigest
		if ref.Detail != "" {
			tail = ref.Detail
		}
		t.Rows = append(t.Rows, []string{
			fmt.Sprintf("%d", ref.Index),
			ref.Kind,
			ref.Name,
			requested,
			ref.Status,
			tail,
		})
	}
	return t.WriteTo(o, o.Out)
}

func formatRequested(req map[string]any) string {
	if req == nil {
		return "-"
	}
	// Deterministic order: version, digest, then anything else sorted.
	keys := make([]string, 0, len(req))
	for k := range req {
		if k != "version" && k != "digest" {
			keys = append(keys, k)
		}
	}
	sortStrings(keys)
	var b []byte
	order := []string{"version", "digest"}
	order = append(order, keys...)
	for i, k := range order {
		v, ok := req[k]
		if !ok {
			continue
		}
		if i > 0 && len(b) > 0 {
			b = append(b, ' ')
		}
		b = append(b, k+"="+extValue(v)...)
	}
	if len(b) == 0 {
		return "-"
	}
	return string(b)
}
