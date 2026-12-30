package cli

// Golden cases for the audit re-wire: the self-serve workspace audit route
// (core openapi queryWorkspaceAudit), cursor resume semantics, client-side
// actor filtering, and the machine payload.

import "testing"

// auditRoute is the workspace-audit page route; body decides the page.
func auditRoute(body string) route {
	return route{method: "GET", prefix: "/v1/workspaces/ws-a/audit", status: 200, body: body}
}

const auditTwoEntries = `{"items":[` +
	`{"id":"0190cccc-7777-7777-7777-000000000001","time":"2026-11-22T10:00:00Z","actorType":"user","actorDisplay":"vs","action":"release.create","resourceType":"release","resourceId":"nsa/demo","requestId":"req-audit-1","outcome":"success"},` +
	`{"id":"0190cccc-7777-7777-7777-000000000002","time":"2026-11-22T10:05:00Z","actorType":"service_account","action":"publish.commit","resourceType":"version","resourceId":"0190cccc-7777-7777-7777-000000000009","requestId":"req-audit-2","outcome":"success","decisionId":"0190cccc-4444-7444-8444-00000000000b"}` +
	`]}`

func TestGoldenAuditList(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, auditRoute(auditTwoEntries))
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "audit/list", []string{"audit", "list"}, dir)
}

func TestGoldenAuditListJSON(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, auditRoute(auditTwoEntries))
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "audit/list-json", []string{"-o", "json", "audit", "list"}, dir)
}

func TestGoldenAuditListEmpty(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, auditRoute(`{"items":[]}`))
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "audit/list-empty", []string{"audit", "list"}, dir)
}

// An explicit --cursor resumes exactly one page — a follow-the-chain bug
// here would loop forever against a paged backend.
func TestGoldenAuditListCursor(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, auditRoute(
		`{"items":[{"id":"0190cccc-7777-7777-7777-000000000003","time":"2026-11-22T10:10:00Z","actorType":"user","actorDisplay":"vs","action":"release.scale","resourceType":"release","resourceId":"nsa/demo","requestId":"req-audit-3","outcome":"success"}],"nextCursor":"cur-1"}`))
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "audit/list-cursor", []string{"audit", "list", "--cursor", "cur-9"}, dir)
}

// --actor filters the fetched pages client-side (no server parameter).
func TestGoldenAuditListActorFilter(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, auditRoute(auditTwoEntries))
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "audit/list-actor", []string{"audit", "list", "--actor", "vs"}, dir)
}

func auditVerifyRoute(body string) route {
	return route{method: "GET", prefix: "/v1/audit/verify", status: 200, body: body}
}

const auditVerifyPassBody = `{"valid":true,"headId":"0190cccc-7777-7777-7777-000000000010","headHash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","verifiedRows":42,"lastAnchoredAt":"2026-11-22T10:00:00Z","mode":"tail","interruptedPending":0,"anchored":true,"startedAt":"2026-11-22T10:00:01Z","finishedAt":"2026-11-22T10:00:02Z"}`

const auditVerifyInvalidBody = `{"valid":false,"headId":null,"headHash":null,"verifiedRows":0,"lastAnchoredAt":null,"mode":"tail","brokenAt":"0190cccc-7777-7777-7777-000000000011","error":"chain hash mismatch","interruptedPending":3,"anchored":false,"startedAt":"2026-11-22T10:00:01Z","finishedAt":"2026-11-22T10:00:02Z"}`

func TestGoldenAuditVerifyPass(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, auditVerifyRoute(auditVerifyPassBody))
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "audit/verify-pass", []string{"audit", "verify"}, dir)
}

func TestGoldenAuditVerifyFlagJSONInvalid(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, auditVerifyRoute(auditVerifyInvalidBody))
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "audit/verify-invalid-json", []string{"-o", "json", "audit", "--verify"}, dir)
}

func TestGoldenAuditVerifyInvalidTable(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, auditVerifyRoute(auditVerifyInvalidBody))
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "audit/verify-invalid", []string{"audit", "verify"}, dir)
}

// audit get has no core route (no per-event read in the contract) — it
// stays on the Lens-pending failure.
func TestGoldenAuditGetPending(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()
	runGolden(t, "audit/get-pending", []string{"audit", "get", "0190cccc-7777-7777-7777-000000000001"}, dir)
}
