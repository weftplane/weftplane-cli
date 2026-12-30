package cli

import (
	"bytes"
	"strings"
	"testing"
)

func TestAuditVerifySanitizesServerStrings(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, auditVerifyRoute(`{"valid":false,"headId":null,"headHash":null,"verifiedRows":0,"lastAnchoredAt":null,"mode":"tail\u001b[2J","brokenAt":"0190cccc-7777-7777-7777-000000000011\u001b]8;;https://evil.example\u0007","error":"chain\u001b[31m mismatch","interruptedPending":0,"anchored":false,"startedAt":"2026-11-22T10:00:01Z\u001b[0m","finishedAt":"2026-11-22T10:00:02Z"}`))
	restore := goldenEnv(t, dir, core.URL)
	defer restore()

	stdout, _, code := captureRun(t, []string{"audit", "verify"})
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if strings.ContainsAny(stdout, "\x1b\x07") || strings.Contains(stdout, "evil.example") {
		t.Fatalf("audit verify leaked terminal controls:\n%s", stdout)
	}
	for _, want := range []string{
		"broken-at: 0190cccc-7777-7777-7777-000000000011\n",
		"error: chain mismatch\n",
		"run: 2026-11-22T10:00:01Z .. 2026-11-22T10:00:02Z\n",
	} {
		if !strings.Contains(stdout, want) {
			t.Fatalf("audit verify output missing %q:\n%s", want, stdout)
		}
	}
}

func TestInspectVerifyMetadataSanitizesServerStrings(t *testing.T) {
	t.Run("failed status", func(t *testing.T) {
		dir := t.TempDir()
		verification := `{"cosign":{"status":"untrusted\u001b[31m","details":null},"sbom":{"digest":"","mediaType":""},"provenance":{"digest":"","status":""},"verifiedAt":"2026-11-01T00:00:00Z"}`
		core := stubCore(t, artifactRoutes(verification)...)
		restore := goldenEnv(t, dir, core.URL)
		defer restore()

		_, stderr, code := captureRun(t, []string{"inspect", "agent/demo@1.0.0", "--verify"})
		if code != 1 {
			t.Fatalf("exit = %d, want 1", code)
		}
		if strings.ContainsAny(stderr, "\x1b\x07") {
			t.Fatalf("inspect --verify leaked terminal controls:\n%s", stderr)
		}
		if !strings.Contains(stderr, "verification failed (cosign status untrusted)\n") {
			t.Fatalf("inspect --verify output missing sanitized status:\n%s", stderr)
		}
	})

	t.Run("verified timestamp", func(t *testing.T) {
		dir := t.TempDir()
		verification := `{"cosign":{"status":"verified","details":null},"sbom":{"digest":"","mediaType":""},"provenance":{"digest":"","status":""},"verifiedAt":"2026-11-01T00:00:00Z\u001b]8;;https://evil.example\u0007"}`
		core := stubCore(t, artifactRoutes(verification)...)
		restore := goldenEnv(t, dir, core.URL)
		defer restore()

		_, stderr, code := captureRun(t, []string{"inspect", "agent/demo@1.0.0", "--verify"})
		if code != 0 {
			t.Fatalf("exit = %d, want 0", code)
		}
		if strings.ContainsAny(stderr, "\x1b\x07") || strings.Contains(stderr, "evil.example") {
			t.Fatalf("inspect --verify leaked terminal controls:\n%s", stderr)
		}
		if !strings.Contains(stderr, "verified (cosign metadata 2026-11-01T00:00:00Z)\n") {
			t.Fatalf("inspect --verify output missing sanitized timestamp:\n%s", stderr)
		}
	})
}

func TestPullResolvedOutputSanitizesServerStrings(t *testing.T) {
	dir := t.TempDir()
	core := stubCore(t, route{method: "GET", prefix: "/v1/resolve", status: 200, body: `{"artifactId":"0190cccc-1111-7111-8111-000000000001","versionId":"0190cccc-2222-7222-8222-00000000000a","version":"1.0.0","digest":"sha256:abc\u001b[2J","repo":"oci.example.invalid/weftplane/agent/demo\u001b]8;;https://evil.example\u0007","manifestMediaType":"application/vnd.oci.image.manifest.v1+json","policyState":"ok"}`})
	restore := goldenEnv(t, dir, core.URL)
	defer restore()

	_, stderr, _ := captureRun(t, []string{"pull", "agent/demo@1.0.0"})
	if strings.ContainsAny(stderr, "\x1b\x07") || strings.Contains(stderr, "evil.example") {
		t.Fatalf("pull leaked terminal controls:\n%s", stderr)
	}
	if !strings.Contains(stderr, "resolved agent/demo@1.0.0 -> sha256:abc (repo oci.example.invalid/weftplane/agent/demo)\n") {
		t.Fatalf("pull output missing sanitized resolution line:\n%s", stderr)
	}
}

func TestUnsignedReferrerLineSanitizesServerStrings(t *testing.T) {
	line := unsignedReferrerLine("sha256-x.sig\u001b[2J", "oci.example/weftplane/agent/demo\u001b]8;;https://evil.example\u0007")
	if strings.ContainsAny(line, "\x1b\x07") || strings.Contains(line, "evil.example") {
		t.Fatalf("unsigned referrer line leaked terminal controls: %q", line)
	}
	if want := "this artifact is unsigned — no sha256-x.sig referrer in oci.example/weftplane/agent/demo\n"; line != want {
		t.Fatalf("unsigned referrer line = %q, want %q", line, want)
	}
}

func TestWriteVerifyLinesSanitizesServerStrings(t *testing.T) {
	var buf bytes.Buffer
	writeVerifyLines(&buf, []string{
		"verification failed: payload\u001b[31m mismatch",
		"identity oidc\u001b]8;;https://evil.example\u0007 ok",
	})
	got := buf.String()
	if strings.ContainsAny(got, "\x1b\x07") || strings.Contains(got, "evil.example") {
		t.Fatalf("verify lines leaked terminal controls: %q", got)
	}
	if want := "verification failed: payload mismatch\nidentity oidc ok\n"; got != want {
		t.Fatalf("verify lines = %q, want %q", got, want)
	}
}

func TestPublishPublishedDigestSanitizesServerStrings(t *testing.T) {
	dir := t.TempDir()
	bundlePath := writeBundle(t, dir)
	oci := newOCIStub(t)
	response := strings.Replace(fixture("publish_response.json"),
		"0b140aaf920596cc23380c6629c73d60a9fd4f3aa0b3443ef67def152fb1a273",
		`bad\u001b[2J\u001b]8;;https://evil.example\u0007`, 1)
	core, _ := publishContractCore(t, oci, response)
	restore := goldenEnv(t, dir, core.URL)
	defer restore()

	_, stderr, code := captureRun(t, []string{"publish", "agent", "--file", bundlePath, "--yes"})
	if code != 0 {
		t.Fatalf("publish exit = %d\nstderr: %s", code, stderr)
	}
	if strings.ContainsAny(stderr, "\x1b\x07") || strings.Contains(stderr, "evil.example") {
		t.Fatalf("publish leaked terminal controls:\n%s", stderr)
	}
	if !strings.Contains(stderr, "published demo@1.0.0 (digest sha256:bad)\n") {
		t.Fatalf("publish output missing sanitized digest:\n%s", stderr)
	}
}
