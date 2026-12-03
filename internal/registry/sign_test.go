package registry

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/weftplane/weftplane-cli/internal/verify"
)

func genSignKey(t *testing.T) (privPath, pubPEM string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	privPath = filepath.Join(t.TempDir(), "signing.key")
	if err := os.WriteFile(privPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return privPath, string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}))
}

// TestSignManifestBundleRoundTrip signs a manifest digest with an
// unencrypted private-key PEM and verifies the emitted bundle two ways
// (Registry §7.6, canonical signature contract): through the local
// verification leg (sigstore-go/cosign new-bundle, --key offline path) and
// through the DSSE/PAE wire checks the Registry verifier applies.
func TestSignManifestBundleRoundTrip(t *testing.T) {
	privPath, pubPEM := genSignKey(t)
	pubPath := filepath.Join(t.TempDir(), "signing.pub")
	if err := os.WriteFile(pubPath, []byte(pubPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	digest := fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("manifest")))
	bundleJSON, err := SignManifest(digest, "weftplane/agent/demo:v1.0.0", privPath)
	if err != nil {
		t.Fatal(err)
	}

	// 1. Local verification leg — the exact §7.1 path-4 shape.
	res, err := verify.Verify(context.Background(), verify.Options{
		ManifestDigest: digest,
		Bundle:         bundleJSON,
		KeyPath:        pubPath,
		Offline:        true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.Outcome != verify.Verified {
		t.Fatalf("outcome = %v, lines = %v", res.Outcome, res.Lines)
	}

	// 2. Registry-verifier wire checks: bundle media type, DSSE payloadType,
	// payload attesting the digest, exactly one signature over the PAE, and
	// the v0.3 hint==keyid rule.
	var b struct {
		MediaType            string `json:"mediaType"`
		VerificationMaterial struct {
			PublicKey *struct {
				Hint string `json:"hint"`
			} `json:"publicKey"`
		} `json:"verificationMaterial"`
		DSSEEnvelope struct {
			PayloadType string `json:"payloadType"`
			Payload     string `json:"payload"`
			Signatures  []struct {
				Sig   string `json:"sig"`
				Keyid string `json:"keyid"`
			} `json:"signatures"`
		} `json:"dsseEnvelope"`
	}
	if err := json.Unmarshal(bundleJSON, &b); err != nil {
		t.Fatal(err)
	}
	if b.MediaType != BundleMediaType {
		t.Fatalf("mediaType = %q", b.MediaType)
	}
	if b.VerificationMaterial.PublicKey == nil {
		t.Fatal("missing publicKey verification material")
	}
	if b.DSSEEnvelope.PayloadType != MTSig {
		t.Fatalf("payloadType = %q", b.DSSEEnvelope.PayloadType)
	}
	if len(b.DSSEEnvelope.Signatures) != 1 {
		t.Fatalf("signatures = %d", len(b.DSSEEnvelope.Signatures))
	}
	if b.DSSEEnvelope.Signatures[0].Keyid != b.VerificationMaterial.PublicKey.Hint {
		t.Fatalf("keyid %q != hint %q", b.DSSEEnvelope.Signatures[0].Keyid, b.VerificationMaterial.PublicKey.Hint)
	}
	payload, err := base64.StdEncoding.DecodeString(b.DSSEEnvelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		Critical struct {
			Identity map[string]string `json:"identity"`
			Image    map[string]string `json:"image"`
			Type     string            `json:"type"`
		} `json:"critical"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		t.Fatal(err)
	}
	if p.Critical.Image["docker-manifest-digest"] != digest {
		t.Fatalf("digest = %q", p.Critical.Image["docker-manifest-digest"])
	}
	if p.Critical.Identity["docker-reference"] != "weftplane/agent/demo:v1.0.0" {
		t.Fatalf("ref = %q", p.Critical.Identity["docker-reference"])
	}
	sig, err := base64.StdEncoding.DecodeString(b.DSSEEnvelope.Signatures[0].Sig)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode([]byte(pubPEM))
	if block == nil {
		t.Fatal("no public PEM block")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pae(MTSig, payload))
	if !ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), sum[:], sig) {
		t.Fatal("signature does not verify over the PAE")
	}
	tampered := append([]byte(nil), payload...)
	tampered[0] ^= 0xff
	sum2 := sha256.Sum256(pae(MTSig, tampered))
	if ecdsa.VerifyASN1(pub.(*ecdsa.PublicKey), sum2[:], sig) {
		t.Fatal("signature verified over tampered payload")
	}
}

func TestSignManifestMissingKeyErrors(t *testing.T) {
	t.Setenv("COSIGN_PASSWORD", "")
	if _, err := SignManifest("sha256:"+string(make([]byte, 32)), "ref", "/nonexistent/key.pem"); err == nil {
		t.Fatal("missing key must error")
	}
}

func TestReferrerTag(t *testing.T) {
	hex := "dd06117e781aa560fd59c14c83bd77f26e0b90e8b127466050a4335d8116bf79"
	tag, err := ReferrerTag("sha256:"+hex, SigSuffix)
	if err != nil {
		t.Fatal(err)
	}
	if tag != "sha256-"+hex+".sig" {
		t.Fatalf("tag = %q", tag)
	}
	if _, err := ReferrerTag("sha256:nothex", AttSuffix); err == nil {
		t.Fatal("bad digest accepted")
	}
}

func TestAttestationManifestShape(t *testing.T) {
	restore := NowForTest(testTime)
	defer restore()
	content := []byte(`{"spdxVersion":"SPDX-2.3"}`)
	digest := "sha256:dd06117e781aa560fd59c14c83bd77f26e0b90e8b127466050a4335d8116bf79"
	mf, err := AttestationManifest(ATSBOM, MTSBOM, content, digest, 1234)
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		SchemaVersion int               `json:"schemaVersion"`
		MediaType     string            `json:"mediaType"`
		ArtifactType  string            `json:"artifactType"`
		Subject       map[string]any    `json:"subject"`
		Layers        []map[string]any  `json:"layers"`
		Annotations   map[string]string `json:"annotations"`
	}
	if err := json.Unmarshal(mf, &m); err != nil {
		t.Fatal(err)
	}
	if m.SchemaVersion != 2 || m.ArtifactType != ATSBOM || m.MediaType != MTManifest {
		t.Fatalf("manifest = %s", mf)
	}
	if m.Subject["digest"] != digest || m.Subject["size"] != float64(1234) {
		t.Fatalf("subject = %v", m.Subject)
	}
	if len(m.Layers) != 1 || m.Layers[0]["mediaType"] != MTSBOM {
		t.Fatalf("layers = %v", m.Layers)
	}
	if _, ok := m.Annotations["org.opencontainers.image.created"]; !ok {
		t.Fatal("missing created annotation")
	}
}

var testTime = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
