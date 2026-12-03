package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"testing"
)

// genKeyPEM generates a fresh P-256 keypair as PKCS8/PKIX PEM (hermetic
// fixtures; nothing committed).
func genKeyPEM(t *testing.T) (privPEM, pubPEM []byte) {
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
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
}

// dssePAE is the DSSE pre-authentication encoding (v1).
func dssePAE(payloadType string, payload []byte) []byte {
	return []byte(fmt.Sprintf("DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(payload), payload))
}

// makeDSSEBundle builds a sigstore bundle v0.3 with a DSSE envelope whose
// in-toto statement binds subjectDigest — the shape cosign's --key path
// verifies. No cert chain, no tlog entry (offline --key path, §7.1 path 4).
func makeDSSEBundle(t *testing.T, privPEM []byte, subjectDigest string) []byte {
	t.Helper()
	block, _ := pem.Decode(privPEM)
	if block == nil {
		t.Fatal("no PEM block in private key")
	}
	priv, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, ok := priv.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatal("not an ECDSA key")
	}
	hexDigest := trimSha256(subjectDigest)
	statement := map[string]any{
		"_type": "https://in-toto.io/Statement/v1",
		"subject": []map[string]any{{
			"name":   "agent/demo",
			"digest": map[string]string{"sha256": hexDigest},
		}},
		"predicateType": "https://weftplane.dev/test/v1",
		"predicate":     map[string]any{},
	}
	payload, err := json.Marshal(statement)
	if err != nil {
		t.Fatal(err)
	}
	payloadType := "application/vnd.in-toto+json"
	sum := sha256.Sum256(dssePAE(payloadType, payload))
	sig, err := ecKey.Sign(rand.Reader, sum[:], nil) // ASN.1 for ECDSA
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]any{
		"payloadType": payloadType,
		"payload":     base64.StdEncoding.EncodeToString(payload),
		"signatures": []map[string]string{{
			"sig": base64.StdEncoding.EncodeToString(sig),
		}},
	}
	b := map[string]any{
		"mediaType":            "application/vnd.dev.sigstore.bundle.v0.3+json",
		"verificationMaterial": map[string]any{"publicKey": map[string]string{"hint": "test-key"}},
		"dsseEnvelope":         env,
	}
	out, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func trimSha256(d string) string {
	const p = "sha256:"
	if len(d) > len(p) && d[:len(p)] == p {
		return d[len(p):]
	}
	return d
}

// digestOf is the sha256 hex of content.
func digestOf(b []byte) string {
	s := sha256.Sum256(b)
	return fmt.Sprintf("sha256:%x", s)
}
