package registry

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	cosignsig "github.com/sigstore/cosign/v2/pkg/signature"
	protobundle "github.com/sigstore/protobuf-specs/gen/pb-go/bundle/v1"
	protocommon "github.com/sigstore/protobuf-specs/gen/pb-go/common/v1"
	protodsse "github.com/sigstore/protobuf-specs/gen/pb-go/dsse"
	"github.com/sigstore/sigstore/pkg/signature"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/weftplane/weftplane-cli/internal/oci"
)

// Suffixes and media types for the referrers tag scheme (cosign convention
// sha256-<hex>.sig / .att; SBOM per Registry §7.6, provenance as SLSA v1.0
// in-toto statement).
const (
	SigSuffix = ".sig"
	AttSuffix = ".att"
	MTSig     = "application/vnd.dev.cosign.simplesigning.v1+json"
	MTSBOM    = "application/spdx+json"
	MTProv    = "application/vnd.in-toto+json"
	ATSig     = "application/vnd.dev.cosign.simplesigning.v1+json"
	ATSBOM    = "application/vnd.weftplane.sbom.v1+json"
	ATProv    = "application/vnd.weftplane.provenance.v1+json"

	// BundleMediaType is the sigstore bundle v0.3 JSON media type — the
	// canonical signature artifact.
	BundleMediaType = "application/vnd.dev.sigstore.bundle.v0.3+json"
)

// nowFunc is seam for tests; time.Now in production.
var nowFunc = time.Now

// NowForTest freezes the manifest timestamp (deterministic digests in golden
// tests) and returns a restore func.
func NowForTest(t time.Time) (restore func()) {
	old := nowFunc
	nowFunc = func() time.Time { return t }
	return func() { nowFunc = old }
}

// SignManifest produces a sigstore bundle v0.3 — a DSSE envelope over the
// PAE of the cosign simple-signing payload for the manifest digest (Registry
// §7.6, design-cli §6.2 --sign/--sign-key; canonical signature contract —
// consumed by the Registry verifier and cosign VerifyNewBundle). The key is
// a path, never a body (§7 argv hygiene): plain unencrypted PEMs load
// directly; cosign-encrypted PEMs take the passphrase from COSIGN_PASSWORD.
func SignManifest(manifestDigest, dockerRef, keyPath string) ([]byte, error) {
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("read --sign-key: %w", err)
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, fmt.Errorf("--sign-key %s: no PEM block found", keyPath)
	}
	var sv signature.SignerVerifier
	switch block.Type {
	case "PRIVATE KEY", "EC PRIVATE KEY", "RSA PRIVATE KEY":
		pk, err := parsePlainKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("load --sign-key: %w", err)
		}
		sv, err = signature.LoadSignerVerifier(pk, crypto.SHA256)
		if err != nil {
			return nil, fmt.Errorf("load --sign-key: %w", err)
		}
	default:
		// cosign-encrypted PEM (generate-key-pair shape); cosign's loader
		// only accepts its own encrypted types.
		sv, err = cosignsig.SignerVerifierFromKeyRef(context.Background(), keyPath, cosignPassFunc, nil)
		if err != nil {
			return nil, fmt.Errorf("load --sign-key: %w", err)
		}
	}
	payload := map[string]any{
		"critical": map[string]any{
			"identity": map[string]string{"docker-reference": dockerRef},
			"image":    map[string]string{"docker-manifest-digest": manifestDigest},
			"type":     "cosign container image signature",
		},
		"optional": nil,
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	sig, err := sv.SignMessage(bytes.NewReader(pae(MTSig, payloadJSON)))
	if err != nil {
		return nil, fmt.Errorf("sign: %w", err)
	}
	// Bundle v0.3 spec: when the verification material is a public key hint,
	// the DSSE signature keyid MUST equal it. Both stay empty — cosign's
	// --key verifiers match envelopes by signature content, not hint, and an
	// unresolvable hint makes dsse envelope verifiers drop the signature.
	b := &protobundle.Bundle{
		MediaType: BundleMediaType,
		VerificationMaterial: &protobundle.VerificationMaterial{
			Content: &protobundle.VerificationMaterial_PublicKey{
				PublicKey: &protocommon.PublicKeyIdentifier{},
			},
		},
		Content: &protobundle.Bundle_DsseEnvelope{
			DsseEnvelope: &protodsse.Envelope{
				PayloadType: MTSig,
				Payload:     payloadJSON,
				Signatures:  []*protodsse.Signature{{Sig: sig}},
			},
		},
	}
	return protojson.Marshal(b)
}

// pae is the DSSE pre-authentication encoding:
// "DSSEv1" SP LEN(type) SP type SP LEN(payload) SP payload.
func pae(payloadType string, payload []byte) []byte {
	out := []byte("DSSEv1 ")
	out = append(out, strconv.Itoa(len(payloadType))...)
	out = append(out, ' ')
	out = append(out, payloadType...)
	out = append(out, ' ')
	out = append(out, strconv.Itoa(len(payload))...)
	out = append(out, ' ')
	return append(out, payload...)
}

func cosignPassFunc(bool) ([]byte, error) {
	if p, ok := os.LookupEnv("COSIGN_PASSWORD"); ok {
		return []byte(p), nil
	}
	return nil, fmt.Errorf("key is encrypted and COSIGN_PASSWORD is not set")
}

// parsePlainKey accepts the unencrypted PEM bodies --sign-key supports.
func parsePlainKey(der []byte) (crypto.Signer, error) {
	if pk, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		s, ok := pk.(crypto.Signer)
		if !ok {
			return nil, fmt.Errorf("key is not usable for signing")
		}
		return s, nil
	}
	if pk, err := x509.ParseECPrivateKey(der); err == nil {
		return pk, nil
	}
	return x509.ParsePKCS1PrivateKey(der)
}

// ReferrerTag builds "sha256-<hex><suffix>" for a subject digest (referrers
// tag scheme).
func ReferrerTag(subjectDigest, suffix string) (string, error) {
	hexPart := strings.TrimPrefix(subjectDigest, "sha256:")
	b, err := hex.DecodeString(hexPart)
	if err != nil || len(b) != 32 {
		return "", fmt.Errorf("subject digest %q is not a valid sha256", subjectDigest)
	}
	return "sha256-" + hexPart + suffix, nil
}

// emptyConfig is the OCI empty descriptor used for attestation manifests.
var emptyConfigBlob = []byte("{}")
var emptyConfig = oci.Descriptor("application/vnd.oci.empty.v1+json", emptyConfigBlob)

// EmptyConfigBlob is the config blob every referrer manifest references.
// Registries reject a manifest whose config blob is absent, so the push
// path must upload it before the manifest.
func EmptyConfigBlob() (mediaType string, blob []byte) {
	return emptyConfig.MediaType, emptyConfigBlob
}

// AttestationManifest builds an OCI 1.1 referrer manifest with subject set
// (artifactType + one attestation layer). The content blob must be pushed
// first — the manifest references it by digest.
func AttestationManifest(artifactType, mediaType string, content []byte, subjectDigest string, subjectSize int64) ([]byte, error) {
	if _, err := ReferrerTag(subjectDigest, ""); err != nil {
		return nil, err
	}
	mf := map[string]any{
		"schemaVersion": 2,
		"mediaType":     MTManifest,
		"artifactType":  artifactType,
		"config": map[string]any{
			"mediaType": emptyConfig.MediaType,
			"digest":    string(emptyConfig.Digest),
			"size":      emptyConfig.Size,
		},
		"layers": []map[string]any{{
			"mediaType": mediaType,
			"digest":    oci.DigestOf(content),
			"size":      int64(len(content)),
		}},
		"subject": map[string]any{
			"mediaType": MTManifest,
			"digest":    subjectDigest,
			"size":      subjectSize,
		},
		"annotations": map[string]string{
			"org.opencontainers.image.created": nowFunc().UTC().Format(time.RFC3339),
		},
	}
	return json.Marshal(mf)
}
