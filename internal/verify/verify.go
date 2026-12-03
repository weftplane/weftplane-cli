// Package verify implements the local cosign verification leg (docs/
// design-cli.md §6.3, Registry §6.2/§7.1): bundle-path verification via the
// cosign libraries (in-process — no shelling to a cosign binary, §7), the
// offline --key path, and the exit-code mapping 0/1/2.
package verify

import (
	"bytes"
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/sigstore/cosign/v2/pkg/cosign"
	cosignsig "github.com/sigstore/cosign/v2/pkg/signature"
	bundle "github.com/sigstore/sigstore-go/pkg/bundle"
	"github.com/sigstore/sigstore-go/pkg/root"
	"github.com/sigstore/sigstore-go/pkg/verify"
)

// Roots are embedded from the repo (§4.3): the official Sigstore
// trusted_root.json plus the standalone Fulcio root / Rekor pubkey PEMs
// (fingerprints for `wftctl version -o json`; a --roots dir may override with
// either a trusted_root.json or a fulcio/rekor PEM pair).
//
// Provenance: roots/trusted_root.json is copied verbatim from
// sigstore@v1.11.3 (pkg/tuf/repository/targets/trusted_root.json).
var (
	//go:embed roots/trusted_root.json
	trustedRootJSON []byte
	//go:embed roots/fulcio.crt.pem
	fulcioRootPEM string
	//go:embed roots/rekor.pub.pem
	rekorPubPEM string
)

// simpleSigningPayloadType is the cosign simple-signing DSSE payload type —
// the emit side of `publish --sign-key` (internal/registry.MTSig).
const simpleSigningPayloadType = "application/vnd.dev.cosign.simplesigning.v1+json"

// Outcome is the verify exit triple (Registry §6.2, §5.4):
// 0 verified, 1 verification failed, 2 unsigned.
type Outcome int

const (
	Verified Outcome = 0
	Failed   Outcome = 1
	Unsigned Outcome = 2
)

// Options carries one verification request.
type Options struct {
	// ManifestDigest is the requested artifact digest (sha256:…) — the bundle
	// is bound to it via the artifact-digest policy (tamper → Failed).
	ManifestDigest string
	// Bundle is the raw sigstore bundle JSON (from verification metadata or a
	// fetched referrer).
	Bundle []byte
	// KeyPath is an operator-supplied PEM public key (offline, Registry §7.1
	// path 4). Exclusive with the bundled-roots path.
	KeyPath string
	// RootsDir overrides the embedded Fulcio/Rekor roots (§4.3).
	RootsDir string
	// Offline forbids any network beyond what the bundle carries.
	Offline bool
	// Identities are the SAN/issuer matchers (declared authors / workspace
	// identity regex, Registry §7.1 step 3).
	Identities []cosign.Identity
}

// Result is the engine outcome with human-readable lines (§6.3 sample).
type Result struct {
	Outcome Outcome
	Lines   []string
}

// Verify runs the local verification leg.
func Verify(ctx context.Context, o Options) (*Result, error) {
	if len(o.Bundle) == 0 || string(o.Bundle) == "null" {
		return &Result{Outcome: Unsigned}, nil
	}
	var entity bundle.Bundle
	if err := json.Unmarshal(o.Bundle, &entity); err != nil {
		// Malformed verification material is a failed verification, not
		// "unsigned" — the metadata claimed a signature exists.
		return &Result{Outcome: Failed, Lines: []string{"verification material is malformed: " + canonicalErr(err)}}, nil
	}

	co := &cosign.CheckOpts{NewBundleFormat: true}
	// The new-bundle verifier requires a trusted root even on the --key path;
	// the signature itself is checked against the injected SigVerifier.
	tm, err := trustedMaterial(o.RootsDir)
	if err != nil {
		return nil, err
	}
	co.TrustedMaterial = tm
	if o.KeyPath != "" {
		pemBytes, err := os.ReadFile(o.KeyPath)
		if err != nil {
			return nil, fmt.Errorf("read --key: %w", err)
		}
		// A simple-signing DSSE envelope is not an in-toto statement, and
		// sigstore-go's artifact-digest policy only consumes statements —
		// VerifyNewBundle would reject the envelope outright. The --key path
		// verifies it directly, mirroring the Registry verifier (Registry
		// internal/verify: verifyDSSE + payloadAttests).
		if isSimpleSigningEnvelope(o.Bundle) {
			if err := verifySimpleSigningKey(o.Bundle, pemBytes, o.ManifestDigest); err != nil {
				return &Result{Outcome: Failed, Lines: []string{"verification failed: " + canonicalErr(err)}}, nil
			}
			return &Result{Outcome: Verified, Lines: []string{"cosign verified (--key path, offline)"}}, nil
		}
		v, err := cosignsig.LoadPublicKeyRaw(pemBytes, crypto.SHA256)
		if err != nil {
			return nil, fmt.Errorf("load public key: %w", err)
		}
		co.SigVerifier = v
		// Offline --key path (§7.1 path 4): a raw DSSE bundle carries no
		// transparency-log entry, and no network may be contacted.
		co.IgnoreTlog = true
	} else {
		co.Identities = o.Identities
	}
	// Artifact-binding policy: the bundle's subject must equal the requested
	// digest (§6.3: digest mismatch is a hard verification failure — a
	// pulled-but-tampered layer is a hard 1 with the offending digest).
	digestHex := strings.TrimPrefix(o.ManifestDigest, "sha256:")
	digestBytes, err := hex.DecodeString(digestHex)
	if err != nil || len(digestBytes) != 32 {
		return nil, fmt.Errorf("invalid manifest digest %q", o.ManifestDigest)
	}
	policy := verify.WithArtifactDigest("sha256", digestBytes)

	if _, err := cosign.VerifyNewBundle(ctx, co, policy, &entity); err != nil {
		return &Result{Outcome: Failed, Lines: []string{"verification failed: " + canonicalErr(err)}}, nil
	}
	r := &Result{Outcome: Verified}
	if o.KeyPath != "" {
		r.Lines = append(r.Lines, "cosign verified (--key path, offline)")
	} else {
		r.Lines = append(r.Lines, "cosign verified (bundle path: Fulcio chain OK, Rekor inclusion OK)")
	}
	return r, nil
}

// isSimpleSigningEnvelope reports whether bundleJSON carries a DSSE envelope
// whose payload is a cosign simple-signing payload.
func isSimpleSigningEnvelope(bundleJSON []byte) bool {
	var probe struct {
		DSSEEnvelope *struct {
			PayloadType string `json:"payloadType"`
		} `json:"dsseEnvelope"`
	}
	if err := json.Unmarshal(bundleJSON, &probe); err != nil {
		return false
	}
	return probe.DSSEEnvelope != nil && probe.DSSEEnvelope.PayloadType == simpleSigningPayloadType
}

// verifySimpleSigningKey verifies a bundle v0.3 simple-signing DSSE envelope
// against a raw public key: exactly one signature over the PAE of the payload,
// and the payload's critical.image.docker-manifest-digest equal to
// manifestDigest.
func verifySimpleSigningKey(bundleJSON, pubPEM []byte, manifestDigest string) error {
	var b struct {
		DSSEEnvelope struct {
			PayloadType string `json:"payloadType"`
			Payload     string `json:"payload"`
			Signatures  []struct {
				Sig string `json:"sig"`
			} `json:"signatures"`
		} `json:"dsseEnvelope"`
	}
	if err := json.Unmarshal(bundleJSON, &b); err != nil {
		return fmt.Errorf("parse bundle: %w", err)
	}
	env := b.DSSEEnvelope
	if len(env.Signatures) != 1 {
		return fmt.Errorf("exactly one signature is required, found %d", len(env.Signatures))
	}
	sig, err := base64StdOrURL(env.Signatures[0].Sig)
	if err != nil {
		return fmt.Errorf("decode signature: %w", err)
	}
	payload, err := base64StdOrURL(env.Payload)
	if err != nil {
		return fmt.Errorf("decode payload: %w", err)
	}
	v, err := cosignsig.LoadPublicKeyRaw(pubPEM, crypto.SHA256)
	if err != nil {
		return fmt.Errorf("load public key: %w", err)
	}
	if err := v.VerifySignature(bytes.NewReader(sig), bytes.NewReader(pae(env.PayloadType, payload))); err != nil {
		return fmt.Errorf("signature does not verify over the DSSE PAE: %w", err)
	}
	var p struct {
		Critical struct {
			Image struct {
				DockerManifestDigest string `json:"docker-manifest-digest"`
			} `json:"image"`
		} `json:"critical"`
	}
	if err := json.Unmarshal(payload, &p); err != nil {
		return fmt.Errorf("parse simple-signing payload: %w", err)
	}
	if p.Critical.Image.DockerManifestDigest != manifestDigest {
		return fmt.Errorf("payload attests digest %q, expected %q", p.Critical.Image.DockerManifestDigest, manifestDigest)
	}
	return nil
}

// base64Decode accepts both standard and URL-safe alphabets (Registry
// verifyDSSE does the same — DSSE producers emit either).
func base64StdOrURL(s string) ([]byte, error) {
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.URLEncoding.DecodeString(s)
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

// canonicalErr collapses whitespace runs in library error text. protojson
// injects non-deterministic spacing into its error strings on purpose, which
// would make rendered output unstable across runs (the C10 golden contract).
func canonicalErr(err error) string {
	return strings.Join(strings.Fields(err.Error()), " ")
}

// ParseIdentities converts --identity san=…/issuer=… repeatable flags into
// cosign SAN matchers (Registry §7.1 step 3).
func ParseIdentities(vals []string) ([]cosign.Identity, error) {
	var out []cosign.Identity
	for _, v := range vals {
		k, rest, ok := strings.Cut(v, "=")
		if !ok {
			return nil, fmt.Errorf("invalid --identity %q (want san=<regex> or issuer=<regex>)", v)
		}
		id := cosign.Identity{}
		switch k {
		case "san":
			id.SubjectRegExp = rest
		case "issuer":
			id.IssuerRegExp = rest
		case "san-exact":
			id.Subject = rest
		case "issuer-exact":
			id.Issuer = rest
		default:
			return nil, fmt.Errorf("unknown --identity key %q", k)
		}
		out = append(out, id)
	}
	return out, nil
}

// trustedMaterial resolves the sigstore trust roots: --roots dir
// (trusted_root.json or fulcio/rekor PEM pair) over the embedded set (§4.3).
func trustedMaterial(dir string) (root.TrustedMaterial, error) {
	if dir != "" {
		if b, err := os.ReadFile(filepath.Join(dir, "trusted_root.json")); err == nil {
			return root.NewTrustedRootFromJSON(b)
		}
		f, ferr := os.ReadFile(filepath.Join(dir, "fulcio.crt.pem"))
		r, rerr := os.ReadFile(filepath.Join(dir, "rekor.pub.pem"))
		if ferr == nil && rerr == nil {
			return trustedRootFromPEM(string(f), string(r))
		}
		return nil, fmt.Errorf("--roots %s: provide trusted_root.json or fulcio.crt.pem + rekor.pub.pem", dir)
	}
	return root.NewTrustedRootFromJSON(trustedRootJSON)
}

// trustedRootFromPEM builds a TrustedRoot from a standalone Fulcio PEM and a
// Rekor public key PEM. The tlog ID is the RFC 6962 key hash (sha256 over the
// SPKI DER).
func trustedRootFromPEM(fulcioPEM, rekorPEM string) (root.TrustedMaterial, error) {
	certs, err := parseCertPEM(fulcioPEM)
	if err != nil {
		return nil, err
	}
	pub, err := parsePubKeyPEM(rekorPEM)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	id := sha256.Sum256(der)
	tlogs := map[string]*root.TransparencyLog{
		hex.EncodeToString(id[:]): {
			BaseURL:           "override",
			ID:                id[:],
			HashFunc:          crypto.SHA256,
			PublicKey:         pub,
			SignatureHashFunc: crypto.SHA256,
		},
	}
	ca := &root.FulcioCertificateAuthority{Root: certs[len(certs)-1]}
	if len(certs) > 1 {
		ca.Intermediates = certs[:len(certs)-1]
	}
	return root.NewTrustedRoot(root.TrustedRootMediaType01,
		[]root.CertificateAuthority{ca}, nil, nil, tlogs)
}

func parseCertPEM(p string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	rest := []byte(p)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("parse certificate: %w", err)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("no certificates found in PEM")
	}
	return out, nil
}

func parsePubKeyPEM(p string) (crypto.PublicKey, error) {
	block, _ := pem.Decode([]byte(p))
	if block == nil {
		return nil, errors.New("no PEM block in Rekor public key")
	}
	return x509.ParsePKIXPublicKey(block.Bytes)
}

// EmbeddedRootFingerprints returns the sha256 fingerprints of the embedded
// roots for `wftctl version -o json` (§5.7 / §4.3 operator auditing).
func EmbeddedRootFingerprints() map[string]string {
	return map[string]string{
		"fulcio":       Fingerprint(fulcioRootPEM),
		"rekor":        Fingerprint(rekorPubPEM),
		"trusted-root": Fingerprint(string(trustedRootJSON)),
	}
}

// Fingerprint returns the sha256:<hex> of PEM material.
func Fingerprint(s string) string {
	sum := sha256.Sum256([]byte(s))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// ExtractBundle pulls the inline bundle out of verification metadata when it
// is wrapped, else passes the value through.
func ExtractBundle(v json.RawMessage) []byte {
	var wrapper struct {
		Bundle json.RawMessage `json:"bundle"`
	}
	if err := json.Unmarshal(v, &wrapper); err == nil && len(wrapper.Bundle) > 0 {
		return wrapper.Bundle
	}
	return v
}
