// Package oci implements OCI 1.1 blob/manifest push+pull BY DIGEST
// (docs/design-cli.md §3.1 rule 2, Registry D-reg-10). Blob traffic is never
// proxied through Core or Registry; push follows the session push plan, pull
// follows a resolved digest. Standalone mode uses the ambient credential
// chain (§6.8): docker config.json + explicit session credentials.
package oci

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"
	"oras.land/oras-go/v2/errdef"
	"oras.land/oras-go/v2/registry/remote"
	"oras.land/oras-go/v2/registry/remote/auth"
	"oras.land/oras-go/v2/registry/remote/errcode"
	"oras.land/oras-go/v2/registry/remote/retry"
)

// Auth is a credential pair for one registry scope. Push credentials are
// session-scoped, single-use, TTL ≤ 15 min (Registry §3.2).
type Auth struct {
	Username string
	Secret   string
}

// Reference splits a repo path into host and repository name.
type Reference struct {
	Host string
	Repo string
}

// ParseRef splits "<host>/<repo>" — the host is the first component
// (registry[:port] or localhost).
func ParseRef(repo string) (Reference, error) {
	parts := strings.SplitN(repo, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return Reference{}, fmt.Errorf("invalid repository %q (want <host>/<repo>)", repo)
	}
	host := parts[0]
	if !strings.Contains(host, ".") && !strings.Contains(host, ":") && host != "localhost" {
		return Reference{}, fmt.Errorf("repository %q has no registry host", repo)
	}
	return Reference{Host: host, Repo: parts[1]}, nil
}

func repository(ref Reference, a *Auth) (*remote.Repository, error) {
	r, err := remote.NewRepository(ref.Host + "/" + ref.Repo)
	if err != nil {
		return nil, err
	}
	r.PlainHTTP = isPlainHTTP(ref.Host)
	if a != nil && a.Secret != "" {
		r.Client = &auth.Client{
			Client: retry.DefaultClient,
			Cache:  auth.NewCache(),
			Credential: auth.StaticCredential(ref.Host, auth.Credential{
				Username: a.Username,
				Password: a.Secret,
			}),
		}
	} else {
		r.Client = &auth.Client{Client: retry.DefaultClient, Cache: auth.NewCache()}
	}
	return r, nil
}

// isPlainHTTP treats localhost/kind-style hosts as insecure registries
// (the kind distribution serves plain HTTP). TLS is the default everywhere else.
func isPlainHTTP(host string) bool {
	h := host
	if i := strings.LastIndex(h, ":"); i > 0 && !strings.HasSuffix(host[i+1:], "]") {
		h = h[:i] // strip port for the check
	}
	return h == "localhost" || h == "127.0.0.1" || h == "::1" || strings.HasPrefix(h, "127.")
}

// Descriptor computes the OCI descriptor for content.
func Descriptor(mediaType string, data []byte) ocispec.Descriptor {
	return ocispec.Descriptor{
		MediaType: mediaType,
		Digest:    digest.FromBytes(data),
		Size:      int64(len(data)),
	}
}

// DigestOf returns the sha256:<hex> of content.
func DigestOf(data []byte) string {
	return digest.FromBytes(data).String()
}

// PushBlob pushes one blob (C3 push order: config blob → layer blobs →
// manifest last).
func PushBlob(ctx context.Context, repo string, mediaType string, data []byte, a *Auth) (ocispec.Descriptor, error) {
	ref, err := ParseRef(repo)
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	r, err := repository(ref, a)
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	desc := Descriptor(mediaType, data)
	if err := r.Blobs().Push(ctx, desc, bytes.NewReader(data)); err != nil {
		return ocispec.Descriptor{}, err
	}
	return desc, nil
}

// PushManifest pushes the manifest itself — LAST in the C3 push order, so a
// tag never resolves to a partial artifact (Registry §3.4).
func PushManifest(ctx context.Context, repo string, mediaType string, manifest []byte, a *Auth) (ocispec.Descriptor, error) {
	ref, err := ParseRef(repo)
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	r, err := repository(ref, a)
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	desc := Descriptor(mediaType, manifest)
	if err := r.Manifests().Push(ctx, desc, bytes.NewReader(manifest)); err != nil {
		return ocispec.Descriptor{}, err
	}
	return desc, nil
}

// PushManifestTag pushes a manifest under an explicit tag — the referrers tag
// scheme (sha256-<hex>.sig/.att) used for signatures and attestations.
func PushManifestTag(ctx context.Context, repo string, mediaType string, manifest []byte, tag string, a *Auth) (ocispec.Descriptor, error) {
	ref, err := ParseRef(repo)
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	r, err := repository(ref, a)
	if err != nil {
		return ocispec.Descriptor{}, err
	}
	desc := Descriptor(mediaType, manifest)
	if err := r.Manifests().PushReference(ctx, desc, bytes.NewReader(manifest), tag); err != nil {
		return ocispec.Descriptor{}, err
	}
	return desc, nil
}

// FetchBlob pulls one blob by digest and verifies its digest against the
// request (§6.3: a pulled-but-tampered layer is a hard failure).
func FetchBlob(ctx context.Context, repo, digest string, a *Auth) ([]byte, error) {
	data, _, err := fetchByDigest(ctx, repo, ocispec.MediaTypeImageLayer, digest, a)
	return data, err
}

// FetchManifest pulls the manifest by digest; returns bytes and media type.
func FetchManifest(ctx context.Context, repo, digest string, a *Auth) ([]byte, string, error) {
	return fetchByDigest(ctx, repo, ocispec.MediaTypeImageManifest, digest, a)
}

// ErrReferrerMissing reports an absent referrers tag — the caller decides
// unsigned (exit 2) vs hard failure.
var ErrReferrerMissing = errors.New("referrer not found")

// SplitImageRef splits a qualified image ref into repository and tag at the
// LAST colon; a ref without an explicit tag errors — the digest is resolved
// FROM the tag, never guessed.
func SplitImageRef(ref string) (repo, tag string, err error) {
	i := strings.LastIndex(ref, ":")
	if i < 0 || strings.Contains(ref[i+1:], "/") {
		return "", "", fmt.Errorf("image ref %q has no tag (the digest is resolved from the tag)", ref)
	}
	return ref[:i], ref[i+1:], nil
}

// FetchImageDigest resolves a container image reference (host/path:tag or
// path:tag) to its manifest digest. A ref without a host component is
// qualified with defaultHost (the bundle's registry host). The tag must be
// explicit — the digest is resolved FROM the tag. oras computes the
// descriptor digest from the response body when the server omits
// Docker-Content-Digest, so the digest is verified content, not a header
// echo. The manifest digest is all this fetches — no layer/blob download.
func FetchImageDigest(ctx context.Context, ref, defaultHost string, a *Auth) (string, error) {
	full, err := QualifyImageRef(ref, defaultHost)
	if err != nil {
		return "", err
	}
	repoPath, tag, err := SplitImageRef(full)
	if err != nil {
		return "", err
	}
	pr, err := ParseRef(repoPath)
	if err != nil {
		return "", err
	}
	r, err := repository(pr, a)
	if err != nil {
		return "", err
	}
	desc, rc, err := r.Manifests().FetchReference(ctx, tag)
	if err != nil {
		var er *errcode.ErrorResponse
		if errors.As(err, &er) && (er.StatusCode == http.StatusUnauthorized || er.StatusCode == http.StatusForbidden) {
			return "", fmt.Errorf("registry %s denied image %s (HTTP %d): authenticate with `docker login %s` or point the source at a registry this host can pull from", pr.Host, ref, er.StatusCode, pr.Host)
		}
		return "", err
	}
	rc.Close()
	return desc.Digest.String(), nil
}

// QualifyImageRef prepends defaultHost when ref is a bare path:tag.
func QualifyImageRef(ref, defaultHost string) (string, error) {
	first := ref
	if i := strings.Index(ref, "/"); i >= 0 {
		first = ref[:i]
	}
	if strings.ContainsAny(first, ".:") || first == "localhost" {
		return ref, nil
	}
	if defaultHost == "" {
		return "", fmt.Errorf("image ref %q has no registry host and none is known for the artifact", ref)
	}
	return defaultHost + "/" + ref, nil
}

// FetchReferrerBundle fetches the first layer blob of the referrers-tag
// manifest (§7.6: sha256-<hex><suffix> tag → artifact manifest → layer
// blob). The blob digest is verified on read (§6.3).
func FetchReferrerBundle(ctx context.Context, repo, tag string, a *Auth) ([]byte, error) {
	ref, err := ParseRef(repo)
	if err != nil {
		return nil, err
	}
	r, err := repository(ref, a)
	if err != nil {
		return nil, err
	}
	_, rc, err := r.Manifests().FetchReference(ctx, tag)
	if err != nil {
		if errors.Is(err, errdef.ErrNotFound) {
			return nil, fmt.Errorf("%w: tag %s", ErrReferrerMissing, tag)
		}
		return nil, err
	}
	defer rc.Close()
	mfData, err := io.ReadAll(rc)
	if err != nil {
		return nil, err
	}
	var mf ocispec.Manifest
	if err := json.Unmarshal(mfData, &mf); err != nil {
		return nil, fmt.Errorf("parse referrer manifest %s: %w", tag, err)
	}
	if len(mf.Layers) == 0 {
		return nil, fmt.Errorf("referrer manifest %s carries no layers", tag)
	}
	data, _, err := fetchByDigest(ctx, repo, ocispec.MediaTypeImageLayer, mf.Layers[0].Digest.String(), a)
	return data, err
}

func fetchByDigest(ctx context.Context, repo, mediaType, dgst string, a *Auth) ([]byte, string, error) {
	if !strings.HasPrefix(dgst, "sha256:") || len(dgst) != len("sha256:")+64 {
		return nil, "", fmt.Errorf("invalid digest %q (want sha256:<64 hex>)", dgst)
	}
	ref, err := ParseRef(repo)
	if err != nil {
		return nil, "", err
	}
	r, err := repository(ref, a)
	if err != nil {
		return nil, "", err
	}
	// FetchReference, not Fetch: a client-built descriptor has no Size, and
	// oras-go rejects any Content-Length-carrying response whose length
	// differs from it. mediaType only routes manifest vs blob here; the
	// returned media type comes from the actual response.
	var desc ocispec.Descriptor
	var rc io.ReadCloser
	if mediaType == ocispec.MediaTypeImageManifest {
		desc, rc, err = r.Manifests().FetchReference(ctx, dgst)
	} else {
		desc, rc, err = r.Blobs().FetchReference(ctx, dgst)
	}
	if err != nil {
		return nil, "", err
	}
	defer rc.Close()
	data, err := io.ReadAll(rc)
	if err != nil {
		return nil, "", err
	}
	if got := DigestOf(data); got != dgst {
		return nil, "", fmt.Errorf("digest mismatch: fetched %s but requested %s (tampered content or cache)", got, dgst)
	}
	return data, desc.MediaType, nil
}

// Layer file mapping for pull (C3 §3.5 layer layout).
var layerFileNames = map[string]string{
	"application/vnd.weftplane.readme.v1+markdown":             "readme.md",
	"application/vnd.weftplane.license.v1+text":                "license.txt",
	"application/vnd.weftplane.agent.instructions.v1+markdown": "instructions.md",
	"application/vnd.weftplane.agent.evals.v1+json":            "evals.json",
	"application/vnd.weftplane.skill.assets.v1+tar":            "assets.tar",
}

// PullToFiles writes the manifest + blobs fetched by digest to outDir, keyed
// by layer media type (C3 §3.5). Every blob's digest is verified on fetch;
// a mismatch aborts with an error (tamper → exit 1, §6.3).
func PullToFiles(ctx context.Context, repo, manifestDigest string, a *Auth, outDir string) error {
	manifestData, _, err := FetchManifest(ctx, repo, manifestDigest, a)
	if err != nil {
		return err
	}
	var mf ocispec.Manifest
	if err := json.Unmarshal(manifestData, &mf); err != nil {
		return fmt.Errorf("parse manifest: %w", err)
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	if mf.Config.Digest != "" {
		cfg, err := FetchBlob(ctx, repo, mf.Config.Digest.String(), a)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(outDir, "descriptor.json"), cfg, 0o644); err != nil {
			return err
		}
	}
	for _, l := range mf.Layers {
		data, err := FetchBlob(ctx, repo, l.Digest.String(), a)
		if err != nil {
			return err
		}
		name, ok := layerFileNames[l.MediaType]
		if !ok {
			if err := validateTarEntries(data); err != nil {
				return err
			}
			name = "layers/" + strings.ReplaceAll(l.Digest.String(), ":", "-")
		}
		target := filepath.Join(outDir, name)
		if strings.Contains(name, "/") {
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
		}
		if err := os.WriteFile(target, data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// AmbientAuth loads credentials for host from the docker config chain (§6.8).
func AmbientAuth(host string) (*Auth, error) {
	home := homeDir()
	if home == "" {
		return nil, nil
	}
	cfgPath := filepath.Join(home, ".docker", "config.json")
	b, err := os.ReadFile(cfgPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var cfg struct {
		Auths map[string]struct {
			Auth     string `json:"auth"`
			Username string `json:"username"`
			Password string `json:"password"`
		} `json:"auths"`
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, err
	}
	for k, v := range cfg.Auths {
		if k != host && k != "https://"+host {
			continue
		}
		if v.Auth != "" {
			raw, err := base64.StdEncoding.DecodeString(v.Auth)
			if err != nil {
				continue
			}
			if i := strings.IndexByte(string(raw), ':'); i >= 0 {
				return &Auth{Username: string(raw[:i]), Secret: string(raw[i+1:])}, nil
			}
		}
		if v.Username != "" || v.Password != "" {
			return &Auth{Username: v.Username, Secret: v.Password}, nil
		}
	}
	return nil, nil
}

func homeDir() string {
	h, err := os.UserHomeDir()
	if err != nil || h == "" {
		// No resolvable $HOME: return empty rather than "." — a cwd-relative
		// lookup would silently read/write state scattered in whatever
		// directory the command ran from.
		return ""
	}
	return h
}
