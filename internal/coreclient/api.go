package coreclient

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Endpoint paths. Auth/whoami are C1 (design-core §5.2); catalog and publish
// paths are the C2 REST API shapes (design-registry.md §5.2) reached via
// Core's edge — no invented endpoints. Commit is Core-orchestrated; the
// CLI never calls it (design-cli.md §6.2).
const (
	PathSessions         = "/v1/auth/sessions"
	PathRefresh          = "/v1/auth/sessions/refresh"
	PathBootstrapSession = "/v1/auth/bootstrap/session"
	PathWhoami           = "/v1/whoami"

	PathArtifactsList   = "/v1/artifacts" // search (D13) + {artifactId} detail
	PathResolve         = "/v1/resolve"
	PathPullCredentials = "/v1/pull-credentials" // proxied by Core to the Registry (M-2)

	PathPublishSessions     = "/v1/workspaces/"         // + {ws} + /publish/sessions (C2 #5)
	PathPublishSessionTmpl  = "/v1/publish/sessions/%s" // Core-mediated Registry GET/DELETE (workspace query required)
	PathPublishManifestTmpl = "/v1/publish/sessions/%s/manifest"
	PathPublishesTmpl       = "/v1/workspaces/%s/publishes" // C1 orchestration (§6.3)

	PathWorkspaces                = "/v1/workspaces"                  // + {ws} (IAM §5.2)
	PathWorkspaceProjectsTmpl     = "/v1/workspaces/%s/projects"      // + /{project}
	PathWorkspaceRoleBindingsTmpl = "/v1/workspaces/%s/role_bindings" // workspace-scoped bindings
)

// do is the raw executor: no auth, no retry.
func (c *Client) do(ctx context.Context, method, path string, query url.Values, body any, idem string) (*Result, error) {
	return c.execute(ctx, method, c.Base+path, query, body, idem)
}

func (c *Client) execute(ctx context.Context, method, fullURL string, query url.Values, body any, idem string) (*Result, error) {
	var rdr io.Reader
	if body != nil {
		switch b := body.(type) {
		case []byte:
			rdr = bytes.NewReader(b)
		default:
			buf, err := json.Marshal(body)
			if err != nil {
				return nil, err
			}
			rdr = bytes.NewReader(buf)
		}
	}
	if len(query) > 0 {
		fullURL += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if tok := c.bearerToken(); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if idem != "" && method != http.MethodGet {
		req.Header.Set("Idempotency-Key", idem)
	}
	if tp := traceparent(); tp != "" {
		req.Header.Set("traceparent", tp)
	}
	c.logRequest(req)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	res, err := readResult(resp)
	if err != nil {
		return nil, err
	}
	c.logResult(res)
	return res, nil
}

// --- Auth (C1, weftplane-core api/openapi.yaml §5.3/§6.1/§7.1/§7.5) ---

// Principal is the §5.3 principal view (session mint and whoami).
type Principal struct {
	Type        string `json:"type"`
	ID          string `json:"id"`
	DisplayName string `json:"displayName,omitempty"`
	Email       string `json:"email,omitempty"`
}

// SessionTokens is the CLI-facing view of the SessionCreated mint: access
// JWT (15 min) + rotating wfp_srt_ refresh (§6.1). SessionID is recovered
// from the access token's sid claim and Username from the principal —
// Core echoes neither (the 201 body is the whole contract).
type SessionTokens struct {
	AccessToken  string    `json:"accessToken"`
	RefreshToken string    `json:"refreshToken"`
	TokenType    string    `json:"tokenType"`
	ExpiresAt    string    `json:"expiresAt"`
	Principal    Principal `json:"principal"`

	SessionID string `json:"-"`
	Username  string `json:"-"`
}

// resolve fills the derived fields after a mint.
func (st *SessionTokens) resolve() {
	st.SessionID = jwtClaim(st.AccessToken, "sid")
	st.Username = st.Principal.DisplayName
	if st.Username == "" {
		st.Username = st.Principal.Email
	}
	if st.Username == "" {
		st.Username = st.Principal.ID
	}
}

// SessionCreateRequest covers both mint bodies: {idToken, client} for the
// OIDC exchange (§6.1) and {token, client} for the bootstrap.
// deviceLabel is the OS/hostname snapshot surfaced by the session list.
type SessionCreateRequest struct {
	IDToken     string `json:"idToken,omitempty"`
	Token       string `json:"token,omitempty"`
	Client      string `json:"client"`
	DeviceLabel string `json:"deviceLabel,omitempty"`
}

// deviceLabel is best-effort: a missing hostname is simply omitted.
func deviceLabel() string {
	h, err := os.Hostname()
	if err != nil {
		return ""
	}
	if len(h) > 128 {
		h = h[:128]
	}
	return h
}

// mintSession POSTs one of the session mints and resolves the derived fields.
func (c *Client) mintSession(ctx context.Context, path string, req SessionCreateRequest) (*SessionTokens, error) {
	res, err := c.do(ctx, http.MethodPost, path, nil, req, UUIDv7())
	if err != nil {
		return nil, err
	}
	var st SessionTokens
	if err := res.DecodeJSON(&st); err != nil {
		return nil, err
	}
	st.resolve()
	return &st, nil
}

// CreateSession exchanges an OIDC ID token for a Core session (§6.1).
func (c *Client) CreateSession(ctx context.Context, idToken string) (*SessionTokens, error) {
	return c.mintSession(ctx, PathSessions, SessionCreateRequest{IDToken: idToken, Client: "cli", DeviceLabel: deviceLabel()})
}

// BootstrapSession exchanges the single-use bootstrap token (design-core §7.5).
func (c *Client) BootstrapSession(ctx context.Context, token string) (*SessionTokens, error) {
	return c.mintSession(ctx, PathBootstrapSession, SessionCreateRequest{Token: token, Client: "cli"})
}

// Session is one entry of the §5.3 session list (own sessions only).
type Session struct {
	ID              string `json:"id"`
	Client          string `json:"client,omitempty"`
	DeviceLabel     string `json:"deviceLabel,omitempty"`
	CreatedAt       string `json:"createdAt"`
	LastRefreshedAt string `json:"lastRefreshedAt,omitempty"`
	ExpiresAt       string `json:"expiresAt"`
}

// SessionList is the cursor envelope for GET /v1/auth/sessions.
type SessionList struct {
	Items         []Session `json:"items"`
	NextCursor    string    `json:"nextCursor,omitempty"`
	TotalEstimate int       `json:"totalEstimate,omitempty"`
}

// ListSessions lists the calling principal's sessions (cursor/limit pagination).
func (c *Client) ListSessions(ctx context.Context, cursor string, limit int) (*SessionList, error) {
	q := url.Values{}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	res, err := c.Do(ctx, http.MethodGet, PathSessions, q, nil, "")
	if err != nil {
		return nil, err
	}
	var out SessionList
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

func (c *Client) RevokeSession(ctx context.Context, id string) error {
	_, err := c.Do(ctx, http.MethodDelete, PathSessions+"/"+id, nil, nil, "")
	return err
}

// Whoami is the GET /v1/whoami result: principal + effective bindings;
// quotas/featureFlags ride along when the deployment serves them.
type Whoami struct {
	Principal Principal      `json:"principal"`
	Bindings  []any          `json:"bindings,omitempty"`
	Quotas    map[string]any `json:"quotas,omitempty"`
	Flags     map[string]any `json:"featureFlags,omitempty"`
}

func (c *Client) Whoami(ctx context.Context) (*Whoami, error) {
	res, err := c.Do(ctx, http.MethodGet, PathWhoami, nil, nil, "")
	if err != nil {
		return nil, err
	}
	var out Whoami
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// --- Catalog (C2 shapes via Core's edge: GET /v1/artifacts{,/…}
// proxies the Registry C2 routes; bodies are Registry passthrough) ---

// SearchParams carries the search query (§5.2 #1). Workspace scopes the
// forwarded context — Core answers 422 workspace-required
// when it cannot infer a single one.
type SearchParams struct {
	Workspace string
	Query     string
	Type      string
	Curation  string
	Labels    []string // repeatable
	Sig       string   // "verified"
	Limit     int
	Cursor    string
}

// VersionDTO is the Registry's version row (C2 passthrough).
type VersionDTO struct {
	ID           string   `json:"id"`
	ArtifactID   string   `json:"artifactId,omitempty"`
	Version      string   `json:"version"`
	Digest       string   `json:"digest"`
	ManifestMT   string   `json:"manifestMediaType,omitempty"`
	ConfigDigest string   `json:"configDigest,omitempty"`
	SizeBytes    int64    `json:"sizeBytes,omitempty"`
	LayerCount   int      `json:"layerCount,omitempty"`
	PublishedBy  string   `json:"publishedBy,omitempty"`
	PublishedAt  string   `json:"publishedAt,omitempty"`
	PolicyState  string   `json:"policyState,omitempty"`
	Channels     []string `json:"channels,omitempty"`
}

// SearchItem is one result row of the Registry search passthrough.
type SearchItem struct {
	ID           string      `json:"id"`
	Type         string      `json:"type"`
	Name         string      `json:"name"`
	WorkspaceID  string      `json:"workspaceId,omitempty"`
	Description  string      `json:"description,omitempty"`
	Deprecated   bool        `json:"deprecated,omitempty"`
	Latest       *VersionDTO `json:"latest,omitempty"`
	Curation     string      `json:"curation,omitempty"`
	CosignStatus string      `json:"cosignStatus,omitempty"`
	Score        float64     `json:"score,omitempty"`
}

// SearchFacets is the Registry facet block: counts consistent with
// the scoping predicate; SigVerified tallies cosign-verified rows and is a
// scalar, not a curation value.
type SearchFacets struct {
	Types       map[string]int `json:"types"`
	Curations   map[string]int `json:"curations"`
	Labels      map[string]int `json:"labels"`
	SigVerified int            `json:"sigVerified"`
}

// SearchResult is the Registry search envelope (§5.2 #1: facets ride along,
// nextCursor is the opaque cursor).
type SearchResult struct {
	Results    []SearchItem  `json:"results"`
	Facets     *SearchFacets `json:"facets,omitempty"`
	NextCursor string        `json:"nextCursor,omitempty"`
}

// Search lists catalog artifacts through Core's edge (GET /v1/artifacts):
// the query rides to the Registry unmodified (minus workspace).
func (c *Client) Search(ctx context.Context, p SearchParams) (*SearchResult, *Result, error) {
	q := url.Values{}
	if p.Workspace != "" {
		q.Set("workspace", p.Workspace)
	}
	if p.Query != "" {
		q.Set("q", p.Query)
	}
	if p.Type != "" {
		q.Set("type", p.Type)
	}
	if p.Curation != "" {
		q.Set("curation", p.Curation)
	}
	if p.Sig != "" {
		q.Set("sig", p.Sig)
	}
	for _, l := range p.Labels {
		q.Add("label", l)
	}
	if p.Limit > 0 {
		q.Set("limit", strconv.Itoa(p.Limit))
	}
	if p.Cursor != "" {
		q.Set("cursor", p.Cursor)
	}
	res, err := c.Do(ctx, http.MethodGet, PathArtifactsList, q, nil, "")
	if err != nil {
		return nil, nil, err
	}
	var out SearchResult
	if err := res.DecodeJSON(&out); err != nil {
		return nil, res, err
	}
	return &out, res, nil
}

// Curation is the Registry curation record (§4.3).
type Curation struct {
	Status    string `json:"status,omitempty"`
	Reviewer  string `json:"reviewer,omitempty"`
	Notes     string `json:"notes,omitempty"`
	UpdatedAt string `json:"updatedAt,omitempty"`
}

// Referral is one artifact-to-artifact reference (C3).
type Referral struct {
	Kind           string `json:"kind"`
	Name           string `json:"name"`
	Version        string `json:"version,omitempty"`
	Digest         string `json:"digest,omitempty"`
	ResolvedDigest string `json:"resolvedDigest,omitempty"`
}

// Artifact is the /v1/artifacts/{artifactId} detail (Registry passthrough):
// version summary, descriptor/README (backend-fetched), referrals,
// verification, curation.
type Artifact struct {
	ID            string          `json:"id"`
	Type          string          `json:"type"`
	Name          string          `json:"name"`
	WorkspaceID   string          `json:"workspaceId,omitempty"`
	Description   string          `json:"description,omitempty"`
	Deprecated    bool            `json:"deprecated,omitempty"`
	CreatedAt     string          `json:"createdAt,omitempty"`
	UpdatedAt     string          `json:"updatedAt,omitempty"`
	LatestVersion *VersionDTO     `json:"latestVersion,omitempty"`
	Versions      []VersionDTO    `json:"versions,omitempty"`
	Descriptor    json.RawMessage `json:"descriptor,omitempty"`
	Readme        string          `json:"readme,omitempty"`
	Referrals     []Referral      `json:"referrals,omitempty"`
	Verification  *Verification   `json:"verification,omitempty"`
	Curation      *Curation       `json:"curation,omitempty"`
}

func artifactPath(artifactID string) string { return PathArtifactsList + "/" + artifactID }

func (c *Client) Artifact(ctx context.Context, artifactID string) (*Artifact, *Result, error) {
	res, err := c.Do(ctx, http.MethodGet, artifactPath(artifactID), nil, nil, "")
	if err != nil {
		return nil, nil, err
	}
	var out Artifact
	if err := res.DecodeJSON(&out); err != nil {
		return nil, res, err
	}
	return &out, res, nil
}

// VersionList is the Registry versions envelope.
type VersionList struct {
	Versions   []VersionDTO `json:"versions"`
	NextCursor string       `json:"nextCursor,omitempty"`
}

func (c *Client) ArtifactVersions(ctx context.Context, artifactID string) (*VersionList, error) {
	res, err := c.Do(ctx, http.MethodGet, artifactPath(artifactID)+"/versions", nil, nil, "")
	if err != nil {
		return nil, err
	}
	var out VersionList
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CosignMeta is the signature-hook verdict; Details carries findings, not
// the sigstore bundle — the local verify leg has no bundle source in the
// current API.
type CosignMeta struct {
	Status  string          `json:"status"`
	Details json.RawMessage `json:"details,omitempty"`
}

// SBOMMeta locates the SBOM blob (fetch by digest from the resolved repo).
type SBOMMeta struct {
	Digest    string `json:"digest,omitempty"`
	MediaType string `json:"mediaType,omitempty"`
}

// ProvenanceMeta is the provenance-hook verdict.
type ProvenanceMeta struct {
	Digest string `json:"digest,omitempty"`
	Status string `json:"status,omitempty"`
}

// Verification is the Registry verification passthrough (§7.1 hooks):
// cosign/SBOM/provenance verdicts plus the raw scan summary.
type Verification struct {
	Cosign     *CosignMeta     `json:"cosign,omitempty"`
	SBOM       *SBOMMeta       `json:"sbom,omitempty"`
	Provenance *ProvenanceMeta `json:"provenance,omitempty"`
	Scan       json.RawMessage `json:"scan,omitempty"`
	VerifiedAt string          `json:"verifiedAt,omitempty"`
}

func (c *Client) ArtifactVerification(ctx context.Context, artifactID, version string) (*Verification, error) {
	res, err := c.Do(ctx, http.MethodGet, artifactPath(artifactID)+"/versions/"+version+"/verification", nil, nil, "")
	if err != nil {
		return nil, err
	}
	var out Verification
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// ResolveResult is the C2 resolution (Registry passthrough).
type ResolveResult struct {
	ArtifactID        string `json:"artifactId"`
	VersionID         string `json:"versionId"`
	Version           string `json:"version"`
	Digest            string `json:"digest"`
	Repo              string `json:"repo"`
	ManifestMediaType string `json:"manifestMediaType,omitempty"`
	PolicyState       string `json:"policyState,omitempty"`
	ResolvedTag       string `json:"resolvedTag,omitempty"`
}

// Resolve maps one ref to its digest (release-write time only).
// Workspace scopes the forwarded visibility context.
func (c *Client) Resolve(ctx context.Context, workspace, typ, name, version, dgst, channel string) (*ResolveResult, *Result, error) {
	q := url.Values{"type": {typ}, "name": {name}}
	if workspace != "" {
		q.Set("workspace", workspace)
	}
	switch {
	case version != "":
		q.Set("version", version)
	case dgst != "":
		q.Set("digest", dgst)
	case channel != "":
		q.Set("channel", channel)
	}
	res, err := c.Do(ctx, http.MethodGet, PathResolve, q, nil, "")
	if err != nil {
		return nil, nil, err
	}
	var out ResolveResult
	if err := res.DecodeJSON(&out); err != nil {
		return nil, res, err
	}
	return &out, res, nil
}

// PullCredential is the C2 #12 hint: repo-scoped, TTL ≤ 15 min (§3.2).
// Distribution-class backends answer mode=platform-managed with no
// username/secret (readers use the platform's own pull path); token-minting
// adapters (M2c) fill them.
type PullCredential struct {
	Repo      string    `json:"repo"`
	Digest    string    `json:"digest,omitempty"`
	Mode      string    `json:"mode,omitempty"`
	Username  string    `json:"username,omitempty"`
	Secret    string    `json:"secret,omitempty"`
	ExpiresAt time.Time `json:"expiresAt,omitempty"`
}

// PullCredentialsRequest is the C2 #12 body: a resolved ref (the Registry
// derives the repo itself — the CLI never names repos).
type PullCredentialsRequest struct {
	Type    string `json:"type"`
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Digest  string `json:"digest,omitempty"`
	Channel string `json:"channel,omitempty"`
}

// PullCredentials mints the pull hint for exactly-one-of
// version|digest|channel.
func (c *Client) PullCredentials(ctx context.Context, req PullCredentialsRequest) (*PullCredential, error) {
	res, err := c.Do(ctx, http.MethodPost, PathPullCredentials, nil, req, UUIDv7())
	if err != nil {
		return nil, err
	}
	var out PullCredential
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// --- Publish (C2 #5 session create; C1 §6.3 orchestration) ---

// PushPlan is the Registry §6.1 step-3 response component: the backend repo,
// version tag, channels, and quota caps. Platform-managed backends mint no
// push credentials — the plan names the repo and the push is anonymous (§3.2).
type PushPlan struct {
	Repo             string   `json:"repo"`
	VersionTag       string   `json:"versionTag"`
	Channels         []string `json:"channels,omitempty"`
	MaxArtifactBytes int64    `json:"maxArtifactBytes,omitempty"`
	MaxLayerBytes    int64    `json:"maxLayerBytes,omitempty"`
	MaxLayers        int      `json:"maxLayers,omitempty"`
}

// PublishReport is the §4.4 validation report returned at create time;
// referrals is the machine-readable ReferralReport.
type PublishReport struct {
	Referrals json.RawMessage `json:"referrals,omitempty"`
	Labels    []string        `json:"labels,omitempty"`
	Channels  []string        `json:"channels,omitempty"`
}

// PublishSessionResp is the C2 #5 create-session response: session +
// validation report + push plan (§6.1 step 4).
type PublishSessionResp struct {
	Session  PublishSession `json:"session"`
	Report   *PublishReport `json:"report,omitempty"`
	PushPlan *PushPlan      `json:"pushPlan,omitempty"`
}

// PublishSession is the Registry session DTO (C2 #6/#8 responses wrap it in
// {"session": …}): state carries the §6.2 lifecycle
// validating|validated|committed|failed.
type PublishSession struct {
	ID             string `json:"id"`
	WorkspaceID    string `json:"workspaceId,omitempty"`
	ArtifactKey    string `json:"artifactKey,omitempty"`
	Version        string `json:"version,omitempty"`
	State          string `json:"state"`
	SpecDigest     string `json:"specDigest,omitempty"`
	ManifestDigest string `json:"manifestDigest,omitempty"`
	RequestedBy    string `json:"requestedBy,omitempty"`
	CreatedAt      string `json:"createdAt,omitempty"`
	ExpiresAt      string `json:"expiresAt,omitempty"`
	CommittedAt    string `json:"committedAt,omitempty"`
}

// CreatePublishSession opens a publish session in the workspace (C2 #5):
// type/name/version must match the descriptor (strict server decode). The
// descriptor bytes are inserted once and forwarded verbatim; Core proxies the
// raw body and Registry hashes these exact bytes as the spec digest.
func (c *Client) CreatePublishSession(ctx context.Context, ws, typ, name, version string, descriptor []byte, channels []string) (*PublishSessionResp, error) {
	if ws == "" {
		return nil, fmt.Errorf("workspace is required for publish sessions")
	}
	body, err := encodeCreatePublishSession(typ, name, version, descriptor, channels)
	if err != nil {
		return nil, err
	}
	res, err := c.Do(ctx, http.MethodPost, PathPublishSessions+url.PathEscape(ws)+"/publish/sessions", nil, body, UUIDv7())
	if err != nil {
		return nil, err
	}
	var out PublishSessionResp
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

func encodeCreatePublishSession(typ, name, version string, descriptor []byte, channels []string) ([]byte, error) {
	if !json.Valid(descriptor) {
		return nil, fmt.Errorf("descriptor is not valid JSON")
	}
	var buf bytes.Buffer
	buf.WriteString(`{"type":`)
	writeJSONField(&buf, typ)
	buf.WriteString(`,"name":`)
	writeJSONField(&buf, name)
	buf.WriteString(`,"version":`)
	writeJSONField(&buf, version)
	buf.WriteString(`,"descriptor":`)
	buf.Write(descriptor)
	if len(channels) > 0 {
		buf.WriteString(`,"channels":`)
		ch, err := json.Marshal(channels)
		if err != nil {
			return nil, err
		}
		buf.Write(ch)
	}
	buf.WriteByte('}')
	return buf.Bytes(), nil
}

func writeJSONField(buf *bytes.Buffer, v string) {
	b, _ := json.Marshal(v)
	buf.Write(b)
}

// ReportManifest attaches the pushed manifest digest to a Registry publish
// session through Core's workspace-scoped manifest route.
func (c *Client) ReportManifest(ctx context.Context, ws, sessionID, manifestDigest string) (*PublishSession, error) {
	if ws == "" {
		return nil, fmt.Errorf("workspace is required for publish sessions")
	}
	q := url.Values{"workspace": {ws}}
	path := fmt.Sprintf(PathPublishManifestTmpl, url.PathEscape(sessionID))
	res, err := c.Do(ctx, http.MethodPut, path, q, map[string]string{"manifestDigest": manifestDigest}, UUIDv7())
	if err != nil {
		return nil, err
	}
	return decodePublishSession(res)
}

// PublishSessionStatus reads a Registry publish session through Core; the
// workspace query scopes the forwarded visibility context.
func (c *Client) PublishSessionStatus(ctx context.Context, ws, sessionID string) (*PublishSession, error) {
	if ws == "" {
		return nil, fmt.Errorf("workspace is required for publish sessions")
	}
	q := url.Values{"workspace": {ws}}
	path := fmt.Sprintf(PathPublishSessionTmpl, url.PathEscape(sessionID))
	res, err := c.Do(ctx, http.MethodGet, path, q, nil, "")
	if err != nil {
		return nil, err
	}
	return decodePublishSession(res)
}

// CancelPublishSession cancels a Registry publish session through Core.
func (c *Client) CancelPublishSession(ctx context.Context, ws, sessionID string) (*PublishSession, error) {
	if ws == "" {
		return nil, fmt.Errorf("workspace is required for publish sessions")
	}
	if sessionID == "" {
		return nil, fmt.Errorf("session id is required for publish sessions")
	}
	q := url.Values{"workspace": {ws}}
	path := fmt.Sprintf(PathPublishSessionTmpl, url.PathEscape(sessionID))
	res, err := c.Do(ctx, http.MethodDelete, path, q, nil, UUIDv7())
	if err != nil {
		return nil, err
	}
	return decodePublishSession(res)
}

func decodePublishSession(res *Result) (*PublishSession, error) {
	var env struct {
		Session PublishSession `json:"session"`
	}
	if err := res.DecodeJSON(&env); err != nil {
		return nil, err
	}
	if env.Session.ID != "" {
		return &env.Session, nil
	}
	var direct PublishSession
	if err := json.Unmarshal(res.Body, &direct); err != nil {
		return nil, err
	}
	if direct.ID == "" {
		return nil, fmt.Errorf("publish session response carries no session")
	}
	return &direct, nil
}

// PublishResponse is Core's 201 publish-orchestration result (§6.3): the
// committed version plus the policy decision and optional verification and
// validation payloads. Core returns 201 synchronously, including when
// policyPending is true.
type PublishResponse struct {
	SessionID     string          `json:"sessionId"`
	ArtifactID    string          `json:"artifactId"`
	VersionID     string          `json:"versionId"`
	Version       string          `json:"version"`
	Digest        string          `json:"digest"`
	ReleaseDigest string          `json:"releaseDigest"`
	PolicyState   string          `json:"policyState"`
	PolicyPending bool            `json:"policyPending"`
	DecisionID    string          `json:"decisionId,omitempty"`
	Verification  json.RawMessage `json:"verification,omitempty"`
	Validation    json.RawMessage `json:"validation,omitempty"`
}

// PublishArtifact invokes Core's synchronous publish orchestration with the
// validated Registry publish session ID, optionally suffixed with
// #<manifestDigest>, as stagingRef.
func (c *Client) PublishArtifact(ctx context.Context, ws, typ, stagingRef, expectedVersion string) (*PublishResponse, error) {
	if ws == "" {
		return nil, fmt.Errorf("workspace is required for publishes")
	}
	body := map[string]any{"type": typ, "stagingRef": stagingRef}
	if expectedVersion != "" {
		body["expectedVersion"] = expectedVersion
	}
	res, err := c.Do(ctx, http.MethodPost, fmt.Sprintf(PathPublishesTmpl, url.PathEscape(ws)), nil, body, UUIDv7())
	if err != nil {
		return nil, err
	}
	var out PublishResponse
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// --- IAM (§5.2 workspaces/projects/role_bindings; the bootstrap checklist
// in session.go is the only caller — PA session, used exactly once) ---

// Workspace is the §5.2 workspace view (subset).
type Workspace struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	DisplayName string         `json:"displayName,omitempty"`
	Status      string         `json:"status,omitempty"`
	Quota       map[string]int `json:"quota,omitempty"`
	Settings    map[string]any `json:"settings,omitempty"`
	CreatedAt   string         `json:"createdAt,omitempty"`
	UpdatedAt   string         `json:"updatedAt,omitempty"`
}

// Project is the §5.2 project view (subset).
type Project struct {
	ID          string `json:"id"`
	WorkspaceID string `json:"workspaceId,omitempty"`
	Name        string `json:"name"`
	Namespace   string `json:"namespace,omitempty"`
	Status      string `json:"status,omitempty"`
	CreatedAt   string `json:"createdAt,omitempty"`
}

// RoleRef names a built-in role or a custom role id.
type RoleRef struct {
	Name         string `json:"name,omitempty"`
	CustomRoleID string `json:"customRoleId,omitempty"`
}

// Subject is the §5.2 binding subject.
type Subject struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// RoleBinding is the §5.2 binding view (subset).
type RoleBinding struct {
	ID          string  `json:"id"`
	Scope       string  `json:"scope"`
	WorkspaceID string  `json:"workspaceId,omitempty"`
	Workspace   string  `json:"workspace,omitempty"`
	Project     string  `json:"project,omitempty"`
	Resource    string  `json:"resource,omitempty"`
	Role        RoleRef `json:"role"`
	Subject     Subject `json:"subject"`
	CreatedAt   string  `json:"createdAt,omitempty"`
}

// CreateWorkspace creates a workspace (platform admin only). A name conflict
// surfaces as a 409 problem error — the adopt signal for the checklist.
func (c *Client) CreateWorkspace(ctx context.Context, name string) (*Workspace, error) {
	res, err := c.Do(ctx, http.MethodPost, PathWorkspaces, nil, map[string]string{"name": name}, UUIDv7())
	if err != nil {
		return nil, err
	}
	var out Workspace
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// CreateProject creates a project in the workspace (§5.2; namespace is
// server-assigned). Name conflict surfaces as a 409 problem error.
func (c *Client) CreateProject(ctx context.Context, ws, name string) (*Project, error) {
	res, err := c.Do(ctx, http.MethodPost, fmt.Sprintf(PathWorkspaceProjectsTmpl, ws), nil, map[string]string{"name": name}, UUIDv7())
	if err != nil {
		return nil, err
	}
	var out Project
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// WorkspaceRoleBindings lists the workspace-scoped bindings (§5.2 cursor
// envelope; the checklist reads one page — bootstrap-scale only).
func (c *Client) WorkspaceRoleBindings(ctx context.Context, ws string) ([]RoleBinding, error) {
	res, err := c.Do(ctx, http.MethodGet, fmt.Sprintf(PathWorkspaceRoleBindingsTmpl, ws), nil, nil, "")
	if err != nil {
		return nil, err
	}
	var out struct {
		Items []RoleBinding `json:"items"`
	}
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return out.Items, nil
}

// GrantWorkspaceRoleBinding creates a workspace-scoped role binding.
func (c *Client) GrantWorkspaceRoleBinding(ctx context.Context, ws, role, subjectType, subjectID string) (*RoleBinding, error) {
	body := map[string]any{
		"scope":   "workspace",
		"role":    map[string]string{"name": role},
		"subject": map[string]string{"type": subjectType, "id": subjectID},
	}
	res, err := c.Do(ctx, http.MethodPost, fmt.Sprintf(PathWorkspaceRoleBindingsTmpl, ws), nil, body, UUIDv7())
	if err != nil {
		return nil, err
	}
	var out RoleBinding
	if err := res.DecodeJSON(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

func jsonDecode(b64 string) (map[string]any, error) {
	raw, err := base64.RawURLEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return m, nil
}

// jwtClaim extracts one payload claim from a JWT (payload-only parse — the
// token is ours from Core; verification is Core's job at the edge).
func jwtClaim(token, key string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	payload, err := jsonDecode(parts[1])
	if err != nil {
		return ""
	}
	s, _ := payload[key].(string)
	return s
}
