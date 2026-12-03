// Package coreclient is the REST client layer (docs/design-cli.md §3.1):
// bearer auth with single-flight refresh under the §4.4 lockfile,
// Idempotency-Key on unsafe writes, X-Request-Id surfacing,
// traceparent propagation, and X-Weftplane-Degraded handling (§3.3).
package coreclient

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/weftplane/weftplane-cli/internal/httpx"
	"github.com/weftplane/weftplane-cli/internal/output"
	"github.com/weftplane/weftplane-cli/internal/store"
)

// Client issues authenticated REST calls against Core (C1) and the Core-edge
// catalog paths (C2 shapes; docs/design-registry.md §5.2). All endpoint paths
// live in api.go; this file carries transport and auth concerns only.
type Client struct {
	Base      string // Core REST base URL (C1)
	Workspace string // default workspace for /v1/workspaces/{workspace}/… paths
	Context   string

	// APIToken is a wfp_ api token from WEFTPLANE_TOKEN (CI path, §4.2) —
	// replaces credentials entirely; no refresh is attempted.
	APIToken string

	HTTP    *http.Client
	Store   store.Store
	Verbose int // 0, 1, or 2 (§5.1 -v/-vv)
	ErrOut  io.Writer

	creds *store.Credentials
}

// New creates a client. creds may be nil (anonymous/unauthenticated verbs).
func New(base string) *Client {
	return &Client{Base: strings.TrimRight(base, "/"), HTTP: &http.Client{Timeout: 30 * time.Second, CheckRedirect: httpx.RedirectPolicy}}
}

// SetTimeout applies the §5.1 --timeout default (30s).
func (c *Client) SetTimeout(d time.Duration) { c.HTTP.Timeout = d }

// Result carries a response body plus the headers the contract requires the
// CLI to surface.
type Result struct {
	Body      []byte
	Status    int
	RequestID string
	Degraded  string // X-Weftplane-Degraded value, when present
	Header    http.Header
}

// IsProblem reports whether the status is an error carrying a problem body.
func (r *Result) IsProblem() bool { return r.Status >= 400 }

// Problem parses the body as RFC 9457 (§5.3); unknown bodies are wrapped,
// never swallowed.
func (r *Result) Problem() *output.Problem {
	p := output.ParseProblem(r.Body, r.Status)
	if p.RequestID == "" {
		p.RequestID = r.RequestID
	}
	return p
}

// DecodeJSON unmarshals a 2xx body into v.
func (r *Result) DecodeJSON(v any) error {
	if r.IsProblem() {
		return &Error{Problem: r.Problem()}
	}
	if err := json.Unmarshal(r.Body, v); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}
	return nil
}

// Error is a failed call carrying the rendered problem.
type Error struct {
	Problem *output.Problem
}

func (e *Error) Error() string {
	if e.Problem == nil {
		return "request failed"
	}
	msg := e.Problem.Title
	if slug := e.Problem.Slug(); slug != "" {
		msg += " [" + slug + "]"
	}
	if e.Problem.Detail != "" {
		msg += ": " + e.Problem.Detail
	}
	return msg
}

// Do issues a request. method must be GET/POST/PUT/PATCH/DELETE; body may be
// nil, []byte, or any JSON-marshalable value. Unsafe writes get a UUIDv7
// Idempotency-Key generated per logical write — callers pass the
// same key across interactive retries of the same command (§5.1).
func (c *Client) Do(ctx context.Context, method, path string, query url.Values, body any, idempotencyKey string) (*Result, error) {
	if err := c.ensureAuth(ctx); err != nil {
		return nil, err
	}
	if idempotencyKey == "" && method != http.MethodGet {
		idempotencyKey = UUIDv7()
	}
	res, err := c.do(ctx, method, path, query, body, idempotencyKey)
	if err != nil {
		return nil, err
	}
	// 401 with a usable refresh token: refresh single-flight and retry once
	// (§4.2: refresh on 401).
	if res.Status == http.StatusUnauthorized && c.APIToken == "" && method != http.MethodPost {
		if ok, rerr := c.refreshOnce(ctx); rerr == nil && ok {
			return c.do(ctx, method, path, query, body, idempotencyKey)
		}
	}
	if res.IsProblem() {
		return res, &Error{Problem: res.Problem()}
	}
	return res, nil
}

func readResult(resp *http.Response) (*Result, error) {
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	return &Result{
		Body:      b,
		Status:    resp.StatusCode,
		RequestID: resp.Header.Get("X-Request-Id"),
		Degraded:  resp.Header.Get("X-Weftplane-Degraded"),
		Header:    resp.Header,
	}, nil
}

func (c *Client) bearerToken() string {
	if c.APIToken != "" {
		return c.APIToken
	}
	if c.creds != nil {
		return c.creds.AccessToken
	}
	return ""
}

// ensureAuth loads stored credentials on first use. With WEFTPLANE_TOKEN set,
// credentials are never read (§4.2).
func (c *Client) ensureAuth(ctx context.Context) error {
	if c.APIToken != "" || c.creds != nil || c.Store == nil || c.Context == "" {
		return nil
	}
	creds, err := c.Store.Load(c.Context)
	if err != nil {
		if err == store.ErrNotFound {
			return nil // unauthenticated; server will answer 401
		}
		return err
	}
	c.creds = creds
	// Refresh proactively near expiry (~80% of the 15-min TTL, §4.2) before
	// the call rides on a stale token.
	if c.APIToken == "" && c.creds != nil && accessExpired(c.creds.AccessToken) {
		if _, err := c.refreshOnce(ctx); err != nil {
			return err
		}
	}
	return nil
}

// refreshOnce refreshes under the §4.4 lockfile (single-flight). It reports
// whether a refresh happened.
func (c *Client) refreshOnce(ctx context.Context) (bool, error) {
	if c.Store == nil || c.Context == "" || c.creds == nil || c.creds.RefreshToken == "" {
		return false, nil
	}
	lock, err := store.AcquireLock(c.Context)
	if err != nil {
		return false, err
	}
	defer lock.Close()
	// Re-load under the lock: a concurrent process may have rotated already.
	fresh, err := c.Store.Load(c.Context)
	if err == nil && fresh != nil && fresh.RefreshToken != "" && fresh.AccessToken != c.creds.AccessToken {
		c.creds = fresh
		return true, nil
	}
	res, err := c.DoRaw(ctx, http.MethodPost, PathRefresh, nil, map[string]string{"refreshToken": c.creds.RefreshToken})
	if err != nil {
		return false, err
	}
	if res.Status == http.StatusUnauthorized {
		// Refresh-token reuse detection kills the family (S-core-3.2 /
		// D-core §7.1) — surface loudly (§6.1).
		return false, fmt.Errorf("your session was revoked (refresh token reuse detected) — all sessions in this family were logged out; re-run wftctl login")
	}
	if res.Status >= 400 {
		return false, &Error{Problem: res.Problem()}
	}
	var out struct {
		AccessToken  string `json:"accessToken"`
		RefreshToken string `json:"refreshToken"`
	}
	if err := json.Unmarshal(res.Body, &out); err != nil {
		return false, err
	}
	if out.RefreshToken != "" {
		c.creds.RefreshToken = out.RefreshToken
	}
	c.creds.AccessToken = out.AccessToken
	if err := c.Store.Save(c.Context, c.creds); err != nil {
		return false, err
	}
	return true, nil
}

// accessExpired reports whether the JWT is expired or expires within ~3 min
// (80% of the 15-min access TTL). Payload-only parse — the token is ours from
// Core; signature verification is Core's job at the API edge.
func accessExpired(jwt string) bool {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return jwt == ""
	}
	payload, err := jsonDecode(parts[1])
	if err != nil {
		return false
	}
	exp, ok := payload["exp"].(float64)
	if !ok {
		return false
	}
	return time.Now().After(time.Unix(int64(exp), 0).Add(-3 * time.Minute))
}

// DoRaw issues a request without auth/refresh handling (login/bootstrap paths).
func (c *Client) DoRaw(ctx context.Context, method, path string, query url.Values, body any) (*Result, error) {
	return c.do(ctx, method, path, query, body, "")
}

// UUIDv7 returns a time-ordered UUIDv7 string (§5.1 convention).
func UUIDv7() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return hex.EncodeToString(b[:])
	}
	ts := uint64(time.Now().UnixMilli())
	b[0] = byte(ts >> 40)
	b[1] = byte(ts >> 32)
	b[2] = byte(ts >> 24)
	b[3] = byte(ts >> 16)
	b[4] = byte(ts >> 8)
	b[5] = byte(ts)
	b[6] = (b[6] & 0x0f) | 0x70
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func traceparent() string {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	return "00-" + hex.EncodeToString(b[:16]) + "-" + hex.EncodeToString(b[16:24]) + "-01"
}

func (c *Client) logRequest(req *http.Request) {
	if c.Verbose < 1 || c.ErrOut == nil {
		return
	}
	line := fmt.Sprintf("> %s %s\n", req.Method, store.Redact(req.URL.String()))
	if c.Verbose >= 2 {
		for k, v := range req.Header {
			if strings.EqualFold(k, "Authorization") || strings.EqualFold(k, "Cookie") {
				line += fmt.Sprintf("> %s: [REDACTED]\n", k)
				continue
			}
			line += fmt.Sprintf("> %s: %s\n", k, store.Redact(strings.Join(v, ",")))
		}
	}
	fmt.Fprint(c.ErrOut, line)
}

func (c *Client) logResult(res *Result) {
	if c.Verbose < 1 || c.ErrOut == nil {
		return
	}
	line := fmt.Sprintf("< %d %s\n", res.Status, store.Redact(string(res.Body)))
	if c.Verbose >= 2 {
		for k, v := range res.Header {
			if strings.EqualFold(k, "Set-Cookie") {
				line += fmt.Sprintf("< %s: [REDACTED]\n", k)
				continue
			}
			line += fmt.Sprintf("< %s: %s\n", k, store.Redact(strings.Join(v, ",")))
		}
	}
	fmt.Fprint(c.ErrOut, store.RedactLines(line))
}
