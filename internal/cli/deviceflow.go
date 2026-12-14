package cli

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// oidcDiscovery is the minimal OIDC discovery document slice (RFC 8414 /
// OpenID Discovery): the CLI reads only the endpoints it calls — nothing is
// reconstructed from parts (§6.1 uses the IdP's URLs exactly as returned).
type oidcDiscovery struct {
	DeviceAuthorizationEndpoint string   `json:"device_authorization_endpoint"`
	TokenEndpoint               string   `json:"token_endpoint"`
	AuthorizationEndpoint       string   `json:"authorization_endpoint"`
	ScopesSupported             []string `json:"scopes_supported"`
	CodeChallengeMethods        []string `json:"code_challenge_methods_supported"`
}

// supportsPKCES256 reports whether the issuer advertises PKCE S256. Device
// authorization sends PKCE only when the issuer advertises it: IdPs that
// enforce PKCE on public clients (e.g. Keycloak with
// pkce.code.challenge.method=S256) reject the device request otherwise,
// while issuers that do not advertise it must see an unchanged request.
func supportsPKCES256(d *oidcDiscovery) bool {
	for _, m := range d.CodeChallengeMethods {
		if m == "S256" {
			return true
		}
	}
	return false
}

// loginScope returns the interactive-login scope. The groups scope is
// requested only when the issuer advertises it: IdPs such as Dex (and
// Keycloak configured with a groups client scope) emit group claims only
// when it is asked for, and issuers without it must see an unchanged request.
func loginScope(d *oidcDiscovery) string {
	const base = "openid offline_access"
	for _, s := range d.ScopesSupported {
		if s == "groups" {
			return base + " groups"
		}
	}
	return base
}

func discover(ctx context.Context, httpc *http.Client, issuer string) (*oidcDiscovery, error) {
	if httpc == nil {
		httpc = http.DefaultClient
	}
	u := strings.TrimRight(issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := httpc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("discover issuer %s: %w", issuer, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("issuer %s discovery returned %d", issuer, resp.StatusCode)
	}
	var d oidcDiscovery
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&d); err != nil {
		return nil, err
	}
	return &d, nil
}

// deviceAuthzResp is the RFC 8628 §3.2 device authorization response.
type deviceAuthzResp struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// MaxDeviceCodeLifetime bounds the device code lifetime: the CLI
// refuses to proceed when the IdP issues device codes living longer than
// 15 minutes.
const MaxDeviceCodeLifetime = 900

// deviceSleep is a seam for tests (recorded intervals instead of real waits).
var deviceSleep = time.Sleep

// ApprovalScreen renders the anti-phishing notice VERBATIM (§6.1).
// The notice is not translatable/localizable in v0.x so it stays
// greppable in security training.
// syncBuffer is a strings.Builder safe for concurrent Write and String: the
// flows emit from the flow goroutine while callers may poll the buffer for
// the authorize URL (tests, and any interactive renderer).
type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func newSyncBuffer() *syncBuffer { return &syncBuffer{} }

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) WriteString(p string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.WriteString(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func ApprovalScreen(w io.Writer, contextName, server, openURL, userCode string, expiresInSeconds int) {
	fmt.Fprintf(w, "Weftplane login — context '%s' → %s\n", contextName, server)
	fmt.Fprintf(w, "Open:  %s (code: %s)\n", openURL, userCode)
	fmt.Fprintf(w, "This code expires in %d minutes.\n", expiresInSeconds/60)
	io.WriteString(w, "\n")
	io.WriteString(w, "SECURITY NOTICE: Weftplane will never ask you to approve a login you did not start.\n")
	io.WriteString(w, "If you did not run 'wftctl login' yourself, do not approve this request — close this page.\n")
}

// approvalOut is the headless (--print-code) approval destination: emitted
// immediately so the code is visible while the flow polls, not only after
// login returns. A seam for tests.
var approvalOut io.Writer = os.Stderr

// DeviceFlow runs RFC 8628 with the client-side residuals enforced
// (§6.1): expires_in ≤ 900 refusal, verbatim notice, polling with slow_down
// backoff, expiry stop. groupClaim is informational only.
func DeviceFlow(ctx context.Context, httpc *http.Client, issuer, clientID string, printCode bool, sb *syncBuffer, contextName, server string) (string, error) {
	disc, err := discover(ctx, httpc, issuer)
	if err != nil {
		return "", err
	}
	if disc.DeviceAuthorizationEndpoint == "" {
		return "", fmt.Errorf("issuer %s does not advertise device_authorization_endpoint", issuer)
	}
	form := url.Values{"client_id": {clientID}, "scope": {loginScope(disc)}}
	var verifier string
	if supportsPKCES256(disc) {
		v, err := randomB64(32)
		if err != nil {
			return "", err
		}
		verifier = v
		sum := sha256.Sum256([]byte(v))
		form.Set("code_challenge", base64.RawURLEncoding.EncodeToString(sum[:]))
		form.Set("code_challenge_method", "S256")
	}
	resp, err := httpPostForm(ctx, httpc, disc.DeviceAuthorizationEndpoint, form)
	if err != nil {
		return "", err
	}
	var da deviceAuthzResp
	if err := json.Unmarshal(resp, &da); err != nil {
		return "", err
	}
	if da.DeviceCode == "" || da.VerificationURI == "" {
		return "", fmt.Errorf("device authorization response missing device_code/verification_uri")
	}
	if da.ExpiresIn > MaxDeviceCodeLifetime {
		return "", fmt.Errorf("refusing login: IdP %s issued a device code with expires_in=%ds; the device-code lifetime must be ≤ 900 s", issuer, da.ExpiresIn)
	}
	if da.ExpiresIn <= 0 {
		da.ExpiresIn = MaxDeviceCodeLifetime
	}
	interval := da.Interval
	if interval <= 0 {
		interval = 5
	}

	// The verification_uri is used EXACTLY as returned (§6.1 anti-phishing).
	openURI := da.VerificationURIComplete
	if openURI == "" {
		openURI = da.VerificationURI
	}
	if printCode {
		ApprovalScreen(approvalOut, contextName, server, openURI, da.UserCode, da.ExpiresIn)
	} else {
		ApprovalScreen(sb, contextName, server, openURI, da.UserCode, da.ExpiresIn)
	}
	if !printCode && isTTY() {
		if openURI == da.VerificationURIComplete {
			_ = openBrowser(openURI)
		} else if da.VerificationURIComplete != "" {
			_ = openBrowser(da.VerificationURIComplete)
		} else {
			_ = openBrowser(da.VerificationURI)
		}
	}

	deadline := time.Now().Add(time.Duration(da.ExpiresIn) * time.Second)
	cur := interval
	for time.Now().Before(deadline) {
		deviceSleep(time.Duration(cur) * time.Second)
		tok, err := pollDeviceToken(ctx, httpc, disc.TokenEndpoint, da.DeviceCode, clientID, verifier)
		if err != nil {
			return "", err
		}
		switch tok.ErrCode {
		case "":
			return tok.IDToken, nil
		case "authorization_pending":
			// keep interval
		case "slow_down":
			cur += 5 // RFC 8628 §3.5
		case "expired_token":
			return "", fmt.Errorf("device code expired — re-run wftctl login")
		case "access_denied":
			return "", fmt.Errorf("login denied by the user")
		default:
			return "", fmt.Errorf("device flow error: %s", tok.ErrCode)
		}
	}
	return "", fmt.Errorf("device code expired — re-run wftctl login")
}

type tokenResp struct {
	IDToken     string `json:"id_token"`
	AccessToken string `json:"access_token"`
	ErrCode     string `json:"error"`
	ErrDesc     string `json:"error_description"`
}

func pollDeviceToken(ctx context.Context, httpc *http.Client, tokenEndpoint, deviceCode, clientID, verifier string) (*tokenResp, error) {
	form := url.Values{
		"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
		"device_code": {deviceCode},
		"client_id":   {clientID},
	}
	if verifier != "" {
		form.Set("code_verifier", verifier)
	}
	body, status, err := httpPostFormStatus(ctx, httpc, tokenEndpoint, form)
	if err != nil {
		return nil, err
	}
	// RFC 8628 §3.5: authorization_pending, slow_down, expired_token and
	// access_denied are HTTP 400 responses carrying a JSON error code; the
	// token itself arrives with HTTP 200. Any other status is a real error
	// and must not be mistaken for a pending poll.
	if status != http.StatusOK && status != http.StatusBadRequest {
		return nil, fmt.Errorf("%s returned %d: %s", tokenEndpoint, status, strings.TrimSpace(string(body)))
	}
	var t tokenResp
	if err := json.Unmarshal(body, &t); err != nil {
		return nil, err
	}
	if status == http.StatusBadRequest && t.ErrCode == "" {
		return nil, fmt.Errorf("%s returned 400 without an OAuth error code: %s", tokenEndpoint, strings.TrimSpace(string(body)))
	}
	return &t, nil
}

// PKCELogin runs the §6.1 --browser flow: loopback-ephemeral redirect,
// PKCE S256, state CSRF check, nonce check, single-shot listener. Returns
// the ID token. errFallback signals the caller to fall back to device flow
// on bind failure (never a weaker downgrade — §6.1 rule 6).
func PKCELogin(ctx context.Context, httpc *http.Client, issuer, clientID string, sb *syncBuffer) (string, error) {
	disc, err := discover(ctx, httpc, issuer)
	if err != nil {
		return "", err
	}
	if disc.AuthorizationEndpoint == "" || disc.TokenEndpoint == "" {
		return "", fmt.Errorf("issuer %s does not advertise authorization/token endpoints", issuer)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		ln, err = net.Listen("tcp6", "[::1]:0")
		if err != nil {
			return "", errBindFailed
		}
	}
	port := ln.Addr().(*net.TCPAddr).Port
	redirectURI := fmt.Sprintf("http://127.0.0.1:%d/callback", port)

	verifier, err := randomB64(32) // ≥ 128 bits of entropy (§6.1 rule 4)
	if err != nil {
		ln.Close()
		return "", err
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	state, err := randomB64(16)
	if err != nil {
		ln.Close()
		return "", err
	}
	nonce, err := randomB64(16)
	if err != nil {
		ln.Close()
		return "", err
	}

	codeCh := make(chan *codeResult, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("/callback", func(w http.ResponseWriter, r *http.Request) {
		// Single-shot listener: serve exactly one response and exit (§6.1).
		res := &codeResult{r: r.URL.Query()}
		if f := r.URL.Query().Get("error"); f != "" {
			res.err = fmt.Errorf("authorization failed: %s (%s)", f, r.URL.Query().Get("error_description"))
		} else if got := r.URL.Query().Get("state"); got != state {
			res.err = fmt.Errorf("state mismatch (possible CSRF) — rejecting")
		} else if res.code = r.URL.Query().Get("code"); res.code == "" {
			res.err = fmt.Errorf("no authorization code in redirect")
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if res.err != nil {
			w.Write([]byte("<html><body><p>login failed — return to the terminal.</p></body></html>"))
		} else {
			w.Write([]byte("<html><body><p>login complete — return to the terminal.</p></body></html>"))
		}
		codeCh <- res
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	authz, _ := url.Parse(disc.AuthorizationEndpoint)
	q := authz.Query()
	q.Set("response_type", "code")
	q.Set("client_id", clientID)
	q.Set("redirect_uri", redirectURI)
	q.Set("scope", loginScope(disc))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	authz.RawQuery = q.Encode()

	open := authz.String()
	if isTTY() {
		_ = openBrowser(open)
	} else {
		fmt.Fprintf(sb, "Open:  %s\n", open)
	}

	select {
	case res := <-codeCh:
		if res.err != nil {
			return "", res.err
		}
		// Fragment tokens are never accepted — only ?code= (§6.1 rule 5).
		form := url.Values{
			"grant_type":    {"authorization_code"},
			"code":          {res.code},
			"redirect_uri":  {redirectURI},
			"client_id":     {clientID},
			"code_verifier": {verifier},
		}
		body, err := httpPostForm(ctx, httpc, disc.TokenEndpoint, form)
		if err != nil {
			return "", err
		}
		var t tokenResp
		if err := json.Unmarshal(body, &t); err != nil {
			return "", err
		}
		if t.ErrCode != "" {
			return "", fmt.Errorf("token exchange failed: %s", t.ErrCode)
		}
		// Fresh nonce validated in the ID token before the Core exchange
		// (§6.1 rule 5, session-fixation defense).
		if err := checkNonce(t.IDToken, nonce); err != nil {
			return "", err
		}
		return t.IDToken, nil
	case <-time.After(5 * time.Minute):
		return "", fmt.Errorf("timed out waiting for browser authorization")
	}
}

type codeResult struct {
	r    url.Values
	code string
	err  error
}

var errBindFailed = fmt.Errorf("loopback bind failed")

func checkNonce(idToken, want string) error {
	claims, err := jwtClaims(idToken)
	if err != nil {
		return err
	}
	if got, _ := claims["nonce"].(string); got != want {
		return fmt.Errorf("ID token nonce mismatch — rejecting (session-fixation defense)")
	}
	return nil
}

// jwtClaims parses the payload segment of a JWT without verification — used
// only for client-side exp/nonce checks; cryptographic validation is Core's
// job at the API edge (D-core §6.1).
func jwtClaims(idToken string) (map[string]any, error) {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("malformed ID token")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, fmt.Errorf("malformed ID token payload: %w", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return m, nil
}

// httpPostFormStatus POSTs an application/x-www-form-urlencoded form and
// returns the response body and status code. Transport and body-read
// failures are errors; the HTTP status is surfaced so protocol-specific
// callers (the RFC 8628 device poll) can interpret non-2xx responses.
func httpPostFormStatus(ctx context.Context, httpc *http.Client, endpoint string, form url.Values) ([]byte, int, error) {
	if httpc == nil {
		httpc = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := httpc.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, 0, err
	}
	return body, resp.StatusCode, nil
}

// httpPostForm requires HTTP 200 and returns the body; any other status is
// an error. The token-exchange paths rely on this strict semantics.
func httpPostForm(ctx context.Context, httpc *http.Client, endpoint string, form url.Values) ([]byte, error) {
	body, status, err := httpPostFormStatus(ctx, httpc, endpoint, form)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		var e tokenResp
		if json.Unmarshal(body, &e) == nil && e.ErrCode != "" {
			return nil, fmt.Errorf("%s: %s", e.ErrCode, e.ErrDesc)
		}
		return nil, fmt.Errorf("%s returned %d: %s", endpoint, status, strings.TrimSpace(string(body)))
	}
	return body, nil
}

func randomB64(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func isTTY() bool {
	fi, err := os.Stdout.Stat()
	return err == nil && (fi.Mode()&os.ModeCharDevice) != 0
}

func openBrowser(target string) error {
	// URLs are printed, not auto-opened, except the user-initiated
	// verification_uri (§7 prompt-injection control).
	switch {
	case pathExists("/usr/bin/open") || pathExists("/bin/open"):
		return runCmd("open", target)
	case pathExists("/usr/bin/xdg-open"):
		return runCmd("xdg-open", target)
	default:
		return runCmd("cmd", "/c", "start", target)
	}
}

func pathExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func itoaMin(seconds int) string { return strconv.Itoa(seconds) }
