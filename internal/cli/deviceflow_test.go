package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

// stubTokenResponse is one scripted token-endpoint response: RFC 8628
// poll errors arrive as HTTP 400 with a JSON error code, the token as 200.
type stubTokenResponse struct {
	status int
	body   string
}

// stubIdP serves discovery plus configurable device-authz/token endpoints.
type stubIdP struct {
	srv *httptest.Server
	mu  sync.Mutex
	// tokenIdx advances across token POSTs so tests script the poll sequence.
	tokenIdx        int
	tokenCalls      int
	authzBody       string
	tokenResponses  []stubTokenResponse // consumed per token POST
	scopes          []string            // advertised scopes_supported; nil omits the field
	pkceMethods     []string            // advertised code_challenge_methods_supported; nil omits the field
	deviceScope     string              // scope the device authorization request carried
	deviceChallenge string              // code_challenge the device authorization request carried
	deviceMethod    string              // code_challenge_method the device authorization request carried
	tokenVerifier   string              // code_verifier the token poll carried
}

func newStubIdP(t *testing.T, authzBody string, tokenBodies ...string) *stubIdP {
	return newStubIdPWithScopes(t, nil, authzBody, tokenBodies...)
}

func newStubIdPWithScopes(t *testing.T, scopes []string, authzBody string, tokenBodies ...string) *stubIdP {
	responses := make([]stubTokenResponse, len(tokenBodies))
	for i, body := range tokenBodies {
		responses[i] = stubTokenResponse{status: http.StatusOK, body: body}
	}
	return newStubIdPWithResponses(t, scopes, authzBody, responses...)
}

func newStubIdPWithResponses(t *testing.T, scopes []string, authzBody string, tokenResponses ...stubTokenResponse) *stubIdP {
	p := &stubIdP{authzBody: authzBody, tokenResponses: tokenResponses, scopes: scopes}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		doc := map[string]any{
			"device_authorization_endpoint": p.srv.URL + "/device",
			"token_endpoint":                p.srv.URL + "/token",
			"authorization_endpoint":        p.srv.URL + "/authorize",
		}
		if p.scopes != nil {
			doc["scopes_supported"] = p.scopes
		}
		if p.pkceMethods != nil {
			doc["code_challenge_methods_supported"] = p.pkceMethods
		}
		json.NewEncoder(w).Encode(doc)
	})
	mux.HandleFunc("/device", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		p.mu.Lock()
		p.deviceScope = r.FormValue("scope")
		p.deviceChallenge = r.FormValue("code_challenge")
		p.deviceMethod = r.FormValue("code_challenge_method")
		p.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, p.authzBody)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p.mu.Lock()
		idx := p.tokenIdx
		p.tokenIdx++
		p.tokenCalls++
		p.tokenVerifier = r.FormValue("code_verifier")
		p.mu.Unlock()
		if idx >= len(p.tokenResponses) {
			idx = len(p.tokenResponses) - 1
		}
		if idx >= 0 {
			r := p.tokenResponses[idx]
			status := r.status
			if status == 0 {
				status = http.StatusOK
			}
			w.WriteHeader(status)
			fmt.Fprint(w, r.body)
		}
	})
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

func TestLoginScope(t *testing.T) {
	cases := []struct {
		name   string
		scopes []string
		want   string
	}{
		{"scopes not advertised", nil, "openid offline_access"},
		{"groups not advertised", []string{"openid", "offline_access", "profile"}, "openid offline_access"},
		{"groups advertised", []string{"openid", "offline_access", "groups"}, "openid offline_access groups"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := loginScope(&oidcDiscovery{ScopesSupported: tc.scopes})
			if got != tc.want {
				t.Fatalf("loginScope = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestDeviceFlowRefusesLongLivedCodes(t *testing.T) {
	p := newStubIdP(t, `{"device_code":"dc1","user_code":"ABCD-EFGH","verification_uri":"https://idp.example/activate","expires_in":1500,"interval":1}`)
	sb := newSyncBuffer()
	_, err := DeviceFlow(context.Background(), p.srv.Client(), p.srv.URL, "wftctl", true, sb, "test", "https://core.example")
	if err == nil || !strings.Contains(err.Error(), "must be ≤ 900 s") {
		t.Fatalf("want device-code lifetime refusal, got %v", err)
	}
	// The verbatim anti-phishing notice must NOT be shown on a refused flow.
	if strings.Contains(sb.String(), "SECURITY NOTICE") {
		t.Fatal("approval screen shown for refused device code")
	}
}

func TestDeviceFlowShowsVerbatimNotice(t *testing.T) {
	p := newStubIdP(t,
		`{"device_code":"dc1","user_code":"ABCD-EFGH","verification_uri":"https://idp.example/activate","expires_in":600,"interval":1}`,
		`{"error":"authorization_pending"}`,
		`{"id_token":"x.y.z"}`)
	old := deviceSleep
	waited := []time.Duration{}
	deviceSleep = func(d time.Duration) { waited = append(waited, d) }
	defer func() { deviceSleep = old }()

	sb := newSyncBuffer()
	_, err := DeviceFlow(context.Background(), p.srv.Client(), p.srv.URL, "wftctl", false, sb, "test", "https://core.example")
	if err != nil {
		t.Fatal(err)
	}
	// Verbatim residuals (§6.1).
	for _, want := range []string{
		"SECURITY NOTICE: Weftplane will never ask you to approve a login you did not start.",
		"If you did not run 'wftctl login' yourself, do not approve this request — close this page.",
		"This code expires in 10 minutes.",
		"https://idp.example/activate",
	} {
		if !strings.Contains(sb.String(), want) {
			t.Errorf("approval screen missing %q", want)
		}
	}
}

// --print-code must emit the approval screen before the first poll: a
// headless user cannot approve a code that is buffered until login returns.
func TestDeviceFlowPrintCodeEmitsApprovalBeforePolling(t *testing.T) {
	p := newStubIdP(t,
		`{"device_code":"dc1","user_code":"ABCD-EFGH","verification_uri":"https://idp.example/activate","expires_in":600,"interval":1}`,
		`{"error":"authorization_pending"}`,
		`{"id_token":"x.y.z"}`)
	oldSleep := deviceSleep
	oldOut := approvalOut
	var out bytes.Buffer
	var atFirstPoll string
	approvalOut = &out
	deviceSleep = func(time.Duration) {
		if atFirstPoll == "" {
			atFirstPoll = out.String()
		}
	}
	defer func() { deviceSleep = oldSleep; approvalOut = oldOut }()

	sb := newSyncBuffer()
	if _, err := DeviceFlow(context.Background(), p.srv.Client(), p.srv.URL, "wftctl", true, sb, "test", "https://core.example"); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ABCD-EFGH", "SECURITY NOTICE"} {
		if !strings.Contains(atFirstPoll, want) {
			t.Errorf("approval screen not emitted before first poll: missing %q", want)
		}
	}
	if strings.Contains(sb.String(), "SECURITY NOTICE") {
		t.Fatal("approval screen buffered for --print-code (would duplicate after login)")
	}
}

func TestDeviceFlowSlowDownBackoff(t *testing.T) {
	p := newStubIdP(t,
		`{"device_code":"dc1","user_code":"ABCD-EFGH","verification_uri":"https://idp.example/activate","expires_in":600,"interval":2}`,
		`{"error":"slow_down"}`,
		`{"error":"slow_down"}`,
		`{"id_token":"x.y.z"}`)
	old := deviceSleep
	waited := []time.Duration{}
	deviceSleep = func(d time.Duration) { waited = append(waited, d) }
	defer func() { deviceSleep = old }()

	sb := newSyncBuffer()
	tok, err := DeviceFlow(context.Background(), p.srv.Client(), p.srv.URL, "wftctl", true, sb, "test", "https://core.example")
	if err != nil {
		t.Fatal(err)
	}
	if tok != "x.y.z" {
		t.Fatalf("token = %q", tok)
	}
	if len(waited) < 3 {
		t.Fatalf("expected 3 polls, got %d", len(waited))
	}
	// RFC 8628 §3.5: each slow_down adds 5s to the interval (2, 7, 12).
	if waited[0] != 2*time.Second || waited[1] != 7*time.Second || waited[2] != 12*time.Second {
		t.Fatalf("backoff wrong: %v", waited)
	}
}

// RFC 8628 §3.5: authorization_pending arrives as HTTP 400 with a JSON
// error; the poll loop must continue instead of aborting on the first poll.
func TestDeviceFlowPending400ThenToken(t *testing.T) {
	p := newStubIdPWithResponses(t, nil,
		`{"device_code":"dc1","user_code":"ABCD-EFGH","verification_uri":"https://idp.example/activate","expires_in":600,"interval":1}`,
		stubTokenResponse{status: http.StatusBadRequest, body: `{"error":"authorization_pending"}`},
		stubTokenResponse{status: http.StatusOK, body: `{"id_token":"x.y.z"}`})
	old := deviceSleep
	deviceSleep = func(time.Duration) {}
	defer func() { deviceSleep = old }()

	sb := newSyncBuffer()
	tok, err := DeviceFlow(context.Background(), p.srv.Client(), p.srv.URL, "wftctl", true, sb, "test", "https://core.example")
	if err != nil {
		t.Fatalf("pending 400 aborted the flow: %v", err)
	}
	if tok != "x.y.z" {
		t.Fatalf("token = %q, want x.y.z", tok)
	}
	p.mu.Lock()
	calls := p.tokenCalls
	p.mu.Unlock()
	if calls != 2 {
		t.Fatalf("token polls = %d, want 2", calls)
	}
}

func TestDeviceFlowSlowDown400ThenToken(t *testing.T) {
	p := newStubIdPWithResponses(t, nil,
		`{"device_code":"dc1","user_code":"ABCD-EFGH","verification_uri":"https://idp.example/activate","expires_in":600,"interval":2}`,
		stubTokenResponse{status: http.StatusBadRequest, body: `{"error":"slow_down"}`},
		stubTokenResponse{status: http.StatusOK, body: `{"id_token":"x.y.z"}`})
	old := deviceSleep
	waited := []time.Duration{}
	deviceSleep = func(d time.Duration) { waited = append(waited, d) }
	defer func() { deviceSleep = old }()

	sb := newSyncBuffer()
	tok, err := DeviceFlow(context.Background(), p.srv.Client(), p.srv.URL, "wftctl", true, sb, "test", "https://core.example")
	if err != nil {
		t.Fatalf("slow_down 400 aborted the flow: %v", err)
	}
	if tok != "x.y.z" {
		t.Fatalf("token = %q, want x.y.z", tok)
	}
	// RFC 8628 §3.5: slow_down adds 5s to the interval (2, 7).
	if len(waited) != 2 || waited[0] != 2*time.Second || waited[1] != 7*time.Second {
		t.Fatalf("backoff wrong: %v", waited)
	}
}

func TestDeviceFlowExpiredToken400(t *testing.T) {
	p := newStubIdPWithResponses(t, nil,
		`{"device_code":"dc1","user_code":"ABCD-EFGH","verification_uri":"https://idp.example/activate","expires_in":600,"interval":1}`,
		stubTokenResponse{status: http.StatusBadRequest, body: `{"error":"expired_token"}`})
	old := deviceSleep
	deviceSleep = func(time.Duration) {}
	defer func() { deviceSleep = old }()

	sb := newSyncBuffer()
	_, err := DeviceFlow(context.Background(), p.srv.Client(), p.srv.URL, "wftctl", true, sb, "test", "https://core.example")
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("want expiry error, got %v", err)
	}
}

// A server error must be a real error, never mistaken for a pending poll —
// even when the body happens to carry an OAuth error code.
func TestDeviceFlowServerErrorIsNotPending(t *testing.T) {
	p := newStubIdPWithResponses(t, nil,
		`{"device_code":"dc1","user_code":"ABCD-EFGH","verification_uri":"https://idp.example/activate","expires_in":600,"interval":1}`,
		stubTokenResponse{status: http.StatusInternalServerError, body: `{"error":"authorization_pending"}`},
		stubTokenResponse{status: http.StatusOK, body: `{"id_token":"x.y.z"}`})
	old := deviceSleep
	deviceSleep = func(time.Duration) {}
	defer func() { deviceSleep = old }()

	sb := newSyncBuffer()
	_, err := DeviceFlow(context.Background(), p.srv.Client(), p.srv.URL, "wftctl", true, sb, "test", "https://core.example")
	if err == nil || !strings.Contains(err.Error(), "500") {
		t.Fatalf("want HTTP 500 error, got %v", err)
	}
	p.mu.Lock()
	calls := p.tokenCalls
	p.mu.Unlock()
	if calls != 1 {
		t.Fatalf("token polls = %d, want 1 (loop must stop on 500)", calls)
	}
}

// A 400 without an OAuth error code is malformed, not a successful poll.
func TestDeviceFlow400WithoutErrorCode(t *testing.T) {
	p := newStubIdPWithResponses(t, nil,
		`{"device_code":"dc1","user_code":"ABCD-EFGH","verification_uri":"https://idp.example/activate","expires_in":600,"interval":1}`,
		stubTokenResponse{status: http.StatusBadRequest, body: `{}`})
	old := deviceSleep
	deviceSleep = func(time.Duration) {}
	defer func() { deviceSleep = old }()

	sb := newSyncBuffer()
	_, err := DeviceFlow(context.Background(), p.srv.Client(), p.srv.URL, "wftctl", true, sb, "test", "https://core.example")
	if err == nil || !strings.Contains(err.Error(), "without an OAuth error code") {
		t.Fatalf("want malformed-400 error, got %v", err)
	}
}

func TestDeviceFlowScope(t *testing.T) {
	cases := []struct {
		name   string
		scopes []string
		want   string
	}{
		{"groups advertised", []string{"openid", "offline_access", "groups"}, "openid offline_access groups"},
		{"groups not advertised", []string{"openid", "offline_access"}, "openid offline_access"},
		{"scopes not advertised", nil, "openid offline_access"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := newStubIdPWithScopes(t, tc.scopes,
				`{"device_code":"dc1","user_code":"ABCD-EFGH","verification_uri":"https://idp.example/activate","expires_in":600,"interval":1}`,
				`{"id_token":"x.y.z"}`)
			old := deviceSleep
			deviceSleep = func(time.Duration) {}
			defer func() { deviceSleep = old }()

			sb := newSyncBuffer()
			if _, err := DeviceFlow(context.Background(), p.srv.Client(), p.srv.URL, "wftctl", true, sb, "test", "https://core.example"); err != nil {
				t.Fatal(err)
			}
			p.mu.Lock()
			got := p.deviceScope
			p.mu.Unlock()
			if got != tc.want {
				t.Fatalf("device authorization scope = %q, want %q", got, tc.want)
			}
		})
	}
}

// Keycloak with pkce.code.challenge.method=S256 rejects the device
// authorization request unless it carries a PKCE challenge, and rejects the
// token poll unless it carries the matching verifier.
func TestDeviceFlowSendsPKCEWhenAdvertised(t *testing.T) {
	p := newStubIdPWithScopes(t, []string{"openid", "offline_access", "groups"},
		`{"device_code":"dc1","user_code":"ABCD-EFGH","verification_uri":"https://idp.example/activate","expires_in":600,"interval":1}`,
		`{"id_token":"x.y.z"}`)
	p.pkceMethods = []string{"plain", "S256"}
	old := deviceSleep
	deviceSleep = func(time.Duration) {}
	defer func() { deviceSleep = old }()

	sb := newSyncBuffer()
	if _, err := DeviceFlow(context.Background(), p.srv.Client(), p.srv.URL, "wftctl", true, sb, "test", "https://core.example"); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	challenge, method, verifier := p.deviceChallenge, p.deviceMethod, p.tokenVerifier
	p.mu.Unlock()
	if challenge == "" || method != "S256" {
		t.Fatalf("device authorization PKCE = %q/%q, want non-empty/S256", challenge, method)
	}
	if verifier == "" {
		t.Fatal("token poll carried no code_verifier")
	}
	sum := sha256.Sum256([]byte(verifier))
	if got := base64.RawURLEncoding.EncodeToString(sum[:]); got != challenge {
		t.Fatalf("code_verifier does not match challenge: %q vs %q", got, challenge)
	}
}

func TestDeviceFlowOmitsPKCEWhenNotAdvertised(t *testing.T) {
	p := newStubIdP(t,
		`{"device_code":"dc1","user_code":"ABCD-EFGH","verification_uri":"https://idp.example/activate","expires_in":600,"interval":1}`,
		`{"id_token":"x.y.z"}`)
	old := deviceSleep
	deviceSleep = func(time.Duration) {}
	defer func() { deviceSleep = old }()

	sb := newSyncBuffer()
	if _, err := DeviceFlow(context.Background(), p.srv.Client(), p.srv.URL, "wftctl", true, sb, "test", "https://core.example"); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	challenge, method, verifier := p.deviceChallenge, p.deviceMethod, p.tokenVerifier
	p.mu.Unlock()
	if challenge != "" || method != "" || verifier != "" {
		t.Fatalf("PKCE sent without advertisement: challenge=%q method=%q verifier=%q", challenge, method, verifier)
	}
}

func fakeIDToken(nonce string) string {
	payload, _ := json.Marshal(map[string]any{"nonce": nonce, "iss": "https://idp.example", "exp": time.Now().Add(time.Hour).Unix()})
	return "hdr." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"
}

// jsonString quotes s as a JSON string.
func jsonString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// The full PKCE browser simulation: PKCELogin prints the authorize URL; the
// test acts as the browser by GETting the loopback callback, then the token
// endpoint must receive a verifier matching the S256 challenge.
func TestPKCEBrowserFlowEndToEnd(t *testing.T) {
	tokenServed := false
	authorizeQS := url.Values{}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]string{
				"authorization_endpoint": srv.URL + "/authorize",
				"token_endpoint":         srv.URL + "/token",
			})
		case r.URL.Path == "/token":
			_ = r.ParseForm()
			verifier := r.FormValue("code_verifier")
			sum := sha256.Sum256([]byte(verifier))
			challenge := base64.RawURLEncoding.EncodeToString(sum[:])
			if challenge != authorizeQS.Get("code_challenge") {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			if r.FormValue("redirect_uri") != authorizeQS.Get("redirect_uri") {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			tokenServed = true
			fmt.Fprint(w, `{"id_token":`+jsonString(fakeIDToken(authorizeQS.Get("nonce")))+`}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sb := newSyncBuffer()
	done := make(chan struct{})
	var gotToken string
	var flowErr error
	go func() {
		defer close(done)
		gotToken, flowErr = PKCELogin(context.Background(), srv.Client(), srv.URL, "wftctl", sb)
	}()

	// Act as the browser: extract the authorize URL from the printed line.
	authzURL := waitAuthorizeURL(t, sb)
	u, err := url.Parse(authzURL)
	if err != nil {
		t.Fatal(err)
	}
	authorizeQS = u.Query()
	if authorizeQS.Get("code_challenge_method") != "S256" {
		t.Fatalf("challenge method = %s", authorizeQS.Get("code_challenge_method"))
	}
	if authorizeQS.Get("state") == "" || authorizeQS.Get("nonce") == "" {
		t.Fatal("missing state/nonce")
	}
	// This issuer advertises no scopes_supported, so groups must not be requested.
	if got := authorizeQS.Get("scope"); got != "openid offline_access" {
		t.Fatalf("authorize scope = %q, want %q", got, "openid offline_access")
	}
	// GET the loopback callback with the code + correct state.
	redirect := authorizeQS.Get("redirect_uri") + "?code=authcode-1&state=" + url.QueryEscape(authorizeQS.Get("state"))
	resp, err := http.Get(redirect)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	<-done
	if flowErr != nil {
		t.Fatal(flowErr)
	}
	if gotToken != fakeIDToken(authorizeQS.Get("nonce")) {
		t.Fatalf("token = %q", gotToken)
	}
	if !tokenServed {
		t.Fatal("token endpoint not called")
	}
}

func waitAuthorizeURL(t *testing.T, sb *syncBuffer) string {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, line := range strings.Split(sb.String(), "\n") {
			if strings.HasPrefix(line, "Open:  http://") {
				return strings.TrimSpace(strings.TrimPrefix(line, "Open:  "))
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("authorize URL never printed")
	return ""
}

func TestPKCEAuthorizeScopeWhenGroupsAdvertised(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]any{
				"authorization_endpoint": srv.URL + "/authorize",
				"token_endpoint":         srv.URL + "/token",
				"scopes_supported":       []string{"openid", "offline_access", "groups"},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sb := newSyncBuffer()
	done := make(chan struct{})
	var flowErr error
	go func() {
		defer close(done)
		_, flowErr = PKCELogin(context.Background(), srv.Client(), srv.URL, "wftctl", sb)
	}()
	authzURL := waitAuthorizeURL(t, sb)
	u, err := url.Parse(authzURL)
	if err != nil {
		t.Fatal(err)
	}
	if got := u.Query().Get("scope"); got != "openid offline_access groups" {
		t.Fatalf("authorize scope = %q, want %q", got, "openid offline_access groups")
	}
	// Terminate the flow with a mismatched state; only the scope is under test.
	resp, err := http.Get(u.Query().Get("redirect_uri") + "?code=authcode-1&state=tampered")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	<-done
	if flowErr == nil || !strings.Contains(flowErr.Error(), "state mismatch") {
		t.Fatalf("want state mismatch rejection, got %v", flowErr)
	}
}

func TestPKCEStateMismatchRejected(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			json.NewEncoder(w).Encode(map[string]string{
				"authorization_endpoint": srv.URL + "/authorize",
				"token_endpoint":         srv.URL + "/token",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	sb := newSyncBuffer()
	done := make(chan struct{})
	var flowErr error
	go func() {
		defer close(done)
		_, flowErr = PKCELogin(context.Background(), srv.Client(), srv.URL, "wftctl", sb)
	}()
	authzURL := waitAuthorizeURL(t, sb)
	u, _ := url.Parse(authzURL)
	// Browser redirect with a WRONG state — the listener must reject.
	resp, err := http.Get(u.Query().Get("redirect_uri") + "?code=authcode-1&state=tampered")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	<-done
	if flowErr == nil || !strings.Contains(flowErr.Error(), "state mismatch") {
		t.Fatalf("want state mismatch rejection, got %v", flowErr)
	}
}

func TestCheckNonceRejectsWrongNonce(t *testing.T) {
	if err := checkNonce(fakeIDToken("right"), "wrong"); err == nil || !strings.Contains(err.Error(), "nonce mismatch") {
		t.Fatalf("want nonce mismatch, got %v", err)
	}
	if err := checkNonce(fakeIDToken("right"), "right"); err != nil {
		t.Fatalf("want ok, got %v", err)
	}
}
