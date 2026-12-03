package cli

import (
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

// stubIdP serves discovery plus configurable device-authz/token endpoints.
type stubIdP struct {
	srv *httptest.Server
	mu  sync.Mutex
	// tokenIdx advances across token POSTs so tests script the poll sequence.
	tokenIdx    int
	tokenCalls  int
	authzBody   string
	tokenBodies []string // consumed per token POST
}

func newStubIdP(t *testing.T, authzBody string, tokenBodies ...string) *stubIdP {
	p := &stubIdP{authzBody: authzBody, tokenBodies: tokenBodies}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{
			"device_authorization_endpoint": p.srv.URL + "/device",
			"token_endpoint":                p.srv.URL + "/token",
			"authorization_endpoint":        p.srv.URL + "/authorize",
		})
	})
	mux.HandleFunc("/device", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, p.authzBody)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		p.mu.Lock()
		idx := p.tokenIdx
		p.tokenIdx++
		p.tokenCalls++
		p.mu.Unlock()
		if idx >= len(p.tokenBodies) {
			idx = len(p.tokenBodies) - 1
		}
		if idx >= 0 {
			fmt.Fprint(w, p.tokenBodies[idx])
		}
	})
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	return p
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
	_, err := DeviceFlow(context.Background(), p.srv.Client(), p.srv.URL, "wftctl", true, sb, "test", "https://core.example")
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
