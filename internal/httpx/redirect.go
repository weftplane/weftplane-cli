// Package httpx holds shared http.Client hardening for the CLI's client
// packages.
package httpx

import (
	"errors"
	"fmt"
	"net/http"
)

// RedirectPolicy refuses redirects that would leak credentials or replay
// request bodies: a 307/308 resends the body (refresh token, device-flow
// code, approval decision) to the redirect target, and a same-site hop
// still carries Authorization. GETs may follow only within the original
// scheme://host:port. Refusals surface from the transport as a *url.Error
// wrapping the reason — a truthful failure, never a silent follow.
func RedirectPolicy(req *http.Request, via []*http.Request) error {
	if req.Method != http.MethodGet {
		return fmt.Errorf("redirect refused: %s would replay the request body", req.Method)
	}
	origin := via[0].URL
	if req.URL.Scheme != origin.Scheme || req.URL.Host != origin.Host {
		return errors.New("redirect refused: cross-origin hop")
	}
	return nil
}
