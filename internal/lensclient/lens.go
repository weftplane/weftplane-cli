// Package lensclient is the audit/dashboard query client for the Lens
// service. Dashboard verbs speak the C9 query API
// (design-lens §5.4) — ConnectRPC on 9443, contract vendored from
// weftplane-lens (lensv1/, byte-identical bar go_package).
// The audit surface has no per-event read in that contract, so
// `audit get` still returns ErrContractPending.
package lensclient

import (
	"context"
	"errors"
	"net/http"

	"connectrpc.com/connect"

	"github.com/weftplane/weftplane-cli/internal/httpx"
	v1 "github.com/weftplane/weftplane-cli/internal/lensclient/lensv1"
	"github.com/weftplane/weftplane-cli/internal/lensclient/lensv1/lensv1connect"
)

// ErrContractPending marks audit reads with no C9 route: the contract
// exposes no per-event read.
var ErrContractPending = errors.New("lens query API contract pending — audit views are unavailable in this build")

// Query carries one audit view request. Fields mirror the frozen verb
// surface (internal/cli/audit.go) and map onto the Lens query API once its
// shape is relayed.
type Query struct {
	Workspace string
	Actor     string
	Kind      string
	Since     string
	Until     string
	Limit     int
	EventID   string
}

// QueryEvents lists audit events matching q. Stubbed pending the contract.
func QueryEvents(q Query) (raw []byte, err error) { return nil, ErrContractPending }

// QueryEvent fetches one audit event by id. Stubbed pending the contract.
func QueryEvent(q Query) (raw []byte, err error) { return nil, ErrContractPending }

// Client dials the Lens query API. The bearer query token rides the
// Authorization header on every call — never argv, never logs (§4 token
// hygiene); it arrives via WEFTPLANE_LENS_TOKEN and is never persisted.
type Client struct {
	token string
	conn  lensv1connect.LensQueryClient
}

// New builds a client for baseURL. Bodies use the JSON codec — protojson
// camelCase is the documented wire contract (design-lens §5.4). The
// caller's http.Client is cloned and pinned to the shared redirect policy
// (httpx.RedirectPolicy): the bearer token must never ride a redirect to
// another origin, and Connect POSTs must never replay bodies.
func New(baseURL, token string, hc *http.Client) *Client {
	c := &Client{token: token}
	opts := []connect.ClientOption{
		connect.WithProtoJSON(),
		connect.WithInterceptors(bearerInterceptor(&c.token)),
	}
	if hc == nil {
		hc = http.DefaultClient
	}
	clone := *hc
	clone.CheckRedirect = httpx.RedirectPolicy
	c.conn = lensv1connect.NewLensQueryClient(&clone, baseURL, opts...)
	return c
}

// bearerInterceptor sets the Authorization header on every call.
func bearerInterceptor(token *string) connect.Interceptor {
	return connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			if *token != "" {
				req.Header().Set("Authorization", "Bearer "+*token)
			}
			return next(ctx, req)
		}
	})
}

// QueryTraces filters spans by time range, release, name, status, model;
// keyset pagination via the opaque 24h page token (§5.4).
func (c *Client) QueryTraces(ctx context.Context, req *v1.QueryTracesRequest) (*v1.QueryTracesResponse, error) {
	res, err := c.conn.QueryTraces(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// GetTrace returns the full span tree for one trace, ordered by
// (ts, span_id).
func (c *Client) GetTrace(ctx context.Context, req *v1.GetTraceRequest) (*v1.GetTraceResponse, error) {
	res, err := c.conn.GetTrace(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// QueryTokenUsage returns deduplicated token records through the
// token_usage precedence view (§5.3) — never raw tables.
func (c *Client) QueryTokenUsage(ctx context.Context, req *v1.QueryTokenUsageRequest) (*v1.QueryTokenUsageResponse, error) {
	res, err := c.conn.QueryTokenUsage(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// QueryCostRollup returns cost-attribution rollups (§6.3). Unpriced rows
// are excluded server-side, not zeroed (D-lens-08).
func (c *Client) QueryCostRollup(ctx context.Context, req *v1.QueryCostRollupRequest) (*v1.QueryCostRollupResponse, error) {
	res, err := c.conn.QueryCostRollup(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}

// QueryReconciliation returns per-release source deltas (S4) — lens
// serves deltas only; the 5% judgment is the eval leg.
func (c *Client) QueryReconciliation(ctx context.Context, req *v1.QueryReconciliationRequest) (*v1.QueryReconciliationResponse, error) {
	res, err := c.conn.QueryReconciliation(ctx, connect.NewRequest(req))
	if err != nil {
		return nil, err
	}
	return res.Msg, nil
}
