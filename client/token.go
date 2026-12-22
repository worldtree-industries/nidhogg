package client

import (
	"context"
	"net/http"
	"time"

	"github.com/worldtree-industries/nidhogg/models"
)

// cachedToken is a Service Token with when the Client was issued it.
type cachedToken struct {
	token    models.Token
	issuedAt time.Time
}

// fresh reports whether the token has more than half its lifetime left.
func (t cachedToken) fresh(now time.Time) bool {
	halfLife := t.token.ExpiresAt.Sub(t.issuedAt) / 2 //nolint:mnd // half the lifetime

	return t.token.Token != "" && now.Before(t.issuedAt.Add(halfLife))
}

// Token returns a Service Token that proves the program's Identity to the
// Deployable named: send it as "Authorization: Bearer <token>". Calling a
// new service needs nothing more than its name. Tokens are reused until
// half their lifetime has passed, so call Token for every request.
func (c *Client) Token(ctx context.Context, audience string) (string, error) {
	c.mu.Lock()
	cached := c.tokens[audience]
	c.mu.Unlock()

	now := c.clock.Now()
	if cached.fresh(now) {
		return cached.token.Token, nil
	}

	var issued models.Token
	request := models.TokenRequest{Audience: audience}
	if err := c.do(ctx, http.MethodPost, "/v1/tokens", request, &issued, true); err != nil {
		// A token that is still valid is better than none.
		if cached.token.Token != "" && now.Before(cached.token.ExpiresAt) {
			c.logger.WarnContext(ctx, "Service Token couldn't be renewed; using the last one",
				"audience", audience, "error", err)
			return cached.token.Token, nil
		}
		return "", err
	}

	c.mu.Lock()
	c.tokens[audience] = cachedToken{token: issued, issuedAt: now}
	c.mu.Unlock()

	return issued.Token, nil
}

// Transport returns a RoundTripper that sends each request through base
// (nil means [http.DefaultTransport]) with a Service Token for the
// Deployable named, so an [http.Client] using it calls that service as the
// program's Identity.
func (c *Client) Transport(audience string, base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}

	return tokenTransport{client: c, audience: audience, base: base}
}

type tokenTransport struct {
	client   *Client
	audience string
	base     http.RoundTripper
}

func (t tokenTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	token, err := t.client.Token(req.Context(), t.audience)
	if err != nil {
		return nil, err
	}
	// A RoundTripper must not change the request it is given.
	req = req.Clone(req.Context())
	req.Header.Set("Authorization", "Bearer "+token)

	return t.base.RoundTrip(req)
}
