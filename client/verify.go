package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/dfryer1193/mjolnir/middleware"
	"github.com/golang-jwt/jwt/v5"

	"github.com/worldtree-industries/nidhogg/models"
)

// ErrInvalidToken means a Service Token doesn't prove a caller to this
// Audience: it is malformed, expired, for another Audience, or not signed by
// nidhogg. It is wrapped with the reason.
var ErrInvalidToken = errors.New("invalid Service Token")

// keyRefetchInterval is the least time between two fetches of the Signing
// Keys, so tokens naming unknown keys can't make the Client flood
// nidhogg-server.
const keyRefetchInterval = 10 * time.Second

// tokenLeeway is how far the clocks of nidhogg-server and the verifier may
// disagree about a Service Token's expiry.
const tokenLeeway = 30 * time.Second

// keyCache is the public Signing Keys last fetched, by ID.
type keyCache struct {
	keys      map[string]models.PublicSigningKey
	fetchedAt time.Time
	fetched   bool
}

// ErrNoDeployable means the Client doesn't know which Deployable the
// program is, so it can't tell which Service Tokens are meant for it.
var ErrNoDeployable = errors.New(
	"can't derive the Deployable name from build info; set " + EnvDeployable)

// Call is what a verified Service Token says about the call it came with.
type Call struct {
	// Caller is the Identity of the calling service, written
	// namespace/serviceaccount. nidhogg put it in the token from the
	// caller's proof of who it is, so the caller can't choose it.
	Caller models.Identity
	// TokenID is the ID nidhogg gave the token. nidhogg-server logs it when
	// it issues the token, so a call can be traced back to the issuing.
	TokenID string
	// IssuedAt and ExpiresAt are when nidhogg issued the token, and until
	// when it is valid.
	IssuedAt  time.Time
	ExpiresAt time.Time
}

// Verify returns the caller a Service Token proves: its Identity, written
// namespace/serviceaccount. It returns an error wrapping ErrInvalidToken
// unless the token was signed by nidhogg for this program's Deployable and
// hasn't expired. It needs no credential: the Signing Keys are public.
//
// nidhogg issues a Service Token for any Audience to any Identity, so a
// verified token says who is calling, not that they may. A handler that
// serves only some callers checks Caller.
func (c *Client) Verify(ctx context.Context, token string) (models.Identity, error) {
	call, err := c.VerifyCall(ctx, token)
	return call.Caller, err
}

// VerifyCall is Verify with everything the token says about the call.
func (c *Client) VerifyCall(ctx context.Context, token string) (Call, error) {
	if c.deployable == "" {
		return Call{}, ErrNoDeployable
	}

	parser := jwt.NewParser(
		jwt.WithValidMethods(signingAlgorithmNames()),
		jwt.WithIssuer(c.issuer),
		jwt.WithAudience(c.deployable),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(tokenLeeway),
		jwt.WithTimeFunc(c.clock.Now),
	)

	claims := &jwt.RegisteredClaims{}
	if _, err := parser.ParseWithClaims(token, claims, func(t *jwt.Token) (any, error) {
		keyID, _ := t.Header["kid"].(string)
		return c.signingKey(ctx, keyID)
	}); err != nil {
		return Call{}, fmt.Errorf("%w: %w", ErrInvalidToken, err)
	}
	if claims.Subject == "" {
		return Call{}, fmt.Errorf("%w: it names no caller", ErrInvalidToken)
	}

	call := Call{Caller: models.Identity(claims.Subject), TokenID: claims.ID, ExpiresAt: claims.ExpiresAt.Time}
	if claims.IssuedAt != nil {
		call.IssuedAt = claims.IssuedAt.Time
	}

	return call, nil
}

type callKey struct{}

// Caller returns the Identity of the service that called, as Authenticated
// verified it for the request ctx belongs to, or "" if there is none.
func Caller(ctx context.Context) models.Identity {
	return CallOf(ctx).Caller
}

// CallOf returns what Authenticated verified about the call that the
// request ctx belongs to came with, or the zero Call if there is none.
func CallOf(ctx context.Context) Call {
	call, _ := ctx.Value(callKey{}).(Call)
	return call
}

// Authenticated is middleware that lets a request through only if it
// carries a Service Token for this program's Deployable as a bearer token,
// and answers 401 otherwise. Handlers find who called with Caller.
//
// It puts the caller and the token's ID on the service's access line, and on
// what mjolnir logs about a panic or a server error in the request, so a
// service has a record of who called it without its developer writing one.
// A call it refuses is logged with why.
func (c *Client) Authenticated(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, ok := bearerToken(r)
		if !ok {
			unauthorized(w, "missing_token", "Send a Service Token for this service as a bearer token.")
			return
		}
		call, err := c.VerifyCall(r.Context(), token)
		if errors.Is(err, ErrNoDeployable) {
			// Nobody can be let in, and that is the program's fault, not
			// the caller's.
			c.logger.ErrorContext(r.Context(), "Service Tokens can't be verified", "error", err)
			writeProblem(w, http.StatusInternalServerError, "internal_server_error",
				"The server could not complete the request.")
			return
		}
		if err != nil {
			c.logger.WarnContext(r.Context(), "Call refused",
				"method", r.Method, "path", r.URL.Path, "remote_addr", r.RemoteAddr,
				"request_id", middleware.GetRequestID(r.Context()), "error", err)
			unauthorized(w, "invalid_token", "The bearer token isn't a valid Service Token for this service.")
			return
		}
		// The service's own access line says who called, and with which
		// token.
		middleware.Annotate(r.Context(),
			slog.String("caller", string(call.Caller)), slog.String("token_id", call.TokenID))

		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), callKey{}, call)))
	})
}

// bearerPrefix starts the Authorization header of a bearer token.
const bearerPrefix = "Bearer "

func bearerToken(r *http.Request) (string, bool) {
	header := r.Header.Get("Authorization")
	if len(header) <= len(bearerPrefix) || !strings.EqualFold(header[:len(bearerPrefix)], bearerPrefix) {
		return "", false
	}

	return strings.TrimSpace(header[len(bearerPrefix):]), true
}

func unauthorized(w http.ResponseWriter, code, detail string) {
	w.Header().Set("WWW-Authenticate", "Bearer")
	writeProblem(w, http.StatusUnauthorized, code, detail)
}

// writeProblem answers with an RFC 9457 problem, as nidhogg-server does.
func writeProblem(w http.ResponseWriter, status int, code, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type":   "about:blank",
		"title":  http.StatusText(status),
		"status": status,
		"detail": detail,
		"code":   code,
	})
}

// signingKey returns the public Signing Key keyID. A key the Client hasn't
// seen makes it fetch the Signing Keys again, which is how it learns of a
// new one, but no more often than keyRefetchInterval.
func (c *Client) signingKey(ctx context.Context, keyID string) (models.PublicSigningKey, error) {
	if keyID == "" {
		return nil, errors.New("the token names no Signing Key")
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if key, ok := c.keys.keys[keyID]; ok {
		return key, nil
	}
	if c.keys.fetched && c.clock.Now().Sub(c.keys.fetchedAt) < keyRefetchInterval {
		return nil, fmt.Errorf("unknown Signing Key %q", keyID)
	}

	keys, err := c.fetchSigningKeys(ctx)
	// Even a failed fetch counts, so a server that is down isn't asked again
	// for every request.
	c.keys.fetched, c.keys.fetchedAt = true, c.clock.Now()
	if err != nil {
		return nil, fmt.Errorf("fetch nidhogg's Signing Keys: %w", err)
	}
	c.keys.keys = keys

	key, ok := keys[keyID]
	if !ok {
		return nil, fmt.Errorf("unknown Signing Key %q", keyID)
	}

	return key, nil
}

func (c *Client) fetchSigningKeys(ctx context.Context) (map[string]models.PublicSigningKey, error) {
	var set models.JWKS
	if err := c.do(ctx, http.MethodGet, models.JWKSPath, nil, &set, false); err != nil {
		return nil, err
	}

	keys := make(map[string]models.PublicSigningKey, len(set.Keys))
	for _, jwk := range set.Keys {
		// A key of a Signing Algorithm this build doesn't know is passed
		// over, so nidhogg can publish a new kind before it signs with it.
		public, err := jwk.PublicSigningKey()
		if err != nil || jwk.KeyID == "" {
			continue
		}
		keys[jwk.KeyID] = public
	}

	return keys, nil
}

// signingAlgorithmNames is the JWS names of the Signing Algorithms a
// Service Token may be signed with.
func signingAlgorithmNames() []string {
	algorithms := models.SigningAlgorithms()
	names := make([]string, len(algorithms))
	for i, algorithm := range algorithms {
		names[i] = string(algorithm)
	}

	return names
}
