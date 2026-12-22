package systemtest_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dfryer1193/mjolnir/middleware"
	"github.com/dfryer1193/mjolnir/utils/log"
	"github.com/golang-jwt/jwt/v5"

	"github.com/worldtree-industries/nidhogg/client"
	"github.com/worldtree-industries/nidhogg/internal/systemtest"
	"github.com/worldtree-industries/nidhogg/models"
	"github.com/worldtree-industries/nidhogg/service"
)

const billing models.Identity = "money/billing"

func keyID(t *testing.T, token string) string {
	t.Helper()

	parsed, _, err := jwt.NewParser().ParseUnverified(token, &jwt.RegisteredClaims{})
	if err != nil {
		t.Fatalf("parse the Service Token: %v", err)
	}
	id, _ := parsed.Header["kid"].(string)

	return id
}

func TestAServiceCallsAnotherWithNothingSetUp(t *testing.T) {
	h := systemtest.New(t)

	// The whole of what billing's developer writes to serve only
	// authenticated services.
	server := httptest.NewServer(h.Client(t, billing).Authenticated(
		http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, "hello "+string(client.Caller(r.Context())))
		})))
	t.Cleanup(server.Close)

	// The whole of what checkout's developer writes to call billing: its
	// name.
	caller := &http.Client{Transport: h.Client(t, checkout).Transport("billing", nil)}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := caller.Do(req)
	if err != nil {
		t.Fatalf("call billing: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "hello shop/checkout" {
		t.Fatalf("billing answered %d %q, want 200 hello shop/checkout", resp.StatusCode, body)
	}

	// Without a Service Token, or with anything else, billing answers 401.
	for name, bearer := range map[string]string{
		"no token":                  "",
		"garbage":                   "not-a-token",
		"a service account's token": systemtest.TokenFor(checkout),
	} {
		t.Run(name, func(t *testing.T) {
			bare, reqErr := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL, nil)
			if reqErr != nil {
				t.Fatal(reqErr)
			}
			if bearer != "" {
				bare.Header.Set("Authorization", "Bearer "+bearer)
			}
			answer, doErr := http.DefaultClient.Do(bare)
			if doErr != nil {
				t.Fatal(doErr)
			}
			_ = answer.Body.Close()
			if answer.StatusCode != http.StatusUnauthorized {
				t.Fatalf("billing answered %d, want 401", answer.StatusCode)
			}
		})
	}
}

func TestEveryCallIsRecordedWithTheServiceThatMadeIt(t *testing.T) {
	h := systemtest.New(t)
	var logged lockedBuffer

	// billing, as mjolnir's router serves it: the access logger outside,
	// the service's own middleware inside.
	var seen client.Call
	server := httptest.NewServer(middleware.RequestLoggerWith(h.Client(t, billing).Authenticated(
		http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { seen = client.CallOf(r.Context()) })),
		log.GetLoggerTo("http", &logged)))
	t.Cleanup(server.Close)

	caller := h.Client(t, checkout)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, server.URL+"/invoices", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := (&http.Client{Transport: caller.Transport("billing", nil)}).Do(req)
	if err != nil {
		t.Fatalf("call billing: %v", err)
	}
	_ = resp.Body.Close()

	// The token names the calling service, which it can't choose: nidhogg
	// took it from the caller's own proof of who it is.
	token, err := caller.Token(t.Context(), "billing")
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	claims := &jwt.RegisteredClaims{}
	if _, _, err = jwt.NewParser().ParseUnverified(token, claims); err != nil {
		t.Fatal(err)
	}
	if claims.Subject != string(checkout) || claims.ID == "" {
		t.Fatalf("the token's sub = %q and jti = %q, want shop/checkout and an ID", claims.Subject, claims.ID)
	}

	// The handler is told the same, and billing's access line records the
	// call under the token's ID without its developer writing anything.
	if seen.Caller != checkout || seen.TokenID != claims.ID || !seen.IssuedAt.Equal(h.Clock.Now()) {
		t.Fatalf("the handler was told %+v, want checkout, the token's ID and when it was issued", seen)
	}
	line := logged.String()
	for _, want := range []string{"request completed", "caller=shop/checkout", "token_id=" + claims.ID, "path=/invoices"} {
		if !strings.Contains(line, want) {
			t.Fatalf("billing's log doesn't say %q:\n%s", want, line)
		}
	}
}

func TestAServiceTokenIsOnlyGoodForItsAudienceAndLifetime(t *testing.T) {
	h := systemtest.New(t)

	token, err := h.Client(t, checkout).Token(t.Context(), "billing")
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	verifier := h.Client(t, billing)

	caller, err := verifier.Verify(t.Context(), token)
	if err != nil || caller != checkout {
		t.Fatalf("Verify = %q, %v; want %s", caller, err, checkout)
	}
	// A token for billing is no use against another service.
	if _, err = h.Client(t, "ops/shipping").Verify(t.Context(), token); !errors.Is(err, client.ErrInvalidToken) {
		t.Fatalf("Verify by another Deployable = %v, want ErrInvalidToken", err)
	}

	// A token whose signature is changed doesn't verify.
	tampered := token[:len(token)-4] + strings.Repeat("A", 4)
	if tampered == token {
		tampered = token[:len(token)-4] + strings.Repeat("B", 4)
	}
	if _, err = verifier.Verify(t.Context(), tampered); !errors.Is(err, client.ErrInvalidToken) {
		t.Fatalf("Verify of a tampered token = %v, want ErrInvalidToken", err)
	}

	h.Clock.Advance(service.DefaultTokenTTL + time.Minute)
	if _, err = verifier.Verify(t.Context(), token); !errors.Is(err, client.ErrInvalidToken) {
		t.Fatalf("Verify after the token expired = %v, want ErrInvalidToken", err)
	}
}

func TestATokenNeedsAnIdentityAndAnAudience(t *testing.T) {
	h := systemtest.New(t)

	if resp := h.Do(
		t,
		"",
		http.MethodPost,
		"/v1/tokens",
		models.TokenRequest{Audience: "billing"},
	); resp.Status != http.StatusUnauthorized {
		t.Fatalf("POST /v1/tokens with no credential = %d, want 401", resp.Status)
	}
	if resp := h.Do(
		t,
		checkout,
		http.MethodPost,
		"/v1/tokens",
		models.TokenRequest{},
	); resp.Status != http.StatusUnprocessableEntity {
		t.Fatalf("POST /v1/tokens with no Audience = %d, want 422", resp.Status)
	}
	if _, err := h.Client(t, checkout).Verify(t.Context(), ""); !errors.Is(err, client.ErrInvalidToken) {
		t.Fatalf("Verify of nothing = %v, want ErrInvalidToken", err)
	}
}

func TestTheClientRenewsItsTokenBeforeItExpires(t *testing.T) {
	h := systemtest.New(t)
	c := h.Client(t, checkout)

	first, err := c.Token(t.Context(), "billing")
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	h.Clock.Advance(service.DefaultTokenTTL / 4)
	if again, _ := c.Token(t.Context(), "billing"); again != first {
		t.Fatal("the client asked for a new Service Token with most of the last one's lifetime left")
	}

	h.Clock.Advance(service.DefaultTokenTTL / 2)
	renewed, err := c.Token(t.Context(), "billing")
	if err != nil || renewed == first {
		t.Fatalf("past half its lifetime the client kept the Service Token (%v)", err)
	}
}

func TestSigningKeysRotateWithoutBreakingValidTokens(t *testing.T) {
	h := systemtest.New(t)
	verifier := h.Client(t, billing)

	// Nearly a Signing Key's lifetime in, a token is signed by the first key.
	h.Advance(t, service.DefaultSigningKeyLifetime-time.Minute)
	old, err := h.Client(t, checkout).Token(t.Context(), "billing")
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	if _, err = verifier.Verify(t.Context(), old); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	// The lifetime passes: a new Signing Key takes over.
	h.Advance(t, time.Minute)
	fresh, err := h.Client(t, checkout).Token(t.Context(), "billing")
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	if keyID(t, fresh) == keyID(t, old) {
		t.Fatal("the Signing Key didn't change after its lifetime")
	}

	// A verifier that has only seen the old key learns of the new one, and
	// the token the old key signed is still good.
	if _, err = verifier.Verify(t.Context(), old); err != nil {
		t.Fatalf("Verify of a token the superseded key signed: %v", err)
	}
	h.Clock.Advance(time.Minute)
	if _, err = verifier.Verify(t.Context(), fresh); err != nil {
		t.Fatalf("Verify of a token the new key signed: %v", err)
	}

	// Once no valid token can be signed by it, the superseded key is gone.
	h.Advance(t, service.DefaultTokenTTL+service.SupersededKeyGrace+time.Minute)
	var set models.JWKS
	h.Do(t, "", http.MethodGet, models.JWKSPath, nil).Decode(t, &set)
	if len(set.Keys) != 1 || set.Keys[0].KeyID != keyID(t, fresh) {
		t.Fatalf("the published Signing Keys = %+v, want only the new one", set.Keys)
	}
}

// algorithmOf returns the algorithm a Service Token says it is signed with.
func algorithmOf(t *testing.T, token string) string {
	t.Helper()

	parsed, _, err := jwt.NewParser().ParseUnverified(token, &jwt.RegisteredClaims{})
	if err != nil {
		t.Fatalf("parse the Service Token: %v", err)
	}
	alg, _ := parsed.Header["alg"].(string)

	return alg
}

func TestTheSigningAlgorithmChangesWithoutTouchingAnyService(t *testing.T) {
	h := systemtest.New(t)
	// Both services are running before the change, and aren't restarted.
	caller, verifier := h.Client(t, checkout), h.Client(t, billing)

	before, err := caller.Token(t.Context(), "billing")
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	if algorithmOf(t, before) != string(models.DefaultSigningAlgorithm) {
		t.Fatalf("the Service Token is signed with %s, want the Default", algorithmOf(t, before))
	}
	if _, err = verifier.Verify(t.Context(), before); err != nil {
		t.Fatalf("Verify: %v", err)
	}

	// nidhogg-server is told to sign with another algorithm.
	h.SigningAlgorithm = models.MLDSA87
	h.Restart(t, systemtest.RootKey("test", 1))

	after, err := h.Client(t, checkout).Token(t.Context(), "billing")
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	if algorithmOf(t, after) != string(models.MLDSA87) || keyID(t, after) == keyID(t, before) {
		t.Fatalf("after the change the Service Token is signed with %s, want a new %s key",
			algorithmOf(t, after), models.MLDSA87)
	}

	// The running verifier takes the new algorithm's tokens, and still the
	// ones issued before the change.
	h.Clock.Advance(time.Minute)
	if _, err = verifier.Verify(t.Context(), after); err != nil {
		t.Fatalf("Verify of a token signed with the new algorithm: %v", err)
	}
	if _, err = verifier.Verify(t.Context(), before); err != nil {
		t.Fatalf("Verify of a token signed before the change: %v", err)
	}
}

func TestATokenCantClaimAnotherAlgorithmThanItsKeys(t *testing.T) {
	h := systemtest.New(t)

	token, err := h.Client(t, checkout).Token(t.Context(), "billing")
	if err != nil {
		t.Fatalf("Token: %v", err)
	}
	if alg := algorithmOf(t, token); alg != "ML-DSA-44" {
		t.Fatalf("the Service Token is signed with %s, want ML-DSA-44", alg)
	}

	// The published keys are ML-DSA-44 keys as RFC 9964 writes them.
	var set models.JWKS
	h.Do(t, "", http.MethodGet, models.JWKSPath, nil).Decode(t, &set)
	if len(set.Keys) != 1 || set.Keys[0].KeyType != "AKP" || set.Keys[0].Algorithm != "ML-DSA-44" ||
		len(set.Keys[0].Pub) != base64.RawURLEncoding.EncodedLen(mldsa.MLDSA44PublicKeySize) {
		t.Fatalf("the published Signing Keys = %+v, want one AKP key for ML-DSA-44", set.Keys)
	}

	// A token that claims another algorithm is refused, whatever signed it.
	verifier := h.Client(t, billing)
	_, edKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	for name, method := range map[string]jwt.SigningMethod{
		"an elliptic curve": jwt.SigningMethodEdDSA,
		"none":              jwt.SigningMethodNone,
		// Even an algorithm the verifier takes, when the key is another's.
		"another parameter set": models.ServiceTokenSigner{Algorithm: models.MLDSA65},
	} {
		t.Run(name, func(t *testing.T) {
			forged := jwt.NewWithClaims(method, jwt.RegisteredClaims{
				Issuer:    models.DefaultIssuer,
				Subject:   string(checkout),
				Audience:  jwt.ClaimStrings{"billing"},
				ExpiresAt: jwt.NewNumericDate(h.Clock.Now().Add(time.Minute)),
			})
			forged.Header["kid"] = set.Keys[0].KeyID

			var key any = edKey
			switch method.Alg() {
			case jwt.SigningMethodNone.Alg():
				key = jwt.UnsafeAllowNoneSignatureType
			case string(models.MLDSA65):
				attacker, keyErr := models.MLDSA65.NewSigningKey()
				if keyErr != nil {
					t.Fatal(keyErr)
				}
				key = attacker
			}
			signed, signErr := forged.SignedString(key)
			if signErr != nil {
				t.Fatal(signErr)
			}
			if _, verifyErr := verifier.Verify(t.Context(), signed); !errors.Is(verifyErr, client.ErrInvalidToken) {
				t.Fatalf("Verify = %v, want ErrInvalidToken", verifyErr)
			}
		})
	}
}

// lockedBuffer collects what the services under test log.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.String()
}
