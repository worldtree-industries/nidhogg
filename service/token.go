package service

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/worldtree-industries/nidhogg/data"
	"github.com/worldtree-industries/nidhogg/models"
)

// SupersededKeyGrace is how much longer than a Service Token's lifetime a
// superseded Signing Key stays published. It covers a replica that hasn't
// yet noticed the new key and still signs with the old one.
const SupersededKeyGrace = time.Hour

// signer is the Signing Key this replica signs with, opened.
type signer struct {
	mu  sync.Mutex
	id  string
	key models.SigningKey
}

// IssueToken issues the caller a Service Token for the Audience named: the
// Deployable it is about to call. Any Identity may be issued one for any
// Audience: the token says truthfully who is calling, and the Audience
// decides what that caller may do (ADR 0004).
func (s *Service) IssueToken(ctx context.Context, audience string) (models.Token, error) {
	if err := models.CheckName("Audience", audience); err != nil {
		return models.Token{}, invalid(err)
	}

	return s.issue(ctx, string(caller(ctx)), audience)
}

// issue signs a Service Token that proves subject to audience. The token
// names its caller ("sub"), the Deployable it is for ("aud"), and an ID of
// its own ("jti").
func (s *Service) issue(ctx context.Context, subject, audience string) (models.Token, error) {
	keyID, key, err := s.signingKey(ctx)
	if err != nil {
		return models.Token{}, err
	}

	now := s.clock.Now()
	expires := now.Add(s.cfg.TokenTTL)
	tokenID := uuid.NewString()
	token := jwt.NewWithClaims(models.ServiceTokenSigner{Algorithm: key.Algorithm()}, jwt.RegisteredClaims{
		Issuer:    s.cfg.Issuer,
		Subject:   subject,
		Audience:  jwt.ClaimStrings{audience},
		IssuedAt:  jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(expires),
		ID:        tokenID,
	})
	token.Header["kid"] = keyID

	signed, err := token.SignedString(key)
	if err != nil {
		return models.Token{}, fmt.Errorf("sign the Service Token: %w", err)
	}
	// The token's ID is what ties this line to the lines of the service
	// that is called with it.
	s.logger.InfoContext(ctx, "Service Token issued",
		"caller", subject, "audience", audience, "token_id", tokenID, "expires_at", expires)

	return models.Token{Token: signed, ExpiresAt: expires}, nil
}

// signingKey returns the Signing Key this replica signs with, creating the
// first one if there is none yet.
func (s *Service) signingKey(ctx context.Context) (string, models.SigningKey, error) {
	s.signer.mu.Lock()
	id, key := s.signer.id, s.signer.key
	s.signer.mu.Unlock()

	if key != nil {
		return id, key, nil
	}
	if err := s.rotateSigningKeys(ctx); err != nil {
		return "", nil, err
	}

	s.signer.mu.Lock()
	defer s.signer.mu.Unlock()

	return s.signer.id, s.signer.key, nil
}

// rotateSigningKeys makes a new Signing Key when there is none, the newest
// has signed for its lifetime, or the newest isn't for the Signing Algorithm
// nidhogg-server is configured with. It deletes the superseded ones no valid Service
// Token can still be signed by, and takes the newest as this replica's.
func (s *Service) rotateSigningKeys(ctx context.Context) error {
	var newest data.SigningKey
	if err := s.store.InTx(ctx, func(ctx context.Context) error {
		if err := s.store.LockSigningKeys(ctx); err != nil {
			return err
		}
		keys, err := s.store.SigningKeys(ctx)
		if err != nil {
			return err
		}

		now := s.clock.Now()
		if len(keys) > 0 && keys[0].Algorithm == s.cfg.SigningAlgorithm &&
			now.Sub(keys[0].CreatedAt) < s.cfg.SigningKeyLifetime {
			newest = keys[0]
		} else {
			if newest, err = s.newSigningKey(now); err != nil {
				return err
			}
			if err = s.store.AddSigningKey(ctx, newest); err != nil {
				return err
			}
			s.logger.InfoContext(ctx, "Signing Key created", "key", newest.ID, "algorithm", newest.Algorithm)
		}

		return s.store.DeleteSigningKeysSupersededBefore(ctx, now.Add(-s.cfg.TokenTTL-SupersededKeyGrace))
	}); err != nil {
		return fmt.Errorf("rotate the Signing Keys: %w", err)
	}

	s.signer.mu.Lock()
	defer s.signer.mu.Unlock()

	if s.signer.id == newest.ID {
		return nil
	}
	seed, err := s.sealer.Open(newest.Private, signingKeyContext(newest.ID))
	if err != nil {
		return fmt.Errorf("open the Signing Key %s: %w", newest.ID, err)
	}
	key, err := newest.Algorithm.ParseSigningKey(seed)
	if err != nil {
		return fmt.Errorf("the Signing Key %s: %w", newest.ID, err)
	}
	s.signer.id, s.signer.key = newest.ID, key

	return nil
}

func (s *Service) newSigningKey(now time.Time) (data.SigningKey, error) {
	key, err := s.cfg.SigningAlgorithm.NewSigningKey()
	if err != nil {
		return data.SigningKey{}, err
	}
	id := uuid.NewString()
	sealed, err := s.sealer.Seal(key.Seed(), signingKeyContext(id))
	if err != nil {
		return data.SigningKey{}, fmt.Errorf("seal the Signing Key: %w", err)
	}

	return data.SigningKey{
		ID:        id,
		Algorithm: key.Algorithm(),
		PublicKey: key.Public().Bytes(),
		Private:   sealed,
		CreatedAt: now,
	}, nil
}

// signingKeyContext binds a sealed private key to the Signing Key it is.
func signingKeyContext(id string) []byte {
	return []byte("signing-key:" + id)
}

// JWKS returns the public Signing Keys: the one that signs, and those that
// Service Tokens still valid may have been signed by.
func (s *Service) JWKS(ctx context.Context) (models.JWKS, error) {
	keys, err := s.store.SigningKeys(ctx)
	if err != nil {
		return models.JWKS{}, err
	}

	set := models.JWKS{Keys: make([]models.JWK, 0, len(keys))}
	for _, key := range keys {
		public, parseErr := key.Algorithm.ParsePublicSigningKey(key.PublicKey)
		if parseErr != nil {
			// A key of a Signing Algorithm this build doesn't know, left by
			// a newer one: it can't be published, and nothing signs with it.
			s.logger.WarnContext(ctx, "Signing Key not published", "key", key.ID, "error", parseErr)
			continue
		}
		set.Keys = append(set.Keys, public.JWK(key.ID))
	}

	return set, nil
}
