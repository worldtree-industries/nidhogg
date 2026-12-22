package data

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/worldtree-industries/nidhogg/models"
)

// SigningKey is a Signing Key as it is stored: the public key in the clear,
// and the private key sealed.
type SigningKey struct {
	ID string
	// Algorithm is the Signing Algorithm the key is for.
	Algorithm models.SigningAlgorithm
	PublicKey []byte
	// Private is the sealed private key.
	Private   models.Sealed
	CreatedAt time.Time
	// SupersededAt is when a newer Signing Key took over signing, or nil for
	// the one that signs.
	SupersededAt *time.Time
}

// SigningKeys returns every Signing Key, newest first: the first one signs.
func (s *Store) SigningKeys(ctx context.Context) ([]SigningKey, error) {
	rows, err := s.q(ctx).Query(ctx, `
		SELECT id, algorithm, public_key, ciphertext, wrapped_key, root_key_id, created_at, superseded_at
		FROM signing_keys ORDER BY created_at DESC, id`)
	if err != nil {
		return nil, fmt.Errorf("list Signing Keys: %w", err)
	}
	found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (SigningKey, error) {
		var k SigningKey
		scanErr := row.Scan(&k.ID, &k.Algorithm, &k.PublicKey,
			&k.Private.Ciphertext, &k.Private.WrappedKey, &k.Private.RootKeyID, &k.CreatedAt, &k.SupersededAt)

		return k, scanErr
	})
	if err != nil {
		return nil, fmt.Errorf("list Signing Keys: %w", err)
	}

	return found, nil
}

// AddSigningKey stores a new Signing Key, which supersedes every other at
// its creation time.
func (s *Store) AddSigningKey(ctx context.Context, k SigningKey) error {
	q := s.q(ctx)
	if _, err := q.Exec(ctx,
		"UPDATE signing_keys SET superseded_at = $1 WHERE superseded_at IS NULL", k.CreatedAt,
	); err != nil {
		return fmt.Errorf("supersede the Signing Keys: %w", err)
	}
	if _, err := q.Exec(ctx, `
		INSERT INTO signing_keys (id, algorithm, public_key, ciphertext, wrapped_key, root_key_id, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		k.ID, k.Algorithm, k.PublicKey, k.Private.Ciphertext, k.Private.WrappedKey, k.Private.RootKeyID, k.CreatedAt,
	); err != nil {
		return fmt.Errorf("store the Signing Key: %w", err)
	}

	return nil
}

// DeleteSigningKeysSupersededBefore deletes the Signing Keys that were
// superseded before cutoff.
func (s *Store) DeleteSigningKeysSupersededBefore(ctx context.Context, cutoff time.Time) error {
	if _, err := s.q(ctx).Exec(ctx, "DELETE FROM signing_keys WHERE superseded_at < $1", cutoff); err != nil {
		return fmt.Errorf("delete superseded Signing Keys: %w", err)
	}

	return nil
}

// RewrapSigningKey replaces how a Signing Key's Data Key is wrapped.
func (s *Store) RewrapSigningKey(ctx context.Context, k SigningKey) error {
	if _, err := s.q(ctx).Exec(ctx,
		"UPDATE signing_keys SET wrapped_key = $2, root_key_id = $3 WHERE id = $1",
		k.ID, k.Private.WrappedKey, k.Private.RootKeyID,
	); err != nil {
		return fmt.Errorf("rewrap the Signing Key %s: %w", k.ID, err)
	}

	return nil
}
