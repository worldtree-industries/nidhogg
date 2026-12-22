package data

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/worldtree-industries/nidhogg/models"
)

// SecretRow is a Secret with what is stored beside its description.
type SecretRow struct {
	models.Secret

	// ID is what the Secret's Versions are stored under.
	ID int64
	// Pending is the sealed value generated for the next Version, in a
	// Rotation the Owner carries out, or nil.
	Pending *models.Sealed
	// ClaimedUntil is until when the Owner that claimed the Rotation has to
	// finish it, or nil if it isn't claimed.
	ClaimedUntil *time.Time
}

// StoredVersion is one Version of a Secret as it is stored: sealed.
type StoredVersion struct {
	SecretID  int64
	Version   int64
	Sealed    models.Sealed
	CreatedAt time.Time
}

//nolint:gosec // column names, not a credential
const secretColumns = `id, owner, name, description, readers, rotation, current_version,
	rotated_at, next_rotation_at, rotation_error,
	pending_ciphertext, pending_wrapped_key, pending_root_key_id, claimed_until,
	created_at, updated_at`

func scanSecret(row pgx.Row) (SecretRow, error) {
	var (
		s          SecretRow
		rotation   []byte
		ciphertext []byte
		wrappedKey []byte
		rootKeyID  *string
	)
	if err := row.Scan(&s.ID, &s.Owner, &s.Name, &s.Description, &s.Readers, &rotation, &s.CurrentVersion,
		&s.RotatedAt, &s.NextRotationAt, &s.RotationError,
		&ciphertext, &wrappedKey, &rootKeyID, &s.ClaimedUntil,
		&s.CreatedAt, &s.UpdatedAt); err != nil {
		return SecretRow{}, notFound(err)
	}
	if rotation != nil {
		s.Rotation = &models.RotationPolicy{}
		if err := json.Unmarshal(rotation, s.Rotation); err != nil {
			return SecretRow{}, fmt.Errorf("decode the Rotation Policy of %s/%s: %w", s.Owner, s.Name, err)
		}
	}
	if rootKeyID != nil {
		s.Pending = &models.Sealed{Ciphertext: ciphertext, WrappedKey: wrappedKey, RootKeyID: *rootKeyID}
	}
	if s.Readers == nil {
		s.Readers = []models.Identity{}
	}

	return s, nil
}

// UpsertSecret creates owner's Secret name, or replaces what an existing one
// is described by. It reports whether it created it. The Secret's Versions
// and its Rotation schedule are left alone.
func (s *Store) UpsertSecret(
	ctx context.Context, owner models.Identity, name string, spec models.SecretSpec, now time.Time,
) (bool, error) {
	// A nil any is stored as NULL; a nil []byte would be the JSON null.
	var rotation any
	if spec.Rotation != nil {
		encoded, err := json.Marshal(spec.Rotation)
		if err != nil {
			return false, fmt.Errorf("encode the Rotation Policy: %w", err)
		}
		rotation = encoded
	}
	readers := spec.Readers
	if readers == nil {
		readers = []models.Identity{}
	}

	var created bool
	if err := s.q(ctx).QueryRow(ctx, `
		INSERT INTO secrets (owner, name, description, readers, rotation, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $6)
		ON CONFLICT (owner, name) DO UPDATE
			SET description = EXCLUDED.description, readers = EXCLUDED.readers,
			    rotation = EXCLUDED.rotation, updated_at = EXCLUDED.updated_at
		RETURNING xmax = 0`,
		owner, name, spec.Description, readers, rotation, now,
	).Scan(&created); err != nil {
		return false, fmt.Errorf("write the Secret %s/%s: %w", owner, name, err)
	}

	return created, nil
}

// Secret returns owner's Secret name, or ErrNotFound.
func (s *Store) Secret(ctx context.Context, owner models.Identity, name string) (SecretRow, error) {
	return scanSecret(s.q(ctx).QueryRow(ctx,
		"SELECT "+secretColumns+" FROM secrets WHERE owner = $1 AND name = $2", owner, name))
}

// LockSecret returns owner's Secret name, or ErrNotFound, and holds it
// against other writers until the transaction in ctx ends.
func (s *Store) LockSecret(ctx context.Context, owner models.Identity, name string) (SecretRow, error) {
	return scanSecret(s.q(ctx).QueryRow(ctx,
		"SELECT "+secretColumns+" FROM secrets WHERE owner = $1 AND name = $2 FOR UPDATE", owner, name))
}

// LockDueSecret returns a Secret that nidhogg rotates by itself and whose
// Rotation is due at now, and holds it until the transaction in ctx ends.
// Secrets another replica holds are passed over, and so are those whose
// Owner carries out the Rotation. It returns ErrNotFound when none is due.
func (s *Store) LockDueSecret(ctx context.Context, now time.Time) (SecretRow, error) {
	return scanSecret(s.q(ctx).QueryRow(ctx, "SELECT "+secretColumns+` FROM secrets
		WHERE next_rotation_at <= $1 AND NOT COALESCE((rotation->>'rotator')::boolean, false)
		ORDER BY next_rotation_at
		LIMIT 1
		FOR UPDATE SKIP LOCKED`, now))
}

// Secrets returns the Secrets of owner, by name, or those of every Owner,
// by Owner and name, if owner is empty.
func (s *Store) Secrets(ctx context.Context, owner models.Identity) ([]models.Secret, error) {
	rows, err := s.q(ctx).Query(ctx, "SELECT "+secretColumns+` FROM secrets
		WHERE $1 = '' OR owner = $1 ORDER BY owner, name`, owner)
	if err != nil {
		return nil, fmt.Errorf("list Secrets: %w", err)
	}
	found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (models.Secret, error) {
		scanned, scanErr := scanSecret(row)
		return scanned.Secret, scanErr
	})
	if err != nil {
		return nil, fmt.Errorf("list Secrets: %w", err)
	}

	return found, nil
}

// DeleteSecret deletes owner's Secret name and its Versions, or returns
// ErrNotFound.
func (s *Store) DeleteSecret(ctx context.Context, owner models.Identity, name string) error {
	tag, err := s.q(ctx).Exec(ctx, "DELETE FROM secrets WHERE owner = $1 AND name = $2", owner, name)
	if err != nil {
		return fmt.Errorf("delete the Secret %s/%s: %w", owner, name, err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}

	return nil
}

// AddVersion stores a Version and makes it the Secret's current one, written
// at now. next is when the Secret is next rotated, or nil. Any Rotation that
// was pending or claimed is over. Versions older than the newest keep are
// deleted.
func (s *Store) AddVersion(ctx context.Context, v StoredVersion, next *time.Time, keep int64) error {
	q := s.q(ctx)
	if _, err := q.Exec(ctx, `
		INSERT INTO secret_versions (secret_id, version, ciphertext, wrapped_key, root_key_id, created_at)
		VALUES ($1, $2, $3, $4, $5, $6)`,
		v.SecretID, v.Version, v.Sealed.Ciphertext, v.Sealed.WrappedKey, v.Sealed.RootKeyID, v.CreatedAt,
	); err != nil {
		return fmt.Errorf("store Version %d: %w", v.Version, err)
	}
	if _, err := q.Exec(ctx, `
		UPDATE secrets
		SET current_version = $2, rotated_at = $3, next_rotation_at = $4, rotation_error = '',
		    pending_ciphertext = NULL, pending_wrapped_key = NULL, pending_root_key_id = NULL,
		    claimed_until = NULL
		WHERE id = $1`,
		v.SecretID, v.Version, v.CreatedAt, next,
	); err != nil {
		return fmt.Errorf("make Version %d current: %w", v.Version, err)
	}
	if _, err := q.Exec(ctx,
		"DELETE FROM secret_versions WHERE secret_id = $1 AND version <= $2", v.SecretID, v.Version-keep,
	); err != nil {
		return fmt.Errorf("delete old Versions: %w", err)
	}

	return nil
}

// SetNextRotation sets when the Secret is next rotated, nil meaning never,
// and why its last Rotation failed, empty meaning it didn't. Any claim on
// its Rotation is released.
func (s *Store) SetNextRotation(ctx context.Context, id int64, next *time.Time, rotationError string) error {
	if _, err := s.q(ctx).Exec(ctx, `
		UPDATE secrets SET next_rotation_at = $2, rotation_error = $3, claimed_until = NULL
		WHERE id = $1`, id, next, rotationError,
	); err != nil {
		return fmt.Errorf("schedule the Rotation: %w", err)
	}

	return nil
}

// ClaimRotation records that the Secret's Rotation is claimed until
// claimedUntil, with pending as the sealed value generated for the next
// Version, or nil if none was.
func (s *Store) ClaimRotation(ctx context.Context, id int64, pending *models.Sealed, claimedUntil time.Time) error {
	var (
		ciphertext, wrappedKey []byte
		rootKeyID              *string
	)
	if pending != nil {
		ciphertext, wrappedKey, rootKeyID = pending.Ciphertext, pending.WrappedKey, &pending.RootKeyID
	}
	if _, err := s.q(ctx).Exec(ctx, `
		UPDATE secrets
		SET pending_ciphertext = $2, pending_wrapped_key = $3, pending_root_key_id = $4, claimed_until = $5
		WHERE id = $1`, id, ciphertext, wrappedKey, rootKeyID, claimedUntil,
	); err != nil {
		return fmt.Errorf("claim the Rotation: %w", err)
	}

	return nil
}

// Version returns a Version of owner's Secret name: the current one when
// version is zero. It returns ErrNotFound when the Secret or the Version
// doesn't exist, with the Secret if it was the Version that was missing.
func (s *Store) Version(
	ctx context.Context, owner models.Identity, name string, version int64,
) (SecretRow, StoredVersion, error) {
	secret, err := s.Secret(ctx, owner, name)
	if err != nil {
		return SecretRow{}, StoredVersion{}, err
	}
	if version == 0 {
		version = secret.CurrentVersion
	}

	v := StoredVersion{SecretID: secret.ID, Version: version}
	if err = s.q(ctx).QueryRow(ctx, `
		SELECT ciphertext, wrapped_key, root_key_id, created_at
		FROM secret_versions WHERE secret_id = $1 AND version = $2`, secret.ID, version,
	).Scan(&v.Sealed.Ciphertext, &v.Sealed.WrappedKey, &v.Sealed.RootKeyID, &v.CreatedAt); err != nil {
		return secret, StoredVersion{}, notFound(err)
	}

	return secret, v, nil
}

// VersionsNotWrappedBy returns the Versions whose Data Key is wrapped by a
// Root Key other than rootKeyID.
func (s *Store) VersionsNotWrappedBy(ctx context.Context, rootKeyID string) ([]StoredVersion, error) {
	rows, err := s.q(ctx).Query(ctx, `
		SELECT secret_id, version, ciphertext, wrapped_key, root_key_id, created_at
		FROM secret_versions WHERE root_key_id <> $1`, rootKeyID)
	if err != nil {
		return nil, fmt.Errorf("list Versions to rewrap: %w", err)
	}
	found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (StoredVersion, error) {
		var v StoredVersion
		scanErr := row.Scan(&v.SecretID, &v.Version,
			&v.Sealed.Ciphertext, &v.Sealed.WrappedKey, &v.Sealed.RootKeyID, &v.CreatedAt)

		return v, scanErr
	})
	if err != nil {
		return nil, fmt.Errorf("list Versions to rewrap: %w", err)
	}

	return found, nil
}

// RewrapVersion replaces how a Version's Data Key is wrapped.
func (s *Store) RewrapVersion(ctx context.Context, v StoredVersion) error {
	if _, err := s.q(ctx).Exec(ctx, `
		UPDATE secret_versions SET wrapped_key = $3, root_key_id = $4
		WHERE secret_id = $1 AND version = $2`,
		v.SecretID, v.Version, v.Sealed.WrappedKey, v.Sealed.RootKeyID,
	); err != nil {
		return fmt.Errorf("rewrap Version %d of Secret %d: %w", v.Version, v.SecretID, err)
	}

	return nil
}

// PendingNotWrappedBy returns the Secrets whose pending value's Data Key is
// wrapped by a Root Key other than rootKeyID.
func (s *Store) PendingNotWrappedBy(ctx context.Context, rootKeyID string) ([]SecretRow, error) {
	rows, err := s.q(ctx).Query(ctx,
		"SELECT "+secretColumns+" FROM secrets WHERE pending_root_key_id <> $1", rootKeyID)
	if err != nil {
		return nil, fmt.Errorf("list pending values to rewrap: %w", err)
	}
	found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (SecretRow, error) {
		return scanSecret(row)
	})
	if err != nil {
		return nil, fmt.Errorf("list pending values to rewrap: %w", err)
	}

	return found, nil
}

// RewrapPending replaces how a Secret's pending value's Data Key is wrapped.
func (s *Store) RewrapPending(ctx context.Context, id int64, pending models.Sealed) error {
	if _, err := s.q(ctx).Exec(ctx,
		"UPDATE secrets SET pending_wrapped_key = $2, pending_root_key_id = $3 WHERE id = $1",
		id, pending.WrappedKey, pending.RootKeyID,
	); err != nil {
		return fmt.Errorf("rewrap the pending value of Secret %d: %w", id, err)
	}

	return nil
}
