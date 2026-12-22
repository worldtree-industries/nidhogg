package data

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/worldtree-industries/nidhogg/models"
)

const syncColumns = "namespace, name, type, data, synced_at, error, created_at, updated_at"

func scanSync(row pgx.Row) (models.Sync, error) {
	var (
		s    models.Sync
		data []byte
	)
	if err := row.Scan(&s.Namespace, &s.Name, &s.Type, &data,
		&s.SyncedAt, &s.Error, &s.CreatedAt, &s.UpdatedAt); err != nil {
		return models.Sync{}, notFound(err)
	}
	if err := json.Unmarshal(data, &s.Data); err != nil {
		return models.Sync{}, fmt.Errorf("decode the data of Sync %s/%s: %w", s.Namespace, s.Name, err)
	}

	return s, nil
}

// UpsertSync creates the Sync, or replaces what an existing one names. It
// reports whether it created it.
func (s *Store) UpsertSync(
	ctx context.Context, namespace, name string, spec models.SyncSpec, now time.Time,
) (bool, error) {
	data, err := json.Marshal(spec.Data)
	if err != nil {
		return false, fmt.Errorf("encode the Sync's data: %w", err)
	}

	var created bool
	if err = s.q(ctx).QueryRow(ctx, `
		INSERT INTO syncs (namespace, name, type, data, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $5)
		ON CONFLICT (namespace, name) DO UPDATE
			SET type = EXCLUDED.type, data = EXCLUDED.data, updated_at = EXCLUDED.updated_at
		RETURNING xmax = 0`,
		namespace, name, spec.Type, data, now,
	).Scan(&created); err != nil {
		return false, fmt.Errorf("write the Sync %s/%s: %w", namespace, name, err)
	}

	return created, nil
}

// Sync returns the Sync, or ErrNotFound.
func (s *Store) Sync(ctx context.Context, namespace, name string) (models.Sync, error) {
	return scanSync(s.q(ctx).QueryRow(ctx,
		"SELECT "+syncColumns+" FROM syncs WHERE namespace = $1 AND name = $2", namespace, name))
}

// Syncs returns every Sync, by namespace and name.
func (s *Store) Syncs(ctx context.Context) ([]models.Sync, error) {
	return s.syncs(ctx, "SELECT "+syncColumns+" FROM syncs ORDER BY namespace, name")
}

// SyncsOf returns the Syncs that name the Secret secret.
func (s *Store) SyncsOf(ctx context.Context, secret models.SecretRef) ([]models.Sync, error) {
	return s.syncs(ctx, "SELECT "+syncColumns+` FROM syncs
		WHERE EXISTS (SELECT 1 FROM jsonb_each_text(data) AS entry WHERE entry.value = $1)
		ORDER BY namespace, name`, secret)
}

func (s *Store) syncs(ctx context.Context, sql string, args ...any) ([]models.Sync, error) {
	rows, err := s.q(ctx).Query(ctx, sql, args...)
	if err != nil {
		return nil, fmt.Errorf("list Syncs: %w", err)
	}
	found, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (models.Sync, error) {
		return scanSync(row)
	})
	if err != nil {
		return nil, fmt.Errorf("list Syncs: %w", err)
	}

	return found, nil
}

// DeleteSync deletes the Sync, or returns ErrNotFound.
func (s *Store) DeleteSync(ctx context.Context, namespace, name string) error {
	tag, err := s.q(ctx).Exec(ctx, "DELETE FROM syncs WHERE namespace = $1 AND name = $2", namespace, name)
	if err != nil {
		return fmt.Errorf("delete the Sync %s/%s: %w", namespace, name, err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}

	return nil
}

// RecordSync records how writing the Sync's Kubernetes Secret went: syncedAt
// is set when it succeeded, and syncError says why it didn't.
func (s *Store) RecordSync(ctx context.Context, namespace, name string, syncedAt *time.Time, syncError string) error {
	if _, err := s.q(ctx).Exec(ctx, `
		UPDATE syncs SET synced_at = COALESCE($3, synced_at), error = $4
		WHERE namespace = $1 AND name = $2`, namespace, name, syncedAt, syncError,
	); err != nil {
		return fmt.Errorf("record the Sync %s/%s: %w", namespace, name, err)
	}

	return nil
}
