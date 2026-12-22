package service

import (
	"context"
	"fmt"
	"time"
)

// DefaultReconcileInterval is how often the background work runs by
// default.
const DefaultReconcileInterval = 30 * time.Second

// Run does the background work until ctx is done, every interval: it rotates
// the Secrets that are due, rotates the Signing Keys, and writes every
// Sync's Kubernetes Secret. finished, if not nil, is called after each
// round.
func (s *Service) Run(ctx context.Context, interval time.Duration, finished func()) {
	for {
		s.reconcile(ctx)
		if finished != nil {
			finished()
		}

		select {
		case <-ctx.Done():
			return
		case <-s.clock.After(interval):
		}
	}
}

func (s *Service) reconcile(ctx context.Context) {
	if rotated := s.rotateDue(ctx); rotated > 0 {
		s.logger.InfoContext(ctx, "Rotation finished", "rotated", rotated)
	}
	if err := s.rotateSigningKeys(ctx); err != nil {
		s.logger.ErrorContext(ctx, "Signing Keys couldn't be rotated", "error", err)
	}
	s.syncAll(ctx)
}

// Rewrap moves every sealed value to the active Root Key. Run it at startup:
// once it has succeeded with a new Root Key first in the list, the old one
// can be taken out.
func (s *Service) Rewrap(ctx context.Context) error {
	active := s.sealer.ActiveKeyID()

	return s.store.InTx(ctx, func(ctx context.Context) error {
		versions, err := s.rewrapVersions(ctx, active)
		if err != nil {
			return err
		}
		pending, err := s.rewrapPending(ctx, active)
		if err != nil {
			return err
		}
		keys, err := s.rewrapSigningKeys(ctx, active)
		if err != nil {
			return err
		}
		if moved := versions + pending + keys; moved > 0 {
			s.logger.InfoContext(ctx, "Sealed values moved to the active Root Key",
				"root_key", active, "values", moved)
		}

		return nil
	})
}

// rewrapVersions moves the Versions that aren't under the Root Key active
// to it, and returns how many it moved.
func (s *Service) rewrapVersions(ctx context.Context, active string) (int, error) {
	versions, err := s.store.VersionsNotWrappedBy(ctx, active)
	if err != nil {
		return 0, err
	}
	for _, v := range versions {
		if v.Sealed, err = s.sealer.Rewrap(v.Sealed, versionContext(v.SecretID, v.Version)); err != nil {
			return 0, fmt.Errorf("rewrap Version %d of Secret %d: %w", v.Version, v.SecretID, err)
		}
		if err = s.store.RewrapVersion(ctx, v); err != nil {
			return 0, err
		}
	}

	return len(versions), nil
}

// rewrapPending moves the pending values that aren't under the Root Key
// active to it, and returns how many it moved.
func (s *Service) rewrapPending(ctx context.Context, active string) (int, error) {
	rows, err := s.store.PendingNotWrappedBy(ctx, active)
	if err != nil {
		return 0, err
	}
	for _, row := range rows {
		rewrapped, rewrapErr := s.sealer.Rewrap(*row.Pending, pendingContext(row.ID, row.CurrentVersion+1))
		if rewrapErr != nil {
			return 0, fmt.Errorf("rewrap the pending value of Secret %d: %w", row.ID, rewrapErr)
		}
		if err = s.store.RewrapPending(ctx, row.ID, rewrapped); err != nil {
			return 0, err
		}
	}

	return len(rows), nil
}

// rewrapSigningKeys moves the Signing Keys that aren't under the Root Key
// active to it, and returns how many it moved.
func (s *Service) rewrapSigningKeys(ctx context.Context, active string) (int, error) {
	keys, err := s.store.SigningKeys(ctx)
	if err != nil {
		return 0, err
	}

	moved := 0
	for _, k := range keys {
		if k.Private.RootKeyID == active {
			// Nothing to move, but opening it proves the Root Key given
			// under this ID is the one that sealed what is stored.
			if _, err = s.sealer.Open(k.Private, signingKeyContext(k.ID)); err != nil {
				return 0, fmt.Errorf("open the Signing Key %s: %w", k.ID, err)
			}
			continue
		}
		if k.Private, err = s.sealer.Rewrap(k.Private, signingKeyContext(k.ID)); err != nil {
			return 0, fmt.Errorf("rewrap the Signing Key %s: %w", k.ID, err)
		}
		if err = s.store.RewrapSigningKey(ctx, k); err != nil {
			return 0, err
		}
		moved++
	}

	return moved, nil
}
