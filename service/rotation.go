package service

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"time"

	"github.com/worldtree-industries/nidhogg/data"
	"github.com/worldtree-industries/nidhogg/models"
)

// RotationRetryDelay is how long after a failed Rotation the Secret is tried
// again.
const RotationRetryDelay = time.Minute

// RotationClaimTTL is how long an Owner has to finish a Rotation it claimed
// before the Rotation is handed out again.
const RotationClaimTTL = 2 * time.Minute

// maxRotationErrorLength bounds the reason an Owner gives for a failed
// Rotation.
const maxRotationErrorLength = 1024

// Rotate rotates owner's Secret name now, whenever it is next due. An empty
// owner means the caller. A Secret that nidhogg rotates by itself has its
// new Version when Rotate returns, or the error wraps ErrRotationFailed and
// the Secret records why. A Secret whose Owner carries out the Rotation is
// made due, and rotated when the Owner next looks.
func (s *Service) Rotate(ctx context.Context, owner models.Identity, name string) (models.Secret, error) {
	owner, err := s.owned(ctx, owner)
	if err != nil {
		return models.Secret{}, err
	}
	if err = s.rotate(ctx, owner, name); err != nil {
		return models.Secret{}, err
	}
	s.syncSecret(ctx, owner, name)

	return s.Secret(ctx, owner, name)
}

// rotate rotates the Secret, or makes it due if its Owner carries out the
// Rotation. A failure to produce the next value is recorded on the Secret,
// which is then tried again in the background.
func (s *Service) rotate(ctx context.Context, owner models.Identity, name string) error {
	var failed error
	if err := s.store.InTx(ctx, func(ctx context.Context) error {
		row, err := s.store.LockSecret(ctx, owner, name)
		if err != nil {
			return secretNotFound(err)
		}
		if row.Rotation == nil {
			return fmt.Errorf("%w: the Secret %s/%s has no Rotation Policy", ErrInvalid, owner, name)
		}
		if row.Rotation.Rotator {
			return s.store.SetNextRotation(ctx, row.ID, new(s.clock.Now()), row.RotationError)
		}
		if failed = s.rotateLocked(ctx, row); errors.Is(failed, ErrRotationFailed) {
			// Recorded on the Secret, so the transaction still commits.
			return nil
		}

		return failed
	}); err != nil {
		return err
	}

	return failed
}

// rotateDue rotates every Secret that nidhogg rotates by itself and whose
// Rotation is due, one transaction each, so one failure doesn't hold up the
// rest. It returns how many it rotated.
func (s *Service) rotateDue(ctx context.Context) int {
	rotated := 0
	for ctx.Err() == nil {
		var (
			due    *data.SecretRow
			failed error
		)
		err := s.store.InTx(ctx, func(ctx context.Context) error {
			row, err := s.store.LockDueSecret(ctx, s.clock.Now())
			if errors.Is(err, data.ErrNotFound) {
				return nil
			}
			if err != nil {
				return err
			}
			due = &row
			if failed = s.rotateLocked(ctx, row); errors.Is(failed, ErrRotationFailed) {
				// Recorded on the Secret; the transaction still commits.
				return nil
			}

			return failed
		})
		if err != nil {
			// Postgres failed, so the same Secret would be found again.
			s.logger.ErrorContext(ctx, "Rotation stopped", "error", err)
			return rotated
		}
		if due == nil {
			return rotated
		}
		if failed == nil {
			rotated++
		}
	}

	return rotated
}

// rotateLocked generates the next value of the locked Secret row and writes
// it as its next Version, in the transaction in ctx. If no value could be
// generated it records why on the Secret, schedules another try, and returns
// an error wrapping ErrRotationFailed: the transaction is still good.
func (s *Service) rotateLocked(ctx context.Context, row data.SecretRow) error {
	value, err := generate(row.Rotation.Generator)
	if err != nil {
		return s.rotationFailed(ctx, row, err.Error())
	}
	if err = s.writeVersion(ctx, row, value); err != nil {
		return err
	}
	s.logger.InfoContext(ctx, "Secret rotated",
		"owner", row.Owner, "secret", row.Name, "version", row.CurrentVersion+1)

	return nil
}

// rotationFailed records why the locked Secret row's Rotation failed and
// schedules another try, in the transaction in ctx. It returns an error
// wrapping ErrRotationFailed.
func (s *Service) rotationFailed(ctx context.Context, row data.SecretRow, reason string) error {
	s.logger.ErrorContext(ctx, "Rotation failed", "owner", row.Owner, "secret", row.Name, "error", reason)

	retry := s.clock.Now().Add(RotationRetryDelay)
	if err := s.store.SetNextRotation(ctx, row.ID, &retry, reason); err != nil {
		return err
	}

	return fmt.Errorf("%w: %s", ErrRotationFailed, reason)
}

// ClaimRotation hands the caller the Rotation of its Secret name, if the
// Secret's Rotation Policy has a Rotator and the Rotation is due and not
// claimed by another replica of the caller. It returns nil when there is
// nothing to do. The caller reports how the Rotation went with
// FinishRotation.
//
// The value nidhogg generates for the Rotation is stored before it is handed
// out, and handed out again if the claim lapses, so a value the Owner put
// into effect is never lost.
func (s *Service) ClaimRotation(ctx context.Context, name string) (*models.RotationClaim, error) {
	owner := caller(ctx)

	var claim *models.RotationClaim
	if err := s.store.InTx(ctx, func(ctx context.Context) error {
		row, err := s.store.LockSecret(ctx, owner, name)
		if err != nil {
			return secretNotFound(err)
		}
		if row.Rotation == nil || !row.Rotation.Rotator {
			return fmt.Errorf("%w: the Rotation Policy of the Secret %s/%s has no rotator", ErrInvalid, owner, name)
		}

		now := s.clock.Now()
		if row.NextRotationAt == nil || row.NextRotationAt.After(now) {
			return nil
		}
		if row.ClaimedUntil != nil && row.ClaimedUntil.After(now) {
			return nil
		}

		version := row.CurrentVersion + 1
		value, pending, err := s.pendingValue(row, version)
		if err != nil {
			return err
		}
		if err = s.store.ClaimRotation(ctx, row.ID, pending, now.Add(RotationClaimTTL)); err != nil {
			return err
		}
		claim = &models.RotationClaim{Version: version, Value: value}

		return nil
	}); err != nil {
		return nil, err
	}
	if claim != nil {
		s.logger.InfoContext(ctx, "Rotation claimed", "owner", owner, "secret", name, "version", claim.Version)
	}

	return claim, nil
}

// pendingValue returns the value generated for the Secret row's next
// Version, and how it is stored: the one already pending, or a new one. Both
// are empty when the Rotation Policy has no Generator.
func (s *Service) pendingValue(row data.SecretRow, version int64) (string, *models.Sealed, error) {
	if row.Rotation.Generator == nil {
		return "", nil, nil
	}
	if row.Pending != nil {
		value, err := s.sealer.Open(*row.Pending, pendingContext(row.ID, version))
		// A pending value for another Version is left over from a Rotation
		// that a written value overtook: generate afresh.
		if err == nil {
			return string(value), row.Pending, nil
		}
	}

	value, err := generate(row.Rotation.Generator)
	if err != nil {
		return "", nil, err
	}
	sealed, err := s.sealer.Seal([]byte(value), pendingContext(row.ID, version))
	if err != nil {
		return "", nil, fmt.Errorf("seal the generated value: %w", err)
	}

	return value, &sealed, nil
}

// FinishRotation records how the caller's Rotation of its Secret name went.
// On success the claim's value, or the one the caller supplies, becomes the
// Secret's next Version. On failure the Secret records why, and the Rotation
// is handed out again after RotationRetryDelay.
func (s *Service) FinishRotation(
	ctx context.Context,
	name string,
	result models.RotationResult,
) (models.Secret, error) {
	owner := caller(ctx)
	if len(result.Value) > models.MaxValueBytes {
		return models.Secret{}, invalid(fmt.Errorf("the value is larger than %d bytes", models.MaxValueBytes))
	}

	var failed error
	if err := s.store.InTx(ctx, func(ctx context.Context) error {
		row, err := s.store.LockSecret(ctx, owner, name)
		if err != nil {
			return secretNotFound(err)
		}
		if row.ClaimedUntil == nil || result.Version != row.CurrentVersion+1 {
			return ErrRotationConflict
		}
		if result.Error != "" {
			failed = s.rotationFailed(ctx, row, truncate(result.Error, maxRotationErrorLength))
			if errors.Is(failed, ErrRotationFailed) {
				return nil
			}
			return failed
		}

		value := result.Value
		if value == "" {
			if value, _, err = s.pendingValue(row, result.Version); err != nil {
				return err
			}
		}
		if value == "" {
			return fmt.Errorf("%w: the rotator supplied no value, and the Rotation Policy has no generator", ErrInvalid)
		}

		return s.writeVersion(ctx, row, value)
	}); err != nil {
		return models.Secret{}, err
	}
	if failed == nil {
		s.logger.InfoContext(ctx, "Secret rotated", "owner", owner, "secret", name, "version", result.Version)
		s.syncSecret(ctx, owner, name)
	}

	return s.Secret(ctx, owner, name)
}

func truncate(text string, limit int) string {
	if len(text) <= limit {
		return text
	}

	return text[:limit]
}

// byteValues is how many values a byte has.
const byteValues = 256

// generate returns a random value as g describes, each character drawn
// uniformly from its Alphabet.
func generate(g *models.Generator) (string, error) {
	if g == nil {
		return "", errors.New("the Rotation Policy has no generator")
	}
	alphabet := g.Alphabet.Characters()
	if alphabet == "" {
		return "", fmt.Errorf("unknown alphabet %q", g.Alphabet)
	}
	length := g.Length
	if length == 0 {
		length = models.DefaultGeneratedLength
	}

	// Bytes at or past the largest multiple of the alphabet's size are
	// thrown away, so no character is likelier than another.
	limit := byteValues - byteValues%len(alphabet)
	value := make([]byte, 0, length)
	random := make([]byte, length)
	for len(value) < length {
		if _, err := rand.Read(random); err != nil {
			return "", fmt.Errorf("read random bytes: %w", err)
		}
		for _, b := range random {
			if int(b) < limit && len(value) < length {
				value = append(value, alphabet[int(b)%len(alphabet)])
			}
		}
	}

	return string(value), nil
}
