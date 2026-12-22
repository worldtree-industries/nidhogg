package service

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/worldtree-industries/nidhogg/data"
	"github.com/worldtree-industries/nidhogg/models"
)

// VersionsKept is how many of a Secret's Versions are kept, the current one
// included. Older ones are deleted when a new Version is written.
const VersionsKept = 10

// DeclareSecret creates owner's Secret name, or replaces what an existing
// one is described by, and reports whether it created it. An empty owner
// means the caller, which is how a Deployable declares its own Secrets; only
// an Admin may name another.
//
// A Secret that nidhogg rotates by itself and that has no value is rotated
// at once, so it has one. If that fails the Secret says why, and it is tried
// again in the background.
func (s *Service) DeclareSecret(
	ctx context.Context, owner models.Identity, name string, spec models.SecretSpec,
) (models.Secret, bool, error) {
	owner, err := s.owned(ctx, owner)
	if err != nil {
		return models.Secret{}, false, err
	}
	if err = models.CheckName("Secret", name); err != nil {
		return models.Secret{}, false, invalid(err)
	}
	if err = spec.Check(); err != nil {
		return models.Secret{}, false, invalid(err)
	}

	var (
		created bool
		row     data.SecretRow
	)
	now := s.clock.Now()
	if err = s.store.InTx(ctx, func(ctx context.Context) error {
		before, txErr := s.store.LockSecret(ctx, owner, name)
		if txErr != nil && !errors.Is(txErr, data.ErrNotFound) {
			return txErr
		}
		if created, txErr = s.store.UpsertSecret(ctx, owner, name, spec, now); txErr != nil {
			return txErr
		}
		if row, txErr = s.store.LockSecret(ctx, owner, name); txErr != nil {
			return txErr
		}
		// Declaring a Secret again as it already is, as every start of its
		// Owner does, must not disturb its Rotation schedule.
		if !created && reflect.DeepEqual(before.Rotation, row.Rotation) {
			return nil
		}

		return s.store.SetNextRotation(ctx, row.ID, nextRotation(row.Secret, now), "")
	}); err != nil {
		return models.Secret{}, false, err
	}
	if created {
		s.logger.InfoContext(ctx, "Secret declared", "owner", owner, "secret", name, "caller", caller(ctx))
	}

	if row.Rotation != nil && !row.Rotation.Rotator && row.CurrentVersion == 0 {
		// A failure is recorded on the Secret, which is returned below.
		_ = s.rotate(ctx, owner, name)
	}

	secret, err := s.store.Secret(ctx, owner, name)
	if err != nil {
		return models.Secret{}, false, err
	}

	return secret.Secret, created, nil
}

// nextRotation is when secret is next due a Rotation: never without a
// Rotation Policy, now without a value, and otherwise one interval after its
// current Version was written.
func nextRotation(secret models.Secret, now time.Time) *time.Time {
	if secret.Rotation == nil {
		return nil
	}
	next := now
	if secret.CurrentVersion > 0 && secret.RotatedAt != nil {
		next = secret.RotatedAt.Add(secret.Rotation.Interval.Std())
	}

	return &next
}

// Secret returns owner's Secret name, without its value. An empty owner
// means the caller.
func (s *Service) Secret(ctx context.Context, owner models.Identity, name string) (models.Secret, error) {
	owner, err := s.owned(ctx, owner)
	if err != nil {
		return models.Secret{}, err
	}
	row, err := s.store.Secret(ctx, owner, name)
	if err != nil {
		return models.Secret{}, secretNotFound(err)
	}

	return row.Secret, nil
}

// Secrets returns the caller's Secrets, without their values.
func (s *Service) Secrets(ctx context.Context) ([]models.Secret, error) {
	return s.store.Secrets(ctx, caller(ctx))
}

// AllSecrets returns every Owner's Secrets, without their values, for an
// Admin.
func (s *Service) AllSecrets(ctx context.Context) ([]models.Secret, error) {
	if err := s.requireAdmin(ctx); err != nil {
		return nil, err
	}

	return s.store.Secrets(ctx, "")
}

// DeleteSecret deletes owner's Secret name and every Version of it. An
// empty owner means the caller. A Secret that a Sync names can't be deleted.
func (s *Service) DeleteSecret(ctx context.Context, owner models.Identity, name string) error {
	owner, err := s.owned(ctx, owner)
	if err != nil {
		return err
	}

	if err = s.store.InTx(ctx, func(ctx context.Context) error {
		if _, txErr := s.store.LockSecret(ctx, owner, name); txErr != nil {
			return secretNotFound(txErr)
		}
		syncs, txErr := s.store.SyncsOf(ctx, models.NewSecretRef(owner, name))
		if txErr != nil {
			return txErr
		}
		if len(syncs) > 0 {
			names := make([]string, len(syncs))
			for i, sync := range syncs {
				names[i] = sync.Namespace + "/" + sync.Name
			}
			return fmt.Errorf("%w: %s", ErrSecretInUse, strings.Join(names, ", "))
		}

		return secretNotFound(s.store.DeleteSecret(ctx, owner, name))
	}); err != nil {
		return err
	}
	s.logger.InfoContext(ctx, "Secret deleted", "owner", owner, "secret", name, "caller", caller(ctx))

	return nil
}

// SetValue writes value as the next Version of owner's Secret name, and
// makes it current. An empty owner means the caller. A Secret with a
// Rotation Policy is next rotated one interval from now.
func (s *Service) SetValue(ctx context.Context, owner models.Identity, name, value string) (models.Secret, error) {
	owner, err := s.owned(ctx, owner)
	if err != nil {
		return models.Secret{}, err
	}
	if err = checkValue(value); err != nil {
		return models.Secret{}, invalid(err)
	}

	if err = s.store.InTx(ctx, func(ctx context.Context) error {
		row, txErr := s.store.LockSecret(ctx, owner, name)
		if txErr != nil {
			return secretNotFound(txErr)
		}

		return s.writeVersion(ctx, row, value)
	}); err != nil {
		return models.Secret{}, err
	}
	s.logger.InfoContext(ctx, "Secret value written", "owner", owner, "secret", name, "caller", caller(ctx))
	s.syncSecret(ctx, owner, name)

	return s.Secret(ctx, owner, name)
}

// ReadValue returns a Version of owner's Secret name with its value: the
// current Version when version is zero. An empty owner means the caller.
// Only the Owner and the Secret's Readers may. To anyone else but an Admin,
// a Secret they can't read doesn't exist.
func (s *Service) ReadValue(
	ctx context.Context, owner models.Identity, name string, version int64,
) (models.SecretValue, error) {
	id := caller(ctx)
	if owner == "" {
		owner = id
	}

	row, stored, err := s.store.Version(ctx, owner, name, version)
	if err != nil && row.ID == 0 {
		return models.SecretValue{}, secretNotFound(err)
	}
	if id != row.Owner && !slices.Contains(row.Readers, id) {
		if s.isAdmin(id) {
			return models.SecretValue{}, fmt.Errorf(
				"%w: %s isn't a Reader of the Secret %s/%s", ErrForbidden, id, owner, name)
		}
		return models.SecretValue{}, ErrSecretNotFound
	}
	if errors.Is(err, data.ErrNotFound) {
		return models.SecretValue{}, ErrVersionNotFound
	}
	if err != nil {
		return models.SecretValue{}, err
	}

	value, err := s.sealer.Open(stored.Sealed, versionContext(stored.SecretID, stored.Version))
	if err != nil {
		return models.SecretValue{}, fmt.Errorf("open Version %d of the Secret %s/%s: %w",
			stored.Version, owner, name, err)
	}
	s.logger.InfoContext(ctx, "Secret value read",
		"owner", owner, "secret", name, "version", stored.Version, "caller", id)

	return models.SecretValue{
		Owner:     row.Owner,
		Name:      name,
		Version:   stored.Version,
		Value:     string(value),
		CreatedAt: stored.CreatedAt,
	}, nil
}

// writeVersion seals value as the next Version of the locked Secret row and
// makes it current, in the transaction in ctx.
func (s *Service) writeVersion(ctx context.Context, row data.SecretRow, value string) error {
	now := s.clock.Now()
	version := row.CurrentVersion + 1

	sealed, err := s.sealer.Seal([]byte(value), versionContext(row.ID, version))
	if err != nil {
		return fmt.Errorf("seal the value: %w", err)
	}

	var next *time.Time
	if row.Rotation != nil {
		due := now.Add(row.Rotation.Interval.Std())
		next = &due
	}

	return s.store.AddVersion(ctx, data.StoredVersion{
		SecretID:  row.ID,
		Version:   version,
		Sealed:    sealed,
		CreatedAt: now,
	}, next, VersionsKept)
}

// versionContext binds a sealed value to the Version it is.
func versionContext(secretID, version int64) []byte {
	return []byte("secret:" + strconv.FormatInt(secretID, 10) + ":" + strconv.FormatInt(version, 10))
}

// pendingContext binds a sealed value to the Version it was generated to
// become.
func pendingContext(secretID, version int64) []byte {
	return []byte("pending:" + strconv.FormatInt(secretID, 10) + ":" + strconv.FormatInt(version, 10))
}

func checkValue(value string) error {
	if value == "" {
		return errors.New("the value is empty")
	}
	if len(value) > models.MaxValueBytes {
		return fmt.Errorf("the value is larger than %d bytes", models.MaxValueBytes)
	}

	return nil
}

// secretNotFound turns the data layer's not-found into ErrSecretNotFound.
func secretNotFound(err error) error {
	if errors.Is(err, data.ErrNotFound) {
		return ErrSecretNotFound
	}

	return err
}
