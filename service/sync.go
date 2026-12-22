package service

import (
	"context"
	"errors"
	"fmt"

	"github.com/worldtree-industries/nidhogg/data"
	"github.com/worldtree-industries/nidhogg/models"
)

// PutSync creates the Sync for the Kubernetes Secret name in namespace, or
// replaces what an existing one names, and reports whether it created it.
// Every Secret it names must exist. The Kubernetes Secret is written at
// once; if that fails the Sync says why, and it is tried again in the
// background.
//
// A Sync gives everything that can read that Kubernetes Secret the values of
// the Secrets it names, whoever their Readers are.
func (s *Service) PutSync(
	ctx context.Context, namespace, name string, spec models.SyncSpec,
) (models.Sync, bool, error) {
	if err := s.requireAdmin(ctx); err != nil {
		return models.Sync{}, false, err
	}
	if err := models.CheckName("Kubernetes namespace", namespace); err != nil {
		return models.Sync{}, false, invalid(err)
	}
	if err := models.CheckName("Kubernetes Secret", name); err != nil {
		return models.Sync{}, false, invalid(err)
	}
	if err := spec.Check(); err != nil {
		return models.Sync{}, false, invalid(err)
	}
	if spec.Type == "" {
		spec.Type = models.DefaultSyncType
	}

	var created bool
	if err := s.store.InTx(ctx, func(ctx context.Context) error {
		for key, ref := range spec.Data {
			owner, secret, err := ref.Split()
			if err != nil {
				return invalid(err)
			}
			if _, err = s.store.Secret(ctx, owner, secret); errors.Is(err, data.ErrNotFound) {
				return fmt.Errorf("%w: the key %q names the Secret %s, which doesn't exist", ErrInvalid, key, ref)
			} else if err != nil {
				return err
			}
		}

		var err error
		created, err = s.store.UpsertSync(ctx, namespace, name, spec, s.clock.Now())

		return err
	}); err != nil {
		return models.Sync{}, false, err
	}
	s.logger.InfoContext(ctx, "Sync written", "namespace", namespace, "name", name, "caller", caller(ctx))

	sync, err := s.store.Sync(ctx, namespace, name)
	if err != nil {
		return models.Sync{}, false, err
	}
	s.apply(ctx, sync)

	if sync, err = s.store.Sync(ctx, namespace, name); err != nil {
		return models.Sync{}, false, err
	}

	return sync, created, nil
}

// Syncs returns every Sync.
func (s *Service) Syncs(ctx context.Context) ([]models.Sync, error) {
	if err := s.requireAdmin(ctx); err != nil {
		return nil, err
	}

	return s.store.Syncs(ctx)
}

// DeleteSync deletes the Sync for the Kubernetes Secret name in namespace.
// The Kubernetes Secret is left as it is, since workloads may still mount
// it.
func (s *Service) DeleteSync(ctx context.Context, namespace, name string) error {
	if err := s.requireAdmin(ctx); err != nil {
		return err
	}
	if err := s.store.DeleteSync(ctx, namespace, name); err != nil {
		if errors.Is(err, data.ErrNotFound) {
			return ErrSyncNotFound
		}
		return err
	}
	s.logger.InfoContext(ctx, "Sync deleted", "namespace", namespace, "name", name, "caller", caller(ctx))

	return nil
}

// syncAll writes the Kubernetes Secret of every Sync. Writing one that is
// already right changes nothing, so this also repairs any that were edited
// or deleted.
func (s *Service) syncAll(ctx context.Context) {
	syncs, err := s.store.Syncs(ctx)
	if err != nil {
		s.logger.ErrorContext(ctx, "Syncs couldn't be listed", "error", err)
		return
	}
	for _, sync := range syncs {
		s.apply(ctx, sync)
	}
}

// syncSecret writes the Kubernetes Secret of every Sync that names owner's
// Secret name, after its value changed.
func (s *Service) syncSecret(ctx context.Context, owner models.Identity, name string) {
	syncs, err := s.store.SyncsOf(ctx, models.NewSecretRef(owner, name))
	if err != nil {
		s.logger.ErrorContext(ctx, "Syncs couldn't be listed", "owner", owner, "secret", name, "error", err)
		return
	}
	for _, sync := range syncs {
		s.apply(ctx, sync)
	}
}

// apply writes sync's Kubernetes Secret from the current Versions of the
// Secrets it names, and records on the Sync how that went.
func (s *Service) apply(ctx context.Context, sync models.Sync) {
	err := s.write(ctx, sync)

	var (
		syncedAt  = new(s.clock.Now())
		syncError string
	)
	if err != nil {
		s.logger.ErrorContext(ctx, "Sync failed", "namespace", sync.Namespace, "name", sync.Name, "error", err)
		syncedAt, syncError = nil, err.Error()
	}
	if recordErr := s.store.RecordSync(ctx, sync.Namespace, sync.Name, syncedAt, syncError); recordErr != nil {
		s.logger.ErrorContext(ctx, "Sync couldn't be recorded",
			"namespace", sync.Namespace, "name", sync.Name, "error", recordErr)
	}
}

func (s *Service) write(ctx context.Context, sync models.Sync) error {
	secret := models.KubernetesSecret{
		Namespace: sync.Namespace,
		Name:      sync.Name,
		Type:      sync.Type,
		Data:      make(map[string][]byte, len(sync.Data)),
	}
	for key, ref := range sync.Data {
		owner, name, err := ref.Split()
		if err != nil {
			return err
		}
		_, stored, err := s.store.Version(ctx, owner, name, 0)
		if errors.Is(err, data.ErrNotFound) {
			return fmt.Errorf("the Secret %s, which the key %q names, has no value", ref, key)
		}
		if err != nil {
			return err
		}
		value, err := s.sealer.Open(stored.Sealed, versionContext(stored.SecretID, stored.Version))
		if err != nil {
			return fmt.Errorf("open the Secret %s: %w", ref, err)
		}
		secret.Data[key] = value
	}

	return s.kube.ApplySecret(ctx, secret)
}
