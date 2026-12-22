package server

import (
	"errors"
	"fmt"
	"time"

	"github.com/worldtree-industries/nidhogg/internal/envelope"
	"github.com/worldtree-industries/nidhogg/internal/kube"
	"github.com/worldtree-industries/nidhogg/models"
	"github.com/worldtree-industries/nidhogg/service"
)

// The environment variables nidhogg-server reads its settings from, beside
// DATABASE_URL and PORT.
const (
	// EnvRootKeys holds the Root Keys, written "id:key,id:key": each key is
	// 32 bytes in standard base64, and the first is the active one. Required.
	EnvRootKeys = "NIDHOGG_ROOT_KEYS"
	// EnvAdmins is the comma-separated Identities of the Admins, each
	// written namespace/serviceaccount. Required.
	EnvAdmins = "NIDHOGG_ADMINS"
	// EnvTokenAudience is the audience a caller's service account token
	// must have been issued for.
	EnvTokenAudience = "NIDHOGG_TOKEN_AUDIENCE" //nolint:gosec // a variable's name, not a credential
	// EnvIssuer is the issuer of Service Tokens.
	EnvIssuer = "NIDHOGG_ISSUER"
	// EnvTokenTTL is how long a Service Token is valid, as a Go duration.
	EnvTokenTTL = "NIDHOGG_TOKEN_TTL" //nolint:gosec // a variable's name, not a credential
	// EnvSigningKeyLifetime is how long a Signing Key signs, as a Go
	// duration.
	EnvSigningKeyLifetime = "NIDHOGG_SIGNING_KEY_LIFETIME"
	// EnvSigningAlgorithm is the Signing Algorithm Service Tokens are signed
	// with: one of models.SigningAlgorithms.
	EnvSigningAlgorithm = "NIDHOGG_SIGNING_ALGORITHM"
	// EnvReconcileInterval is how often the background work runs, as a Go
	// duration.
	EnvReconcileInterval = "NIDHOGG_RECONCILE_INTERVAL"
)

// ConfigFromEnv reads the settings of a real nidhogg-server through getenv:
// the Root Keys and the Admins, which are required, the Kubernetes API of
// the cluster it runs in, and the optional settings, which fall back to
// service's Defaults. Pool, Clock and Logger are left for the caller.
func ConfigFromEnv(getenv func(string) string) (Config, error) {
	rawKeys := getenv(EnvRootKeys)
	if rawKeys == "" {
		return Config{}, fmt.Errorf("%s is not set: nidhogg-server needs a Root Key", EnvRootKeys)
	}
	keyring, err := envelope.Parse(rawKeys)
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", EnvRootKeys, err)
	}

	admins, err := models.ParseIdentities(getenv(EnvAdmins))
	if err != nil {
		return Config{}, fmt.Errorf("%s: %w", EnvAdmins, err)
	}
	if len(admins) == 0 {
		return Config{}, fmt.Errorf("%s: %w", EnvAdmins, errNoAdmins)
	}

	kubernetes, err := kube.InCluster(getenv)
	if err != nil {
		return Config{}, fmt.Errorf("configure the Kubernetes API: %w", err)
	}

	cfg := Config{
		Sealer:     keyring,
		Kubernetes: kubernetes,
		Service: service.Config{
			Admins:        admins,
			TokenAudience: getenv(EnvTokenAudience),
			Issuer:        getenv(EnvIssuer),
		},
	}
	if algorithm := models.SigningAlgorithm(getenv(EnvSigningAlgorithm)); algorithm != "" {
		if err = algorithm.Check(); err != nil {
			return Config{}, fmt.Errorf("%s: %w", EnvSigningAlgorithm, err)
		}
		cfg.Service.SigningAlgorithm = algorithm
	}
	if cfg.Service.TokenTTL, err = duration(getenv, EnvTokenTTL); err != nil {
		return Config{}, err
	}
	if cfg.Service.SigningKeyLifetime, err = duration(getenv, EnvSigningKeyLifetime); err != nil {
		return Config{}, err
	}
	if cfg.ReconcileInterval, err = duration(getenv, EnvReconcileInterval); err != nil {
		return Config{}, err
	}
	// A Signing Key must outlive the Service Tokens it signs.
	if lifetime, ttl := cfg.Service.SigningKeyLifetime, cfg.Service.TokenTTL; lifetime > 0 && ttl > lifetime {
		return Config{}, errors.New(EnvTokenTTL + " is longer than " + EnvSigningKeyLifetime)
	}

	return cfg, nil
}

// duration reads the positive Go duration in the variable name, or returns
// zero, which means the Default, when it is unset.
func duration(getenv func(string) string, name string) (time.Duration, error) {
	raw := getenv(name)
	if raw == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("%s: %w", name, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("%s: %q is not a positive duration", name, raw)
	}

	return d, nil
}
