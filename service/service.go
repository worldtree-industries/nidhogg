package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/worldtree-industries/nidhogg/data"
	"github.com/worldtree-industries/nidhogg/models"
)

// ErrInvalid means a request is malformed or incomplete. It is wrapped with
// the reason.
var ErrInvalid = errors.New("invalid")

// ErrForbidden means the caller's Identity may not do what it asked. It is
// wrapped with the reason.
var ErrForbidden = errors.New("forbidden")

// ErrSecretNotFound means there is no Secret with the given name, or the
// caller may not know whether there is.
var ErrSecretNotFound = errors.New("no such Secret")

// ErrVersionNotFound means the Secret has no such Version, or no value yet.
var ErrVersionNotFound = errors.New("no such Version")

// ErrSecretInUse means a Secret can't be deleted because a Sync names it. It
// is wrapped with the Syncs.
var ErrSecretInUse = errors.New("the Secret is named by a Sync")

// ErrSyncNotFound means there is no Sync for the given Kubernetes Secret.
var ErrSyncNotFound = errors.New("no such Sync")

// ErrRotationFailed means a Rotation didn't produce a new Version. It is
// wrapped with the reason.
var ErrRotationFailed = errors.New("the Rotation failed")

// ErrRotationConflict means a RotationResult doesn't belong to the Rotation
// the Secret is waiting for: another replica finished it first, or a value
// was written meanwhile.
var ErrRotationConflict = errors.New("the Rotation was already finished")

// Sealer encrypts values for storage, and decrypts them. context says what
// the value is, and must be the same to open it as it was to seal it.
type Sealer interface {
	Seal(plaintext, context []byte) (models.Sealed, error)
	Open(sealed models.Sealed, context []byte) ([]byte, error)
	// Rewrap moves a sealed value to the active Root Key.
	Rewrap(sealed models.Sealed, context []byte) (models.Sealed, error)
	// ActiveKeyID names the Root Key that Seal and Rewrap use.
	ActiveKeyID() string
}

// The Defaults of a Config.
const (
	DefaultTokenAudience      = "nidhogg"
	DefaultTokenTTL           = 10 * time.Minute
	DefaultSigningKeyLifetime = 24 * time.Hour
)

// Config is how a Service behaves.
type Config struct {
	// Admins are the Identities that may manage every Owner's Secrets, and
	// Syncs.
	Admins []models.Identity
	// TokenAudience is the audience a service account token must have been
	// issued for to prove an Identity to nidhogg. Empty means
	// DefaultTokenAudience.
	TokenAudience string
	// Issuer is the issuer of Service Tokens. Empty means
	// models.DefaultIssuer.
	Issuer string
	// TokenTTL is how long a Service Token is valid. Zero means
	// DefaultTokenTTL.
	TokenTTL time.Duration
	// SigningKeyLifetime is how long a Signing Key signs before a new one
	// takes over. Zero means DefaultSigningKeyLifetime.
	SigningKeyLifetime time.Duration
	// SigningAlgorithm is what Service Tokens are signed with. Empty means
	// models.DefaultSigningAlgorithm. Changing it makes a new Signing Key
	// take over at once.
	SigningAlgorithm models.SigningAlgorithm
}

// Deps are what a Service is built on.
type Deps struct {
	Store      *data.Store
	Sealer     Sealer
	Kubernetes models.Kubernetes
	Clock      models.Clock
	Logger     *slog.Logger
	Config     Config
}

// Service is nidhogg-server's business logic: Secrets and their Rotation,
// Syncs, and Service Tokens. Postgres is the source of truth, and every
// background step is safe to repeat, so replicas need no coordination beyond
// its locks.
type Service struct {
	store  *data.Store
	sealer Sealer
	kube   models.Kubernetes
	clock  models.Clock
	logger *slog.Logger
	cfg    Config
	signer signer
}

// New returns a Service.
func New(deps Deps) *Service {
	// The JWT library is given the Signing Algorithms, which it doesn't
	// have itself (ADR 0007).
	for _, algorithm := range models.SigningAlgorithms() {
		jwt.RegisterSigningMethod(string(algorithm), func() jwt.SigningMethod {
			return models.ServiceTokenSigner{Algorithm: algorithm}
		})
	}

	cfg := deps.Config
	if cfg.TokenAudience == "" {
		cfg.TokenAudience = DefaultTokenAudience
	}
	if cfg.Issuer == "" {
		cfg.Issuer = models.DefaultIssuer
	}
	if cfg.TokenTTL <= 0 {
		cfg.TokenTTL = DefaultTokenTTL
	}
	if cfg.SigningKeyLifetime <= 0 {
		cfg.SigningKeyLifetime = DefaultSigningKeyLifetime
	}
	if cfg.SigningAlgorithm == "" {
		cfg.SigningAlgorithm = models.DefaultSigningAlgorithm
	}
	return &Service{
		store:  deps.Store,
		sealer: deps.Sealer,
		kube:   deps.Kubernetes,
		clock:  deps.Clock,
		logger: deps.Logger,
		cfg:    cfg,
	}
}

type callerKey struct{}

// Authenticate returns ctx carrying the Identity that token proves: a
// Kubernetes service account token issued for nidhogg's audience. It returns
// an error wrapping models.ErrUnauthenticated when the token proves none.
func (s *Service) Authenticate(ctx context.Context, token string) (context.Context, error) {
	id, err := s.kube.ReviewToken(ctx, token, s.cfg.TokenAudience)
	if err != nil {
		return ctx, fmt.Errorf("authenticate: %w", err)
	}

	return context.WithValue(ctx, callerKey{}, id), nil
}

// caller returns the Identity Authenticate put in ctx, or "" if none.
func caller(ctx context.Context) models.Identity {
	id, _ := ctx.Value(callerKey{}).(models.Identity)
	return id
}

func (s *Service) isAdmin(id models.Identity) bool {
	return id != "" && slices.Contains(s.cfg.Admins, id)
}

// owned returns the Owner a request is about: the caller, when the request
// names none. Only the Owner and Admins may manage an Owner's Secrets.
func (s *Service) owned(ctx context.Context, owner models.Identity) (models.Identity, error) {
	id := caller(ctx)
	if owner == "" || owner == id {
		return id, nil
	}
	if !s.isAdmin(id) {
		return "", fmt.Errorf("%w: %s may not manage the Secrets of %s", ErrForbidden, id, owner)
	}
	if err := owner.Check(); err != nil {
		return "", invalid(err)
	}

	return owner, nil
}

// requireAdmin reports ErrForbidden unless the caller in ctx is an Admin.
func (s *Service) requireAdmin(ctx context.Context) error {
	if id := caller(ctx); !s.isAdmin(id) {
		return fmt.Errorf("%w: %s isn't an Admin", ErrForbidden, id)
	}

	return nil
}

// invalid wraps a validation error as ErrInvalid.
func invalid(err error) error {
	return fmt.Errorf("%w: %w", ErrInvalid, err)
}

// readyTimeout bounds the readiness check.
const readyTimeout = 2 * time.Second

// Ready reports whether nidhogg-server can serve: whether Postgres answers.
func (s *Service) Ready(ctx context.Context) bool {
	ctx, cancel := context.WithTimeout(ctx, readyTimeout)
	defer cancel()

	if err := s.store.Ping(ctx); err != nil {
		s.logger.WarnContext(ctx, "Not ready: Postgres doesn't answer", "error", err)
		return false
	}

	return true
}
