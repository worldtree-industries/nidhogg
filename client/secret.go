package client

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"github.com/worldtree-industries/nidhogg/models"
)

// Secret is one of the program's Secrets, kept current in the background:
// Value returns the current Version's value, and follows each Rotation.
type Secret struct {
	client *Client
	// owner is the Owner of a Secret shared with the program, or "" for one
	// of its own.
	owner models.Identity
	name  string
	// spec is the Declaration of one of the program's own Secrets.
	spec *models.SecretSpec
	// rotate carries out a Rotation: it is given the value nidhogg
	// generated, if any, and returns the next value, or "" for that one.
	rotate   func(ctx context.Context, proposed string) (string, error)
	onChange func(models.SecretValue)

	// ready is closed when the first attempt to read the Secret is over.
	ready chan struct{}

	mu       sync.Mutex
	declared bool
	current  models.SecretValue
	// err is why the Secret has no value, while it has none.
	err error
}

// SecretOption says something about one of the program's Secrets.
type SecretOption func(*Secret)

// Description describes the Secret, for the people who look after nidhogg.
func Description(text string) SecretOption {
	return func(s *Secret) { s.spec.Description = text }
}

// RotateEvery makes nidhogg replace the Secret's value every interval, with
// a random one it generates, unless MintedBy says the program supplies it.
// The Secret gets its first value when it is declared.
func RotateEvery(interval time.Duration) SecretOption {
	return func(s *Secret) {
		policy := s.policy()
		policy.Interval = models.Duration(interval)
		if policy.Generator == nil && !policy.Rotator {
			policy.Generator = &models.Generator{}
		}
	}
}

// Generated sets the length and alphabet of the values nidhogg generates
// for the Secret, instead of 32 alphanumeric characters. Use it with
// RotateEvery.
func Generated(length int, alphabet models.Alphabet) SecretOption {
	return func(s *Secret) { s.policy().Generator = &models.Generator{Length: length, Alphabet: alphabet} }
}

// AppliedBy makes the program put each new value into effect before it
// becomes the Secret's current Version, for a credential that lives in
// another system, such as a database role's password. Use it with
// RotateEvery.
//
// At each Rotation nidhogg generates the value and one replica of the
// program calls apply with it. When apply returns nil the value becomes
// current; when it returns an error the Secret keeps its value and the
// Rotation is tried again. apply may be called again with a value it was
// given before, so it must be safe to repeat.
func AppliedBy(apply func(ctx context.Context, value string) error) SecretOption {
	return func(s *Secret) {
		policy := s.policy()
		policy.Rotator = true
		if policy.Generator == nil {
			policy.Generator = &models.Generator{}
		}
		s.rotate = func(ctx context.Context, proposed string) (string, error) {
			return "", apply(ctx, proposed)
		}
	}
}

// MintedBy makes the program supply each new value, for a credential that
// another system creates, such as an API token. Use it with RotateEvery.
//
// At each Rotation one replica of the program calls mint, and the value it
// returns becomes the Secret's current Version. When it returns an error
// the Secret keeps its value and the Rotation is tried again.
func MintedBy(mint func(ctx context.Context) (string, error)) SecretOption {
	return func(s *Secret) {
		policy := s.policy()
		policy.Rotator = true
		policy.Generator = nil
		s.rotate = func(ctx context.Context, _ string) (string, error) {
			value, err := mint(ctx)
			if err == nil && value == "" {
				err = errors.New("the mint function returned no value")
			}

			return value, err
		}
	}
}

// SharedWith lets other Identities read the Secret, each written
// namespace/serviceaccount. They read it with SecretOf.
func SharedWith(readers ...models.Identity) SecretOption {
	return func(s *Secret) { s.spec.Readers = append(s.spec.Readers, readers...) }
}

// OnChange has changed called with the Secret's current Version once it is
// first read, and again with each new Version, for a program that must act
// on a new value rather than ask for it. It is called from the Client's
// background work, one call at a time.
func OnChange(changed func(models.SecretValue)) SecretOption {
	return func(s *Secret) { s.onChange = changed }
}

// policy returns the Declaration's Rotation Policy, creating it.
func (s *Secret) policy() *models.RotationPolicy {
	if s.spec.Rotation == nil {
		s.spec.Rotation = &models.RotationPolicy{}
	}

	return s.spec.Rotation
}

// Secret declares one of the program's own Secrets, and returns it. This is
// all it takes for the Secret to exist: the Client registers the Declaration
// with nidhogg, and keeps doing so until it succeeds. Only the program's
// Identity can read the Secret, unless it is SharedWith others.
//
// Without options the Secret's value is one a person writes, such as
// another company's API key: until someone has, Value returns an error.
// With RotateEvery nidhogg generates the value and replaces it on a
// schedule.
//
// Declaring the same name again returns the same Secret, and the options
// are ignored.
func (c *Client) Secret(name string, opts ...SecretOption) *Secret {
	return c.secret("", name, opts)
}

// SecretOf returns a Secret that another Identity declared and shared with
// the program (see SharedWith). Of the options, only OnChange applies.
func (c *Client) SecretOf(owner models.Identity, name string, opts ...SecretOption) *Secret {
	return c.secret(owner, name, opts)
}

func (c *Client) secret(owner models.Identity, name string, opts []SecretOption) *Secret {
	c.mu.Lock()
	defer c.mu.Unlock()

	key := models.NewSecretRef(owner, name)
	if existing, ok := c.secrets[key]; ok {
		return existing
	}

	s := &Secret{client: c, owner: owner, name: name, spec: &models.SecretSpec{}, ready: make(chan struct{})}
	for _, opt := range opts {
		opt(s)
	}
	if owner != "" {
		// Another Identity's Secret is only read: what the options said
		// about declaring and rotating it doesn't apply.
		s.spec, s.rotate = nil, nil
	}
	c.secrets[key] = s
	go s.run(c.ctx)

	return s
}

// Value returns the value of the Secret's current Version. The first call
// waits for the Secret to be read, or for ctx; later calls answer at once,
// from what the Client last read. It returns an error while the Secret has
// no value: because nidhogg can't be reached, or because nobody has written
// one yet.
func (s *Secret) Value(ctx context.Context) (string, error) {
	current, err := s.Current(ctx)
	return current.Value, err
}

// Current is Value with the Version's number and when it was written.
func (s *Secret) Current(ctx context.Context) (models.SecretValue, error) {
	select {
	case <-s.ready:
	case <-ctx.Done():
		return models.SecretValue{}, ctx.Err()
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.current.Version == 0 {
		return models.SecretValue{}, s.err
	}

	return s.current, nil
}

// Version returns an earlier Version of the Secret, with its value, asking
// nidhogg for it. Use it to keep accepting the previous Version for a while
// after a Rotation.
func (s *Secret) Version(ctx context.Context, version int64) (models.SecretValue, error) {
	return s.read(ctx, version)
}

// path is the Secret's path in the API.
func (s *Secret) path() string {
	if s.owner == "" {
		return "/v1/secrets/" + url.PathEscape(s.name)
	}

	return "/v1/identities/" + string(s.owner) + "/secrets/" + url.PathEscape(s.name)
}

func (s *Secret) read(ctx context.Context, version int64) (models.SecretValue, error) {
	path := s.path() + "/value"
	if version > 0 {
		path += "?version=" + strconv.FormatInt(version, 10)
	}

	var value models.SecretValue
	if err := s.client.do(ctx, http.MethodGet, path, nil, &value, true); err != nil {
		return models.SecretValue{}, err
	}

	return value, nil
}

// run keeps the Secret current until ctx is done.
func (s *Secret) run(ctx context.Context) {
	first := true
	for {
		err := s.sync(ctx)
		if first {
			close(s.ready)
			first = false
		}
		if err != nil && ctx.Err() == nil {
			s.client.logger.WarnContext(ctx, "Secret couldn't be brought up to date",
				"secret", s.name, "error", err)
		}

		select {
		case <-ctx.Done():
			return
		case <-s.client.clock.After(s.client.pollInterval):
		}
	}
}

// sync registers the Declaration if that is still to do, carries out a
// Rotation if one is due, and reads the current Version.
func (s *Secret) sync(ctx context.Context) error {
	err := s.syncOnce(ctx)

	s.mu.Lock()
	defer s.mu.Unlock()

	// The last good value outlives a failed read.
	s.err = err

	return err
}

func (s *Secret) syncOnce(ctx context.Context) error {
	if err := s.declare(ctx); err != nil {
		return err
	}
	if s.rotate != nil {
		if err := s.carryOutRotation(ctx); err != nil {
			// The Secret may still have a value to read.
			s.client.logger.ErrorContext(ctx, "Rotation failed", "secret", s.name, "error", err)
		}
	}

	latest, err := s.read(ctx, 0)
	if err != nil {
		if refused, ok := errors.AsType[*Error](err); ok && refused.Code == "version_not_found" {
			return fmt.Errorf("the Secret %s has no value yet: %w", s.name, err)
		}
		return err
	}

	s.mu.Lock()
	changed := latest.Version != s.current.Version
	s.current = latest
	s.mu.Unlock()

	if changed && s.onChange != nil {
		s.onChange(latest)
	}

	return nil
}

// declare registers the Declaration with nidhogg, once.
func (s *Secret) declare(ctx context.Context) error {
	s.mu.Lock()
	declared := s.declared
	s.mu.Unlock()

	if s.spec == nil || declared {
		return nil
	}
	if err := s.client.do(ctx, http.MethodPut, s.path(), s.spec, nil, true); err != nil {
		return fmt.Errorf("declare the Secret %s: %w", s.name, err)
	}

	s.mu.Lock()
	s.declared = true
	s.mu.Unlock()

	return nil
}

// carryOutRotation claims the Secret's Rotation, if one is due and no other
// replica has it, runs the program's function, and reports how it went.
func (s *Secret) carryOutRotation(ctx context.Context) error {
	var claim models.RotationClaim
	if err := s.client.do(ctx, http.MethodPost, s.path()+"/rotation", nil, &claim, true); err != nil {
		return fmt.Errorf("claim the Rotation: %w", err)
	}
	if claim.Version == 0 {
		return nil
	}

	result := models.RotationResult{Version: claim.Version}
	value, rotateErr := s.rotate(ctx, claim.Value)
	if rotateErr != nil {
		result.Error = rotateErr.Error()
	} else {
		result.Value = value
	}

	if err := s.client.do(ctx, http.MethodPut, s.path()+"/rotation", result, nil, true); err != nil {
		return errors.Join(rotateErr, fmt.Errorf("report the Rotation: %w", err))
	}

	return rotateErr
}
