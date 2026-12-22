package models

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// DefaultSyncType is the type of the Kubernetes Secret a Sync writes unless
// it names another.
const DefaultSyncType = "Opaque"

// Sync is a Kubernetes Secret that nidhogg keeps equal to the current
// Versions of the Secrets it names.
type Sync struct {
	// Namespace and Name are the Kubernetes Secret's.
	Namespace string `json:"namespace"`
	Name      string `json:"name"`
	// Type is the Kubernetes Secret's type.
	Type string `json:"type"`
	// Data maps each key of the Kubernetes Secret to the Secret whose
	// current Version it holds.
	Data      map[string]SecretRef `json:"data"`
	CreatedAt time.Time            `json:"created_at"`
	UpdatedAt time.Time            `json:"updated_at"`
	// SyncedAt is when the Kubernetes Secret was last written successfully.
	SyncedAt *time.Time `json:"synced_at,omitempty"`
	// Error is why the last write failed. It is empty once one succeeds.
	Error string `json:"error,omitempty"`
}

// SyncSpec is what an Admin says about a Sync.
type SyncSpec struct {
	// Type is the Kubernetes Secret's type. Empty means DefaultSyncType.
	Type string               `json:"type,omitempty"`
	Data map[string]SecretRef `json:"data"`
}

var (
	syncKeyPattern  = regexp.MustCompile(`^[-._a-zA-Z0-9]+$`)
	syncTypePattern = regexp.MustCompile(`^[a-zA-Z0-9]([-._/a-zA-Z0-9]*[a-zA-Z0-9])?$`)
)

// Check reports whether the spec is valid.
func (s SyncSpec) Check() error {
	if s.Type != "" && !syncTypePattern.MatchString(s.Type) {
		return fmt.Errorf("%q isn't a Kubernetes Secret type", s.Type)
	}
	if len(s.Data) == 0 {
		return errors.New("a Sync needs at least one key in data")
	}
	for key, secret := range s.Data {
		if len(key) > maxNameLength || !syncKeyPattern.MatchString(key) {
			return fmt.Errorf("the key %q must be letters, digits, '-', '_' and '.'", key)
		}
		if _, _, err := secret.Split(); err != nil {
			return fmt.Errorf("key %q: %w", key, err)
		}
	}

	return nil
}

// SecretRef names a Secret of any Owner, written
// "namespace/serviceaccount/name": the Owner's Identity, then the Secret's
// name.
type SecretRef string

// NewSecretRef returns the SecretRef of the Secret name of owner.
func NewSecretRef(owner Identity, name string) SecretRef {
	return SecretRef(string(owner) + "/" + name)
}

// Split returns the Owner and the name r is made of, or an error if it
// isn't written "namespace/serviceaccount/name".
func (r SecretRef) Split() (Identity, string, error) {
	cut := strings.LastIndex(string(r), "/")
	if cut < 0 {
		return "", "", fmt.Errorf("the Secret %q must be written namespace/serviceaccount/name", string(r))
	}
	owner, name := Identity(r[:cut]), string(r[cut+1:])
	if err := owner.Check(); err != nil {
		return "", "", fmt.Errorf("the Secret %q must be written namespace/serviceaccount/name", string(r))
	}
	if err := CheckName("Secret", name); err != nil {
		return "", "", err
	}

	return owner, name, nil
}

// KubernetesSecret is a Kubernetes Secret as nidhogg writes it.
type KubernetesSecret struct {
	Namespace string
	Name      string
	Type      string
	Data      map[string][]byte
}

// Kubernetes is the part of the Kubernetes API nidhogg uses.
type Kubernetes interface {
	// ReviewToken returns the Identity a service account token proves, which
	// must have been issued for audience. It returns an error wrapping
	// ErrUnauthenticated when the token proves none.
	ReviewToken(ctx context.Context, token, audience string) (Identity, error)
	// ApplySecret creates the Kubernetes Secret, or makes the existing one
	// equal to it.
	ApplySecret(ctx context.Context, secret KubernetesSecret) error
}

// Clock tells the time and waits. nidhogg-server and the client are given
// one, so tests can drive Rotation and polling without sleeping.
type Clock interface {
	// Now returns the current time.
	Now() time.Time
	// After returns a channel that receives the time once d has passed.
	After(d time.Duration) <-chan time.Time
}
