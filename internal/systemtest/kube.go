package systemtest

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strings"
	"sync"

	"github.com/worldtree-industries/nidhogg/models"
)

// tokenPrefix starts the tokens a FakeKube takes as proof of an Identity.
const tokenPrefix = "sa-token:"

var _ models.Kubernetes = (*FakeKube)(nil)

// FakeKube is an in-memory Kubernetes: it takes TokenFor's tokens as proof
// of an Identity, and holds the Kubernetes Secrets written to it. It is safe
// for concurrent use.
type FakeKube struct {
	mu      sync.Mutex
	secrets map[string]models.KubernetesSecret
	// applyErr, if set, fails every ApplySecret.
	applyErr error
}

// NewFakeKube returns an empty FakeKube.
func NewFakeKube() *FakeKube {
	return &FakeKube{secrets: map[string]models.KubernetesSecret{}}
}

// ReviewToken takes a token TokenFor made as proof of its Identity, when the
// audience asked for is nidhogg's Default.
func (k *FakeKube) ReviewToken(_ context.Context, token, audience string) (models.Identity, error) {
	id, ok := strings.CutPrefix(token, tokenPrefix)
	if !ok || audience != "nidhogg" {
		return "", fmt.Errorf("%w: the fake Kubernetes rejected the token", models.ErrUnauthenticated)
	}

	return models.Identity(id), nil
}

// ApplySecret stores the Kubernetes Secret, replacing one of the same name.
func (k *FakeKube) ApplySecret(_ context.Context, secret models.KubernetesSecret) error {
	k.mu.Lock()
	defer k.mu.Unlock()

	if k.applyErr != nil {
		return k.applyErr
	}
	secret.Data = maps.Clone(secret.Data)
	k.secrets[secret.Namespace+"/"+secret.Name] = secret

	return nil
}

// FailApplies makes every ApplySecret fail, until Heal.
func (k *FakeKube) FailApplies() {
	k.mu.Lock()
	defer k.mu.Unlock()

	k.applyErr = errors.New("the fake Kubernetes is down")
}

// Heal undoes FailApplies.
func (k *FakeKube) Heal() {
	k.mu.Lock()
	defer k.mu.Unlock()

	k.applyErr = nil
}

// Secret returns the Kubernetes Secret name in namespace, and whether it
// exists.
func (k *FakeKube) Secret(namespace, name string) (models.KubernetesSecret, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()

	secret, ok := k.secrets[namespace+"/"+name]

	return secret, ok
}

// DeleteSecret deletes the Kubernetes Secret name in namespace, as someone
// with kubectl might.
func (k *FakeKube) DeleteSecret(namespace, name string) {
	k.mu.Lock()
	defer k.mu.Unlock()

	delete(k.secrets, namespace+"/"+name)
}
