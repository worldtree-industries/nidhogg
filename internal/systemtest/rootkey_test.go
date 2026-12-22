package systemtest_test

import (
	"net/http"
	"testing"

	"github.com/worldtree-industries/nidhogg/internal/systemtest"
	"github.com/worldtree-industries/nidhogg/models"
	"github.com/worldtree-industries/nidhogg/service"
)

func TestTheRootKeyIsReplacedWithoutLosingAnything(t *testing.T) {
	h := systemtest.New(t)
	putSecret(t, h, "db-password", nil)
	setValue(t, h, "db-password", "hunter2")
	// A Rotation in progress has a generated value waiting, sealed too.
	h.Do(t, checkout, http.MethodPut, "/v1/secrets/rotating", models.SecretSpec{
		Rotation: &models.RotationPolicy{Interval: hour, Generator: &models.Generator{}, Rotator: true},
	})
	claimed, status := claim(t, h, "rotating")
	if status != http.StatusOK {
		t.Fatalf("claim = %d, want 200", status)
	}

	// Step one: the new Root Key goes first, with the old one still there.
	h.Restart(t, systemtest.RootKey("new", 2)+","+systemtest.RootKey("test", 1))

	var stale int
	if err := h.Pool.Raw().QueryRow(t.Context(), `
		SELECT (SELECT count(*) FROM secret_versions WHERE root_key_id <> 'new')
		     + (SELECT count(*) FROM secrets WHERE pending_root_key_id <> 'new')
		     + (SELECT count(*) FROM signing_keys WHERE root_key_id <> 'new')`).Scan(&stale); err != nil {
		t.Fatal(err)
	}
	if stale != 0 {
		t.Fatalf("%d sealed values are still under the old Root Key", stale)
	}

	// Step two: the old Root Key is taken out.
	h.Restart(t, systemtest.RootKey("new", 2))

	if got := readValue(t, h, "db-password"); got.Value != "hunter2" {
		t.Fatalf("after replacing the Root Key the value = %q, want hunter2", got.Value)
	}
	if _, err := h.Client(t, checkout).Token(t.Context(), "billing"); err != nil {
		t.Fatalf("Token after replacing the Root Key: %v", err)
	}
	h.Clock.Advance(service.RotationClaimTTL)
	if again, _ := claim(t, h, "rotating"); again != claimed {
		t.Fatal("the value waiting for the Rotation in progress was lost")
	}
}

func TestTheServerWontStartWithoutTheRootKeyThatSealedItsValues(t *testing.T) {
	h := systemtest.New(t)
	putSecret(t, h, "db-password", nil)
	setValue(t, h, "db-password", "hunter2")

	if err := h.TryStart(t, systemtest.RootKey("other", 9)); err == nil {
		t.Fatal("the server started with a Root Key that can't open its values")
	}
	// The right ID with the wrong key is no better.
	if err := h.TryStart(t, systemtest.RootKey("new", 9)+","+systemtest.RootKey("test", 9)); err == nil {
		t.Fatal("the server started with the wrong key under the right ID")
	}

	if err := h.TryStart(t, systemtest.RootKey("test", 9)); err == nil {
		t.Fatal("the server started with the wrong key as its only Root Key")
	}

	// The failed starts changed nothing.
	if got := readValue(t, h, "db-password"); got.Value != "hunter2" {
		t.Fatalf("the value = %q, want hunter2", got.Value)
	}
}
