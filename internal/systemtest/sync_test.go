package systemtest_test

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/worldtree-industries/nidhogg/internal/systemtest"
	"github.com/worldtree-industries/nidhogg/models"
)

// mine is the SecretRef of the Admin's own Secret name.
func mine(name string) models.SecretRef {
	return models.NewSecretRef(systemtest.Admin, name)
}

func putSync(t *testing.T, h *systemtest.Harness, path string, data map[string]models.SecretRef) models.Sync {
	t.Helper()

	var sync models.Sync
	h.Must(t, http.StatusCreated, http.MethodPut, "/v1/syncs/"+path, models.SyncSpec{Data: data}).Decode(t, &sync)

	return sync
}

func kubeValue(t *testing.T, h *systemtest.Harness, name, key string) string {
	const namespace = "shop"

	t.Helper()

	secret, ok := h.Kube.Secret(namespace, name)
	if !ok {
		t.Fatalf("the Kubernetes Secret %s/%s doesn't exist", namespace, name)
	}

	return string(secret.Data[key])
}

func TestASyncWritesAKubernetesSecret(t *testing.T) {
	h := systemtest.New(t)
	putSecret(t, h, "db-user", nil)
	setValue(t, h, "db-user", "app")
	putSecret(t, h, "db-password", nil)
	setValue(t, h, "db-password", "hunter2")

	sync := putSync(
		t,
		h,
		"shop/db",
		map[string]models.SecretRef{"username": mine("db-user"), "password": mine("db-password")},
	)
	if sync.SyncedAt == nil || sync.Error != "" || sync.Type != models.DefaultSyncType {
		t.Fatalf("the Sync = %+v, want synced at once, with no error, as an Opaque Secret", sync)
	}

	secret, ok := h.Kube.Secret("shop", "db")
	if !ok || secret.Type != "Opaque" || len(secret.Data) != 2 ||
		string(secret.Data["username"]) != "app" || string(secret.Data["password"]) != "hunter2" {
		t.Fatalf("the Kubernetes Secret = %+v, want username app and password hunter2", secret)
	}

	// A new Version reaches the Kubernetes Secret as it is written.
	setValue(t, h, "db-password", "hunter3")
	if got := kubeValue(t, h, "db", "password"); got != "hunter3" {
		t.Fatalf("after a new Version the Kubernetes Secret's password = %q, want hunter3", got)
	}
}

func TestARotationReachesTheKubernetesSecret(t *testing.T) {
	h := systemtest.New(t)
	putSecret(t, h, "api-key", generated())
	putSync(t, h, "shop/api", map[string]models.SecretRef{"key": mine("api-key")})

	first := readValue(t, h, "api-key").Value
	if got := kubeValue(t, h, "api", "key"); got != first {
		t.Fatal("the Kubernetes Secret doesn't hold the generated value")
	}

	h.Advance(t, time.Hour)
	second := readValue(t, h, "api-key").Value
	if got := kubeValue(t, h, "api", "key"); got != second || second == first {
		t.Fatal("the Kubernetes Secret doesn't hold the rotated value")
	}
}

func TestADriftedKubernetesSecretIsRepaired(t *testing.T) {
	h := systemtest.New(t)
	putSecret(t, h, "db-password", nil)
	setValue(t, h, "db-password", "hunter2")
	putSync(t, h, "shop/db", map[string]models.SecretRef{"password": mine("db-password")})

	h.Kube.DeleteSecret("shop", "db")
	h.Advance(t, systemtest.ReconcileInterval)

	if got := kubeValue(t, h, "db", "password"); got != "hunter2" {
		t.Fatalf("the repaired Kubernetes Secret's password = %q, want hunter2", got)
	}
}

func TestAFailedSyncSaysWhyAndIsTriedAgain(t *testing.T) {
	h := systemtest.New(t)
	putSecret(t, h, "db-password", nil)
	setValue(t, h, "db-password", "hunter2")

	h.Kube.FailApplies()
	sync := putSync(t, h, "shop/db", map[string]models.SecretRef{"password": mine("db-password")})
	if sync.SyncedAt != nil || !strings.Contains(sync.Error, "down") {
		t.Fatalf("the Sync = %+v, want unsynced with the reason", sync)
	}

	h.Kube.Heal()
	h.Advance(t, systemtest.ReconcileInterval)

	var listed struct {
		Syncs []models.Sync `json:"syncs"`
	}
	h.Must(t, http.StatusOK, http.MethodGet, "/v1/syncs", nil).Decode(t, &listed)
	if len(listed.Syncs) != 1 || listed.Syncs[0].SyncedAt == nil || listed.Syncs[0].Error != "" {
		t.Fatalf("the Syncs = %+v, want the one synced with no error", listed.Syncs)
	}
	if got := kubeValue(t, h, "db", "password"); got != "hunter2" {
		t.Fatalf("the Kubernetes Secret's password = %q, want hunter2", got)
	}
}

func TestASyncNamesOnlySecretsThatExist(t *testing.T) {
	h := systemtest.New(t)

	h.Must(t, http.StatusUnprocessableEntity, http.MethodPut, "/v1/syncs/shop/db",
		models.SyncSpec{Data: map[string]models.SecretRef{"password": mine("no-such")}})
	h.Must(t, http.StatusUnprocessableEntity, http.MethodPut, "/v1/syncs/shop/db", models.SyncSpec{})
	h.Must(t, http.StatusUnprocessableEntity, http.MethodPut, "/v1/syncs/shop/db",
		models.SyncSpec{Data: map[string]models.SecretRef{"password": "no-owner"}})

	// A Secret with no value yet can be named: the Sync waits for it.
	putSecret(t, h, "db-password", nil)
	sync := putSync(t, h, "shop/db", map[string]models.SecretRef{"password": mine("db-password")})
	if sync.SyncedAt != nil || !strings.Contains(sync.Error, "has no value") {
		t.Fatalf("the Sync = %+v, want unsynced because the Secret has no value", sync)
	}
	if _, ok := h.Kube.Secret("shop", "db"); ok {
		t.Fatal("a Kubernetes Secret was written without a value")
	}

	setValue(t, h, "db-password", "hunter2")
	if got := kubeValue(t, h, "db", "password"); got != "hunter2" {
		t.Fatalf("the Kubernetes Secret's password = %q, want hunter2", got)
	}
}

func TestASecretNamedByASyncCantBeDeleted(t *testing.T) {
	h := systemtest.New(t)
	putSecret(t, h, "db-password", nil)
	setValue(t, h, "db-password", "hunter2")
	putSync(t, h, "shop/db", map[string]models.SecretRef{"password": mine("db-password")})

	resp := h.Must(t, http.StatusConflict, http.MethodDelete, "/v1/secrets/db-password", nil)
	if !strings.Contains(string(resp.Body), "shop/db") {
		t.Fatalf("the conflict doesn't name the Sync: %s", resp.Body)
	}

	// Deleting the Sync leaves the Kubernetes Secret, and frees the Secret.
	h.Must(t, http.StatusNoContent, http.MethodDelete, "/v1/syncs/shop/db", nil)
	if _, ok := h.Kube.Secret("shop", "db"); !ok {
		t.Fatal("deleting the Sync deleted the Kubernetes Secret")
	}
	h.Must(t, http.StatusNoContent, http.MethodDelete, "/v1/secrets/db-password", nil)
	h.Must(t, http.StatusNotFound, http.MethodDelete, "/v1/syncs/shop/db", nil)
}
