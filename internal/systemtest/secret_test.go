package systemtest_test

import (
	"bytes"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/worldtree-industries/nidhogg/client"
	"github.com/worldtree-industries/nidhogg/internal/systemtest"
	"github.com/worldtree-industries/nidhogg/models"
	"github.com/worldtree-industries/nidhogg/service"
)

const (
	checkout models.Identity = "shop/checkout"
	worker   models.Identity = "shop/worker"
	stranger models.Identity = "other/stranger"
)

// putSecret declares the Admin's own Secret name through the API, shared
// with checkout.
func putSecret(t *testing.T, h *systemtest.Harness, name string, rotation *models.RotationPolicy) models.Secret {
	t.Helper()

	var secret models.Secret
	h.Must(t, http.StatusCreated, http.MethodPut, "/v1/secrets/"+name, models.SecretSpec{
		Readers:  []models.Identity{checkout},
		Rotation: rotation,
	}).Decode(t, &secret)

	return secret
}

// setValue writes the next Version of the Admin's own Secret name.
func setValue(t *testing.T, h *systemtest.Harness, name, value string) {
	t.Helper()

	h.Must(t, http.StatusCreated, http.MethodPost, "/v1/secrets/"+name+"/versions", models.NewValue{Value: value})
}

// readAs reads a Version of owner's Secret name as the Identity id: the
// current one when version is zero.
func readAs(
	t *testing.T, h *systemtest.Harness, id, owner models.Identity, name string, version int64,
) systemtest.Response {
	t.Helper()

	path := systemtest.Path(owner, name) + "/value"
	if version > 0 {
		path += "?version=" + strconv.FormatInt(version, 10)
	}

	return h.Do(t, id, http.MethodGet, path, nil)
}

// readValue reads the current Version of the Admin's Secret name as
// checkout, which it is shared with.
func readValue(t *testing.T, h *systemtest.Harness, name string) models.SecretValue {
	t.Helper()

	resp := readAs(t, h, checkout, systemtest.Admin, name, 0)
	if resp.Status != http.StatusOK {
		t.Fatalf("read %s = %d: %s", name, resp.Status, resp.Body)
	}
	var value models.SecretValue
	resp.Decode(t, &value)

	return value
}

func TestDeclaringASecretInCodeIsAllItTakes(t *testing.T) {
	h := systemtest.New(t)

	// The whole of what a developer writes.
	sessionKey := h.Client(t, checkout).Secret("session-key", client.RotateEvery(time.Hour))

	value, err := sessionKey.Value(t.Context())
	if err != nil {
		t.Fatalf("Value: %v", err)
	}
	if len(value) != models.DefaultGeneratedLength ||
		strings.Trim(value, models.AlphabetAlphanumeric.Characters()) != "" {
		t.Fatalf("the generated value %q isn't %d alphanumeric characters", value, models.DefaultGeneratedLength)
	}

	secret := h.Secret(t, checkout, "session-key")
	if secret.Owner != checkout || secret.CurrentVersion != 1 || len(secret.Readers) != 0 {
		t.Fatalf("the Secret = %+v, want checkout's, at Version 1, with no other Readers", secret)
	}

	// Another replica, or a restart, declares it again and gets the same.
	again, err := h.Client(t, checkout).Secret("session-key", client.RotateEvery(time.Hour)).Current(t.Context())
	if err != nil || again.Value != value || again.Version != 1 {
		t.Fatalf("declaring the Secret again gave Version %d, %v; want the same Version 1", again.Version, err)
	}
}

func TestASecretBelongsToTheIdentityThatDeclaredIt(t *testing.T) {
	h := systemtest.New(t)
	mine, err := h.Client(t, checkout).Secret("session-key", client.RotateEvery(time.Hour)).Value(t.Context())
	if err != nil {
		t.Fatalf("Value: %v", err)
	}

	// The same name declared by another Identity is another Secret.
	theirs, err := h.Client(t, stranger).Secret("session-key", client.RotateEvery(time.Hour)).Value(t.Context())
	if err != nil {
		t.Fatalf("Value: %v", err)
	}
	if theirs == mine {
		t.Fatal("two Identities that declared the same name share a value")
	}

	// To a stranger the Secret doesn't exist, just like one that really
	// doesn't.
	hidden := readAs(t, h, stranger, checkout, "session-key", 0)
	missing := readAs(t, h, stranger, checkout, "no-such", 0)
	if hidden.Status != http.StatusNotFound || missing.Status != http.StatusNotFound ||
		hidden.Code(t) != missing.Code(t) {
		t.Fatalf("a stranger got %d %s and %d %s, want the same 404",
			hidden.Status, hidden.Body, missing.Status, missing.Body)
	}

	// An Admin manages Secrets but doesn't read them.
	if resp := readAs(t, h, systemtest.Admin, checkout, "session-key", 0); resp.Status != http.StatusForbidden {
		t.Fatalf("an Admin who isn't a Reader got %d, want 403: %s", resp.Status, resp.Body)
	}
	if resp := readAs(t, h, "", checkout, "session-key", 0); resp.Status != http.StatusUnauthorized {
		t.Fatalf("no credential got %d, want 401: %s", resp.Status, resp.Body)
	}
}

func TestAValueOnlyAPersonHasIsWrittenByAnAdmin(t *testing.T) {
	h := systemtest.New(t)

	stripeKey := h.Client(t, checkout).Secret("stripe-key", client.Description("Stripe's live API key"))
	if _, err := stripeKey.Value(
		t.Context(),
	); !client.IsNotFound(err) ||
		!strings.Contains(err.Error(), "no value yet") {
		t.Fatalf("Value before anyone wrote one = %v, want an error saying there is no value yet", err)
	}

	h.Must(t, http.StatusCreated, http.MethodPost, systemtest.Path(checkout, "stripe-key")+"/versions",
		models.NewValue{Value: "sk_live_123"})

	// The running program picks the value up at its next look.
	h.AdvanceWith(t, systemtest.ReconcileInterval, 1)
	if value, err := stripeKey.Value(t.Context()); err != nil || value != "sk_live_123" {
		t.Fatalf("Value = %q, %v; want sk_live_123", value, err)
	}
}

func TestASecretIsSharedWithTheIdentitiesItsOwnerNames(t *testing.T) {
	h := systemtest.New(t)
	owned := h.Client(t, checkout).Secret("db-password", client.RotateEvery(time.Hour), client.SharedWith(worker))
	value, err := owned.Value(t.Context())
	if err != nil {
		t.Fatalf("Value: %v", err)
	}

	shared, err := h.Client(t, worker).SecretOf(checkout, "db-password").Value(t.Context())
	if err != nil || shared != value {
		t.Fatalf("the Reader's Value = %v; want the Owner's value", err)
	}
	if _, err = h.Client(t, stranger).SecretOf(checkout, "db-password").Value(t.Context()); !client.IsNotFound(err) {
		t.Fatalf("a stranger's Value = %v, want not found", err)
	}

	// A Reader reads, and nothing more.
	if resp := h.Do(
		t,
		worker,
		http.MethodPost,
		systemtest.Path(checkout, "db-password")+"/rotate",
		nil,
	); resp.Status != http.StatusForbidden {
		t.Fatalf("a Reader rotating the Secret = %d, want 403", resp.Status)
	}
}

func TestOnlyTheOwnerAndAdminsManageASecret(t *testing.T) {
	h := systemtest.New(t)
	if _, err := h.Client(t, checkout).
		Secret("session-key", client.RotateEvery(time.Hour)).
		Value(t.Context()); err != nil {
		t.Fatalf("Value: %v", err)
	}
	path := systemtest.Path(checkout, "session-key")

	for name, req := range map[string]struct {
		method, path string
		body         any
	}{
		"declare":   {http.MethodPut, path, models.SecretSpec{Readers: []models.Identity{stranger}}},
		"describe":  {http.MethodGet, path, nil},
		"set value": {http.MethodPost, path + "/versions", models.NewValue{Value: "x"}},
		"rotate":    {http.MethodPost, path + "/rotate", nil},
		"delete":    {http.MethodDelete, path, nil},
		"list all":  {http.MethodGet, "/v1/secrets?all=true", nil},
		"put sync": {http.MethodPut, "/v1/syncs/shop/db",
			models.SyncSpec{Data: map[string]models.SecretRef{"key": "shop/checkout/session-key"}}},
		"list syncs":  {http.MethodGet, "/v1/syncs", nil},
		"delete sync": {http.MethodDelete, "/v1/syncs/shop/db", nil},
	} {
		t.Run(name, func(t *testing.T) {
			if resp := h.Do(t, stranger, req.method, req.path, req.body); resp.Status != http.StatusForbidden {
				t.Fatalf("%s %s as a stranger = %d, want 403: %s", req.method, req.path, resp.Status, resp.Body)
			}
			if resp := h.Do(t, "", req.method, req.path, req.body); resp.Status != http.StatusUnauthorized {
				t.Fatalf("%s %s with no credential = %d, want 401: %s", req.method, req.path, resp.Status, resp.Body)
			}
		})
	}

	// The Owner and an Admin both may. Each sees its own Secrets listed; an
	// Admin can ask for everyone's.
	h.Must(t, http.StatusOK, http.MethodGet, path, nil)
	for name, tc := range map[string]struct {
		as   models.Identity
		path string
		want int
	}{
		"the Owner's own":   {checkout, "/v1/secrets", 1},
		"a stranger's own":  {stranger, "/v1/secrets", 0},
		"an Admin's own":    {systemtest.Admin, "/v1/secrets", 0},
		"an Admin's of all": {systemtest.Admin, "/v1/secrets?all=true", 1},
	} {
		t.Run(name, func(t *testing.T) {
			var listed struct {
				Secrets []models.Secret `json:"secrets"`
			}
			resp := h.Do(t, tc.as, http.MethodGet, tc.path, nil)
			resp.Decode(t, &listed)
			if resp.Status != http.StatusOK || len(listed.Secrets) != tc.want {
				t.Fatalf(
					"GET %s = %d with %d Secrets, want 200 with %d",
					tc.path,
					resp.Status,
					len(listed.Secrets),
					tc.want,
				)
			}
		})
	}
	if resp := h.Do(
		t,
		checkout,
		http.MethodDelete,
		"/v1/secrets/session-key",
		nil,
	); resp.Status != http.StatusNoContent {
		t.Fatalf("the Owner deleting its Secret = %d, want 204", resp.Status)
	}
}

func TestValuesAreEncryptedAtRest(t *testing.T) {
	h := systemtest.New(t)
	putSecret(t, h, "db-password", nil)
	setValue(t, h, "db-password", "hunter2-is-a-long-enough-needle")

	var ciphertext, wrappedKey []byte
	var rootKeyID string
	if err := h.Pool.Raw().QueryRow(t.Context(),
		"SELECT ciphertext, wrapped_key, root_key_id FROM secret_versions",
	).Scan(&ciphertext, &wrappedKey, &rootKeyID); err != nil {
		t.Fatalf("read the stored Version: %v", err)
	}
	if bytes.Contains(ciphertext, []byte("hunter2")) {
		t.Fatal("the stored Version holds the value in the clear")
	}
	if rootKeyID != "test" || len(wrappedKey) == 0 {
		t.Fatalf("the Data Key is wrapped by %q (%d bytes), want by the Root Key test", rootKeyID, len(wrappedKey))
	}
}

func TestOlderVersionsStayReadableUntilTheyAreDeleted(t *testing.T) {
	h := systemtest.New(t)
	putSecret(t, h, "db-password", nil)
	setValue(t, h, "db-password", "one")
	setValue(t, h, "db-password", "two")

	// The client reads an earlier Version on request.
	shared := h.Client(t, checkout).SecretOf(systemtest.Admin, "db-password")
	previous, err := shared.Version(t.Context(), 1)
	if err != nil || previous.Value != "one" {
		t.Fatalf("Version 1 = %q, %v; want one", previous.Value, err)
	}
	current, err := shared.Current(t.Context())
	if err != nil || current.Value != "two" || current.Version != 2 {
		t.Fatalf("the current Version = %q at %d, %v; want two at 2", current.Value, current.Version, err)
	}

	// Writing more Versions than are kept deletes the oldest.
	for v := 3; v <= service.VersionsKept+1; v++ {
		setValue(t, h, "db-password", "value-"+strconv.Itoa(v))
	}
	if _, err = shared.Version(t.Context(), 1); !client.IsNotFound(err) {
		t.Fatalf("Version 1 after %d Versions = %v, want not found", service.VersionsKept+1, err)
	}
	if _, err = shared.Version(t.Context(), 2); err != nil {
		t.Fatalf("Version 2 after %d Versions: %v", service.VersionsKept+1, err)
	}
}

func TestInvalidSecretsAreRejected(t *testing.T) {
	h := systemtest.New(t)

	for name, tc := range map[string]struct {
		path string
		spec models.SecretSpec
	}{
		"bad name":   {"/v1/secrets/Not_Valid!", models.SecretSpec{}},
		"bad reader": {"/v1/secrets/ok", models.SecretSpec{Readers: []models.Identity{"no-namespace"}}},
		"no source":  {"/v1/secrets/ok", models.SecretSpec{Rotation: &models.RotationPolicy{Interval: hour}}},
		"short interval": {"/v1/secrets/ok", models.SecretSpec{Rotation: &models.RotationPolicy{
			Interval: 1, Generator: &models.Generator{},
		}}},
		"short generated value": {"/v1/secrets/ok", models.SecretSpec{Rotation: &models.RotationPolicy{
			Interval: hour, Generator: &models.Generator{Length: 4},
		}}},
	} {
		t.Run(name, func(t *testing.T) {
			h.Must(t, http.StatusUnprocessableEntity, http.MethodPut, tc.path, tc.spec)
		})
	}

	putSecret(t, h, "db-password", nil)
	h.Must(t, http.StatusUnprocessableEntity, http.MethodPost, "/v1/secrets/db-password/versions",
		models.NewValue{})
	h.Must(t, http.StatusNotFound, http.MethodPost, "/v1/secrets/no-such/versions", models.NewValue{Value: "x"})
}

func TestADeletedSecretIsGone(t *testing.T) {
	h := systemtest.New(t)
	putSecret(t, h, "db-password", nil)
	setValue(t, h, "db-password", "hunter2")

	h.Must(t, http.StatusNoContent, http.MethodDelete, "/v1/secrets/db-password", nil)
	h.Must(t, http.StatusNotFound, http.MethodGet, "/v1/secrets/db-password", nil)
	h.Must(t, http.StatusNotFound, http.MethodDelete, "/v1/secrets/db-password", nil)

	var versions int
	if err := h.Pool.Raw().QueryRow(t.Context(), "SELECT count(*) FROM secret_versions").Scan(&versions); err != nil {
		t.Fatal(err)
	}
	if versions != 0 {
		t.Fatalf("%d Versions are left after deleting their Secret", versions)
	}
}
