package systemtest_test

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/worldtree-industries/nidhogg/client"
	"github.com/worldtree-industries/nidhogg/internal/systemtest"
	"github.com/worldtree-industries/nidhogg/models"
	"github.com/worldtree-industries/nidhogg/service"
)

const hour = models.Duration(time.Hour)

func generated() *models.RotationPolicy {
	return &models.RotationPolicy{Interval: hour, Generator: &models.Generator{Length: 40}}
}

func TestAGeneratedSecretIsRotatedEveryInterval(t *testing.T) {
	h := systemtest.New(t)

	secret := putSecret(t, h, "api-key", generated())
	if secret.CurrentVersion != 1 {
		t.Fatalf("a generated Secret's first Version = %d, want 1 at once", secret.CurrentVersion)
	}
	if want := systemtest.Epoch.Add(time.Hour); secret.NextRotationAt == nil || !secret.NextRotationAt.Equal(want) {
		t.Fatalf("the next Rotation is at %v, want %v", secret.NextRotationAt, want)
	}
	first := readValue(t, h, "api-key")
	if len(first.Value) != 40 || strings.Trim(first.Value, models.AlphabetAlphanumeric.Characters()) != "" {
		t.Fatalf("the generated value %q isn't 40 alphanumeric characters", first.Value)
	}

	// Before the interval has passed, nothing changes.
	h.Advance(t, 59*time.Minute)
	if got := readValue(t, h, "api-key"); got.Version != 1 || got.Value != first.Value {
		t.Fatalf("after 59 minutes the Secret is at Version %d, want still 1", got.Version)
	}

	h.Advance(t, time.Minute)
	second := readValue(t, h, "api-key")
	if second.Version != 2 || second.Value == first.Value {
		t.Fatalf("after the interval the Secret is at Version %d with the same value: %t; want a new Version 2",
			second.Version, second.Value == first.Value)
	}
	if !second.CreatedAt.Equal(systemtest.Epoch.Add(time.Hour)) {
		t.Fatalf("Version 2 was written at %v, want %v", second.CreatedAt, systemtest.Epoch.Add(time.Hour))
	}

	// The previous Version is still there, for consumers that haven't moved.
	var previous models.SecretValue
	readAs(t, h, checkout, systemtest.Admin, "api-key", 1).Decode(t, &previous)
	if previous.Value != first.Value {
		t.Fatal("Version 1 after the Rotation isn't the first value")
	}
}

func TestAnAdminRotatesASecretNow(t *testing.T) {
	h := systemtest.New(t)
	putSecret(t, h, "api-key", generated())
	first := readValue(t, h, "api-key")

	h.Clock.Advance(10 * time.Minute)
	var secret models.Secret
	h.Must(t, http.StatusOK, http.MethodPost, "/v1/secrets/api-key/rotate", nil).Decode(t, &secret)

	if secret.CurrentVersion != 2 || readValue(t, h, "api-key").Value == first.Value {
		t.Fatalf("after rotating now the Secret is at Version %d, want a new Version 2", secret.CurrentVersion)
	}
	// The interval starts again from the Rotation.
	if want := systemtest.Epoch.Add(70 * time.Minute); !secret.NextRotationAt.Equal(want) {
		t.Fatalf("the next Rotation is at %v, want %v", secret.NextRotationAt, want)
	}

	putSecret(t, h, "static", nil)
	h.Must(t, http.StatusUnprocessableEntity, http.MethodPost, "/v1/secrets/static/rotate", nil)
}

func TestWritingAValueRestartsTheInterval(t *testing.T) {
	h := systemtest.New(t)
	putSecret(t, h, "api-key", generated())

	h.Clock.Advance(30 * time.Minute)
	setValue(t, h, "api-key", "written-by-hand")

	h.Advance(t, 59*time.Minute)
	if got := readValue(t, h, "api-key"); got.Value != "written-by-hand" {
		t.Fatalf("the written value was rotated away %s after it was written", 59*time.Minute)
	}
	h.Advance(t, time.Minute)
	if got := readValue(t, h, "api-key"); got.Version != 3 {
		t.Fatalf("an interval after the written value the Secret is at Version %d, want 3", got.Version)
	}
}

func TestGivingASecretARotationPolicyLaterGeneratesItsFirstValue(t *testing.T) {
	h := systemtest.New(t)
	putSecret(t, h, "api-key", nil)

	var secret models.Secret
	h.Must(t, http.StatusOK, http.MethodPut, "/v1/secrets/api-key", models.SecretSpec{
		Readers:  []models.Identity{checkout},
		Rotation: generated(),
	}).Decode(t, &secret)
	if secret.CurrentVersion != 1 {
		t.Fatalf("the Secret is at Version %d after being given a generator, want 1", secret.CurrentVersion)
	}

	// Taking the Rotation Policy away stops Rotation.
	var static models.Secret
	h.Must(t, http.StatusOK, http.MethodPut, "/v1/secrets/api-key", models.SecretSpec{
		Readers: []models.Identity{checkout},
	}).Decode(t, &static)
	if static.Rotation != nil || static.NextRotationAt != nil {
		t.Fatalf("a Secret whose Rotation Policy was taken away has the policy %v, next rotated at %v",
			static.Rotation, static.NextRotationAt)
	}
	h.Advance(t, 2*time.Hour)
	if got := readValue(t, h, "api-key"); got.Version != 1 {
		t.Fatalf("a Secret without a Rotation Policy was rotated to Version %d", got.Version)
	}
}

func TestDeclaringASecretAgainLeavesItsScheduleAlone(t *testing.T) {
	h := systemtest.New(t)
	putSecret(t, h, "api-key", generated())

	// A restart of its Owner, half an interval in, declares it again.
	h.Clock.Advance(30 * time.Minute)
	var again models.Secret
	h.Must(t, http.StatusOK, http.MethodPut, "/v1/secrets/api-key", models.SecretSpec{
		Readers:  []models.Identity{checkout},
		Rotation: generated(),
	}).Decode(t, &again)

	if want := systemtest.Epoch.Add(time.Hour); again.CurrentVersion != 1 || !again.NextRotationAt.Equal(want) {
		t.Fatalf("declared again, the Secret is at Version %d, next rotated at %v; want 1 and %v",
			again.CurrentVersion, again.NextRotationAt, want)
	}
}

// rotator is the function a program passes to AppliedBy or MintedBy, with a
// record of what it was called with.
type rotator struct {
	mu     sync.Mutex
	values []string
	// fail makes the next calls return an error.
	fail bool
}

func (r *rotator) apply(_ context.Context, value string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.values = append(r.values, value)
	if r.fail {
		return errors.New("the database is down")
	}

	return nil
}

func (r *rotator) mint(context.Context) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.fail {
		return "", errors.New("the registry is down")
	}
	r.values = append(r.values, "minted-"+strconv.Itoa(len(r.values)+1))

	return r.values[len(r.values)-1], nil
}

func (r *rotator) setFail(fail bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.fail = fail
}

func (r *rotator) calls() []string {
	r.mu.Lock()
	defer r.mu.Unlock()

	return slices.Clone(r.values)
}

func TestTheOwnerPutsEachNewValueIntoEffect(t *testing.T) {
	h := systemtest.New(t)
	var db rotator

	password := h.Client(t, checkout).Secret("db-password",
		client.RotateEvery(time.Hour), client.AppliedBy(db.apply))

	// The first value is applied before anyone can read it.
	first, err := password.Value(t.Context())
	if err != nil {
		t.Fatalf("Value: %v", err)
	}
	if calls := db.calls(); len(calls) != 1 || calls[0] != first {
		t.Fatalf("apply was called with %d values, want once with the Secret's value", len(calls))
	}

	// Nothing happens until the interval has passed.
	h.AdvanceWith(t, 59*time.Minute, 1)
	if calls := db.calls(); len(calls) != 1 {
		t.Fatalf("apply was called %d times before the interval passed, want once", len(calls))
	}

	h.AdvanceWith(t, time.Minute, 1)
	second, err := password.Current(t.Context())
	if err != nil {
		t.Fatalf("Current: %v", err)
	}
	if calls := db.calls(); len(calls) != 2 || calls[1] != second.Value || second.Version != 2 ||
		second.Value == first {
		t.Fatalf("after the interval apply was called %d times and the Secret is at Version %d; "+
			"want a second call with the new Version 2's value", len(calls), second.Version)
	}
}

func TestTheOwnerSuppliesEachNewValue(t *testing.T) {
	h := systemtest.New(t)
	var registry rotator

	token := h.Client(t, checkout).Secret("robot-token",
		client.RotateEvery(time.Hour), client.MintedBy(registry.mint))

	if value, err := token.Value(t.Context()); err != nil || value != "minted-1" {
		t.Fatalf("Value = %q, %v; want minted-1", value, err)
	}
	h.AdvanceWith(t, time.Hour, 1)
	if value, err := token.Value(t.Context()); err != nil || value != "minted-2" {
		t.Fatalf("Value after the interval = %q, %v; want minted-2", value, err)
	}
}

func TestAFailedRotationKeepsTheValueAndIsTriedAgainWithTheSameOne(t *testing.T) {
	h := systemtest.New(t)
	var db rotator
	password := h.Client(t, checkout).Secret("db-password",
		client.RotateEvery(time.Hour), client.AppliedBy(db.apply))
	first, err := password.Value(t.Context())
	if err != nil {
		t.Fatalf("Value: %v", err)
	}

	db.setFail(true)
	h.AdvanceWith(t, time.Hour, 1)

	secret := h.Secret(t, checkout, "db-password")
	if value, _ := password.Value(t.Context()); secret.CurrentVersion != 1 || value != first {
		t.Fatalf("a failed Rotation left the Secret at Version %d, want the value kept at 1", secret.CurrentVersion)
	}
	if !strings.Contains(secret.RotationError, "the database is down") {
		t.Fatalf("the Secret's Rotation error = %q, want the rotator's", secret.RotationError)
	}
	retryAt := systemtest.Epoch.Add(time.Hour + service.RotationRetryDelay)
	if !secret.NextRotationAt.Equal(retryAt) {
		t.Fatalf("the failed Rotation is tried again at %v, want %v", secret.NextRotationAt, retryAt)
	}

	db.setFail(false)
	h.AdvanceWith(t, service.RotationRetryDelay, 1)

	// The database may have taken the value before it failed, so the same
	// one is offered again, not a new one.
	calls := db.calls()
	if len(calls) != 3 || calls[2] != calls[1] {
		t.Fatalf("apply was called with %d values; want a third call with the value that failed", len(calls))
	}
	secret = h.Secret(t, checkout, "db-password")
	value, _ := password.Value(t.Context())
	if secret.CurrentVersion != 2 || secret.RotationError != "" || value != calls[2] {
		t.Fatalf("after the rotator recovered the Secret is at Version %d with the error %q; want 2 and none",
			secret.CurrentVersion, secret.RotationError)
	}
}

// claim claims the Rotation of checkout's Secret name, as its client does.
func claim(t *testing.T, h *systemtest.Harness, name string) (models.RotationClaim, int) {
	t.Helper()

	resp := h.Do(t, checkout, http.MethodPost, "/v1/secrets/"+name+"/rotation", nil)
	var claimed models.RotationClaim
	if resp.Status == http.StatusOK {
		resp.Decode(t, &claimed)
	}

	return claimed, resp.Status
}

func TestAClaimedRotationIsOneReplicasUntilItLapses(t *testing.T) {
	h := systemtest.New(t)
	h.Do(t, checkout, http.MethodPut, "/v1/secrets/db-password", models.SecretSpec{
		Rotation: &models.RotationPolicy{Interval: hour, Generator: &models.Generator{}, Rotator: true},
	})

	// A Secret with no value is due at once. One replica gets the Rotation.
	first, status := claim(t, h, "db-password")
	if status != http.StatusOK || first.Version != 1 || first.Value == "" {
		t.Fatalf("the first claim = %d %+v, want Version 1 with a generated value", status, first)
	}
	if _, status = claim(t, h, "db-password"); status != http.StatusNoContent {
		t.Fatalf("a second replica's claim = %d, want 204 while the first has it", status)
	}

	// That replica dies after applying the value. The Rotation is handed out
	// again with the same value, so what was applied isn't lost.
	h.Clock.Advance(service.RotationClaimTTL)
	second, status := claim(t, h, "db-password")
	if status != http.StatusOK || second != first {
		t.Fatalf("the claim after the first lapsed = %d, want the same Version and value", status)
	}

	finish := func(result models.RotationResult) systemtest.Response {
		return h.Do(t, checkout, http.MethodPut, "/v1/secrets/db-password/rotation", result)
	}
	if resp := finish(models.RotationResult{Version: 7}); resp.Status != http.StatusConflict {
		t.Fatalf("a result for another Version = %d, want 409: %s", resp.Status, resp.Body)
	}
	if resp := finish(models.RotationResult{Version: 1}); resp.Status != http.StatusOK {
		t.Fatalf("the result = %d, want 200: %s", resp.Status, resp.Body)
	}
	var value models.SecretValue
	readAs(t, h, checkout, checkout, "db-password", 0).Decode(t, &value)
	if value.Value != first.Value || value.Version != 1 {
		t.Fatalf("the Secret is at Version %d, want 1 with the claimed value", value.Version)
	}

	// It is over: a late result changes nothing, and nothing is due.
	if resp := finish(models.RotationResult{Version: 1}); resp.Status != http.StatusConflict {
		t.Fatalf("a second result = %d, want 409", resp.Status)
	}
	if _, status = claim(t, h, "db-password"); status != http.StatusNoContent {
		t.Fatalf("a claim with nothing due = %d, want 204", status)
	}
}

func TestOnlyASecretWithARotatorIsClaimed(t *testing.T) {
	h := systemtest.New(t)
	h.Do(t, checkout, http.MethodPut, "/v1/secrets/session-key", models.SecretSpec{Rotation: generated()})

	if _, status := claim(t, h, "session-key"); status != http.StatusUnprocessableEntity {
		t.Fatalf("claiming a Secret nidhogg rotates by itself = %d, want 422", status)
	}
	if _, status := claim(t, h, "no-such"); status != http.StatusNotFound {
		t.Fatalf("claiming a Secret that doesn't exist = %d, want 404", status)
	}
}

func TestRotatingNowMakesTheOwnerRotate(t *testing.T) {
	h := systemtest.New(t)
	var db rotator
	password := h.Client(t, checkout).Secret("db-password",
		client.RotateEvery(time.Hour), client.AppliedBy(db.apply))
	if _, err := password.Value(t.Context()); err != nil {
		t.Fatalf("Value: %v", err)
	}

	// An Admin asks, say after a leak. The Owner rotates at its next look.
	h.Must(t, http.StatusOK, http.MethodPost, systemtest.Path(checkout, "db-password")+"/rotate", nil)
	h.AdvanceWith(t, systemtest.ReconcileInterval, 1)

	current, err := password.Current(t.Context())
	if err != nil || current.Version != 2 || len(db.calls()) != 2 {
		t.Fatalf("after rotating now the Secret is at Version %d (%v) after %d calls to apply; want 2 after 2",
			current.Version, err, len(db.calls()))
	}
}

func TestOnChangeReportsEachNewVersion(t *testing.T) {
	h := systemtest.New(t)
	seen := make(chan models.SecretValue, 8)
	h.Client(t, checkout).Secret("session-key", client.RotateEvery(time.Hour),
		client.OnChange(func(v models.SecretValue) { seen <- v }))

	next := func() models.SecretValue {
		t.Helper()
		select {
		case v := <-seen:
			return v
		case <-time.After(10 * time.Second):
			t.Fatal("OnChange reported nothing")
			return models.SecretValue{}
		}
	}

	if first := next(); first.Version != 1 {
		t.Fatalf("OnChange first reported Version %d, want 1", first.Version)
	}

	// The Rotation comes due, and the client's next look finds it.
	h.AdvanceWith(t, time.Hour, 1)
	h.AdvanceWith(t, systemtest.ReconcileInterval, 1)
	if second := next(); second.Version != 2 {
		t.Fatalf("OnChange then reported Version %d, want 2", second.Version)
	}
	select {
	case extra := <-seen:
		t.Fatalf("OnChange reported Version %d again", extra.Version)
	default:
	}
}
