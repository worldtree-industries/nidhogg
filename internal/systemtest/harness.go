// Package systemtest is the harness for nidhogg's system-seam tests: a real
// nidhogg-server handler running in-process on a throwaway Postgres
// database, real clients, a fake Kubernetes and a fake clock, so tests drive
// the whole path through the API and the client, without sleeping.
//
// Tests skip when DATABASE_URL is unset.
package systemtest

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/dfryer1193/mjolnir/utils/db"
	"github.com/dfryer1193/mjolnir/utils/log"

	"github.com/worldtree-industries/nidhogg/client"
	"github.com/worldtree-industries/nidhogg/internal/clock"
	"github.com/worldtree-industries/nidhogg/internal/envelope"
	"github.com/worldtree-industries/nidhogg/internal/server"
	"github.com/worldtree-industries/nidhogg/models"
	"github.com/worldtree-industries/nidhogg/service"
)

// awaitTimeout bounds every wait for something the system under test does in
// the background. It's a guard against hangs, never a delay: waits end as
// soon as the awaited event happens.
const awaitTimeout = 10 * time.Second

// maxConns sizes each server's Postgres pool.
const maxConns = 4

// reconcileBuffer is how many unawaited rounds of background work a Harness
// holds.
const reconcileBuffer = 64

// ReconcileInterval is how often the Harness's server does its background
// work, by the Harness's clock.
const ReconcileInterval = service.DefaultReconcileInterval

// Admin is the Identity the Harness's server takes as its Admin.
const Admin models.Identity = "nidhogg/admin"

// Epoch is where every Harness's clock starts.
//
//nolint:gochecknoglobals // a fixed, read-only test start time
var Epoch = time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)

// RootKey returns the Root Key list entry "id:key" for a key made of fill.
func RootKey(id string, fill byte) string {
	return id + ":" + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{fill}, envelope.KeyBytes))
}

// Harness is one running nidhogg-server and the world around it.
type Harness struct {
	// Clock drives the server and every client.
	Clock *clock.Fake
	// Kube is the Kubernetes the server reviews tokens with and writes
	// Kubernetes Secrets to.
	Kube *FakeKube
	// URL is the in-process server's base URL.
	URL string
	// Pool reaches the server's database, for tests that look at what is
	// stored.
	Pool *db.Pool
	// SigningAlgorithm is what the next server started signs Service Tokens
	// with. Empty means the Default.
	SigningAlgorithm models.SigningAlgorithm

	dsn        string
	reconciled chan struct{}
	// servers counts the servers started on Clock: each leaves one waiter
	// parked on it, stopped or not.
	servers int
	stop    context.CancelFunc
}

// New starts nidhogg-server in-process against a fresh database, with the
// Root Key "test", and stops it when the test ends. It returns once the
// server has done its first round of background work. It skips the test
// when DATABASE_URL is unset.
func New(t *testing.T) *Harness {
	t.Helper()

	h := &Harness{
		Clock:      clock.NewFake(Epoch),
		Kube:       NewFakeKube(),
		dsn:        throwawayDatabase(t),
		reconciled: make(chan struct{}, reconcileBuffer),
	}
	h.start(t, RootKey("test", 1))

	return h
}

// Restart stops the server and starts another on the same database, clock
// and Kubernetes, with the Root Keys given, as when its Deployment is
// rolled. The Harness's URL changes.
func (h *Harness) Restart(t *testing.T, rootKeys string) {
	t.Helper()

	h.stop()
	h.start(t, rootKeys)
}

// TryStart reports the error with which a server on the Harness's database
// refuses to start with the Root Keys given. It fails the test if the
// server starts.
func (h *Harness) TryStart(t *testing.T, rootKeys string) error {
	t.Helper()

	keyring, err := envelope.Parse(rootKeys)
	if err != nil {
		t.Fatalf("parse the Root Keys: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	_, err = server.New(ctx, h.config(keyring, h.Pool))
	if err == nil {
		t.Fatal("the server started")
	}

	return err
}

func (h *Harness) config(keyring *envelope.Keyring, pool *db.Pool) server.Config {
	return server.Config{
		Pool:       pool,
		Sealer:     keyring,
		Kubernetes: h.Kube,
		Clock:      h.Clock,
		Logger:     log.GetLoggerTo("nidhogg-server", io.Discard),
		Service: service.Config{
			Admins:           []models.Identity{Admin},
			SigningAlgorithm: h.SigningAlgorithm,
		},
		ReconcileFinished: func() {
			select {
			case h.reconciled <- struct{}{}:
			default:
			}
		},
	}
}

func (h *Harness) start(t *testing.T, rootKeys string) {
	t.Helper()

	keyring, err := envelope.Parse(rootKeys)
	if err != nil {
		t.Fatalf("parse the Root Keys: %v", err)
	}
	pool, err := db.Connect(t.Context(), h.dsn, db.Config{MinConns: 1, MaxConns: maxConns, ConnTimeout: awaitTimeout})
	if err != nil {
		t.Fatalf("connect to the throwaway database: %v", err)
	}
	t.Cleanup(pool.Close)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	r, err := server.New(ctx, h.config(keyring, pool))
	if err != nil {
		cancel()
		t.Fatalf("start nidhogg-server: %v", err)
	}
	srv := httptest.NewServer(r)
	t.Cleanup(srv.Close)

	h.URL, h.Pool, h.stop = srv.URL, pool, cancel
	h.servers++
	h.awaitReconcile(t)
}

func (h *Harness) awaitReconcile(t *testing.T) {
	t.Helper()

	select {
	case <-h.reconciled:
	case <-time.After(awaitTimeout):
		t.Fatal("the server's background work didn't finish")
	}
}

// Advance moves the clock forward by d, which must be at least
// ReconcileInterval, and waits for the round of background work that sets
// off: Rotations that came due, Signing Key rotation and every Sync.
func (h *Harness) Advance(t *testing.T, d time.Duration) {
	t.Helper()

	h.AdvanceWith(t, d, 0)
}

// AdvanceWith is Advance for a test in which others wait on the clock too:
// each Secret a client declared or follows is one. It waits until that many
// are waiting beside the server, before the advance and again after it, so
// what the clients do in answer to the advance is over when it returns.
func (h *Harness) AdvanceWith(t *testing.T, d time.Duration, others int) {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), awaitTimeout)
	defer cancel()

	// The server must be parked on the clock, or the advance would pass it by.
	if err := h.Clock.WaitForWaiters(ctx, h.servers+others); err != nil {
		t.Fatalf("the server never waited on the clock: %v", err)
	}
	for len(h.reconciled) > 0 {
		<-h.reconciled
	}
	h.Clock.Advance(d)
	h.awaitReconcile(t)

	// The others are done with what the advance set off once they wait on
	// the clock again.
	if err := h.Clock.WaitForWaiters(ctx, h.servers+others); err != nil {
		t.Fatalf("not everything waited on the clock again: %v", err)
	}
}

// TokenFor returns the service account token the Harness's Kubernetes takes
// as proof of the Identity id, issued for nidhogg.
func TokenFor(id models.Identity) string {
	return tokenPrefix + string(id)
}

// Client returns a client that calls the server as the Identity id, in a
// program whose Deployable is named as id's service account is. Its
// background work stops when the test ends.
func (h *Harness) Client(t *testing.T, id models.Identity) *client.Client {
	t.Helper()

	_, account, _ := strings.Cut(string(id), "/")

	return client.New(t.Context(),
		client.WithServerURL(h.URL),
		client.WithClock(h.Clock),
		client.WithDeployable(account),
		client.WithPollInterval(ReconcileInterval),
		client.WithCredential(func() (string, error) { return TokenFor(id), nil }),
	)
}

// Path returns the API path of owner's Secret name.
func Path(owner models.Identity, name string) string {
	return "/v1/identities/" + string(owner) + "/secrets/" + name
}

// Response is an answer of the server's API.
type Response struct {
	Status int
	Body   []byte
}

// Decode reads the answer's JSON body into v.
func (r Response) Decode(t *testing.T, v any) {
	t.Helper()

	if err := json.Unmarshal(r.Body, v); err != nil {
		t.Fatalf("decode %s: %v", r.Body, err)
	}
}

// Code returns the "code" member of an answer that is a problem.
func (r Response) Code(t *testing.T) string {
	t.Helper()

	var doc struct {
		Code string `json:"code"`
	}
	r.Decode(t, &doc)

	return doc.Code
}

// Do sends one request to the server's API as the Identity id, or with no
// credential if id is empty. body, if not nil, is sent as JSON.
func (h *Harness) Do(t *testing.T, id models.Identity, method, path string, body any) Response {
	t.Helper()

	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("encode the body: %v", err)
		}
		reader = bytes.NewReader(encoded)
	}
	req, err := http.NewRequestWithContext(t.Context(), method, h.URL+path, reader)
	if err != nil {
		t.Fatalf("build the request: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if id != "" {
		req.Header.Set("Authorization", "Bearer "+TokenFor(id))
	}

	resp, err := (&http.Client{Timeout: awaitTimeout}).Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s %s: read the body: %v", method, path, err)
	}

	return Response{Status: resp.StatusCode, Body: raw}
}

// Must is Do as the Admin, failing the test unless the answer has the
// status want.
func (h *Harness) Must(t *testing.T, want int, method, path string, body any) Response {
	t.Helper()

	resp := h.Do(t, Admin, method, path, body)
	if resp.Status != want {
		t.Fatalf("%s %s = %d, want %d: %s", method, path, resp.Status, want, resp.Body)
	}

	return resp
}

// Secret returns owner's Secret name as the Admin sees it.
func (h *Harness) Secret(t *testing.T, owner models.Identity, name string) models.Secret {
	t.Helper()

	var secret models.Secret
	h.Must(t, http.StatusOK, http.MethodGet, Path(owner, name), nil).Decode(t, &secret)

	return secret
}

func contextWithTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}
