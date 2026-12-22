package kube_test

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/worldtree-industries/nidhogg/internal/kube"
	"github.com/worldtree-industries/nidhogg/models"
)

// apiServer is a Kubernetes API that answers every request with status and
// body, and remembers the last request.
type apiServer struct {
	status int
	body   string

	method, path, query, contentType, authorization string
	received                                        map[string]any
}

func (a *apiServer) client(t *testing.T) *kube.Client {
	t.Helper()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.method, a.path, a.query = r.Method, r.URL.Path, r.URL.RawQuery
		a.contentType, a.authorization = r.Header.Get("Content-Type"), r.Header.Get("Authorization")
		raw, _ := io.ReadAll(r.Body)
		a.received = map[string]any{}
		_ = json.Unmarshal(raw, &a.received)

		w.WriteHeader(a.status)
		_, _ = io.WriteString(w, a.body)
	}))
	t.Cleanup(srv.Close)

	return kube.New(srv.URL, srv.Client(), func() (string, error) { return "nidhogg-own-token", nil })
}

func TestReviewTokenReturnsTheServiceAccountsIdentity(t *testing.T) {
	api := &apiServer{status: http.StatusCreated, body: `{"status": {
		"authenticated": true,
		"user": {"username": "system:serviceaccount:shop:checkout"},
		"audiences": ["nidhogg"]}}`}

	id, err := api.client(t).ReviewToken(t.Context(), "callers-token", "nidhogg")
	if err != nil || id != "shop/checkout" {
		t.Fatalf("ReviewToken = %q, %v; want shop/checkout", id, err)
	}

	if api.method != http.MethodPost || api.path != "/apis/authentication.k8s.io/v1/tokenreviews" {
		t.Fatalf("the review was sent as %s %s", api.method, api.path)
	}
	if api.authorization != "Bearer nidhogg-own-token" {
		t.Fatalf("the review was sent with the credential %q, want nidhogg's own", api.authorization)
	}
	spec, _ := api.received["spec"].(map[string]any)
	audiences, _ := spec["audiences"].([]any)
	if spec["token"] != "callers-token" || len(audiences) != 1 || audiences[0] != "nidhogg" {
		t.Fatalf("the review's spec = %v, want the caller's token and the audience nidhogg", spec)
	}
}

func TestReviewTokenRejectsWhatDoesntProveAnIdentity(t *testing.T) {
	for name, status := range map[string]string{
		"not authenticated": `{"authenticated": false, "error": "token expired"}`,
		"another audience": `{"authenticated": true, "audiences": ["https://kubernetes.default.svc"],
			"user": {"username": "system:serviceaccount:shop:checkout"}}`,
		"audience not answered": `{"authenticated": true,
			"user": {"username": "system:serviceaccount:shop:checkout"}}`,
		"a human": `{"authenticated": true, "audiences": ["nidhogg"],
			"user": {"username": "kubernetes-admin"}}`,
		"a node": `{"authenticated": true, "audiences": ["nidhogg"],
			"user": {"username": "system:node:togepi-00"}}`,
	} {
		t.Run(name, func(t *testing.T) {
			api := &apiServer{status: http.StatusCreated, body: `{"status": ` + status + `}`}

			_, err := api.client(t).ReviewToken(t.Context(), "callers-token", "nidhogg")
			if !errors.Is(err, models.ErrUnauthenticated) {
				t.Fatalf("ReviewToken = %v, want ErrUnauthenticated", err)
			}
		})
	}
}

func TestReviewTokenFailsWhenKubernetesDoes(t *testing.T) {
	api := &apiServer{status: http.StatusForbidden, body: `{"message": "tokenreviews is forbidden"}`}

	_, err := api.client(t).ReviewToken(t.Context(), "callers-token", "nidhogg")
	if err == nil || errors.Is(err, models.ErrUnauthenticated) {
		t.Fatalf("ReviewToken = %v, want an error that isn't the caller's fault", err)
	}
}

func TestApplySecretSendsAServerSideApply(t *testing.T) {
	api := &apiServer{status: http.StatusOK, body: `{}`}

	err := api.client(t).ApplySecret(t.Context(), models.KubernetesSecret{
		Namespace: "shop",
		Name:      "db",
		Type:      "Opaque",
		Data:      map[string][]byte{"password": []byte("hunter2")},
	})
	if err != nil {
		t.Fatalf("ApplySecret: %v", err)
	}

	if api.method != http.MethodPatch || api.path != "/api/v1/namespaces/shop/secrets/db" ||
		api.query != "fieldManager=nidhogg&force=true" || api.contentType != "application/apply-patch+yaml" {
		t.Fatalf("the apply was sent as %s %s?%s with %s", api.method, api.path, api.query, api.contentType)
	}
	data, _ := api.received["data"].(map[string]any)
	// "hunter2" in base64, as a Kubernetes Secret holds it.
	if api.received["kind"] != "Secret" || api.received["type"] != "Opaque" || data["password"] != "aHVudGVyMg==" {
		t.Fatalf("the applied Kubernetes Secret = %v", api.received)
	}
}

func TestApplySecretFailsWhenKubernetesDoes(t *testing.T) {
	api := &apiServer{status: http.StatusForbidden, body: `{"message": "secrets is forbidden"}`}

	err := api.client(t).ApplySecret(t.Context(), models.KubernetesSecret{Namespace: "shop", Name: "db"})
	if err == nil {
		t.Fatal("ApplySecret succeeded")
	}
}
