// Package kube is nidhogg's client for the Kubernetes API: it reviews the
// service account tokens callers present, and writes the Kubernetes Secrets
// of Syncs. It speaks to the API directly, since those two calls are all
// nidhogg needs.
//
// It is shared infrastructure, not a Layer.
package kube

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/worldtree-industries/nidhogg/models"
)

// The files a pod is given to reach the Kubernetes API.
const (
	inClusterTokenFile = "/var/run/secrets/kubernetes.io/serviceaccount/token" //nolint:gosec // a path, not a credential
	inClusterCAFile    = "/var/run/secrets/kubernetes.io/serviceaccount/ca.crt"
)

// requestTimeout bounds each call to the Kubernetes API.
const requestTimeout = 15 * time.Second

// errorBodyBytes is how much of a failed response is kept for the error.
const errorBodyBytes = 1024

// fieldManager names nidhogg as the owner of the fields it applies.
const fieldManager = "nidhogg"

// managedByLabel marks the Kubernetes Secrets nidhogg writes.
const managedByLabel = "app.kubernetes.io/managed-by"

// serviceAccountPrefix starts the username of a service account.
const serviceAccountPrefix = "system:serviceaccount:"

var _ models.Kubernetes = (*Client)(nil)

// Client calls the Kubernetes API.
type Client struct {
	baseURL string
	http    *http.Client
	// token returns the credential nidhogg itself presents.
	token func() (string, error)
}

// New returns a Client for the API at baseURL, sending requests with
// httpClient and presenting the credential token returns.
func New(baseURL string, httpClient *http.Client, token func() (string, error)) *Client {
	return &Client{baseURL: strings.TrimRight(baseURL, "/"), http: httpClient, token: token}
}

// InCluster returns a Client for the cluster the process runs in, using the
// pod's own service account. That account needs to create tokenreviews, and
// to get, create and patch secrets in every namespace a Sync writes to.
func InCluster(getenv func(string) string) (*Client, error) {
	host, port := getenv("KUBERNETES_SERVICE_HOST"), getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New(
			"not running in Kubernetes: KUBERNETES_SERVICE_HOST and KUBERNETES_SERVICE_PORT are unset")
	}

	ca, err := os.ReadFile(inClusterCAFile)
	if err != nil {
		return nil, fmt.Errorf("read the cluster CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, fmt.Errorf("%s holds no certificate", inClusterCAFile)
	}

	httpClient := &http.Client{
		Timeout: requestTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
		},
	}

	// The token is rotated in place, so it is read for every request.
	token := func() (string, error) {
		raw, readErr := os.ReadFile(inClusterTokenFile)
		if readErr != nil {
			return "", fmt.Errorf("read the service account token: %w", readErr)
		}

		return strings.TrimSpace(string(raw)), nil
	}

	return New("https://"+net.JoinHostPort(host, port), httpClient, token), nil
}

type tokenReview struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Spec       tokenReviewSpec   `json:"spec"`
	Status     tokenReviewStatus `json:"status,omitzero"`
}

type tokenReviewSpec struct {
	Token     string   `json:"token"`
	Audiences []string `json:"audiences"`
}

type tokenReviewStatus struct {
	Authenticated bool `json:"authenticated"`
	User          struct {
		Username string `json:"username"`
	} `json:"user"`
	Audiences []string `json:"audiences"`
	Error     string   `json:"error"`
}

// ReviewToken asks Kubernetes whose token is, and whether it was issued for
// audience. Only a service account's token proves an Identity.
func (c *Client) ReviewToken(ctx context.Context, token, audience string) (models.Identity, error) {
	review := tokenReview{
		APIVersion: "authentication.k8s.io/v1",
		Kind:       "TokenReview",
		Spec:       tokenReviewSpec{Token: token, Audiences: []string{audience}},
	}
	body, err := json.Marshal(review)
	if err != nil {
		return "", fmt.Errorf("encode the token review: %w", err)
	}

	var reviewed tokenReview
	if err = c.do(ctx, http.MethodPost, "/apis/authentication.k8s.io/v1/tokenreviews",
		"application/json", body, &reviewed); err != nil {
		return "", fmt.Errorf("review the token: %w", err)
	}

	status := reviewed.Status
	if !status.Authenticated {
		return "", fmt.Errorf("%w: Kubernetes rejected the token", models.ErrUnauthenticated)
	}
	// An API server older than audience-aware reviews would ignore the
	// audience asked for, so check that it answered for it.
	if len(status.Audiences) != 1 || status.Audiences[0] != audience {
		return "", fmt.Errorf("%w: the token wasn't issued for the audience %q", models.ErrUnauthenticated, audience)
	}

	account, ok := strings.CutPrefix(status.User.Username, serviceAccountPrefix)
	if !ok {
		return "", fmt.Errorf("%w: the token isn't a service account's", models.ErrUnauthenticated)
	}
	namespace, name, ok := strings.Cut(account, ":")
	if !ok {
		return "", fmt.Errorf("%w: the token isn't a service account's", models.ErrUnauthenticated)
	}
	id := models.NewIdentity(namespace, name)
	if err = id.Check(); err != nil {
		return "", fmt.Errorf("%w: %w", models.ErrUnauthenticated, err)
	}

	return id, nil
}

type secretManifest struct {
	APIVersion string            `json:"apiVersion"`
	Kind       string            `json:"kind"`
	Metadata   secretMetadata    `json:"metadata"`
	Type       string            `json:"type"`
	Data       map[string][]byte `json:"data"`
}

type secretMetadata struct {
	Name      string            `json:"name"`
	Namespace string            `json:"namespace"`
	Labels    map[string]string `json:"labels"`
}

// ApplySecret writes the Kubernetes Secret with a server-side apply, so it is
// created if missing and otherwise made equal: keys nidhogg wrote before and
// no longer names are removed, and keys something else wrote are left alone.
func (c *Client) ApplySecret(ctx context.Context, secret models.KubernetesSecret) error {
	body, err := json.Marshal(secretManifest{
		APIVersion: "v1",
		Kind:       "Secret",
		Metadata: secretMetadata{
			Name:      secret.Name,
			Namespace: secret.Namespace,
			Labels:    map[string]string{managedByLabel: fieldManager},
		},
		Type: secret.Type,
		Data: secret.Data,
	})
	if err != nil {
		return fmt.Errorf("encode the Kubernetes Secret: %w", err)
	}

	path := "/api/v1/namespaces/" + url.PathEscape(secret.Namespace) + "/secrets/" + url.PathEscape(secret.Name) +
		"?fieldManager=" + fieldManager + "&force=true"
	// JSON is YAML, which is what a server-side apply takes.
	if err = c.do(ctx, http.MethodPatch, path, "application/apply-patch+yaml", body, nil); err != nil {
		return fmt.Errorf("apply the Kubernetes Secret %s/%s: %w", secret.Namespace, secret.Name, err)
	}

	return nil
}

// do sends one request and decodes a 2xx answer into out, if out isn't nil.
func (c *Client) do(ctx context.Context, method, path, contentType string, body []byte, out any) error {
	token, err := c.token()
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("build the request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("call the Kubernetes API: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		detail, _ := io.ReadAll(io.LimitReader(resp.Body, errorBodyBytes))
		return fmt.Errorf("the Kubernetes API answered %s: %s", resp.Status, strings.TrimSpace(string(detail)))
	}
	if out == nil {
		return nil
	}
	if err = json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("decode the Kubernetes API's answer: %w", err)
	}

	return nil
}
