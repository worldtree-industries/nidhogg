package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/dfryer1193/mjolnir/utils/log"
	"github.com/golang-jwt/jwt/v5"

	"github.com/worldtree-industries/nidhogg/models"
)

// The environment variables a Client reads its Defaults from.
const (
	// EnvServerURL is nidhogg-server's base URL.
	EnvServerURL = "NIDHOGG_URL"
	// EnvTokenFile is the file holding the service account token that proves
	// the program's Identity to nidhogg.
	EnvTokenFile = "NIDHOGG_TOKEN_FILE" //nolint:gosec // a variable's name, not a credential
	// EnvDeployable is the name of the Deployable the program is, which is
	// the Audience of the Service Tokens it accepts. It is only needed by a
	// binary that isn't built from cmd/<name>.
	EnvDeployable = "NIDHOGG_DEPLOYABLE"
)

// defaultServerURL is the Default of the server URL. It names the Service
// without the cluster domain, so it resolves from any namespace through the
// pod's DNS search path whatever the cluster domain is.
const defaultServerURL = "http://nidhogg-server.nidhogg"

// DefaultTokenFile is the Default of the token file: where a pod should
// mount a projected service account token whose audience is nidhogg.
const DefaultTokenFile = "/var/run/secrets/nidhogg/token" //nolint:gosec // a path, not a credential

// DefaultPollInterval is how often a Client looks for a new Version of
// each of its Secrets, and for a Rotation to carry out, unless told
// otherwise.
const DefaultPollInterval = 30 * time.Second

// requestTimeout bounds each request of the Default HTTP client.
const requestTimeout = 15 * time.Second

// maxResponseBytes bounds what a Client reads of a response.
const maxResponseBytes = 8 * models.MaxValueBytes

// Client calls nidhogg-server as the program it runs in: it declares and
// reads the program's Secrets, is issued Service Tokens to call other
// services with, and verifies the Service Tokens other services call it
// with. It is safe for concurrent use.
type Client struct {
	// ctx bounds the Client's background work.
	ctx          context.Context //nolint:containedctx // the lifetime New was given, for goroutines started later
	serverURL    string
	http         *http.Client
	credential   func() (string, error)
	clock        models.Clock
	issuer       string
	deployable   string
	pollInterval time.Duration
	logger       *slog.Logger

	mu      sync.Mutex
	tokens  map[string]cachedToken
	keys    keyCache
	secrets map[models.SecretRef]*Secret
}

// Option configures a Client.
type Option func(*Client)

// WithServerURL sets nidhogg-server's base URL, instead of NIDHOGG_URL or
// the Default.
func WithServerURL(serverURL string) Option {
	return func(c *Client) { c.serverURL = strings.TrimRight(serverURL, "/") }
}

// WithHTTPClient sets the HTTP client requests are sent with.
func WithHTTPClient(httpClient *http.Client) Option {
	return func(c *Client) { c.http = httpClient }
}

// WithCredential sets where the service account token that proves the
// program's Identity comes from, instead of the token file. It is called for
// every request, since Kubernetes replaces the token as it nears expiry.
func WithCredential(credential func() (string, error)) Option {
	return func(c *Client) { c.credential = credential }
}

// WithClock sets the Client's time source.
func WithClock(clock models.Clock) Option {
	return func(c *Client) { c.clock = clock }
}

// WithIssuer sets the issuer Service Tokens must have, for a nidhogg-server
// that isn't configured with the Default.
func WithIssuer(issuer string) Option {
	return func(c *Client) { c.issuer = issuer }
}

// WithDeployable sets the name of the Deployable the program is, instead of
// NIDHOGG_DEPLOYABLE or the name of the binary.
func WithDeployable(name string) Option {
	return func(c *Client) { c.deployable = name }
}

// WithPollInterval sets how often the Client looks for a new Version of
// each of its Secrets, and for a Rotation to carry out.
func WithPollInterval(interval time.Duration) Option {
	return func(c *Client) { c.pollInterval = interval }
}

// New returns a Client. Its background work, which keeps the program's
// Secrets current, runs until ctx is done.
//
// A program deployed by Brokkr needs no options: the Client calls the
// server at NIDHOGG_URL, or else nidhogg-server in the nidhogg namespace,
// proves its Identity with the token in NIDHOGG_TOKEN_FILE, or else
// DefaultTokenFile, and takes the program's Deployable name from
// NIDHOGG_DEPLOYABLE, or else from the binary.
func New(ctx context.Context, opts ...Option) *Client {
	// The JWT library is given the Signing Algorithms, which it doesn't
	// have itself.
	for _, algorithm := range models.SigningAlgorithms() {
		jwt.RegisterSigningMethod(string(algorithm), func() jwt.SigningMethod {
			return models.ServiceTokenSigner{Algorithm: algorithm}
		})
	}

	c := &Client{
		ctx:          ctx,
		serverURL:    strings.TrimRight(os.Getenv(EnvServerURL), "/"),
		http:         &http.Client{Timeout: requestTimeout},
		clock:        systemClock{},
		issuer:       models.DefaultIssuer,
		deployable:   deployable(os.Getenv(EnvDeployable)),
		pollInterval: DefaultPollInterval,
		logger:       log.GetLogger("nidhogg-client"),
		tokens:       map[string]cachedToken{},
		secrets:      map[models.SecretRef]*Secret{},
	}
	if c.serverURL == "" {
		c.serverURL = defaultServerURL
	}
	c.credential = tokenFile(os.Getenv(EnvTokenFile))
	for _, opt := range opts {
		opt(c)
	}

	return c
}

// tokenFile returns a credential source that reads the token in path, or in
// DefaultTokenFile if path is empty.
func tokenFile(path string) func() (string, error) {
	if path == "" {
		path = DefaultTokenFile
	}

	return func() (string, error) {
		raw, err := os.ReadFile(path) //nolint:gosec // the path is the program's own configuration
		if err != nil {
			return "", fmt.Errorf("read the service account token for nidhogg: %w", err)
		}

		return strings.TrimSpace(string(raw)), nil
	}
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

func (systemClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// Error is a request nidhogg-server refused.
type Error struct {
	// Status is the HTTP status.
	Status int
	// Code is the machine-readable error code, such as "secret_not_found".
	Code string
	// Detail is the server's explanation.
	Detail string
}

func (e *Error) Error() string {
	msg := "nidhogg: " + strconv.Itoa(e.Status)
	if e.Code != "" {
		msg += " " + e.Code
	}
	if e.Detail != "" {
		msg += ": " + e.Detail
	}

	return msg
}

// IsNotFound reports whether err is nidhogg-server saying that what was
// asked for doesn't exist, that the caller may not read it, or that a Secret
// has no value yet.
func IsNotFound(err error) bool {
	refused, ok := errors.AsType[*Error](err)
	return ok && refused.Status == http.StatusNotFound
}

type problemDocument struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// do sends one request to nidhogg-server and decodes a 2xx answer into out,
// if it has a body and out isn't nil. authenticated says whether to present
// the program's credential.
func (c *Client) do(ctx context.Context, method, path string, body, out any, authenticated bool) error {
	var reader io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("nidhogg: encode the request: %w", err)
		}
		reader = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.serverURL+path, reader)
	if err != nil {
		return fmt.Errorf("nidhogg: build the request: %w", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if authenticated {
		credential, credErr := c.credential()
		if credErr != nil {
			return credErr
		}
		req.Header.Set("Authorization", "Bearer "+credential)
	}

	resp, err := c.http.Do(req)
	if err != nil {
		return fmt.Errorf("nidhogg: call the server: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return fmt.Errorf("nidhogg: read the answer: %w", err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		var doc problemDocument
		_ = json.Unmarshal(raw, &doc)

		return &Error{Status: resp.StatusCode, Code: doc.Code, Detail: doc.Detail}
	}
	if out == nil || len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	if err = json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("nidhogg: decode the answer: %w", err)
	}

	return nil
}

// deployable returns the name of the Deployable the program is: fromEnv, or
// else the last element of the binary's main package path, which is <name>
// for an Ivaldi binary in cmd/<name>. It is "" when neither is known.
func deployable(fromEnv string) string {
	if fromEnv != "" {
		return fromEnv
	}
	info, ok := debug.ReadBuildInfo()
	// A binary built from files ("go run main.go") has no usable path.
	if !ok || info.Path == "" || info.Path == "command-line-arguments" {
		return ""
	}

	return path.Base(info.Path)
}
