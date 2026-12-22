package api

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/dfryer1193/mjolnir/utils/httpx"
	"github.com/go-chi/chi/v5"

	"github.com/worldtree-industries/nidhogg/models"
	"github.com/worldtree-industries/nidhogg/service"
)

// Routes registers nidhogg-server's routes on r.
//
// Anyone may read the public Signing Keys:
//
//	GET /.well-known/jwks.json  the JWKS that Service Tokens verify against
//
// Everything under /v1 needs "Authorization: Bearer <token>", where the
// token is a Kubernetes service account token issued for nidhogg's audience.
// It proves the caller's Identity.
//
// A caller's own Secrets, which is all a Deployable's client uses:
//
//	PUT    /v1/secrets/{name}           declare a Secret (models.SecretSpec;
//	                                    201 or 200, the Secret)
//	GET    /v1/secrets                  the caller's Secrets, without values
//	                                    (200, {"secrets": [...]}); an Admin
//	                                    gets every Owner's with ?all=true
//	GET    /v1/secrets/{name}           one Secret, without its value (200)
//	GET    /v1/secrets/{name}/value     the current Version with its value,
//	                                    or the Version in ?version= (200,
//	                                    models.SecretValue)
//	POST   /v1/secrets/{name}/versions  write the next Version
//	                                    (models.NewValue; 201, the Secret)
//	POST   /v1/secrets/{name}/rotate    rotate now (200, the Secret; 502 if
//	                                    the Rotation failed)
//	POST   /v1/secrets/{name}/rotation  claim the Rotation that is due, for a
//	                                    Secret with a rotator (200,
//	                                    models.RotationClaim; 204 if there is
//	                                    nothing to do)
//	PUT    /v1/secrets/{name}/rotation  report how the claimed Rotation went
//	                                    (models.RotationResult; 200, the
//	                                    Secret; 409 if it was already
//	                                    finished)
//	DELETE /v1/secrets/{name}           delete a Secret and its Versions
//	                                    (204; 409 while a Sync names it)
//
// The same, except the two rotation routes, for the Secrets of the Owner
// named, under /v1/identities/{namespace}/{account}/secrets. Readers use it
// to read a value shared with them, and Admins to manage any Owner's
// Secrets, for example to write a value only a person has.
//
// Any caller:
//
//	POST /v1/tokens  a Service Token for the Audience in the body
//	                 (models.TokenRequest; 201, models.Token)
//
// For Admins:
//
//	PUT    /v1/syncs/{namespace}/{name}  create or replace a Sync
//	                                     (models.SyncSpec; 201 or 200, the
//	                                     Sync)
//	GET    /v1/syncs                     every Sync (200, {"syncs": [...]})
//	DELETE /v1/syncs/{namespace}/{name}  delete a Sync (204)
//
// Errors are RFC 9457 problems.
func Routes(r chi.Router, svc *service.Service, logger *slog.Logger) {
	h := handlers{svc: svc, codec: httpx.NewCodec(maxBodyBytes)}
	handle := func(fn func(http.ResponseWriter, *http.Request) error) http.HandlerFunc {
		return httpx.HandlerWithLogger(fn, logger)
	}

	r.Get(models.JWKSPath, handle(h.jwks))

	r.Route("/v1", func(r chi.Router) {
		r.Use(h.authenticate(logger))

		// secrets are the routes of one Owner's Secrets, mounted once for
		// the caller's own and once for an Owner named in the path.
		secrets := func(r chi.Router) {
			r.Put("/{name}", handle(h.declareSecret))
			r.Get("/{name}", handle(h.getSecret))
			r.Delete("/{name}", handle(h.deleteSecret))
			r.Post("/{name}/versions", handle(h.setValue))
			r.Post("/{name}/rotate", handle(h.rotate))
			r.Get("/{name}/value", handle(h.readValue))
		}
		r.Route("/secrets", func(r chi.Router) {
			r.Get("/", handle(h.listSecrets))
			r.Post("/{name}/rotation", handle(h.claimRotation))
			r.Put("/{name}/rotation", handle(h.finishRotation))
			secrets(r)
		})
		r.Route("/identities/{namespace}/{account}/secrets", secrets)

		r.Get("/syncs", handle(h.listSyncs))
		r.Put("/syncs/{namespace}/{name}", handle(h.putSync))
		r.Delete("/syncs/{namespace}/{name}", handle(h.deleteSync))

		r.Post("/tokens", handle(h.issueToken))
	})
}

// owner is the Owner named in the request's path, or "" for the caller's
// own Secrets.
func owner(r *http.Request) models.Identity {
	namespace, account := chi.URLParam(r, "namespace"), chi.URLParam(r, "account")
	if namespace == "" && account == "" {
		return ""
	}

	return models.NewIdentity(namespace, account)
}

// maxBodyBytes bounds a request body: the largest value, with room for its
// JSON escaping.
const maxBodyBytes = 8 * models.MaxValueBytes

type handlers struct {
	svc   *service.Service
	codec httpx.Codec
}

// bearerPrefix starts the Authorization header of a bearer token.
const bearerPrefix = "Bearer "

// authenticate is the middleware that proves the caller's Identity from its
// bearer token, and answers 401 when it proves none.
func (h handlers) authenticate(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return httpx.HandlerWithLogger(func(w http.ResponseWriter, r *http.Request) error {
			header := r.Header.Get("Authorization")
			if len(header) <= len(bearerPrefix) || !strings.EqualFold(header[:len(bearerPrefix)], bearerPrefix) {
				w.Header().Set("WWW-Authenticate", "Bearer")
				return httpx.Unauthorized("missing_token",
					"Send a Kubernetes service account token issued for nidhogg as a bearer token.")
			}

			ctx, err := h.svc.Authenticate(r.Context(), strings.TrimSpace(header[len(bearerPrefix):]))
			if errors.Is(err, models.ErrUnauthenticated) {
				w.Header().Set("WWW-Authenticate", "Bearer")
				return httpx.Unauthorized("invalid_token",
					"The bearer token isn't a valid Kubernetes service account token issued for nidhogg.")
			}
			if err != nil {
				return httpx.ServiceUnavailable(err)
			}
			next.ServeHTTP(w, r.WithContext(ctx))

			return nil
		}, logger)
	}
}

func (h handlers) jwks(w http.ResponseWriter, r *http.Request) error {
	keys, err := h.svc.JWKS(r.Context())
	if err != nil {
		return problem(err)
	}
	w.Header().Set("Cache-Control", "public, max-age=60")

	return h.codec.Respond(w, r, http.StatusOK, keys)
}

func (h handlers) listSecrets(w http.ResponseWriter, r *http.Request) error {
	list := h.svc.Secrets
	if all, _ := strconv.ParseBool(r.URL.Query().Get("all")); all {
		list = h.svc.AllSecrets
	}
	secrets, err := list(r.Context())
	if err != nil {
		return problem(err)
	}

	return h.codec.Respond(w, r, http.StatusOK, map[string][]models.Secret{"secrets": orEmpty(secrets)})
}

func (h handlers) declareSecret(w http.ResponseWriter, r *http.Request) error {
	var spec models.SecretSpec
	if err := h.codec.Decode(w, r, &spec); err != nil {
		return err
	}
	secret, created, err := h.svc.DeclareSecret(r.Context(), owner(r), chi.URLParam(r, "name"), spec)
	if err != nil {
		return problem(err)
	}

	return h.codec.Respond(w, r, putStatus(created), secret)
}

func (h handlers) getSecret(w http.ResponseWriter, r *http.Request) error {
	secret, err := h.svc.Secret(r.Context(), owner(r), chi.URLParam(r, "name"))
	if err != nil {
		return problem(err)
	}

	return h.codec.Respond(w, r, http.StatusOK, secret)
}

func (h handlers) deleteSecret(w http.ResponseWriter, r *http.Request) error {
	if err := h.svc.DeleteSecret(r.Context(), owner(r), chi.URLParam(r, "name")); err != nil {
		return problem(err)
	}
	w.WriteHeader(http.StatusNoContent)

	return nil
}

func (h handlers) setValue(w http.ResponseWriter, r *http.Request) error {
	var body models.NewValue
	if err := h.codec.Decode(w, r, &body); err != nil {
		return err
	}
	secret, err := h.svc.SetValue(r.Context(), owner(r), chi.URLParam(r, "name"), body.Value)
	if err != nil {
		return problem(err)
	}

	return h.codec.Respond(w, r, http.StatusCreated, secret)
}

func (h handlers) rotate(w http.ResponseWriter, r *http.Request) error {
	secret, err := h.svc.Rotate(r.Context(), owner(r), chi.URLParam(r, "name"))
	if err != nil {
		return problem(err)
	}

	return h.codec.Respond(w, r, http.StatusOK, secret)
}

func (h handlers) claimRotation(w http.ResponseWriter, r *http.Request) error {
	claim, err := h.svc.ClaimRotation(r.Context(), chi.URLParam(r, "name"))
	if err != nil {
		return problem(err)
	}
	if claim == nil {
		w.WriteHeader(http.StatusNoContent)
		return nil
	}
	w.Header().Set("Cache-Control", "no-store")

	return h.codec.Respond(w, r, http.StatusOK, claim)
}

func (h handlers) finishRotation(w http.ResponseWriter, r *http.Request) error {
	var result models.RotationResult
	if err := h.codec.Decode(w, r, &result); err != nil {
		return err
	}
	secret, err := h.svc.FinishRotation(r.Context(), chi.URLParam(r, "name"), result)
	if err != nil {
		return problem(err)
	}

	return h.codec.Respond(w, r, http.StatusOK, secret)
}

func (h handlers) readValue(w http.ResponseWriter, r *http.Request) error {
	var version int64
	if raw := r.URL.Query().Get("version"); raw != "" {
		var err error
		if version, err = strconv.ParseInt(raw, 10, 64); err != nil || version < 1 {
			return httpx.BadRequest("invalid_version", "The version must be a positive integer.")
		}
	}
	value, err := h.svc.ReadValue(r.Context(), owner(r), chi.URLParam(r, "name"), version)
	if err != nil {
		return problem(err)
	}
	w.Header().Set("Cache-Control", "no-store")

	return h.codec.Respond(w, r, http.StatusOK, value)
}

func (h handlers) listSyncs(w http.ResponseWriter, r *http.Request) error {
	syncs, err := h.svc.Syncs(r.Context())
	if err != nil {
		return problem(err)
	}

	return h.codec.Respond(w, r, http.StatusOK, map[string][]models.Sync{"syncs": orEmpty(syncs)})
}

func (h handlers) putSync(w http.ResponseWriter, r *http.Request) error {
	var spec models.SyncSpec
	if err := h.codec.Decode(w, r, &spec); err != nil {
		return err
	}
	sync, created, err := h.svc.PutSync(r.Context(), chi.URLParam(r, "namespace"), chi.URLParam(r, "name"), spec)
	if err != nil {
		return problem(err)
	}

	return h.codec.Respond(w, r, putStatus(created), sync)
}

func (h handlers) deleteSync(w http.ResponseWriter, r *http.Request) error {
	if err := h.svc.DeleteSync(r.Context(), chi.URLParam(r, "namespace"), chi.URLParam(r, "name")); err != nil {
		return problem(err)
	}
	w.WriteHeader(http.StatusNoContent)

	return nil
}

func (h handlers) issueToken(w http.ResponseWriter, r *http.Request) error {
	var body models.TokenRequest
	if err := h.codec.Decode(w, r, &body); err != nil {
		return err
	}
	token, err := h.svc.IssueToken(r.Context(), body.Audience)
	if err != nil {
		return problem(err)
	}
	w.Header().Set("Cache-Control", "no-store")

	return h.codec.Respond(w, r, http.StatusCreated, token)
}

// putStatus is the status of a PUT: 201 if it created the thing, else 200.
func putStatus(created bool) int {
	if created {
		return http.StatusCreated
	}

	return http.StatusOK
}

// orEmpty returns list, or an empty list if it is nil, so it is written as
// [] and not null.
func orEmpty[T any](list []T) []T {
	if list == nil {
		return []T{}
	}

	return list
}

// problem turns a service error into the problem the client is sent.
func problem(err error) error {
	switch {
	case errors.Is(err, service.ErrInvalid):
		return httpx.UnprocessableEntity("invalid_request", err.Error())
	case errors.Is(err, service.ErrForbidden):
		return httpx.Forbidden("forbidden", err.Error())
	case errors.Is(err, service.ErrSecretNotFound):
		return httpx.NotFound("secret_not_found", err.Error())
	case errors.Is(err, service.ErrVersionNotFound):
		return httpx.NotFound("version_not_found", err.Error())
	case errors.Is(err, service.ErrSyncNotFound):
		return httpx.NotFound("sync_not_found", err.Error())
	case errors.Is(err, service.ErrSecretInUse):
		return httpx.Conflict("secret_in_use", err.Error())
	case errors.Is(err, service.ErrRotationConflict):
		return httpx.Conflict("rotation_conflict", err.Error())
	case errors.Is(err, service.ErrRotationFailed):
		return rotationFailed(err)
	default:
		return httpx.Internal(err)
	}
}

// rotationFailed is the 502 for a Rotation that was asked for and failed:
// the reason is logged, and recorded on the Secret to be read there.
func rotationFailed(err error) error {
	p, buildErr := httpx.NewProblem(http.StatusBadGateway, "rotation_failed", "", err)
	if buildErr != nil {
		return httpx.Internal(errors.Join(err, buildErr))
	}

	return p
}
