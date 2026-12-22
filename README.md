# nidhogg

A secret server for the cluster. nidhogg holds Secrets encrypted in Postgres, rotates them on a schedule, writes them into Kubernetes Secrets, and issues short-lived Service Tokens so that services can prove who they are to each other.

A developer uses all of it from their own code, with nothing to set up anywhere else. The only secret nidhogg doesn't hold is the one that protects all the others: its Root Key, which lives in 1Password and is handed to it at startup.

The terms in capitals are defined in [GLOSSARY.md](GLOSSARY.md). The decisions behind the design are in [docs/adr](docs/adr).

## Using nidhogg from a service

```go
import "github.com/worldtree-industries/nidhogg/client"

nidhogg := client.New(ctx)
```

That is the whole setup. A Deployable that Brokkr deploys already has what the client needs (see [docs/brokkr-contract.md](docs/brokkr-contract.md)).

### Secrets

Declaring a Secret in code is all it takes for it to exist. It belongs to the service that declared it, and nothing else can read it.

```go
// A random value that nidhogg generates and replaces every 30 days.
sessionKey := nidhogg.Secret("session-key", client.RotateEvery(30*24*time.Hour))

key, err := sessionKey.Value(ctx)
```

`Value` waits for the first read, then answers at once from what the client last read. The client looks for a new Version every 30 seconds, so `Value` follows each Rotation by itself.

| Declaration | What you get |
| --- | --- |
| `Secret("stripe-key")` | A value a person writes, such as another company's API key. `Value` returns an error until someone has written one. |
| `Secret("k", RotateEvery(d))` | A random value, replaced every `d`. |
| `Secret("k", RotateEvery(d), Generated(48, models.AlphabetHex))` | The same, with a length and alphabet of your choosing. |
| `Secret("k", RotateEvery(d), AppliedBy(fn))` | A random value that your `fn` puts into effect before it becomes current. For credentials that live in another system, such as a database role's password. |
| `Secret("k", RotateEvery(d), MintedBy(fn))` | A value your `fn` supplies. For credentials another system creates, such as an API token. |

Other options:

- `SharedWith("shop/worker")` lets another Identity read the Secret, which it does with `nidhogg.SecretOf("shop/checkout", "db-password")`.
- `OnChange(fn)` calls `fn` with each new Version, for code that must act on a new value, such as reconfiguring a connection pool.
- `Description("...")` says what the Secret is for.

With `AppliedBy` and `MintedBy`, one replica of the service carries out each Rotation, from the client's background work. If your function fails, the Secret keeps its value and the Rotation is tried again a minute later. `AppliedBy`'s function is offered the same value again after a failure, so it must be safe to repeat.

`secret.Version(ctx, n)` reads an earlier Version, to keep accepting the previous value for a while after a Rotation. The 10 newest are kept.

### Calling another service

```go
// Call billing-server as this service.
billing := &http.Client{Transport: nidhogg.Transport("billing-server", nil)}

// Serve only authenticated services.
r.Use(nidhogg.Authenticated)
caller := client.Caller(r.Context()) // "shop/checkout"
```

Calling a new service needs only its Deployable name. `Authenticated` answers 401 to anything without a valid Service Token for this service, and `Caller` says who is calling.

Any service can get a token for any other, so a verified token says who is calling, not that they may. A handler that serves only some callers checks `Caller`.

Every call is recorded with the service that made it, with nothing for a developer to write. The token carries the caller's Identity, which nidhogg takes from the caller's own proof of who it is, so a caller can't claim to be another. `Authenticated` puts the caller and the token's ID on the service's own access line, and on what mjolnir logs about a panic or a server error in that request. It logs each call it refuses. nidhogg-server logs the same token ID when it issues the token, so a call can be traced back to the issuing. `client.CallOf(ctx)` gives a handler all of it.

## For the people who run nidhogg

Everything below is for platform operators. Developers don't need it.

### Admins

An Admin is an Identity listed in `NIDHOGG_ADMINS`. Admins can manage any Owner's Secrets and manage Syncs. They can't read a value unless they own the Secret or it is shared with them. From a shell:

```bash
TOKEN=$(kubectl create token nidhogg-admin -n nidhogg --audience nidhogg)
api() { curl -sS -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' "$@"; }

# Write a value that only a person has, into a Secret a service declared.
api -X POST $NIDHOGG/v1/identities/shop/checkout/secrets/stripe-key/versions -d '{"value": "sk_live_..."}'

# Rotate a Secret now, for example after a leak.
api -X POST $NIDHOGG/v1/identities/shop/checkout/secrets/session-key/rotate

# See every Secret, with when each is next rotated and why a Rotation failed.
api "$NIDHOGG/v1/secrets?all=true"
```

### Syncs

A Sync keeps a Kubernetes Secret equal to the current Versions of the Secrets it names, for Helm charts and other workloads that can't use the client. The Secrets are usually the Admin's own:

```bash
api -X PUT $NIDHOGG/v1/secrets/harbor-db-password -d '{"rotation": {"interval": "720h", "generator": {}}}'
api -X PUT $NIDHOGG/v1/syncs/harbor/db-credentials -d '{
  "data": {"password": "nidhogg/nidhogg-admin/harbor-db-password"}}'
```

A Sync is rewritten when one of its Secrets gets a new Version, and every 30 seconds, which also repairs a Kubernetes Secret that was edited or deleted. It hands the values to everything that can read that Kubernetes Secret. Deleting a Sync leaves the Kubernetes Secret in place.

### The API

Everything under `/v1` needs `Authorization: Bearer <service account token for nidhogg>`. Errors are RFC 9457 problem documents.

| Request | What it does |
| --- | --- |
| `PUT /v1/secrets/{name}` | Declare one of the caller's own Secrets: `description`, `readers`, `rotation`. |
| `GET /v1/secrets`, `GET /v1/secrets/{name}` | Describe the caller's Secrets, without values. `?all=true` gives an Admin everyone's. |
| `GET /v1/secrets/{name}/value` | The current Version with its value, or `?version=N`. |
| `POST /v1/secrets/{name}/versions` | Write the next Version: `{"value": "..."}`. |
| `POST /v1/secrets/{name}/rotate` | Rotate now. |
| `POST`, `PUT /v1/secrets/{name}/rotation` | Claim a Rotation that is due, and report how it went. This is what `AppliedBy` and `MintedBy` use. |
| `DELETE /v1/secrets/{name}` | Delete the Secret and its Versions. Answers 409 while a Sync names it. |
| `/v1/identities/{namespace}/{account}/secrets/...` | The same, except claiming, for another Owner's Secrets: for its Readers to read, and for Admins to manage. |
| `POST /v1/tokens` | `{"audience": "billing-server"}` answers a Service Token. |
| `GET /.well-known/jwks.json` | The public Signing Keys. No authentication. |
| `PUT`, `DELETE /v1/syncs/{namespace}/{name}`, `GET /v1/syncs` | Manage Syncs. Admins only. |

To anyone who can't read it, a Secret answers 404, the same as one that doesn't exist. A Service Token is a JWT signed with ML-DSA-44, a post-quantum algorithm, with `iss` nidhogg, `sub` the caller's Identity, and `aud` the Deployable being called. It is valid for 10 minutes, and the client renews it at half that. It is about 3.5 KB, so anything in front of a service must accept request headers of that size.

### Running nidhogg-server

| Variable | Meaning | Default |
| --- | --- | --- |
| `DATABASE_URL` | Postgres connection string. The schema is migrated at startup. | required |
| `NIDHOGG_ROOT_KEYS` | The Root Keys, `id:key,id:key`. Each key is 32 bytes in base64; the first is the active one. | required |
| `NIDHOGG_ADMINS` | Comma-separated Identities of the Admins, such as `nidhogg/nidhogg-admin`. | required |
| `PORT` | Port to listen on. | `8080` |
| `NIDHOGG_TOKEN_AUDIENCE` | The audience callers' service account tokens must be issued for. | `nidhogg` |
| `NIDHOGG_ISSUER` | The issuer of Service Tokens. | `nidhogg` |
| `NIDHOGG_TOKEN_TTL` | How long a Service Token is valid. | `10m` |
| `NIDHOGG_SIGNING_KEY_LIFETIME` | How long a Signing Key signs before the next takes over. | `24h` |
| `NIDHOGG_SIGNING_ALGORITHM` | What Service Tokens are signed with: `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`. Changing it needs only a restart of nidhogg-server (ADR 0007). | `ML-DSA-44` |
| `NIDHOGG_RECONCILE_INTERVAL` | How often due Secrets are rotated and Syncs rewritten. | `30s` |

It must run in Kubernetes, and its service account needs:

- `create` on `tokenreviews` (`authentication.k8s.io`), cluster-wide;
- `get`, `create` and `patch` on `secrets` in every namespace a Sync writes to.

Several replicas can run at once: Rotation and Signing Key changes take locks in Postgres.

### The Root Key

Make one with `openssl rand -base64 32`, keep it in 1Password, and give it to nidhogg through a Kubernetes Secret that the 1Password operator writes:

```
NIDHOGG_ROOT_KEYS=2026-12:3q2+7w...
```

The ID before the colon is any name you like. nidhogg never stores the Root Key. It refuses to start if a Root Key it needs is missing or wrong.

To replace it:

1. Put the new Root Key first and keep the old one: `NIDHOGG_ROOT_KEYS=2027-06:<new>,2026-12:<old>`. Restart. At startup nidhogg moves everything to the first key.
2. Take the old one out: `NIDHOGG_ROOT_KEYS=2027-06:<new>`. Restart.

### Disaster recovery

nidhogg can be rebuilt from two things: a backup of its Postgres database, and the Root Key from 1Password. Without the Root Key the backup can't be read by anyone, including you.

## What it doesn't do yet

- A workload that reads a Sync's Kubernetes Secret through environment variables keeps the old value until it restarts. Mounted files update by themselves, and the client follows Rotations.
- A Secret with `AppliedBy` or `MintedBy` is only rotated while its service is running.
- Who may call whom isn't restricted (ADR 0004 says what comes next).
- There is no CLI or UI for Admins, only the API.
- The audit trail is the server's log, which records who read, wrote and rotated what, and never a value.
- A Sync writes a Secret's value as it is. It can't build a connection string or a `.dockerconfigjson` out of several.

## Development

| Command            | What it does                                  |
| ------------------ | --------------------------------------------- |
| `make lint`        | Run golangci-lint                             |
| `make test`        | Run the tests                                 |
| `make build`       | Build everything, and each binary into `bin/` |
| `make run-<name>`  | Run the binary in `cmd/<name>`                |
| `make install`     | `go install` every binary                     |
| `make setup-hooks` | Turn on the pre-commit hook in a fresh clone  |

The system tests in `internal/systemtest` run the real server in-process against Postgres, with real clients, a fake Kubernetes and a fake clock. They need `DATABASE_URL` to point at a Postgres server on which they can create databases, and are skipped without it.
