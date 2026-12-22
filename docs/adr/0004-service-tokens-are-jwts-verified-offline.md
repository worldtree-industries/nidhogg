# Service Tokens are JWTs verified offline, issued to anyone

A Service Token is a signed JWT (ADR 0007 says with what) naming the caller's Identity and one Audience (the Deployable being called), valid for ten minutes. Services verify it against nidhogg's published Signing Keys, without calling nidhogg, so nidhogg is not in the path of every request and a short outage breaks nothing already running.

Nidhogg issues a token for any Audience to any Identity. A token therefore authenticates: it says truthfully who is calling, and a Deployable accepts only tokens made for it. It doesn't authorize. That is deliberate: adding a dependency on another service must need no action beyond writing the call, and what we need first is that services only answer authenticated services.

Signing Keys are replaced every 24 hours. A superseded key stays published until every token it signed has expired, and a verifier that sees a key it doesn't know fetches the keys again.

The caller's Identity in a token is what nidhogg verified, never what the caller said, so it is evidence of who called. Each token also has an ID. Nidhogg logs it at issue with the caller and the Audience, and the called service's middleware puts it, with the caller, on the service's access line (`middleware.Annotate`, mjolnir ADR-0009), so the two logs join on it.

## Considered Options

- **Each Audience lists its callers, managed by an Admin**: built first, then removed. Every new dependency needed someone to edit a list.
- **Callers declare their dependencies in the Manifest, and Brokkr registers them**: no manual step, but one more thing for a developer to know, and it needs Brokkr.
- **Kubernetes service account tokens with a per-service audience, verified by each service**: nothing to build, but every service needs TokenReview rights or the cluster's keys.
- **Opaque tokens checked with nidhogg on each request**: can be revoked at once, but puts nidhogg in every request's path.
- **mTLS through a service mesh**: stronger, and far more to run.

## Consequences

- Any workload in the cluster that can reach nidhogg can call any service as itself. A service that must serve only some callers checks the caller in its own code.
- A Service Token can't be revoked before it expires.
- The caller is named as `namespace/serviceaccount`, not by Deployable name: the service account is what Kubernetes proves. A caller's Deployable name would be its own claim. The registry below is what would let nidhogg vouch for it.
- A token is reused for up to five minutes, so one token ID covers many calls. The request ID tells them apart.
- An Audience is a bare Deployable name, so two Deployables of that name on one nidhogg accept each other's tokens.

## What comes next

The intended next step, not built: Brokkr curates a registry of the services it deploys, and has nidhogg create a rotating secret for each. The service being called holds that secret, not its callers, and checks an incoming token's secret and service name against nidhogg. That makes the registry, which is reviewed in git, the place where a service becomes callable, still with nothing for a developer to do. The details are open, among them how a caller's token comes to carry something the called service's secret can check.
