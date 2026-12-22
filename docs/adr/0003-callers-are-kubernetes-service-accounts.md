# Callers are Kubernetes service accounts

The only credential nidhogg accepts is a Kubernetes service account token issued for the audience `nidhogg`, which it checks with a TokenReview. A caller's Identity is its `namespace/serviceaccount`, and Admins are Identities too, listed in `NIDHOGG_ADMINS`. So there is nothing to hand out before a workload can fetch its first Secret, and nothing of nidhogg's own to leak: Kubernetes issues, renews and revokes the tokens. A human acts as an Admin with `kubectl create token`.

The audience is required because a token for the Kubernetes API itself would let whoever receives it act as the caller there.

## Considered Options

- **API keys issued by nidhogg**: each one is a secret that has to reach its workload some other way first.
- **Authentik (OIDC) for Admins**: a nicer login for humans, but nidhogg would then depend on a service that will depend on it for its own secrets.

## Consequences

Nidhogg runs only in Kubernetes, and a caller outside the cluster needs a service account token minted for it.

A pod needs a token for the audience `nidhogg` mounted into it. Developers must never write that themselves: Brokkr adds it to every Deployable (`docs/brokkr-contract.md`).
