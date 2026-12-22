# Build nidhogg instead of running OpenBao

Nidhogg is its own small service on mjolnir, not a deployment of OpenBao. What we want from a secret server is scheduled Rotation of any Secret, including ones only another system can change, and Service Tokens for calls between our own services. OpenBao rotates database credentials but needs a plugin for anything else, and running it means owning its unseal and high-availability procedures for features we wouldn't use.

## Considered Options

- **OpenBao**: free and proven, with Kubernetes auth and versioned storage, but arbitrary Rotation means writing and shipping Go plugins.
- **OpenBao with a rotation service on top**: keeps the proven storage, but is two systems to run and still needs most of nidhogg's Rotation code.
- **Infisical, Doppler**: Rotation is in their paid tiers.

## Consequences

We own the cryptography's correctness. It is kept small on purpose: AES-256-GCM and ML-DSA from the standard library, and no formats of our own beyond the envelope in ADR 0002.
