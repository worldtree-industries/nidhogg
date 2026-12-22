# Service Tokens are signed with ML-DSA, and the algorithm can change

Signing Keys are ML-DSA keys (FIPS 204), and a Service Token is a JWS published against `AKP` keys, as RFC 9964 specifies. Nidhogg signs with ML-DSA-44 unless told otherwise. It uses no elliptic-curve or RSA cryptography of its own: what it stores is sealed with AES-256-GCM, which a quantum computer doesn't break.

We don't want new systems to rest on elliptic curves. The attack that threatens them is Shor's algorithm on a quantum computer, and it breaks RSA of any practical size the same way, so RSA-4096 would have bought larger keys and no more safety. ML-DSA is the post-quantum signature NIST standardised for general use, and it is in Go's standard library (`crypto/mldsa`), so nidhogg takes on no cryptographic dependency.

ML-DSA-44 is NIST's security category 2, and what Go suggests for most uses. It gives the smallest token, about 3.5 KB, which matters because a token travels with every call between services. ML-DSA-65 (category 3) would be about 4.7 KB.

## Changing the algorithm

The Signing Algorithm belongs to each Signing Key, not to nidhogg as a whole: a key is stored and published with its algorithm, and a token names the algorithm of the key that signed it. So changing algorithm is the same event as replacing a Signing Key.

- **To another algorithm nidhogg already knows** (ML-DSA-44, -65 or -87): set `NIDHOGG_SIGNING_ALGORITHM` and restart nidhogg-server. A new Signing Key takes over at once. No service is rebuilt or restarted: every client accepts every algorithm it knows, and tokens issued before the change stay valid until they expire.
- **To a new algorithm**: add it to the table in `models/signing.go`, which is the only code that knows the algorithms. Then release in this order: services pick up the new client, and only after that is nidhogg-server told to sign with it. A client passes over published keys of an algorithm it doesn't know, so nidhogg can run the new build early without breaking anyone.

A verifier refuses a token whose algorithm isn't its key's, so a token can't be made to verify by claiming another algorithm.

## Considered Options

- **Ed25519 (EdDSA)**: built first, then replaced. Small and fast, with 64-byte signatures, but it is an elliptic curve.
- **RSA-4096**: supported by every JWT library, but no stronger than a curve against the attack in question, with 512-byte signatures and slow key generation.
- **ML-DSA-65 as the Default**: built second. A higher security category for about 1.2 KB more per token; we preferred the smaller token.
- **SLH-DSA (FIPS 205)**: rests only on hash functions, the most conservative assumption, but its signatures are 8 to 50 KB, too large for a header on every request.
- **A composite of ML-DSA and a classical algorithm**: guards against a flaw being found in ML-DSA, which is new. The JOSE composite algorithms are still an Internet-Draft, and one half would be an elliptic curve or RSA.
- **One algorithm fixed in code**: simpler, but changing it would mean rebuilding every service at the same moment as nidhogg.

## Consequences

- A Service Token is about 3.5 KB, where an Ed25519 one was about 400 bytes. Every proxy and server between services must accept request headers that large. Go's and mjolnir's limits are far above it.
- The JWT library has no ML-DSA, so `models.ServiceTokenSigner` supplies the signing method to it, in a few lines over the standard library.
- A service not written in Go needs a JOSE library that implements RFC 9964, which was published in May 2026.
- Developers never see the algorithm: it appears nowhere in the client's API.
