package models

import (
	"time"
)

// DefaultIssuer is the issuer of Service Tokens unless nidhogg-server is
// configured with another.
const DefaultIssuer = "nidhogg"

// JWKSPath is the path nidhogg-server publishes its Signing Keys at.
const JWKSPath = "/.well-known/jwks.json"

// TokenRequest asks for a Service Token for an Audience: the name of the
// Deployable the caller is about to call.
type TokenRequest struct {
	Audience string `json:"audience"`
}

// Token is a Service Token: a signed JWT that proves its caller's Identity
// to one Audience until it expires.
type Token struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// JWKS is the set of public Signing Keys, as RFC 7517 writes it.
type JWKS struct {
	Keys []JWK `json:"keys"`
}

// JWKUse is the use of every published Signing Key: signatures.
const JWKUse = "sig"

// JWK is one public Signing Key. Its Algorithm says how to read the rest.
type JWK struct {
	KeyType   string `json:"kty"`
	KeyID     string `json:"kid"`
	Use       string `json:"use"`
	Algorithm string `json:"alg"`
	// Pub is the public key of an AKP key (RFC 9964), base64url without
	// padding.
	Pub string `json:"pub,omitempty"`
}
