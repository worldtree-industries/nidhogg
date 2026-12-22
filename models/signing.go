package models

import (
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
)

// SigningAlgorithm names a signature algorithm Service Tokens can be signed
// with, by its JWS "alg" name.
//
// This file is the one place that knows the algorithms. To add one, give it
// a name here and an entry in signingAlgorithms. Clients must be built with
// it before nidhogg-server is told to sign with it (ADR 0007).
type SigningAlgorithm string

// The Signing Algorithms: the parameter sets of ML-DSA, the post-quantum
// signature scheme of FIPS 204, as RFC 9964 names them.
const (
	// MLDSA44 is NIST security category 2, with the smallest signatures.
	MLDSA44 SigningAlgorithm = "ML-DSA-44"
	// MLDSA65 is NIST security category 3.
	MLDSA65 SigningAlgorithm = "ML-DSA-65"
	// MLDSA87 is NIST security category 5.
	MLDSA87 SigningAlgorithm = "ML-DSA-87"
)

// DefaultSigningAlgorithm is what nidhogg-server signs with unless it is
// configured with another.
const DefaultSigningAlgorithm = MLDSA44

// SigningKey is a private Signing Key of some Signing Algorithm.
type SigningKey interface {
	// Algorithm is the Signing Algorithm the key is for.
	Algorithm() SigningAlgorithm
	// Sign signs message.
	Sign(message []byte) ([]byte, error)
	// Seed returns what the key is stored as: ParseSigningKey reads it back.
	Seed() []byte
	// Public returns the public half.
	Public() PublicSigningKey
}

// PublicSigningKey is a public Signing Key of some Signing Algorithm.
type PublicSigningKey interface {
	// Algorithm is the Signing Algorithm the key is for.
	Algorithm() SigningAlgorithm
	// Verify reports whether signature is the key's signature of message.
	Verify(message, signature []byte) error
	// Bytes returns what the key is stored as: ParsePublicSigningKey reads
	// it back.
	Bytes() []byte
	// JWK returns the key as it is published, with the ID given.
	JWK(keyID string) JWK
}

// signingAlgorithm is how one Signing Algorithm is carried out.
type signingAlgorithm struct {
	generate    func() (SigningKey, error)
	parse       func(seed []byte) (SigningKey, error)
	parsePublic func(encoding []byte) (PublicSigningKey, error)
	// fromJWK reads a published key, whose "alg" is this algorithm.
	fromJWK func(jwk JWK) (PublicSigningKey, error)
}

// signingAlgorithms is every Signing Algorithm this build knows.
//
//nolint:gochecknoglobals // the fixed, read-only table of algorithms
var signingAlgorithms = map[SigningAlgorithm]signingAlgorithm{
	MLDSA44: mldsaAlgorithm(MLDSA44, mldsa.MLDSA44()),
	MLDSA65: mldsaAlgorithm(MLDSA65, mldsa.MLDSA65()),
	MLDSA87: mldsaAlgorithm(MLDSA87, mldsa.MLDSA87()),
}

// SigningAlgorithms returns every Signing Algorithm this build knows, by
// name.
func SigningAlgorithms() []SigningAlgorithm {
	names := make([]SigningAlgorithm, 0, len(signingAlgorithms))
	for name := range signingAlgorithms {
		names = append(names, name)
	}
	slices.Sort(names)

	return names
}

// Check reports whether a is a Signing Algorithm this build knows.
func (a SigningAlgorithm) Check() error {
	_, err := a.implementation()
	return err
}

func (a SigningAlgorithm) implementation() (signingAlgorithm, error) {
	impl, ok := signingAlgorithms[a]
	if !ok {
		return signingAlgorithm{}, fmt.Errorf(
			"unknown Signing Algorithm %q: this build knows %v",
			string(a),
			SigningAlgorithms(),
		)
	}

	return impl, nil
}

// NewSigningKey generates a Signing Key for the algorithm.
func (a SigningAlgorithm) NewSigningKey() (SigningKey, error) {
	impl, err := a.implementation()
	if err != nil {
		return nil, err
	}

	return impl.generate()
}

// ParseSigningKey returns the private Signing Key stored as seed.
func (a SigningAlgorithm) ParseSigningKey(seed []byte) (SigningKey, error) {
	impl, err := a.implementation()
	if err != nil {
		return nil, err
	}

	return impl.parse(seed)
}

// ParsePublicSigningKey returns the public Signing Key stored as encoding.
func (a SigningAlgorithm) ParsePublicSigningKey(encoding []byte) (PublicSigningKey, error) {
	impl, err := a.implementation()
	if err != nil {
		return nil, err
	}

	return impl.parsePublic(encoding)
}

// PublicSigningKey returns the public Signing Key that k publishes, or an
// error if it is for a Signing Algorithm this build doesn't know.
func (k JWK) PublicSigningKey() (PublicSigningKey, error) {
	impl, err := SigningAlgorithm(k.Algorithm).implementation()
	if err != nil {
		return nil, err
	}

	return impl.fromJWK(k)
}

// ServiceTokenSigner signs and verifies Service Tokens with one Signing
// Algorithm. It is the signing method that nidhogg-server and the client
// give their JWT library, one for each Signing Algorithm.
//
// It refuses a key of another Signing Algorithm, so a token can't be made
// to verify by claiming a different algorithm than its key is for.
type ServiceTokenSigner struct {
	Algorithm SigningAlgorithm
}

// Alg returns the algorithm's JWS name.
func (s ServiceTokenSigner) Alg() string { return string(s.Algorithm) }

// Sign signs signingInput with key, which must be a SigningKey of the
// signer's algorithm.
func (s ServiceTokenSigner) Sign(signingInput string, key any) ([]byte, error) {
	private, ok := key.(SigningKey)
	if !ok {
		return nil, fmt.Errorf("a Service Token is signed with a Signing Key, not a %T", key)
	}
	if private.Algorithm() != s.Algorithm {
		return nil, fmt.Errorf("the Signing Key is for %s, not %s", private.Algorithm(), s.Algorithm)
	}

	return private.Sign([]byte(signingInput))
}

// Verify reports whether signature is key's signature of signingInput. key
// must be a PublicSigningKey of the signer's algorithm.
func (s ServiceTokenSigner) Verify(signingInput string, signature []byte, key any) error {
	public, ok := key.(PublicSigningKey)
	if !ok {
		return fmt.Errorf("a Service Token is verified with a public Signing Key, not a %T", key)
	}
	if public.Algorithm() != s.Algorithm {
		return fmt.Errorf("the Signing Key is for %s, not %s", public.Algorithm(), s.Algorithm)
	}

	return public.Verify([]byte(signingInput), signature)
}

// akpKeyType is the "kty" of the keys RFC 9964 defines, ML-DSA's among
// them.
const akpKeyType = "AKP"

// mldsaAlgorithm is ML-DSA with one parameter set, as RFC 9964 uses it in a
// JWS: over the signing input, with an empty context.
func mldsaAlgorithm(name SigningAlgorithm, params mldsa.Parameters) signingAlgorithm {
	parsePublic := func(encoding []byte) (PublicSigningKey, error) {
		key, err := mldsa.NewPublicKey(params, encoding)
		if err != nil {
			return nil, fmt.Errorf("parse the public %s Signing Key: %w", name, err)
		}

		return mldsaPublicKey{name: name, key: key}, nil
	}

	return signingAlgorithm{
		generate: func() (SigningKey, error) {
			key, err := mldsa.GenerateKey(params)
			if err != nil {
				return nil, fmt.Errorf("generate a %s Signing Key: %w", name, err)
			}

			return mldsaKey{name: name, key: key}, nil
		},
		parse: func(seed []byte) (SigningKey, error) {
			key, err := mldsa.NewPrivateKey(params, seed)
			if err != nil {
				return nil, fmt.Errorf("parse the %s Signing Key: %w", name, err)
			}

			return mldsaKey{name: name, key: key}, nil
		},
		parsePublic: parsePublic,
		fromJWK: func(jwk JWK) (PublicSigningKey, error) {
			if jwk.KeyType != akpKeyType {
				return nil, fmt.Errorf("a %s key must have the key type %s, not %q", name, akpKeyType, jwk.KeyType)
			}
			encoding, err := base64.RawURLEncoding.DecodeString(jwk.Pub)
			if err != nil {
				return nil, fmt.Errorf("the %s key's pub isn't base64url", name)
			}

			return parsePublic(encoding)
		},
	}
}

type mldsaKey struct {
	name SigningAlgorithm
	key  *mldsa.PrivateKey
}

func (k mldsaKey) Algorithm() SigningAlgorithm { return k.name }

func (k mldsaKey) Sign(message []byte) ([]byte, error) {
	signature, err := k.key.Sign(nil, message, nil)
	if err != nil {
		return nil, fmt.Errorf("sign with %s: %w", k.name, err)
	}

	return signature, nil
}

func (k mldsaKey) Seed() []byte { return k.key.Bytes() }

func (k mldsaKey) Public() PublicSigningKey {
	return mldsaPublicKey{name: k.name, key: k.key.PublicKey()}
}

type mldsaPublicKey struct {
	name SigningAlgorithm
	key  *mldsa.PublicKey
}

func (k mldsaPublicKey) Algorithm() SigningAlgorithm { return k.name }

func (k mldsaPublicKey) Verify(message, signature []byte) error {
	if err := mldsa.Verify(k.key, message, signature, nil); err != nil {
		return errors.New("the signature isn't the Signing Key's")
	}

	return nil
}

func (k mldsaPublicKey) Bytes() []byte { return k.key.Bytes() }

func (k mldsaPublicKey) JWK(keyID string) JWK {
	return JWK{
		KeyType:   akpKeyType,
		KeyID:     keyID,
		Use:       JWKUse,
		Algorithm: string(k.name),
		Pub:       base64.RawURLEncoding.EncodeToString(k.key.Bytes()),
	}
}
