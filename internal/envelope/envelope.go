// Package envelope encrypts values for storage. Each value is encrypted with
// its own Data Key, and the Data Key is wrapped by a Root Key that nidhogg is
// given at startup and never stores. Both use AES-256-GCM.
//
// Like clock it is shared infrastructure, not a Layer.
package envelope

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/worldtree-industries/nidhogg/models"
)

// KeyBytes is the length of a Root Key and of a Data Key.
const KeyBytes = 32

// ErrUnknownRootKey means a value was sealed with a Root Key the Keyring
// doesn't hold.
var ErrUnknownRootKey = errors.New("the value is sealed with a Root Key that isn't configured")

// Keyring holds the Root Keys. It seals with the active one and opens with
// any of them, so a Root Key can be replaced without losing what the last
// one sealed.
type Keyring struct {
	active string
	keys   map[string]cipher.AEAD
}

// Parse reads Root Keys written "id:key,id:key", where each key is 32 bytes
// in standard base64 and each ID is a name of your choosing. The first is the
// active Root Key.
func Parse(list string) (*Keyring, error) {
	ring := &Keyring{keys: map[string]cipher.AEAD{}}
	for entry := range strings.SplitSeq(list, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		id, encoded, ok := strings.Cut(entry, ":")
		if !ok || id == "" {
			return nil, errors.New("a Root Key must be written id:key")
		}
		if _, dup := ring.keys[id]; dup {
			return nil, fmt.Errorf("the Root Key ID %q is used twice", id)
		}
		key, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil, fmt.Errorf("the Root Key %q isn't standard base64", id)
		}
		if len(key) != KeyBytes {
			return nil, fmt.Errorf("the Root Key %q is %d bytes, not %d", id, len(key), KeyBytes)
		}
		aead, err := newAEAD(key)
		if err != nil {
			return nil, err
		}
		ring.keys[id] = aead
		if ring.active == "" {
			ring.active = id
		}
	}
	if ring.active == "" {
		return nil, errors.New("no Root Key is configured")
	}

	return ring, nil
}

// ActiveKeyID is the ID of the Root Key that Seal wraps Data Keys with.
func (k *Keyring) ActiveKeyID() string {
	return k.active
}

// Seal encrypts plaintext under a new Data Key, wrapped by the active Root
// Key. context says what the value is, such as the Secret and Version: Open
// needs the same context, so a sealed value can't be moved to another row.
func (k *Keyring) Seal(plaintext, context []byte) (models.Sealed, error) {
	dataKey := make([]byte, KeyBytes)
	if _, err := rand.Read(dataKey); err != nil {
		return models.Sealed{}, fmt.Errorf("generate a Data Key: %w", err)
	}
	data, err := newAEAD(dataKey)
	if err != nil {
		return models.Sealed{}, err
	}

	ciphertext, err := seal(data, plaintext, context)
	if err != nil {
		return models.Sealed{}, err
	}
	wrapped, err := seal(k.keys[k.active], dataKey, context)
	if err != nil {
		return models.Sealed{}, err
	}

	return models.Sealed{Ciphertext: ciphertext, WrappedKey: wrapped, RootKeyID: k.active}, nil
}

// Open decrypts a value Seal encrypted with the same context.
func (k *Keyring) Open(sealed models.Sealed, context []byte) ([]byte, error) {
	dataKey, err := k.unwrap(sealed, context)
	if err != nil {
		return nil, err
	}
	data, err := newAEAD(dataKey)
	if err != nil {
		return nil, err
	}

	plaintext, err := open(data, sealed.Ciphertext, context)
	if err != nil {
		return nil, fmt.Errorf("decrypt the value: %w", err)
	}

	return plaintext, nil
}

// Rewrap wraps a sealed value's Data Key with the active Root Key, leaving
// the ciphertext as it is.
func (k *Keyring) Rewrap(sealed models.Sealed, context []byte) (models.Sealed, error) {
	dataKey, err := k.unwrap(sealed, context)
	if err != nil {
		return models.Sealed{}, err
	}
	wrapped, err := seal(k.keys[k.active], dataKey, context)
	if err != nil {
		return models.Sealed{}, err
	}

	return models.Sealed{Ciphertext: sealed.Ciphertext, WrappedKey: wrapped, RootKeyID: k.active}, nil
}

func (k *Keyring) unwrap(sealed models.Sealed, context []byte) ([]byte, error) {
	root, ok := k.keys[sealed.RootKeyID]
	if !ok {
		return nil, fmt.Errorf("%w: %q", ErrUnknownRootKey, sealed.RootKeyID)
	}
	dataKey, err := open(root, sealed.WrappedKey, context)
	if err != nil {
		return nil, fmt.Errorf("unwrap the Data Key with Root Key %q: %w", sealed.RootKeyID, err)
	}

	return dataKey, nil
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("build the cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("build the cipher: %w", err)
	}

	return aead, nil
}

// seal encrypts plaintext with a random nonce, which it puts first.
func seal(aead cipher.AEAD, plaintext, context []byte) ([]byte, error) {
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate a nonce: %w", err)
	}

	return aead.Seal(nonce, nonce, plaintext, context), nil
}

func open(aead cipher.AEAD, sealed, context []byte) ([]byte, error) {
	if len(sealed) < aead.NonceSize() {
		return nil, errors.New("the ciphertext is too short")
	}
	nonce, ciphertext := sealed[:aead.NonceSize()], sealed[aead.NonceSize():]

	plaintext, err := aead.Open(nil, nonce, ciphertext, context)
	if err != nil {
		return nil, errors.New("the ciphertext doesn't authenticate")
	}

	return plaintext, nil
}
