package models

import (
	"time"
)

// Secret is a named value nidhogg holds, as it is described: never its
// value. Each value it has had is a Version, and the newest is current.
type Secret struct {
	// Owner is the Identity whose Secret it is: the one that declared it.
	// Names are unique within an Owner.
	Owner       Identity `json:"owner"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	// Readers are the Identities that may read the Secret's value beside
	// its Owner.
	Readers []Identity `json:"readers"`
	// Rotation is the Secret's Rotation Policy, or nil if it only changes
	// when a value is written.
	Rotation *RotationPolicy `json:"rotation,omitempty"`
	// CurrentVersion numbers the current Version from 1. Zero means the
	// Secret has no value yet.
	CurrentVersion int64     `json:"current_version"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
	// RotatedAt is when the current Version was written.
	RotatedAt *time.Time `json:"rotated_at,omitempty"`
	// NextRotationAt is when the Rotation Policy next replaces the value.
	NextRotationAt *time.Time `json:"next_rotation_at,omitempty"`
	// RotationError is why the last Rotation failed. It is empty once one
	// succeeds.
	RotationError string `json:"rotation_error,omitempty"`
}

// SecretSpec is a Declaration: what its Owner says about a Secret, which is
// everything but its value.
type SecretSpec struct {
	Description string          `json:"description,omitempty"`
	Readers     []Identity      `json:"readers"`
	Rotation    *RotationPolicy `json:"rotation,omitempty"`
}

// maxDescriptionLength bounds a Secret's description.
const maxDescriptionLength = 1024

// Check reports whether the spec is valid.
func (s SecretSpec) Check() error {
	if len(s.Description) > maxDescriptionLength {
		return errTooLong("description", maxDescriptionLength)
	}
	if err := CheckIdentities(s.Readers); err != nil {
		return err
	}
	if s.Rotation != nil {
		return s.Rotation.Check()
	}

	return nil
}

// MaxValueBytes is the largest value a Version may hold. A Kubernetes Secret
// holds at most 1 MiB in all, so this leaves room for several in one Sync.
const MaxValueBytes = 256 << 10

// SecretValue is one Version of a Secret, with its value.
type SecretValue struct {
	Owner     Identity  `json:"owner"`
	Name      string    `json:"name"`
	Version   int64     `json:"version"`
	Value     string    `json:"value"`
	CreatedAt time.Time `json:"created_at"`
}

// NewValue is the body with which a Secret's next Version is written.
type NewValue struct {
	Value string `json:"value"`
}

// Sealed is a value encrypted for storage: the ciphertext under its own Data
// Key, and that Data Key wrapped by the Root Key named.
type Sealed struct {
	Ciphertext []byte
	WrappedKey []byte
	RootKeyID  string
}
