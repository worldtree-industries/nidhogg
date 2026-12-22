package models

import (
	"errors"
	"fmt"
	"time"
)

// MinRotationInterval is the shortest Interval a Rotation Policy may have.
const MinRotationInterval = time.Minute

// RotationPolicy says when a Secret is rotated and where its next value
// comes from. It needs a Generator, a Rotator or both:
//
//   - a Generator alone: nidhogg generates the next value and makes it
//     current.
//   - a Rotator alone: the Owner's own code supplies the next value.
//   - both: nidhogg generates the next value, and the Owner's code puts it
//     into effect, for example by changing a password, before it becomes
//     current.
type RotationPolicy struct {
	// Interval is how long a Version stays current, as a Go duration such as
	// "720h".
	Interval  Duration   `json:"interval"`
	Generator *Generator `json:"generator,omitempty"`
	// Rotator says that the Owner carries out each Rotation: nidhogg waits
	// for the Owner to claim a Rotation that is due, and to report how it
	// went.
	Rotator bool `json:"rotator,omitempty"`
}

// Check reports whether the policy is valid.
func (p RotationPolicy) Check() error {
	if p.Interval.Std() < MinRotationInterval {
		return fmt.Errorf("the Rotation interval must be at least %s", MinRotationInterval)
	}
	if p.Generator == nil && !p.Rotator {
		return errors.New("a Rotation Policy needs a generator, a rotator or both")
	}
	if p.Generator != nil {
		return p.Generator.Check()
	}

	return nil
}

// Alphabet names the characters a Generator draws from.
type Alphabet string

// The Alphabets.
const (
	// AlphabetAlphanumeric is the letters of both cases and the digits.
	AlphabetAlphanumeric Alphabet = "alphanumeric"
	// AlphabetHex is the lowercase hexadecimal digits.
	AlphabetHex Alphabet = "hex"
	// AlphabetSymbols is AlphabetAlphanumeric plus punctuation.
	AlphabetSymbols Alphabet = "symbols"
)

// Characters returns the Alphabet's characters, or "" if it isn't one. The
// empty Alphabet is AlphabetAlphanumeric.
func (a Alphabet) Characters() string {
	const (
		digits  = "0123456789"
		letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	)
	switch a {
	case "", AlphabetAlphanumeric:
		return letters + digits
	case AlphabetHex:
		return digits + "abcdef"
	case AlphabetSymbols:
		return letters + digits + "!#$%&()*+,-./:;<=>?@[]^_{|}~"
	default:
		return ""
	}
}

// The bounds and Default of a Generator's length.
const (
	MinGeneratedLength     = 16
	MaxGeneratedLength     = 4096
	DefaultGeneratedLength = 32
)

// Generator describes the random values nidhogg generates for a Secret.
type Generator struct {
	// Length is how many characters a value has. Zero means
	// DefaultGeneratedLength.
	Length int `json:"length,omitempty"`
	// Alphabet is what the characters are drawn from. Empty means
	// AlphabetAlphanumeric.
	Alphabet Alphabet `json:"alphabet,omitempty"`
}

// Check reports whether the Generator is valid.
func (g Generator) Check() error {
	if g.Length != 0 && (g.Length < MinGeneratedLength || g.Length > MaxGeneratedLength) {
		return fmt.Errorf("a generated value's length must be from %d to %d", MinGeneratedLength, MaxGeneratedLength)
	}
	if g.Alphabet.Characters() == "" {
		return fmt.Errorf("unknown alphabet %q: use %s, %s or %s",
			g.Alphabet, AlphabetAlphanumeric, AlphabetHex, AlphabetSymbols)
	}

	return nil
}

// RotationClaim is a Rotation that is due, handed to the Owner to carry
// out. The Owner has until the claim lapses to report a RotationResult;
// after that the Rotation is handed out again, with the same Value.
type RotationClaim struct {
	// Version is the number the new Version will have.
	Version int64 `json:"version"`
	// Value is the value nidhogg generated, for the Owner to put into
	// effect. It is empty when the Rotation Policy has no Generator: the
	// Owner must then supply the value.
	Value string `json:"value,omitempty"`
}

// RotationResult is how a claimed Rotation went.
type RotationResult struct {
	// Version is the claim's.
	Version int64 `json:"version"`
	// Value is the Secret's next value. Empty means the claim's.
	Value string `json:"value,omitempty"`
	// Error is why the Rotation failed. Empty means it succeeded.
	Error string `json:"error,omitempty"`
}

// Duration is a [time.Duration] written in JSON as a Go duration string, such
// as "720h".
type Duration time.Duration

// Std returns d as a [time.Duration].
func (d Duration) Std() time.Duration { return time.Duration(d) }

// MarshalText writes d as a Go duration string.
func (d Duration) MarshalText() ([]byte, error) {
	return []byte(time.Duration(d).String()), nil
}

// UnmarshalText reads a Go duration string.
func (d *Duration) UnmarshalText(text []byte) error {
	parsed, err := time.ParseDuration(string(text))
	if err != nil {
		return fmt.Errorf("%q isn't a duration such as \"720h\"", string(text))
	}
	*d = Duration(parsed)

	return nil
}

func errTooLong(what string, limit int) error {
	return fmt.Errorf("the %s is longer than %d characters", what, limit)
}
