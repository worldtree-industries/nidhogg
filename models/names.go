package models

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// ErrUnauthenticated means a credential doesn't prove an Identity.
var ErrUnauthenticated = errors.New("the credential doesn't prove an Identity")

// maxNameLength is the longest name nidhogg accepts, which is also the
// longest name Kubernetes gives an object.
const maxNameLength = 253

var namePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]*[a-z0-9])?$`)

// CheckName reports whether name can name a Secret, an Audience, or a Sync's
// Kubernetes namespace or Secret: lowercase letters, digits, '.', '-' and
// '_', starting and ending with a letter or digit, at most 253 characters.
// what says which of them it is, for the error.
func CheckName(what, name string) error {
	if len(name) > maxNameLength {
		return fmt.Errorf("the %s name is longer than %d characters", what, maxNameLength)
	}
	if !namePattern.MatchString(name) {
		return fmt.Errorf("the %s name %q must be lowercase letters, digits, '.', '-' and '_', "+
			"starting and ending with a letter or digit", what, name)
	}

	return nil
}

// Identity is who a caller is: a Kubernetes service account, written
// "namespace/name". A caller proves it with a service account token whose
// audience is nidhogg.
type Identity string

// NewIdentity returns the Identity of the service account name in namespace.
func NewIdentity(namespace, name string) Identity {
	return Identity(namespace + "/" + name)
}

// Check reports whether i is written "namespace/name".
func (i Identity) Check() error {
	namespace, name, ok := strings.Cut(string(i), "/")
	if !ok {
		return fmt.Errorf("the Identity %q must be written namespace/name", string(i))
	}
	if err := CheckName("Identity's namespace", namespace); err != nil {
		return err
	}

	return CheckName("Identity's service account", name)
}

// CheckIdentities reports whether every one of ids is a valid Identity.
func CheckIdentities(ids []Identity) error {
	for _, id := range ids {
		if err := id.Check(); err != nil {
			return err
		}
	}

	return nil
}

// ParseIdentities reads a comma-separated list of Identities, ignoring
// blanks.
func ParseIdentities(list string) ([]Identity, error) {
	var ids []Identity
	for part := range strings.SplitSeq(list, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		id := Identity(part)
		if err := id.Check(); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}

	return ids, nil
}
