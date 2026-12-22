package envelope_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/worldtree-industries/nidhogg/internal/envelope"
)

func rootKey(fill byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{fill}, envelope.KeyBytes))
}

func mustParse(t *testing.T, list string) *envelope.Keyring {
	t.Helper()

	ring, err := envelope.Parse(list)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	return ring
}

func TestSealedValueOpensOnlyWithItsContext(t *testing.T) {
	ring := mustParse(t, "a:"+rootKey(1))

	sealed, err := ring.Seal([]byte("hunter2"), []byte("secret:1:1"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}
	if bytes.Contains(sealed.Ciphertext, []byte("hunter2")) {
		t.Fatal("the ciphertext holds the plaintext")
	}

	got, err := ring.Open(sealed, []byte("secret:1:1"))
	if err != nil || string(got) != "hunter2" {
		t.Fatalf("Open = %q, %v; want hunter2", got, err)
	}
	if _, err = ring.Open(sealed, []byte("secret:2:1")); err == nil {
		t.Fatal("Open with another context succeeded")
	}
}

func TestRewrapMovesAValueToTheActiveRootKey(t *testing.T) {
	old := mustParse(t, "old:"+rootKey(1))
	sealed, err := old.Seal([]byte("hunter2"), []byte("ctx"))
	if err != nil {
		t.Fatalf("Seal: %v", err)
	}

	both := mustParse(t, "new:"+rootKey(2)+", old:"+rootKey(1))
	rewrapped, err := both.Rewrap(sealed, []byte("ctx"))
	if err != nil {
		t.Fatalf("Rewrap: %v", err)
	}
	if rewrapped.RootKeyID != "new" {
		t.Fatalf("RootKeyID = %q, want new", rewrapped.RootKeyID)
	}

	onlyNew := mustParse(t, "new:"+rootKey(2))
	got, err := onlyNew.Open(rewrapped, []byte("ctx"))
	if err != nil || string(got) != "hunter2" {
		t.Fatalf("Open after Rewrap = %q, %v; want hunter2", got, err)
	}
	if _, err = onlyNew.Open(sealed, []byte("ctx")); !errors.Is(err, envelope.ErrUnknownRootKey) {
		t.Fatalf("Open with the old Root Key gone = %v, want ErrUnknownRootKey", err)
	}
}

func TestParseRejectsBadRootKeys(t *testing.T) {
	for name, list := range map[string]string{
		"none":       "",
		"no id":      rootKey(1),
		"not base64": "a:!!!",
		"short":      "a:" + base64.StdEncoding.EncodeToString([]byte("short")),
		"duplicate":  "a:" + rootKey(1) + ",a:" + rootKey(2),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := envelope.Parse(list); err == nil {
				t.Fatalf("Parse(%q) succeeded", list)
			}
		})
	}
}
