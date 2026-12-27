package awid

import (
	"crypto/ecdh"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// docs/e2e-messaging-contract.md, "Key-Wrap Binding": which encrypted mail a
// reader opens.
func TestAReaderOpensTheMailItsIdentityIsNamedIn(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "docs", "vectors", "e2ee-key-wrap-reader-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Private   map[string]string              `json:"x25519_private"`
		Envelopes map[string]E2EEMessageEnvelope `json:"envelopes"`
		Cases     []struct {
			Name, Envelope, Key, Result string
			Reader                      struct {
				DID      string `json:"did"`
				StableID string `json:"stable_id"`
			}
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &vector); err != nil {
		t.Fatal(err)
	}
	if len(vector.Cases) == 0 {
		t.Fatal("the vector has no cases")
	}
	for _, c := range vector.Cases {
		t.Run(c.Name, func(t *testing.T) {
			raw, err := base64.RawStdEncoding.DecodeString(vector.Private[c.Key])
			if err != nil {
				t.Fatal(err)
			}
			private, err := ecdh.X25519().NewPrivateKey(raw)
			if err != nil {
				t.Fatal(err)
			}
			envelope := vector.Envelopes[c.Envelope]
			result := "refused"
			switch plain, err := OpenE2EEMessage(&envelope, E2EEDecryptIdentity{DID: c.Reader.DID, StableID: c.Reader.StableID, PrivateKey: private}, nil); {
			case err == nil:
				result = plain.Body
			case errors.Is(err, ErrE2EENotARecipient):
				result = "not_a_recipient"
			}
			if result != c.Result {
				t.Fatalf("%s, want %s", result, c.Result)
			}
		})
	}
}
