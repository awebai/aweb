package awid

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The form of every row is the shared vector's, so each client reads a row as
// the same thing.
func TestReceivedFormIsTheSharedVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "docs", "vectors", "message-row-form-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Cases []struct {
			Name string `json:"name"`
			Row  struct {
				ContentMode    string `json:"content_mode"`
				MessageVersion int    `json:"message_version"`
				Envelope       bool   `json:"envelope"`
				SignedPayload  bool   `json:"signed_payload"`
				Signature      bool   `json:"signature"`
			} `json:"row"`
			Form string `json:"form"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	if len(vector.Cases) == 0 {
		t.Fatal("the vector has no cases")
	}
	names := map[receivedForm]string{receivedPlaintext: "plaintext", receivedEncrypted: "encrypted", receivedMixed: "refused"}
	for _, c := range vector.Cases {
		row := receivedMessage{contentMode: c.Row.ContentMode, messageVersion: c.Row.MessageVersion}
		if c.Row.Envelope {
			row.encrypted = &E2EEMessageEnvelope{}
		}
		if c.Row.SignedPayload {
			row.signedPayload = "{}"
		}
		if c.Row.Signature {
			row.signature = "signature"
		}
		if got := names[row.form()]; got != c.Form {
			t.Errorf("%s: read as %s, want %s", c.Name, got, c.Form)
		}
	}
}
