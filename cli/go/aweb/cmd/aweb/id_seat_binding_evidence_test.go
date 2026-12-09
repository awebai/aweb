package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

// handoffAdmitInput is an admit request whose binding hands its admission
// off, carrying chain as its seat chain and membership as its hand-back.
func handoffAdmitInput(t *testing.T, chain string, membership []byte) map[string]any {
	t.Helper()
	binding := seatBindingTestBinding(t)
	team := binding["team"].(map[string]any)
	team["admission"] = "handoff"
	team["admission_home"] = nil
	key, _ := seatBindingTestDIDKey(t)
	sum := sha256.Sum256(membership)
	return map[string]any{
		"surface": seatBindingTestSurface(), "mode": "effect", "binding": binding,
		"seat": map[string]any{"did_key": key},
		"call": map[string]any{"operation": "admit", "attempt_key": "7a8b9c0d-1e2f-4a3b-8c4d-5e6f7a8b9c0d", "arguments": map[string]any{
			"team": "cohort", "namespace": "new.example", "did": key, "name": "seat", "registry_url": "https://registry.new.example",
		}},
		"prior":      nil,
		"membership": map[string]any{"path": filepath.Join(t.TempDir(), "membership.json"), "sha256": hex.EncodeToString(sum[:])},
		"evidence":   map[string]any{"seat_chain": chain, "membership": base64.StdEncoding.EncodeToString(membership)},
	}
}

// padded is value's JSON with blanks after its opening brace, to size bytes.
func padded(t *testing.T, value any, size int) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if len(raw) > size {
		t.Fatalf("the input is already %d bytes", len(raw))
	}
	return append([]byte("{"+strings.Repeat(" ", size-len(raw))), raw[1:]...)
}

func inputRefusalMessage(t *testing.T, err error) string {
	t.Helper()
	requireSeatBindingInputRefusal(t, err)
	var refused *refusal
	errors.As(err, &refused)
	return refused.message
}

// TestHandoffAdmitCarriesItsEvidence: an admit request that hands its
// admission off carries the seat's public chain and the person's hand-back
// inside its own bytes, so the admitter reads nothing on the seat's machine;
// no other request carries them, and each is bounded.
func TestHandoffAdmitCarriesItsEvidence(t *testing.T) {
	membership := []byte(`{"hand":"back"}`)
	refusals := map[string]struct {
		input func(t *testing.T) []byte
		says  string
	}{
		"a hand-off with no evidence": {func(t *testing.T) []byte {
			input := handoffAdmitInput(t, "x", membership)
			delete(input, "evidence")
			return mustJSON(t, input)
		}, "input.evidence is required when the binding hands its admission off"},
		"evidence for an admission that is not handed off": {func(t *testing.T) []byte {
			input := handoffAdmitInput(t, "x", membership)
			team := input["binding"].(map[string]any)["team"].(map[string]any)
			team["admission"], team["admission_home"] = "controller", filepath.Join(t.TempDir(), "admission")
			return mustJSON(t, input)
		}, "input.evidence is only for an admission the binding hands off"},
		"evidence with another member": {func(t *testing.T) []byte {
			input := handoffAdmitInput(t, "x", membership)
			input["evidence"].(map[string]any)["machine_chain"] = "x"
			return mustJSON(t, input)
		}, "input.evidence"},
		"a hand-back that is not base64": {func(t *testing.T) []byte {
			input := handoffAdmitInput(t, "x", membership)
			input["evidence"].(map[string]any)["membership"] = "not base64!"
			return mustJSON(t, input)
		}, "input.evidence.membership is not standard base64"},
		"a hand-back past its bound": {func(t *testing.T) []byte {
			return mustJSON(t, handoffAdmitInput(t, "x", bytes.Repeat([]byte("m"), membershipHandbackMaxBytes+1)))
		}, "input.evidence.membership is larger than 16384 bytes"},
		"a hand-back that is not input.membership's": {func(t *testing.T) []byte {
			input := handoffAdmitInput(t, "x", membership)
			input["evidence"].(map[string]any)["membership"] = base64.StdEncoding.EncodeToString([]byte(`{"other":1}`))
			return mustJSON(t, input)
		}, "input.evidence.membership's sha256 is not input.membership.sha256"},
		"a seat chain that is not one": {func(t *testing.T) []byte {
			return mustJSON(t, handoffAdmitInput(t, "x", membership))
		}, "input.evidence.seat_chain is not an ID chain"},
		"a seat chain past the header bound": {func(t *testing.T) []byte {
			return mustJSON(t, handoffAdmitInput(t, strings.Repeat("A", awid.IDChainHeaderMaxBytes+1), membership))
		}, "input.evidence.seat_chain is not an ID chain"},
		"an admit that is not handed off, past the input bound": {func(t *testing.T) []byte {
			input := handoffAdmitInput(t, "x", membership)
			delete(input, "evidence")
			team := input["binding"].(map[string]any)["team"].(map[string]any)
			team["admission"], team["admission_home"] = "controller", filepath.Join(t.TempDir(), "admission")
			return padded(t, input, seatBindingInputMaxBytes+1)
		}, "is larger than 16384 bytes"},
		"a hand-off past its own bound": {func(t *testing.T) []byte {
			return padded(t, handoffAdmitInput(t, "x", membership), seatBindingHandoffAdmitMaxBytes+1)
		}, "is larger than"},
	}
	for name, c := range refusals {
		t.Run(name, func(t *testing.T) {
			_, err := readSeatBindingEffect(writeSeatBindingFile(t, c.input(t)), "admit")
			if message := inputRefusalMessage(t, err); !strings.Contains(message, c.says) {
				t.Fatalf("refused with %q, not %q", message, c.says)
			}
		})
	}

	t.Run("a hand-off is read past the input bound, up to its own", func(t *testing.T) {
		raw := padded(t, handoffAdmitInput(t, "x", membership), seatBindingHandoffAdmitMaxBytes)
		_, err := readSeatBindingEffect(writeSeatBindingFile(t, raw), "admit")
		// It reaches the evidence: the chain, not the size, is refused.
		if message := inputRefusalMessage(t, err); !strings.Contains(message, "input.evidence.seat_chain") {
			t.Fatalf("refused with %q", message)
		}
	})

	t.Run("no other operation carries evidence", func(t *testing.T) {
		input := seatBindingTestActivation(t)
		input["evidence"] = map[string]any{"seat_chain": "x", "membership": ""}
		_, err := readSeatBindingInput(writeSeatBindingJSON(t, input))
		requireSeatBindingInputRefusal(t, err)
	})
}
