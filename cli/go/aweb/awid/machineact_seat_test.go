package awid

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/internal/strictjson"
)

// TestAMachineStatesTheSeatItsOwnersInvitationIsFor: the statement a machine
// signs when a seat it made accepts the invitation its owner's act came
// with. It names the machine, the act, the invitation by its digest and the
// seat's key, and nothing else.
func TestAMachineStatesTheSeatItsOwnersInvitationIsFor(t *testing.T) {
	_, key, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, seat, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	machineKey, seatKey := ComputeDIDKey(key.Public().(ed25519.PublicKey)), ComputeDIDKey(seat.Public().(ed25519.PublicKey))
	sum := sha256.Sum256([]byte("aw_inv_v1_an-invitation"))
	statement := MachineActSeatStatement{
		Machine: "did:aw:2CiZ88P4LJYkS8qzzbcFYJ6gJEbP", RequestID: "0b3f4f0e-6f0f-4a3c-9d0a-2f1f6a1b9c11",
		Token: "aw_inv_v1_an-invitation", SubjectDIDKey: seatKey, MadeAt: "2026-12-22T10:00:00Z",
	}
	text, signature, err := SignMachineActSeat(key, statement)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"machine":"did:aw:2CiZ88P4LJYkS8qzzbcFYJ6gJEbP","made_at":"2026-12-22T10:00:00Z","request_id":"0b3f4f0e-6f0f-4a3c-9d0a-2f1f6a1b9c11","subject_did_key":"` + seatKey + `","token_sha256":"` + hex.EncodeToString(sum[:]) + `","v":1}`
	if text != want {
		t.Fatalf("the statement is\n%s\nwant\n%s", text, want)
	}
	if len(signature) != 86 || !signedForMachineAct(machineKey, []byte("aweb.machine-act-seat/1\n"+text), signature) {
		t.Fatalf("the signature %q is not the machine's over the prefixed statement", signature)
	}
	if signedForMachineAct(machineKey, []byte(MachineActAnswerPrefix+text), signature) {
		t.Fatal("the statement's signature also verifies as an answer's")
	}
	for name, change := range map[string]func(*MachineActSeatStatement){
		"no machine":        func(s *MachineActSeatStatement) { s.Machine = "" },
		"a request id":      func(s *MachineActSeatStatement) { s.RequestID = strings.ToUpper(s.RequestID) },
		"no invitation":     func(s *MachineActSeatStatement) { s.Token = "" },
		"a seat key":        func(s *MachineActSeatStatement) { s.SubjectDIDKey = "did:aw:2CiZ88P4LJYkS8qzzbcFYJ6gJEbP" },
		"a time with zone":  func(s *MachineActSeatStatement) { s.MadeAt = "2026-12-22T10:00:00+01:00" },
		"a time with nanos": func(s *MachineActSeatStatement) { s.MadeAt = "2026-12-22T10:00:00.5Z" },
	} {
		bad := statement
		change(&bad)
		if _, _, err := SignMachineActSeat(key, bad); strictjson.Code(err) != MachineActMalformed {
			t.Errorf("%s: signed, or refused with %v", name, err)
		}
	}
}
