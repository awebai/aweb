package awid

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/awebai/aw/aweb/internal/signaturewire"
	"github.com/awebai/aw/aweb/internal/strictjson"
)

// MachineActSeatPrefix domain-separates what a machine signs for the seat
// that accepts the invitation its owner's act came with.
const MachineActSeatPrefix = "aweb.machine-act-seat/1\n"

// MachineActSeatStatement is a machine's word, to the service that gave an
// invitation with its owner's agent.start, on which seat the invitation is
// for: the seat it made on that act. The invitation names no seat when it is
// made, since the seat's key does not exist yet; the statement fixes it at
// the accept. Token is the invitation exactly as the service gave it, and is
// signed only by its digest.
type MachineActSeatStatement struct {
	Machine, RequestID, Token, SubjectDIDKey, MadeAt string
}

// SignMachineActSeat signs statement with the machine's key, and returns
// its canonical JSON and the signature.
func SignMachineActSeat(machineKey ed25519.PrivateKey, statement MachineActSeatStatement) (string, string, error) {
	seat, err := ExtractPublicKey(statement.SubjectDIDKey)
	if !ownerDIDAW.MatchString(statement.Machine) || !ownerUUID.MatchString(statement.RequestID) || statement.Token == "" ||
		strings.TrimSpace(statement.Token) != statement.Token || err != nil || len(seat) != ed25519.PublicKeySize || !ownerTime.MatchString(statement.MadeAt) {
		return "", "", strictjson.Refuse(MachineActMalformed, "the seat statement")
	}
	sum := sha256.Sum256([]byte(statement.Token))
	canonical, err := strictjson.Canonical(map[string]any{
		"v": int64(1), "machine": statement.Machine, "request_id": statement.RequestID,
		"token_sha256": hex.EncodeToString(sum[:]), "subject_did_key": statement.SubjectDIDKey, "made_at": statement.MadeAt,
	})
	if err != nil {
		return "", "", err
	}
	return string(canonical), signaturewire.SignStd(machineKey, append([]byte(MachineActSeatPrefix), canonical...)), nil
}
