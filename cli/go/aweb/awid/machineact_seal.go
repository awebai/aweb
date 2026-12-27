package awid

import (
	"crypto/ecdh"
	"encoding/base64"

	"github.com/awebai/aw/aweb/internal/strictjson"
)

// A harness act carries text nobody between a machine and its owner's page
// may read: what the harness's own command prints, sealed to the page, and
// the line its owner types, sealed to the machine (docs/machine-act.md;
// aweb-aein.11 rule 2). Both ways use the client's one HPKE construction,
// that of mail and chat, and bind the sealed body to the act it belongs to.

// MachineActSealType names what a machine act's seal binds.
const MachineActSealType = "aweb.machine-act.seal/1"

// The codes of a sealed line the machine does not take: its own encryption
// key is not yet published, the line is sealed to a key the machine has
// since replaced, or it is not sealed for this act at all.
const (
	MachineActSealKeyUnavailable = "seal_key_unavailable"
	MachineActSealKeyStale       = "seal_key_stale"
	MachineActSealInvalid        = "seal_invalid"
)

// machineActSealOverhead is the least a sealed body holds: the sender's
// X25519 key and the tag.
const machineActSealOverhead = 32 + 16

// MachineActSeal is what a sealed body is bound to: its direction, the
// machine and its owner, and the act. RequestID is the act being answered
// (to the page) or the act that carries the body (to the machine). LoginID
// and After are bound when the act has them.
type MachineActSeal struct {
	ToPage    bool
	Machine   string
	Owner     string
	Act       string
	RequestID string
	LoginID   string
	After     *int64
}

// context is the canonical JSON that is both the seal's info and its
// associated data.
func (s MachineActSeal) context() ([]byte, error) {
	f := map[string]any{
		"type": MachineActSealType, "dir": "to-machine", "machine": s.Machine, "owner": s.Owner,
		"act": s.Act, "request_id": s.RequestID,
	}
	if s.ToPage {
		f["dir"] = "to-page"
	}
	if s.LoginID != "" {
		f["login_id"] = s.LoginID
	}
	if s.After != nil {
		f["after"] = *s.After
	}
	return strictjson.Canonical(f)
}

// SealMachineAct seals plaintext to the raw X25519 public key, bound to
// binding, and returns the sender's key followed by the ciphertext, in
// unpadded standard base64. A key that is not 32 bytes, or that gives an
// all-zero shared secret, is refused act_malformed.
func SealMachineAct(recipient []byte, binding MachineActSeal, plaintext []byte) (string, error) {
	context, err := binding.context()
	if err != nil {
		return "", err
	}
	enc, ciphertext, err := hpkeBaseSealX25519AES256GCM(recipient, context, context, plaintext)
	if err != nil {
		return "", strictjson.Refuse(MachineActMalformed, "the key to seal to: %v", err)
	}
	return base64.RawStdEncoding.EncodeToString(append(enc, ciphertext...)), nil
}

// OpenMachineAct opens a body sealed to key's public half for binding. A
// body that is not a seal's shape is refused act_malformed; one that does
// not open, under this key and for this act, seal_invalid.
func OpenMachineAct(key *ecdh.PrivateKey, binding MachineActSeal, sealed string) ([]byte, error) {
	raw, err := base64.RawStdEncoding.Strict().DecodeString(sealed)
	if err != nil || len(raw) < machineActSealOverhead {
		return nil, strictjson.Refuse(MachineActMalformed, "sealed")
	}
	context, err := binding.context()
	if err != nil {
		return nil, err
	}
	plaintext, err := hpkeBaseOpenX25519AES256GCM(key, raw[:32], context, context, raw[32:])
	if err != nil {
		return nil, strictjson.Refuse(MachineActSealInvalid, "the sealed body does not open for this act")
	}
	return plaintext, nil
}
