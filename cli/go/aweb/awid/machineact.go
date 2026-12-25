package awid

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"time"

	"github.com/awebai/aw/aweb/internal/signaturewire"
	"github.com/awebai/aw/aweb/internal/strictjson"
)

// A machine act is the request a machine's owner signs for that machine, and
// the machine answers with its own signature (docs/machine-act.md). It has
// the shape of aweb.owner-act/1 and its own type, so neither is ever read as
// the other.

// MachineActPrefix domain-separates what an owner signs for a machine.
const MachineActPrefix = "aweb.machine-act/1\n"

// MachineActAnswerPrefix domain-separates what a machine signs in answer.
const MachineActAnswerPrefix = "aweb.machine-act-answer/1\n"

// MachineActMaxLifetime is the longest an act may live.
const MachineActMaxLifetime = 300 * time.Second

// MachineActClockSkew is how far a machine's clock may be from the signer's.
const MachineActClockSkew = 30 * time.Second

// The codes of an act's refusal, with nothing run.
const (
	MachineActMalformed           = "act_malformed"
	MachineActNotThisMachine      = "not_this_machine"
	MachineActNotTheOwner         = "not_the_owner"
	MachineActSignatureInvalid    = "signature_invalid"
	MachineActOwnerKeyUnavailable = "owner_key_unavailable"
	MachineActExpired             = "expired"
	MachineActReplayed            = "replayed"
	MachineActTeamNotAllowed      = "team_not_allowed"
	MachineActHarnessUnsupported  = "harness_unsupported"
	MachineActSoulUnknown         = "soul_unknown"
	MachineActAlreadyRunning      = "already_running"
	MachineActNameTaken           = "name_taken"
	// A machine whose record names no organisation's directory yet runs no
	// agent.
	MachineActNoOrganizationDirectory = "no_organization_directory"
	MachineActNotRunning              = "not_running"
)

// The outcomes of an agent act.
const (
	MachineActStarted = "started"
	MachineActStopped = "stopped"
	MachineActRefused = "refused"
	MachineActFailed  = "failed"
	// MachineActAnswered is the outcome of an act that asks: its answer is
	// the body, sealed to the act's reply_key.
	MachineActAnswered = "answered"
)

// The codes of a describe that failed: the framework's status could not be
// read, which is not "no agents", or the body is more than an answer holds.
const (
	MachineActStatusUnavailable = "status_unavailable"
	MachineActTooLarge          = "too_large"
)

var (
	// A soul is a name the machine resolves in what it already holds,
	// optionally under a package's name: never a path, and never a URL.
	machineActSoul    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}(/[a-z0-9][a-z0-9._-]{0,63})?$`)
	machineActHarness = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	machineActName    = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$`)
	// machineActReplyKey is an X25519 public key: 32 bytes in unpadded
	// standard base64.
	machineActReplyKey = regexp.MustCompile(`^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]$`)
	// A refusal carries one of the codes above; a failure may carry the framework's own code, as it gives it.
	machineActCode = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,63}$`)
)

// ValidMachineActCode reports whether code is one an answer can carry.
func ValidMachineActCode(code string) bool { return machineActCode.MatchString(code) }

// machineActEnvelope are the fields every act carries.
var machineActEnvelope = []string{"v", "type", "act", "machine", "owner", "request_id", "issued_at", "expires_at"}

// machineActs is the closed list of acts. Each declares its own fields,
// beside the envelope's: an act outside the list, a field outside its act's,
// or one missing, is malformed. A new act is one more entry.
var machineActs = map[string]ownerSubject{
	"agent.start": {
		fields: map[string]ownerField{
			"team_id": ownerString(ownerTeamID), "soul": ownerString(machineActSoul),
			"harness": ownerString(machineActHarness), "name": ownerString(machineActName),
		},
		required: []string{"team_id", "soul", "harness", "name"},
	},
	"agent.stop": {
		fields:   map[string]ownerField{"team_id": ownerString(ownerTeamID), "name": ownerString(machineActName)},
		required: []string{"team_id", "name"},
	},
	// What the machine runs and offers, for its owner's page: a read, with
	// no team to act in, answered sealed to reply_key.
	"machine.describe": {
		fields:   map[string]ownerField{"reply_key": ownerString(machineActReplyKey)},
		required: []string{"reply_key"},
	},
	// Signing a harness in and out with the harness's own command
	// (docs/machine-act-harness.md).
	"harness.login.start":  harnessLoginStart,
	"harness.login.input":  harnessLoginInput,
	"harness.login.status": harnessLoginStatus,
	"harness.login.cancel": harnessLoginCancel,
	"harness.logout":       harnessLogout,
}

// MachineAct is an act whose shape has been read. Nothing in it is authority
// until its signature verifies under the owner's current key.
type MachineAct struct {
	Fields    map[string]any
	Act       string
	Machine   string
	Owner     string
	RequestID string
	// SHA256 is the digest of the signed bytes, which an answer names.
	SHA256 string

	signing             []byte
	issuedAt, expiresAt time.Time
}

// String is the act's own field name, or "" when it has none.
func (a *MachineAct) String(name string) string {
	value, _ := a.Fields[name].(string)
	return value
}

// ReplyKey is the X25519 public key the act's answer is sealed to.
func (a *MachineAct) ReplyKey() ([]byte, error) {
	key, err := base64.RawStdEncoding.Strict().DecodeString(a.String("reply_key"))
	if err != nil || len(key) != 32 {
		return nil, strictjson.Refuse(MachineActMalformed, "reply_key")
	}
	return key, nil
}

// ExpiresAt is when the act ends.
func (a *MachineAct) ExpiresAt() time.Time { return a.expiresAt }

// MachineActSHA256 is the digest of an act's signed bytes.
func MachineActSHA256(signing []byte) string {
	sum := sha256.Sum256(signing)
	return hex.EncodeToString(sum[:])
}

func malformedMachineAct(err error) error {
	return strictjson.Refuse(MachineActMalformed, "%v", err)
}

// MachineActSigningBytes validates an act and returns the bytes its owner
// signs: the prefix followed by the act's canonical JSON. It refuses what a
// machine would refuse for the act's shape.
func MachineActSigningBytes(act map[string]any) ([]byte, error) {
	canonical, err := strictjson.Canonical(act)
	if err != nil {
		return nil, malformedMachineAct(err)
	}
	signing := append([]byte(MachineActPrefix), canonical...)
	if _, err := ReadMachineAct(signing); err != nil {
		return nil, err
	}
	return signing, nil
}

// SignMachineAct signs an act with its owner's key.
func SignMachineAct(ownerKey ed25519.PrivateKey, act map[string]any) ([]byte, string, error) {
	signing, err := MachineActSigningBytes(act)
	if err != nil {
		return nil, "", err
	}
	return signing, signaturewire.SignStd(ownerKey, signing), nil
}

// ReadMachineAct reads the shape of the signed bytes of an act: its type, an
// act of the closed list, and exactly that act's fields. It reads nothing but
// the bytes, and every refusal is act_malformed.
func ReadMachineAct(signing []byte) (*MachineAct, error) {
	if !bytes.HasPrefix(signing, []byte(MachineActPrefix)) {
		return nil, strictjson.Refuse(MachineActMalformed, "signing bytes do not start with %q", MachineActPrefix)
	}
	f, err := strictjson.ParseCanonicalObject(signing[len(MachineActPrefix):])
	if err != nil {
		return nil, malformedMachineAct(err)
	}
	name, _ := f["act"].(string)
	spec, known := machineActs[name]
	if !known {
		return nil, strictjson.Refuse(MachineActMalformed, "unknown act %v", f["act"])
	}
	own := map[string]any{}
	envelope := map[string]any{}
	for key, value := range f {
		if containsString(machineActEnvelope, key) {
			envelope[key] = value
		} else {
			own[key] = value
		}
	}
	if err := ownerKeys(envelope, "", machineActEnvelope, nil); err != nil {
		return nil, malformedMachineAct(err)
	}
	if err := checkOwnerSubject(spec, own); err != nil {
		return nil, malformedMachineAct(err)
	}
	if check := machineActChecks[name]; check != nil {
		if err := check(own); err != nil {
			return nil, err
		}
	}
	if v, ok := f["v"].(int64); !ok || v != 1 {
		return nil, strictjson.Refuse(MachineActMalformed, "v")
	}
	if f["type"] != "aweb.machine-act" {
		return nil, strictjson.Refuse(MachineActMalformed, "type")
	}
	for _, check := range []struct {
		name    string
		pattern *regexp.Regexp
	}{
		{"expires_at", ownerTime}, {"issued_at", ownerTime}, {"machine", ownerDIDAW},
		{"owner", ownerDIDAW}, {"request_id", ownerUUID},
	} {
		if value, ok := f[check.name].(string); !ok || !check.pattern.MatchString(value) {
			return nil, strictjson.Refuse(MachineActMalformed, "%s", check.name)
		}
	}
	issued, err := ownerActTime(f["issued_at"].(string))
	if err != nil {
		return nil, strictjson.Refuse(MachineActMalformed, "issued_at")
	}
	expires, err := ownerActTime(f["expires_at"].(string))
	if err != nil {
		return nil, strictjson.Refuse(MachineActMalformed, "expires_at")
	}
	if !expires.After(issued) || expires.Sub(issued) > MachineActMaxLifetime {
		return nil, strictjson.Refuse(MachineActMalformed, "an act lives at most %s", MachineActMaxLifetime)
	}
	return &MachineAct{
		Fields: f, Act: name, Machine: f["machine"].(string), Owner: f["owner"].(string),
		RequestID: f["request_id"].(string), SHA256: MachineActSHA256(signing),
		signing: append([]byte{}, signing...), issuedAt: issued, expiresAt: expires,
	}, nil
}

// CheckWindow refuses an act outside its lifetime at now, allowing
// MachineActClockSkew on each side.
func (a *MachineAct) CheckWindow(now time.Time) error {
	if a.issuedAt.After(now.Add(MachineActClockSkew)) {
		return strictjson.Refuse(MachineActExpired, "issued at %s", a.Fields["issued_at"])
	}
	if !now.Before(a.expiresAt.Add(MachineActClockSkew)) {
		return strictjson.Refuse(MachineActExpired, "expired at %s", a.Fields["expires_at"])
	}
	return nil
}

// VerifySignature refuses an act not signed by ownerDIDKey, which the caller
// read as the owner's current key at the registry.
func (a *MachineAct) VerifySignature(ownerDIDKey, signature string) error {
	if !signedForMachineAct(ownerDIDKey, a.signing, signature) {
		return strictjson.Refuse(MachineActSignatureInvalid, "the act is not signed by its owner's current key")
	}
	return nil
}

func signedForMachineAct(didKey string, payload []byte, signature string) bool {
	public, err := ExtractPublicKey(didKey)
	if err != nil {
		return false
	}
	sig, err := strictjson.DecodeSignature(signature)
	return err == nil && signaturewire.Verify(signaturewire.Proof{PublicKey: public, Payload: payload, Signature: sig})
}

// MachineActAnswer is a machine's answer to one act: what it did, or the code
// of why it did nothing. RequestID is empty only for an act whose bytes could
// not be read, which ActSHA256 still names.
type MachineActAnswer struct {
	RequestID  string
	ActSHA256  string
	Machine    string
	Outcome    string
	Code       string
	AnsweredAt string
	// Check names, beside a refusal's code, the check that failed, when the
	// code alone does not say: which proof of the owner's membership a
	// team_not_allowed found wanting.
	Check string
	// Sealed is the body of an answered act, sealed to the act's reply_key
	// (SealMachineAct): the signature covers the ciphertext.
	Sealed string
	// What an answered harness act's answer holds beside its sealed text
	// (harnessFields).
	State    string
	SignedIn *bool
	LoginID  string
	From     *int64
	End      *int64
}

// MachineActSealedMax is the most a sealed body holds before it is sealed.
const MachineActSealedMax = 64 << 10

// The bound of one call a machine makes to its act service: the bytes of
// its body as sent, and the answers it carries. The machine keeps under
// both, and a service refuses a call over either.
const (
	MachineActCallMaxBytes   = 1 << 20
	MachineActCallMaxAnswers = 50
)

// validMachineActSealed reports whether sealed has a seal's shape: unpadded
// standard base64 of a sender's key, a tag and at most MachineActSealedMax
// bytes.
func validMachineActSealed(sealed string) bool {
	if len(sealed) > base64.RawStdEncoding.EncodedLen(MachineActSealedMax+machineActSealOverhead) {
		return false
	}
	raw, err := base64.RawStdEncoding.Strict().DecodeString(sealed)
	return err == nil && len(raw) >= machineActSealOverhead
}

func (a MachineActAnswer) fields() (map[string]any, error) {
	coded := a.Outcome == MachineActRefused || a.Outcome == MachineActFailed
	if !coded && a.Outcome != MachineActStarted && a.Outcome != MachineActStopped && a.Outcome != MachineActAnswered {
		return nil, strictjson.Refuse("invalid_value", "outcome")
	}
	if a.Check != "" && (a.Outcome != MachineActRefused || !machineActCode.MatchString(a.Check)) {
		return nil, strictjson.Refuse("invalid_value", "check")
	}
	if a.Sealed != "" && (a.Outcome != MachineActAnswered || !validMachineActSealed(a.Sealed)) {
		return nil, strictjson.Refuse("invalid_value", "sealed")
	}
	if coded != (a.Code != "") || (coded && !machineActCode.MatchString(a.Code)) {
		return nil, strictjson.Refuse("invalid_value", "code")
	}
	if !ownerSHA256.MatchString(a.ActSHA256) || !ownerDIDAW.MatchString(a.Machine) || !ownerTime.MatchString(a.AnsweredAt) ||
		(a.RequestID != "" && !ownerUUID.MatchString(a.RequestID)) {
		return nil, strictjson.Refuse("invalid_value", "answer")
	}
	f := map[string]any{"v": int64(1), "act_sha256": a.ActSHA256, "machine": a.Machine, "outcome": a.Outcome, "answered_at": a.AnsweredAt}
	if a.RequestID != "" {
		f["request_id"] = a.RequestID
	}
	if coded {
		f["code"] = a.Code
	}
	if a.Check != "" {
		f["check"] = a.Check
	}
	if a.Sealed != "" {
		f["sealed"] = a.Sealed
	}
	if err := a.harnessFields(f); err != nil {
		return nil, err
	}
	return f, nil
}

// SignMachineActAnswer signs answer with the machine's key, and returns its
// canonical JSON and the signature.
func SignMachineActAnswer(machineKey ed25519.PrivateKey, answer MachineActAnswer) (string, string, error) {
	f, err := answer.fields()
	if err != nil {
		return "", "", err
	}
	canonical, err := strictjson.Canonical(f)
	if err != nil {
		return "", "", err
	}
	return string(canonical), signaturewire.SignStd(machineKey, append([]byte(MachineActAnswerPrefix), canonical...)), nil
}

// VerifyMachineActAnswer reads an answer signed by machineDIDKey, which the
// caller read as the machine's current key at the registry.
func VerifyMachineActAnswer(text, signature, machineDIDKey string) (*MachineActAnswer, error) {
	if !signedForMachineAct(machineDIDKey, []byte(MachineActAnswerPrefix+text), signature) {
		return nil, strictjson.Refuse(MachineActSignatureInvalid, "the answer is not signed by the machine's key")
	}
	f, err := strictjson.ParseCanonicalObject([]byte(text))
	if err != nil {
		return nil, err
	}
	if err := ownerKeys(f, "", []string{"v", "act_sha256", "machine", "outcome", "answered_at"}, append([]string{"request_id", "code", "check", "sealed"}, harnessAnswerKeys...)); err != nil {
		return nil, err
	}
	text1 := func(name string) string { s, _ := f[name].(string); return s }
	answer := MachineActAnswer{
		RequestID: text1("request_id"), ActSHA256: text1("act_sha256"), Machine: text1("machine"),
		Outcome: text1("outcome"), Code: text1("code"), AnsweredAt: text1("answered_at"), Check: text1("check"), Sealed: text1("sealed"),
	}
	answer.readHarnessFields(f)
	again, err := answer.fields()
	if err != nil {
		return nil, err
	}
	if same, err := strictjson.Canonical(again); err != nil || string(same) != text {
		return nil, strictjson.Refuse("invalid_value", "answer")
	}
	return &answer, nil
}

// MachineActListPrefix domain-separates what a machine signs to ask its
// service for the acts that wait for it.
const MachineActListPrefix = "aweb.machine-act-list/1\n"

// MachineActList is a machine's request for its acts: for one service, made
// at one time, with a value the service takes once. ServiceURL is the
// service's origin, in CanonicalTeamServerURL's form.
type MachineActList struct {
	Machine    string
	ServiceURL string
	MadeAt     string
	Nonce      string
}

// MachineActService reports whether value names the service a machine takes
// its owner's acts from: that service's origin and nothing more, in
// CanonicalTeamServerURL's form.
func MachineActService(value string) bool {
	_, origin, err := CanonicalTeamServerURL(value)
	return err == nil && origin == value
}

func (l MachineActList) fields() (map[string]any, error) {
	if !MachineActService(l.ServiceURL) {
		return nil, strictjson.Refuse("invalid_value", "service_url")
	}
	if !ownerDIDAW.MatchString(l.Machine) || !ownerTime.MatchString(l.MadeAt) || !ownerUUID.MatchString(l.Nonce) {
		return nil, strictjson.Refuse("invalid_value", "list")
	}
	return map[string]any{"v": int64(1), "machine": l.Machine, "service_url": l.ServiceURL, "made_at": l.MadeAt, "nonce": l.Nonce}, nil
}

// SignMachineActList signs list with the machine's key, and returns its
// canonical JSON and the signature.
func SignMachineActList(machineKey ed25519.PrivateKey, list MachineActList) (string, string, error) {
	f, err := list.fields()
	if err != nil {
		return "", "", err
	}
	canonical, err := strictjson.Canonical(f)
	if err != nil {
		return "", "", err
	}
	return string(canonical), signaturewire.SignStd(machineKey, append([]byte(MachineActListPrefix), canonical...)), nil
}

// VerifyMachineActList reads a list statement signed by machineDIDKey, which
// the caller read as the machine's current key at the registry. That it names
// the caller's own origin, a time near now and a value not yet taken is the
// caller's to check.
func VerifyMachineActList(statement, signature, machineDIDKey string) (*MachineActList, error) {
	if !signedForMachineAct(machineDIDKey, []byte(MachineActListPrefix+statement), signature) {
		return nil, strictjson.Refuse(MachineActSignatureInvalid, "the list is not signed by the machine's key")
	}
	f, err := strictjson.ParseCanonicalObject([]byte(statement))
	if err != nil {
		return nil, err
	}
	if err := ownerKeys(f, "", []string{"v", "machine", "service_url", "made_at", "nonce"}, nil); err != nil {
		return nil, err
	}
	field := func(name string) string { s, _ := f[name].(string); return s }
	list := MachineActList{Machine: field("machine"), ServiceURL: field("service_url"), MadeAt: field("made_at"), Nonce: field("nonce")}
	again, err := list.fields()
	if err != nil {
		return nil, err
	}
	if same, err := strictjson.Canonical(again); err != nil || string(same) != statement {
		return nil, strictjson.Refuse("invalid_value", "list")
	}
	return &list, nil
}
