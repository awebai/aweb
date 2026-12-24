package awid

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/signaturewire"
	"github.com/awebai/aw/aweb/internal/strictjson"
)

const machineActVectorPath = "../../../../docs/vectors/machine-act-v1.json"

var (
	machineActOwnerSeed   = ownerSeed(0x10)
	machineActOtherSeed   = ownerSeed(0x30)
	machineActMachineSeed = ownerSeed(0x50)
)

const (
	machineActMachine = "did:aw:2CiBHQTQi9JtNDjrBDWWzjkSfzsL"
	machineActOwner   = "did:aw:3TdbRhVjYBzgRNz6DbH9Dd2JrNYp"
	machineActRequest = "6f9619ff-8b86-4011-b42d-00c04fc964ff"
	machineActIssued  = "2026-12-22T12:00:00Z"
	machineActExpires = "2026-12-22T12:05:00Z"
	machineActNow     = "2026-12-22T12:01:00Z"
)

func machineActStart() map[string]any {
	return map[string]any{
		"v": int64(1), "type": "aweb.machine-act", "act": "agent.start",
		"machine": machineActMachine, "owner": machineActOwner,
		"team_id": "product:example.com", "soul": "developer", "harness": "codex", "name": "dev-1",
		"request_id": machineActRequest, "issued_at": machineActIssued, "expires_at": machineActExpires,
	}
}

func machineActStop() map[string]any {
	return map[string]any{
		"v": int64(1), "type": "aweb.machine-act", "act": "agent.stop",
		"machine": machineActMachine, "owner": machineActOwner,
		"team_id": "product:example.com", "name": "dev-1",
		"request_id": machineActRequest, "issued_at": machineActIssued, "expires_at": machineActExpires,
	}
}

// machineActWith is act with key set to value, or without key when value is
// nil.
// machineActReplyKeyText is an X25519 public key as an act carries it.
const machineActReplyKeyText = "jkx0xYHzpBDYFNb6G8v9YU/AJF1JGhD/8035WWfkaAQ"

func machineActDescribe() map[string]any {
	act := machineActStop()
	delete(act, "team_id")
	delete(act, "name")
	act["act"], act["reply_key"] = "machine.describe", machineActReplyKeyText
	return act
}

func machineActWith(act map[string]any, key string, value any) map[string]any {
	if value == nil {
		delete(act, key)
	} else {
		act[key] = value
	}
	return act
}

// machineActMalformed are acts a machine refuses act_malformed before it
// reads anything else: each is the act's canonical JSON, signed by the owner.
func machineActMalformed() map[string]map[string]any {
	return map[string]map[string]any{
		"unknown_act":              machineActWith(machineActStart(), "act", "agent.restart"),
		"describe_without_a_key":   machineActWith(machineActDescribe(), "reply_key", nil),
		"describe_with_a_team":     machineActWith(machineActDescribe(), "team_id", "product:example.com"),
		"describe_a_padded_key":    machineActWith(machineActDescribe(), "reply_key", machineActReplyKeyText+"="),
		"wrong_version":            machineActWith(machineActStart(), "v", int64(2)),
		"wrong_type":               machineActWith(machineActStart(), "type", "aweb.owner-act"),
		"start_without_soul":       machineActWith(machineActStart(), "soul", nil),
		"start_without_harness":    machineActWith(machineActStart(), "harness", nil),
		"start_without_name":       machineActWith(machineActStart(), "name", nil),
		"start_without_team":       machineActWith(machineActStart(), "team_id", nil),
		"stop_without_name":        machineActWith(machineActStop(), "name", nil),
		"stop_with_a_soul":         machineActWith(machineActStop(), "soul", "developer"),
		"stop_with_a_harness":      machineActWith(machineActStop(), "harness", "codex"),
		"start_with_another_field": machineActWith(machineActStart(), "task", "do this"),
		"without_request_id":       machineActWith(machineActStart(), "request_id", nil),
		"request_id_not_a_uuid":    machineActWith(machineActStart(), "request_id", "1"),
		"without_owner":            machineActWith(machineActStart(), "owner", nil),
		"machine_not_a_did_aw":     machineActWith(machineActStart(), "machine", "did:key:z6MkuPRZNRtUkrhBZ1L119iGW2rmWNhPiqovUGDfhSzBDC1D"),
		"soul_is_a_url":            machineActWith(machineActStart(), "soul", "https://example.com/soul"),
		"soul_is_a_path":           machineActWith(machineActStart(), "soul", "../developer"),
		"harness_not_a_name":       machineActWith(machineActStart(), "harness", "codex --yolo"),
		"name_not_an_alias":        machineActWith(machineActStart(), "name", "Dev 1"),
		"team_not_a_team_id":       machineActWith(machineActStart(), "team_id", "product"),
		"time_with_a_zone":         machineActWith(machineActStart(), "issued_at", "2026-12-22T12:00:00+00:00"),
		"expires_before_issued":    machineActWith(machineActStart(), "expires_at", "2026-12-22T11:59:00Z"),
		"lives_over_300_seconds":   machineActWith(machineActStart(), "expires_at", "2026-12-22T12:05:01Z"),
	}
}

func machineActSigned(t *testing.T, seed []byte, act map[string]any) ([]byte, string) {
	t.Helper()
	canonical, err := strictjson.Canonical(act)
	if err != nil {
		t.Fatal(err)
	}
	signing := append([]byte(MachineActPrefix), canonical...)
	return signing, signaturewire.SignStd(ownerKey(seed), signing)
}

func buildMachineActVector(t *testing.T) map[string]any {
	t.Helper()
	b64 := base64.RawURLEncoding.EncodeToString
	var positive, negative []any
	var cases []machineActCase
	for _, c := range []struct {
		name string
		act  map[string]any
	}{{"agent_start", machineActStart()}, {"agent_stop", machineActStop()}, {"machine_describe", machineActDescribe()}} {
		cases = append(cases, machineActCase{c.name, c.act})
	}
	for _, c := range append(cases, machineActHarnessCases()...) {
		signing, signature, err := SignMachineAct(ownerKey(machineActOwnerSeed), c.act)
		if err != nil {
			t.Fatal(err)
		}
		positive = append(positive, map[string]any{
			"name": c.name, "act": c.act, "signing_bytes_b64url": b64(signing), "signature_b64": signature,
			"act_sha256": MachineActSHA256(signing), "owner_key_did": ownerDID(machineActOwnerSeed), "now": machineActNow,
		})
	}
	names := make([]string, 0)
	malformed := machineActMalformed()
	for name, act := range machineActHarnessMalformed() {
		malformed[name] = act
	}
	for name := range malformed {
		names = append(names, name)
	}
	sortStrings(names)
	for _, name := range names {
		signing, signature := machineActSigned(t, machineActOwnerSeed, malformed[name])
		negative = append(negative, map[string]any{
			"name": name, "error": MachineActMalformed, "signing_bytes_b64url": b64(signing), "signature_b64": signature,
			"owner_key_did": ownerDID(machineActOwnerSeed), "now": machineActNow,
		})
	}
	signing, signature := machineActSigned(t, machineActOwnerSeed, machineActStart())
	other := func(name, code string, signing []byte, signature, now string) {
		negative = append(negative, map[string]any{
			"name": name, "error": code, "signing_bytes_b64url": b64(signing), "signature_b64": signature,
			"owner_key_did": ownerDID(machineActOwnerSeed), "now": now,
		})
	}
	_, forged := machineActSigned(t, machineActOtherSeed, machineActStart())
	other("signed_by_another_key", MachineActSignatureInvalid, signing, forged, machineActNow)
	other("not_canonical", MachineActMalformed, append(append([]byte{}, signing...), ' '), signature, machineActNow)
	other("wrong_prefix", MachineActMalformed, append([]byte("aweb.owner-act/1\n"), signing[len(MachineActPrefix):]...), signature, machineActNow)
	other("expired_past_the_skew", MachineActExpired, signing, signature, "2026-12-22T12:05:30Z")
	other("issued_ahead_of_the_skew", MachineActExpired, signing, signature, "2026-12-22T11:59:29Z")

	text, answerSignature, err := SignMachineActAnswer(ownerKey(machineActMachineSeed), MachineActAnswer{
		RequestID: machineActRequest, ActSHA256: MachineActSHA256(signing), Machine: machineActMachine,
		Outcome: MachineActRefused, Code: MachineActReplayed, AnsweredAt: machineActNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	list, listSignature, err := SignMachineActList(ownerKey(machineActMachineSeed), MachineActList{
		Machine: machineActMachine, ServiceURL: "https://app.example.com", MadeAt: machineActNow, Nonce: machineActRequest,
	})
	if err != nil {
		t.Fatal(err)
	}
	// The sealed text is of a seal's shape only: the seal's own vector has
	// the seal itself.
	// It answers the machine.describe, the one of these acts with a
	// reply_key to seal to.
	described, _, err := SignMachineAct(ownerKey(machineActOwnerSeed), machineActDescribe())
	if err != nil {
		t.Fatal(err)
	}
	sealed, sealedSignature, err := SignMachineActAnswer(ownerKey(machineActMachineSeed), MachineActAnswer{
		RequestID: machineActRequest, ActSHA256: MachineActSHA256(described), Machine: machineActMachine,
		Outcome: MachineActAnswered, Sealed: base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 60)), AnsweredAt: machineActNow,
	})
	if err != nil {
		t.Fatal(err)
	}
	return map[string]any{
		"harness_answers": machineActHarnessAnswers(t),
		"sealed_answer":   map[string]any{"answer": sealed, "signature_b64": sealedSignature, "machine_key_did": ownerDID(machineActMachineSeed)},
		"list_prefix":     MachineActListPrefix,
		"list":            map[string]any{"statement": list, "signature_b64": listSignature, "machine_key_did": ownerDID(machineActMachineSeed)},
		"name":            "machine-act-v1", "status": "experimental",
		"scheme":         "Ed25519 over the prefix followed by the canonical JSON; signatures are unpadded standard base64",
		"act_prefix":     MachineActPrefix,
		"answer_prefix":  MachineActAnswerPrefix,
		"positive_cases": positive, "negative_cases": negative,
		"answer": map[string]any{"answer": text, "signature_b64": answerSignature, "machine_key_did": ownerDID(machineActMachineSeed)},
	}
}

func sortStrings(names []string) {
	for i := range names {
		for j := i + 1; j < len(names); j++ {
			if names[j] < names[i] {
				names[i], names[j] = names[j], names[i]
			}
		}
	}
}

// MACHINEACT_WRITE_VECTOR=1 rewrites the vector from the definitions above.
func TestWriteMachineActVector(t *testing.T) {
	if os.Getenv("MACHINEACT_WRITE_VECTOR") != "1" {
		t.Skip("set MACHINEACT_WRITE_VECTOR=1 to rewrite the machine-act vector")
	}
	data, err := json.MarshalIndent(buildMachineActVector(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(machineActVectorPath, append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestMachineActVectorRegeneratesByteForByte(t *testing.T) {
	committed, err := os.ReadFile(machineActVectorPath)
	if err != nil {
		t.Fatal(err)
	}
	rebuilt, err := json.MarshalIndent(buildMachineActVector(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(committed, append(rebuilt, '\n')) {
		t.Fatal("committed machine-act vector differs from the regenerated one; rewrite only for a reviewed change")
	}
}

// machineActCheck is a machine's reading of an act, without its own facts:
// its shape, its window at now, and its signature under the owner's key.
func machineActCheck(signing []byte, signature, ownerKeyDID string, now time.Time) (*MachineAct, error) {
	act, err := ReadMachineAct(signing)
	if err != nil {
		return nil, err
	}
	if err := act.CheckWindow(now); err != nil {
		return nil, err
	}
	return act, act.VerifySignature(ownerKeyDID, signature)
}

func TestMachineActVectorCases(t *testing.T) {
	type vectorCase struct {
		Name      string         `json:"name"`
		Error     string         `json:"error"`
		Act       map[string]any `json:"act"`
		Signing   string         `json:"signing_bytes_b64url"`
		Signature string         `json:"signature_b64"`
		SHA256    string         `json:"act_sha256"`
		OwnerKey  string         `json:"owner_key_did"`
		Now       string         `json:"now"`
	}
	var vector struct {
		Positive []vectorCase `json:"positive_cases"`
		Negative []vectorCase `json:"negative_cases"`
		Harness  []struct {
			Name       string         `json:"name"`
			Act        string         `json:"act"`
			Answer     string         `json:"answer"`
			Fields     map[string]any `json:"fields"`
			Signature  string         `json:"signature_b64"`
			MachineKey string         `json:"machine_key_did"`
		} `json:"harness_answers"`
		Answer struct {
			Answer     string `json:"answer"`
			Signature  string `json:"signature_b64"`
			MachineKey string `json:"machine_key_did"`
		} `json:"answer"`
		Sealed struct {
			Answer     string `json:"answer"`
			Signature  string `json:"signature_b64"`
			MachineKey string `json:"machine_key_did"`
		} `json:"sealed_answer"`
		List struct {
			Statement  string `json:"statement"`
			Signature  string `json:"signature_b64"`
			MachineKey string `json:"machine_key_did"`
		} `json:"list"`
	}
	data, err := os.ReadFile(machineActVectorPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &vector); err != nil {
		t.Fatal(err)
	}
	if len(vector.Positive) != 3+len(machineActHarnessCases()) || len(vector.Harness) != 4 ||
		len(vector.Negative) < len(machineActMalformed())+len(machineActHarnessMalformed())+5 {
		t.Fatalf("the vector has %d positive and %d negative cases and %d harness answers", len(vector.Positive), len(vector.Negative), len(vector.Harness))
	}
	read := func(c vectorCase) (*MachineAct, error) {
		signing, err := base64.RawURLEncoding.DecodeString(c.Signing)
		if err != nil {
			t.Fatal(err)
		}
		now, err := time.Parse(time.RFC3339, c.Now)
		if err != nil {
			t.Fatal(err)
		}
		return machineActCheck(signing, c.Signature, c.OwnerKey, now)
	}
	for _, c := range vector.Positive {
		act, err := read(c)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if act.SHA256 != c.SHA256 || act.Act != c.Act["act"] || act.Machine != machineActMachine || act.Owner != machineActOwner ||
			act.RequestID != machineActRequest {
			t.Fatalf("%s read as %+v", c.Name, act)
		}
		for name, value := range c.Act {
			if text, ok := value.(string); ok && act.String(name) != text {
				t.Fatalf("%s: its %s read as %q, want %q", c.Name, name, act.String(name), text)
			}
		}
	}
	for _, c := range vector.Negative {
		if act, err := read(c); strictjson.Code(err) != c.Error {
			t.Fatalf("%s: read %+v with %v, want %s", c.Name, act, err, c.Error)
		}
	}
	answer, err := VerifyMachineActAnswer(vector.Answer.Answer, vector.Answer.Signature, vector.Answer.MachineKey)
	if err != nil {
		t.Fatal(err)
	}
	if answer.RequestID != machineActRequest || answer.Machine != machineActMachine || answer.Outcome != MachineActRefused || answer.Code != MachineActReplayed {
		t.Fatalf("the answer read as %+v", answer)
	}
	// The refusal answers the agent.start, and the sealed answer the
	// machine.describe: an answer names the bytes of the act it answers.
	digest := map[string]string{}
	for _, act := range vector.Positive {
		digest[act.Name] = act.SHA256
	}
	sealed, err := VerifyMachineActAnswer(vector.Sealed.Answer, vector.Sealed.Signature, vector.Sealed.MachineKey)
	if err != nil {
		t.Fatal(err)
	}
	if answer.ActSHA256 != digest["agent_start"] || sealed.ActSHA256 != digest["machine_describe"] || sealed.RequestID != machineActRequest ||
		sealed.Outcome != MachineActAnswered || sealed.Sealed == "" {
		t.Fatalf("the answers read as %+v and %+v", answer, sealed)
	}
	// A harness act's answer reads as the fields the vector says it holds,
	// and holds no other of a harness answer's fields.
	for _, c := range vector.Harness {
		answer, err := VerifyMachineActAnswer(c.Answer, c.Signature, c.MachineKey)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		held := map[string]any{"state": answer.State}
		if answer.SignedIn != nil {
			held["signed_in"] = *answer.SignedIn
		}
		if answer.LoginID != "" {
			held["login_id"] = answer.LoginID
		}
		if answer.From != nil && answer.End != nil {
			held["from"], held["end"] = float64(*answer.From), float64(*answer.End)
		}
		if answer.Sealed != "" {
			held["sealed"] = answer.Sealed
		}
		// It answers the act the vector names: that act's bytes and request.
		answers := ""
		for _, act := range vector.Positive {
			if act.Name == c.Act && act.Act["request_id"] == answer.RequestID {
				answers = act.SHA256
			}
		}
		if answers == "" || answer.ActSHA256 != answers {
			t.Fatalf("%s answers the act of digest %s, and %s has %q", c.Name, answer.ActSHA256, c.Act, answers)
		}
		if answer.Outcome != MachineActAnswered || !reflect.DeepEqual(held, c.Fields) {
			t.Fatalf("%s read as %+v, holding %v, want %v", c.Name, answer, held, c.Fields)
		}
	}
	list, err := VerifyMachineActList(vector.List.Statement, vector.List.Signature, vector.List.MachineKey)
	if err != nil {
		t.Fatal(err)
	}
	if want := (MachineActList{Machine: machineActMachine, ServiceURL: "https://app.example.com", MadeAt: machineActNow, Nonce: machineActRequest}); *list != want {
		t.Fatalf("the list statement read as %+v", list)
	}
}

// A list statement is the machine's own, for one service, at one time, once:
// another key's, a changed one, or an answer's signature is not it, and one
// that names no service, time or single-use value is not signed.
func TestMachineActListIsReadOnlyUnderTheMachinesKey(t *testing.T) {
	key := ownerKey(machineActMachineSeed)
	did := ComputeDIDKey(key.Public().(ed25519.PublicKey))
	given := MachineActList{Machine: machineActMachine, ServiceURL: "http://127.0.0.1:8080", MadeAt: machineActNow, Nonce: machineActRequest}
	statement, signature, err := SignMachineActList(key, given)
	if err != nil {
		t.Fatal(err)
	}
	if read, err := VerifyMachineActList(statement, signature, did); err != nil || *read != given {
		t.Fatalf("read %+v, %v", read, err)
	}
	if _, err := VerifyMachineActList(statement, signature, ownerDID(machineActOtherSeed)); strictjson.Code(err) != MachineActSignatureInvalid {
		t.Fatalf("another key's statement: %v", err)
	}
	moved := bytes.Replace([]byte(statement), []byte("127.0.0.1:8080"), []byte("127.0.0.1:8081"), 1)
	if _, err := VerifyMachineActList(string(moved), signature, did); strictjson.Code(err) != MachineActSignatureInvalid {
		t.Fatalf("a statement moved to another service: %v", err)
	}
	if _, err := VerifyMachineActList(statement, signaturewire.SignStd(key, []byte(MachineActAnswerPrefix+statement)), did); strictjson.Code(err) != MachineActSignatureInvalid {
		t.Fatalf("a statement signed as an answer: %v", err)
	}
	for name, bad := range map[string]MachineActList{
		"no service":            {Machine: machineActMachine, MadeAt: machineActNow, Nonce: machineActRequest},
		"a service with a path": {Machine: machineActMachine, ServiceURL: "https://app.example.com/api", MadeAt: machineActNow, Nonce: machineActRequest},
		"plain http elsewhere":  {Machine: machineActMachine, ServiceURL: "http://app.example.com", MadeAt: machineActNow, Nonce: machineActRequest},
		"no single-use value":   {Machine: machineActMachine, ServiceURL: "https://app.example.com", MadeAt: machineActNow},
		"no time":               {Machine: machineActMachine, ServiceURL: "https://app.example.com", Nonce: machineActRequest},
		"no machine":            {ServiceURL: "https://app.example.com", MadeAt: machineActNow, Nonce: machineActRequest},
	} {
		if _, _, err := SignMachineActList(key, bad); err == nil {
			t.Fatalf("signed a statement with %s", name)
		}
	}
}

// A signer never produces bytes a machine refuses for their shape.
func TestSignMachineActRefusesWhatAMachineWould(t *testing.T) {
	for name, act := range machineActMalformed() {
		if _, _, err := SignMachineAct(ownerKey(machineActOwnerSeed), act); strictjson.Code(err) != MachineActMalformed {
			t.Fatalf("%s was signed: %v", name, err)
		}
	}
}

// The window allows 30 seconds of clock skew on each side, and no more.
func TestMachineActWindowAllowsThirtySecondsOfSkew(t *testing.T) {
	signing, _ := machineActSigned(t, machineActOwnerSeed, machineActStart())
	act, err := ReadMachineAct(signing)
	if err != nil {
		t.Fatal(err)
	}
	for at, want := range map[string]string{
		"2026-12-22T11:59:29Z": MachineActExpired, "2026-12-22T11:59:30Z": "", "2026-12-22T12:00:00Z": "",
		"2026-12-22T12:05:29Z": "", "2026-12-22T12:05:30Z": MachineActExpired,
	} {
		now, err := time.Parse(time.RFC3339, at)
		if err != nil {
			t.Fatal(err)
		}
		if err := act.CheckWindow(now); strictjson.Code(err) != want {
			t.Fatalf("at %s: %v, want %q", at, err, want)
		}
	}
}

// An answer is the machine's own word: one changed byte, another key or
// another type's signature is not it.
func TestMachineActAnswerIsReadOnlyUnderTheMachinesKey(t *testing.T) {
	key := ownerKey(machineActMachineSeed)
	did := ComputeDIDKey(key.Public().(ed25519.PublicKey))
	given := MachineActAnswer{RequestID: machineActRequest, ActSHA256: MachineActSHA256([]byte("act")), Machine: machineActMachine, Outcome: MachineActStarted, AnsweredAt: machineActNow}
	text, signature, err := SignMachineActAnswer(key, given)
	if err != nil {
		t.Fatal(err)
	}
	read, err := VerifyMachineActAnswer(text, signature, did)
	if err != nil || *read != given {
		t.Fatalf("read %+v, %v", read, err)
	}
	if _, err := VerifyMachineActAnswer(text, signature, ownerDID(machineActOtherSeed)); strictjson.Code(err) != MachineActSignatureInvalid {
		t.Fatalf("another key's answer: %v", err)
	}
	changed := bytes.Replace([]byte(text), []byte(`"started"`), []byte(`"stopped"`), 1)
	if _, err := VerifyMachineActAnswer(string(changed), signature, did); strictjson.Code(err) != MachineActSignatureInvalid {
		t.Fatalf("a changed answer: %v", err)
	}
	if _, err := VerifyMachineActAnswer(text, signaturewire.SignStd(key, []byte(MachineActPrefix+text)), did); strictjson.Code(err) != MachineActSignatureInvalid {
		t.Fatalf("an answer signed as an act: %v", err)
	}
	// An act that could not be read has no request_id to answer by; its
	// digest names it.
	unread := MachineActAnswer{ActSHA256: given.ActSHA256, Machine: machineActMachine, Outcome: MachineActRefused, Code: MachineActMalformed, AnsweredAt: machineActNow}
	if text, signature, err = SignMachineActAnswer(key, unread); err != nil {
		t.Fatal(err)
	}
	if read, err = VerifyMachineActAnswer(text, signature, did); err != nil || *read != unread {
		t.Fatalf("read %+v, %v", read, err)
	}
	for name, bad := range map[string]MachineActAnswer{
		"a refusal without its code": {RequestID: machineActRequest, ActSHA256: given.ActSHA256, Machine: machineActMachine, Outcome: MachineActRefused, AnsweredAt: machineActNow},
		"a start with a code":        {RequestID: machineActRequest, ActSHA256: given.ActSHA256, Machine: machineActMachine, Outcome: MachineActStarted, Code: MachineActReplayed, AnsweredAt: machineActNow},
		"an outcome of its own":      {RequestID: machineActRequest, ActSHA256: given.ActSHA256, Machine: machineActMachine, Outcome: "done", AnsweredAt: machineActNow},
		"no digest":                  {RequestID: machineActRequest, Machine: machineActMachine, Outcome: MachineActStarted, AnsweredAt: machineActNow},
	} {
		if _, _, err := SignMachineActAnswer(key, bad); err == nil {
			t.Fatalf("signed %s", name)
		}
	}
}

// An answer to a read carries its body sealed, and only such an answer does.
func TestMachineActAnswerCarriesASealedBodyOnlyWhenAnswered(t *testing.T) {
	key := ownerKey(machineActMachineSeed)
	did := ComputeDIDKey(key.Public().(ed25519.PublicKey))
	sealed := base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 60))
	given := MachineActAnswer{RequestID: machineActRequest, ActSHA256: MachineActSHA256([]byte("act")), Machine: machineActMachine, Outcome: MachineActAnswered, Sealed: sealed, AnsweredAt: machineActNow}
	text, signature, err := SignMachineActAnswer(key, given)
	if err != nil {
		t.Fatal(err)
	}
	if read, err := VerifyMachineActAnswer(text, signature, did); err != nil || *read != given {
		t.Fatalf("read %+v, %v", read, err)
	}
	// Answered with nothing sealed is an answer too.
	bare := given
	bare.Sealed = ""
	if _, _, err := SignMachineActAnswer(key, bare); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*MachineActAnswer){
		"sealed with started":   func(a *MachineActAnswer) { a.Outcome = MachineActStarted },
		"sealed with a refusal": func(a *MachineActAnswer) { a.Outcome, a.Code = MachineActRefused, MachineActExpired },
		"answered with a code":  func(a *MachineActAnswer) { a.Code = MachineActExpired },
		"padded":                func(a *MachineActAnswer) { a.Sealed = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 61)) },
		"the URL alphabet": func(a *MachineActAnswer) {
			a.Sealed = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{255}, 60))
		},
		"shorter than a seal": func(a *MachineActAnswer) {
			a.Sealed = base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 47))
		},
		"longer than a sealed 64K": func(a *MachineActAnswer) {
			a.Sealed = base64.RawStdEncoding.EncodeToString(bytes.Repeat([]byte{7}, MachineActSealedMax+49))
		},
	} {
		changed := given
		change(&changed)
		if _, _, err := SignMachineActAnswer(key, changed); err == nil {
			t.Errorf("%s: signed", name)
		}
	}
}

// machine.describe carries the key its answer is sealed to, and no team.
func TestMachineDescribeCarriesAReplyKeyAndNoTeam(t *testing.T) {
	signing, _, err := SignMachineAct(ownerKey(machineActOwnerSeed), machineActDescribe())
	if err != nil {
		t.Fatal(err)
	}
	act, err := ReadMachineAct(signing)
	if err != nil || act.Act != "machine.describe" {
		t.Fatalf("read %+v, %v", act, err)
	}
	if key, err := act.ReplyKey(); err != nil || len(key) != 32 {
		t.Fatalf("its reply key: %d bytes, %v", len(key), err)
	}
	for name, act := range map[string]map[string]any{
		"no reply_key":        machineActWith(machineActDescribe(), "reply_key", nil),
		"a team":              machineActWith(machineActDescribe(), "team_id", "product:example.com"),
		"a padded key":        machineActWith(machineActDescribe(), "reply_key", machineActReplyKeyText+"="),
		"a short key":         machineActWith(machineActDescribe(), "reply_key", machineActReplyKeyText[:42]),
		"a key of loose bits": machineActWith(machineActDescribe(), "reply_key", machineActReplyKeyText[:42]+"R"),
		"a start with a key":  machineActWith(machineActStart(), "reply_key", machineActReplyKeyText),
	} {
		if _, _, err := SignMachineAct(ownerKey(machineActOwnerSeed), act); strictjson.Code(err) != MachineActMalformed {
			t.Errorf("%s: %v", name, err)
		}
	}
}
