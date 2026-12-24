package awid

import (
	"crypto/ed25519"
	"crypto/rand"
	"reflect"
	"testing"

	"github.com/awebai/aw/aweb/internal/strictjson"
)

func TestAHarnessActNamesOnlyItsOwnFields(t *testing.T) {
	key := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	login := "AAAAAAAAAAAAAAAAAAAAAA"
	act := func(name string, own map[string]any) map[string]any {
		f := map[string]any{
			"v": int64(1), "type": "aweb.machine-act", "act": name, "machine": "did:aw:2CiBHQTQi9JtNDjrBDWWzjkSfzsL",
			"owner": "did:aw:2Tp8Fq3rYwLhJ6mVbNxKdS4uGeZa", "request_id": "6f9619ff-8b86-4011-b42d-00c04fc964ff",
			"issued_at": "2026-12-22T12:00:00Z", "expires_at": "2026-12-22T12:02:00Z",
		}
		for name, value := range own {
			f[name] = value
		}
		return f
	}
	sealed := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	for name, c := range map[string]struct {
		act  string
		own  map[string]any
		good bool
	}{
		"a start":                        {"harness.login.start", map[string]any{"harness": "codex", "method": "chatgpt-device", "reply_key": key}, true},
		"a start to replace":             {"harness.login.start", map[string]any{"harness": "codex", "method": "chatgpt-device", "reply_key": key, "replace": true}, true},
		"a start with replace false":     {"harness.login.start", map[string]any{"harness": "codex", "method": "chatgpt-device", "reply_key": key, "replace": false}, false},
		"a start with a command":         {"harness.login.start", map[string]any{"harness": "codex", "method": "chatgpt-device", "reply_key": key, "command": "sh"}, false},
		"a start in a team":              {"harness.login.start", map[string]any{"harness": "codex", "method": "chatgpt-device", "reply_key": key, "team_id": "product:example.com"}, false},
		"a start with no reply key":      {"harness.login.start", map[string]any{"harness": "codex", "method": "chatgpt-device"}, false},
		"an input":                       {"harness.login.input", map[string]any{"login_id": login, "sealed": sealed, "reply_key": key}, true},
		"an input with no reply key":     {"harness.login.input", map[string]any{"login_id": login, "sealed": sealed}, false},
		"an input in clear":              {"harness.login.input", map[string]any{"login_id": login, "sealed": "a line", "reply_key": key}, false},
		"a status of a sign-in":          {"harness.login.status", map[string]any{"login_id": login, "after": int64(0), "reply_key": key}, true},
		"a status of a harness":          {"harness.login.status", map[string]any{"harness": "claude", "after": int64(0), "reply_key": key}, true},
		"a status of both":               {"harness.login.status", map[string]any{"login_id": login, "harness": "claude", "after": int64(0), "reply_key": key}, false},
		"a status of neither":            {"harness.login.status", map[string]any{"after": int64(0), "reply_key": key}, false},
		"a status with no cursor":        {"harness.login.status", map[string]any{"login_id": login, "reply_key": key}, false},
		"a status before the start":      {"harness.login.status", map[string]any{"login_id": login, "after": int64(-1), "reply_key": key}, false},
		"a cancel":                       {"harness.login.cancel", map[string]any{"login_id": login}, true},
		"a cancel with a reply key":      {"harness.login.cancel", map[string]any{"login_id": login, "reply_key": key}, false},
		"a logout":                       {"harness.logout", map[string]any{"harness": "claude", "reply_key": key}, true},
		"a logout of a sign-in":          {"harness.logout", map[string]any{"harness": "claude", "reply_key": key, "login_id": login}, false},
		"an act outside the closed list": {"harness.login.token", map[string]any{"harness": "claude", "reply_key": key}, false},
	} {
		canonical, err := strictjson.Canonical(act(c.act, c.own))
		if err != nil {
			t.Fatal(name, err)
		}
		_, err = ReadMachineAct(append([]byte(MachineActPrefix), canonical...))
		if c.good && err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if !c.good && strictjson.Code(err) != MachineActMalformed {
			t.Errorf("%s: %v, want %s", name, err, MachineActMalformed)
		}
	}
}

func TestAHarnessAnswerHoldsOnlyWhatAHarnessActAnswers(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	machineKey := ComputeDIDKey(public)
	yes := true
	from, end, before := int64(3), int64(9), int64(2)
	sealed, err := SealMachineAct(sealTestKey(t).PublicKey().Bytes(), sealTestBinding(), []byte("text"))
	if err != nil {
		t.Fatal(err)
	}
	answer := func(change func(*MachineActAnswer)) MachineActAnswer {
		a := MachineActAnswer{
			RequestID: "6f9619ff-8b86-4011-b42d-00c04fc964ff", ActSHA256: MachineActSHA256([]byte("act")),
			Machine: "did:aw:2CiBHQTQi9JtNDjrBDWWzjkSfzsL", Outcome: MachineActAnswered, AnsweredAt: "2026-12-22T12:01:00Z",
		}
		change(&a)
		return a
	}
	const login = "AAAAAAAAAAAAAAAAAAAAAA"
	for name, change := range map[string]func(*MachineActAnswer){
		"a running sign-in": func(a *MachineActAnswer) {
			a.State, a.LoginID, a.Sealed, a.From, a.End = HarnessLoginRunning, login, sealed, &from, &end
		},
		"an ended sign-in": func(a *MachineActAnswer) {
			a.State, a.SignedIn, a.LoginID, a.Sealed, a.From, a.End = HarnessLoginEndedOK, &yes, login, sealed, &end, &end
		},
		"a cancelled sign-in":         func(a *MachineActAnswer) { a.State, a.SignedIn, a.LoginID = HarnessLoginCancelled, &yes, login },
		"a harness's state":           func(a *MachineActAnswer) { a.State = HarnessSigningIn },
		"a sign-out":                  func(a *MachineActAnswer) { a.State, a.Sealed = HarnessLoginEndedFailed, sealed },
		"an answer of no harness act": func(a *MachineActAnswer) { a.Sealed = sealed },
	} {
		given := answer(change)
		text, signature, err := SignMachineActAnswer(private, given)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		read, err := VerifyMachineActAnswer(text, signature, machineKey)
		if err != nil || !reflect.DeepEqual(*read, given) {
			t.Errorf("%s: read back %+v, %v", name, read, err)
		}
	}
	for name, change := range map[string]func(*MachineActAnswer){
		"a state outside the list":    func(a *MachineActAnswer) { a.State = "paused" },
		"a login_id with no state":    func(a *MachineActAnswer) { a.LoginID = login },
		"a login_id of another shape": func(a *MachineActAnswer) { a.State, a.LoginID = HarnessLoginRunning, "short" },
		"an end before its from": func(a *MachineActAnswer) {
			a.State, a.Sealed, a.From, a.End = HarnessLoginRunning, sealed, &from, &before
		},
		"a from with no end": func(a *MachineActAnswer) { a.State, a.Sealed, a.From = HarnessLoginRunning, sealed, &from },
		"offsets of no text": func(a *MachineActAnswer) { a.State, a.From, a.End = HarnessLoginRunning, &from, &end },
		"a state on a refusal": func(a *MachineActAnswer) {
			a.Outcome, a.Code, a.State = MachineActRefused, MachineActLoginUnknown, HarnessLoginRunning
		},
	} {
		if _, _, err := SignMachineActAnswer(private, answer(change)); strictjson.Code(err) != "invalid_value" {
			t.Errorf("%s: %v, want invalid_value", name, err)
		}
	}
}

// What the machine-act vector says of the harness acts: one act of each, as
// its owner signs it, the acts a machine refuses for their shape, and the
// answers a machine gives.

// machineActCase is one act of the vector.
type machineActCase struct {
	name string
	act  map[string]any
}

const (
	// machineActLoginText is a sign-in's id as a machine makes it.
	machineActLoginText = "q83vEjRWeJCrze8SNFZ4kA"
	// machineActSealedText has a seal's shape only: the seal's own vector
	// has the seal itself.
	machineActSealedText = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH"
)

// machineActOf is the harness act named act with its own fields.
func machineActOf(act string, own map[string]any) map[string]any {
	f := machineActDescribe()
	delete(f, "reply_key")
	f["act"] = act
	for name, value := range own {
		f[name] = value
	}
	return f
}

func machineActHarnessCases() []machineActCase {
	key := machineActReplyKeyText
	return []machineActCase{
		{"harness_login_start", machineActOf("harness.login.start", map[string]any{"harness": "codex", "method": "chatgpt-device", "reply_key": key})},
		{"harness_login_start_to_replace", machineActOf("harness.login.start", map[string]any{"harness": "codex", "method": "chatgpt-device", "reply_key": key, "replace": true})},
		{"harness_login_input", machineActOf("harness.login.input", map[string]any{"login_id": machineActLoginText, "sealed": machineActSealedText, "reply_key": key})},
		{"harness_login_status_of_a_sign_in", machineActOf("harness.login.status", map[string]any{"login_id": machineActLoginText, "after": int64(4096), "reply_key": key})},
		{"harness_login_status_of_a_harness", machineActOf("harness.login.status", map[string]any{"harness": "claude", "after": int64(0), "reply_key": key})},
		{"harness_login_cancel", machineActOf("harness.login.cancel", map[string]any{"login_id": machineActLoginText})},
		{"harness_logout", machineActOf("harness.logout", map[string]any{"harness": "claude", "reply_key": key})},
	}
}

func machineActHarnessMalformed() map[string]map[string]any {
	start, input, status, cancel, logout := func() map[string]any { return machineActHarnessCases()[0].act },
		func() map[string]any { return machineActHarnessCases()[2].act }, func() map[string]any { return machineActHarnessCases()[3].act },
		func() map[string]any { return machineActHarnessCases()[5].act }, func() map[string]any { return machineActHarnessCases()[6].act }
	return map[string]map[string]any{
		"login_start_replace_false":     machineActWith(start(), "replace", false),
		"login_start_without_method":    machineActWith(start(), "method", nil),
		"login_start_method_not_a_name": machineActWith(start(), "method", "ChatGPT device"),
		"login_start_without_a_key":     machineActWith(start(), "reply_key", nil),
		"login_start_with_a_team":       machineActWith(start(), "team_id", "product:example.com"),
		"login_start_with_a_command":    machineActWith(start(), "command", "sh"),
		"login_input_in_clear":          machineActWith(input(), "sealed", "a line"),
		"login_input_sealed_padded":     machineActWith(input(), "sealed", machineActSealedText+"="),
		"login_input_without_a_key":     machineActWith(input(), "reply_key", nil),
		"login_input_id_not_an_id":      machineActWith(input(), "login_id", "short"),
		"login_status_of_both":          machineActWith(status(), "harness", "claude"),
		"login_status_of_neither":       machineActWith(status(), "login_id", nil),
		"login_status_without_after":    machineActWith(status(), "after", nil),
		"login_status_after_below_zero": machineActWith(status(), "after", int64(-1)),
		"login_cancel_with_a_key":       machineActWith(cancel(), "reply_key", machineActReplyKeyText),
		"logout_with_a_name":            machineActWith(logout(), "name", "dev-1"),
		"logout_without_a_harness":      machineActWith(machineActStop(), "act", "harness.logout"),
		"logout_of_a_sign_in":           machineActWith(logout(), "login_id", machineActLoginText),
		"harness_act_outside_the_list":  machineActWith(logout(), "act", "harness.login.token"),
	}
}

// machineActHarnessAnswers are a machine's answers to harness acts, each
// naming the positive case it answers, whose digest and request_id it
// carries, with the fields it holds beside those every answer has.
func machineActHarnessAnswers(t *testing.T) []any {
	t.Helper()
	acts := map[string]string{}
	for _, c := range machineActHarnessCases() {
		signing, _, err := SignMachineAct(ownerKey(machineActOwnerSeed), c.act)
		if err != nil {
			t.Fatal(err)
		}
		acts[c.name] = MachineActSHA256(signing)
	}
	yes, no := true, false
	from, end, all := int64(4096), int64(4160), int64(4160)
	var answers []any
	for _, c := range []struct {
		name   string
		act    string
		change func(*MachineActAnswer)
	}{
		{"a_running_sign_in", "harness_login_status_of_a_sign_in", func(a *MachineActAnswer) {
			a.State, a.LoginID, a.Sealed, a.From, a.End = HarnessLoginRunning, machineActLoginText, machineActSealedText, &from, &end
		}},
		{"an_ended_sign_in", "harness_login_status_of_a_sign_in", func(a *MachineActAnswer) {
			a.State, a.SignedIn, a.LoginID, a.Sealed, a.From, a.End = HarnessLoginEndedOK, &yes, machineActLoginText, machineActSealedText, &all, &all
		}},
		{"a_cancelled_sign_in", "harness_login_cancel", func(a *MachineActAnswer) {
			a.State, a.SignedIn, a.LoginID = HarnessLoginCancelled, &no, machineActLoginText
		}},
		{"a_harness_that_is_signed_in", "harness_login_status_of_a_harness", func(a *MachineActAnswer) { a.State = HarnessSignedIn }},
	} {
		answer := MachineActAnswer{
			RequestID: machineActRequest, ActSHA256: acts[c.act], Machine: machineActMachine,
			Outcome: MachineActAnswered, AnsweredAt: machineActNow,
		}
		c.change(&answer)
		fields := map[string]any{}
		if err := answer.harnessFields(fields); err != nil {
			t.Fatal(err)
		}
		if answer.Sealed != "" {
			fields["sealed"] = answer.Sealed
		}
		text, signature, err := SignMachineActAnswer(ownerKey(machineActMachineSeed), answer)
		if err != nil {
			t.Fatal(err)
		}
		answers = append(answers, map[string]any{
			"name": c.name, "act": c.act, "answer": text, "fields": fields, "signature_b64": signature, "machine_key_did": ownerDID(machineActMachineSeed),
		})
	}
	return answers
}
