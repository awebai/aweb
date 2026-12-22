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
		"a state outside the list":    func(a *MachineActAnswer) { a.State = "stopped" },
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
