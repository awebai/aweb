package awid

import (
	"regexp"

	"github.com/awebai/aw/aweb/internal/strictjson"
)

// The harness acts sign a harness in and out on a machine by running the
// harness's own command there (docs/machine-act.md; aweb-aein.11). These are
// their words on the wire, beside the agent acts'.

// The codes of a harness act's refusal, with nothing run.
const (
	MachineActMethodUnsupported = "method_unsupported"
	MachineActLoginInProgress   = "login_in_progress"
	MachineActLoginUnknown      = "login_unknown"
	MachineActLoginEnded        = "login_ended"
	MachineActAlreadySignedIn   = "already_signed_in"
)

// The states of one sign-in, which is all a machine knows of its command:
// it runs, it ended with exit 0, it ended otherwise, or its owner cancelled
// it. A sign-out's command ends the same two ways.
const (
	HarnessLoginRunning     = "running"
	HarnessLoginEndedOK     = "ended_ok"
	HarnessLoginEndedFailed = "ended_failed"
	HarnessLoginCancelled   = "cancelled"
	HarnessLoginStopped     = "stopped"
)

// The states of a harness, by its own status command.
const (
	HarnessSignedIn    = "signed_in"
	HarnessNotSignedIn = "not_signed_in"
	HarnessSigningIn   = "login_running"
)

// The harness acts' own fields, beside the envelope's. A login_id is 128
// random bits the machine made, in base64url. A typed line is short: a
// sealed body of at most 1000 characters holds a line of at most 702 bytes.
var (
	machineActMethod  = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
	machineActLoginID = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
	machineActTyped   = regexp.MustCompile(`^[A-Za-z0-9+/]{64,1000}$`)

	harnessLoginStart = ownerSubject{
		fields: map[string]ownerField{
			"harness": ownerString(machineActHarness), "method": ownerString(machineActMethod),
			"reply_key": ownerString(machineActReplyKey), "replace": ownerTrue(),
		},
		required: []string{"harness", "method", "reply_key"},
	}
	harnessLoginInput = ownerSubject{
		fields: map[string]ownerField{
			"login_id": ownerString(machineActLoginID), "sealed": ownerString(machineActTyped), "reply_key": ownerString(machineActReplyKey),
		},
		required: []string{"login_id", "sealed", "reply_key"},
	}
	harnessLoginStatus = ownerSubject{
		fields: map[string]ownerField{
			"login_id": ownerString(machineActLoginID), "harness": ownerString(machineActHarness),
			"after": ownerInteger(0, strictjson.MaxSafeInteger), "reply_key": ownerString(machineActReplyKey),
		},
		required: []string{"after", "reply_key"},
	}
	harnessLoginCancel = ownerSubject{
		fields:   map[string]ownerField{"login_id": ownerString(machineActLoginID)},
		required: []string{"login_id"},
	}
	harnessLogout = ownerSubject{
		fields:   map[string]ownerField{"harness": ownerString(machineActHarness), "reply_key": ownerString(machineActReplyKey)},
		required: []string{"harness", "reply_key"},
	}
)

// machineActChecks is what an act's own fields must satisfy beyond each
// field's shape. A status asks about one sign-in or about one harness.
var machineActChecks = map[string]func(map[string]any) error{
	"harness.login.status": func(own map[string]any) error {
		_, login := own["login_id"]
		_, harness := own["harness"]
		if login == harness {
			return strictjson.Refuse(MachineActMalformed, "a status names one of login_id and harness")
		}
		return nil
	},
}

var (
	harnessStates = []string{
		HarnessLoginRunning, HarnessLoginEndedOK, HarnessLoginEndedFailed, HarnessLoginCancelled, HarnessLoginStopped,
		HarnessSignedIn, HarnessNotSignedIn, HarnessSigningIn,
	}
	// harnessAnswerKeys are the fields only a harness act's answer has.
	harnessAnswerKeys = []string{"state", "signed_in", "login_id", "from", "end"}
)

// harnessFields adds to f what an answered harness act's answer holds
// beside its sealed text, refusing an answer no harness act gives. State is
// the sign-in's, the harness's or the sign-out's. SignedIn is what the
// harness's own status command said once a sign-in's command had ended.
// LoginID is in clear, because the seal binds it. From and End are the
// offsets of the first byte of the sealed text and of the end of all the
// command has printed, so that a From later than the act's `after` says the
// oldest bytes went.
func (a MachineActAnswer) harnessFields(f map[string]any) error {
	offsets := a.From != nil && a.End != nil
	if a.State == "" && a.SignedIn == nil && a.LoginID == "" && a.From == nil && a.End == nil {
		return nil
	}
	switch {
	case a.Outcome != MachineActAnswered, !containsString(harnessStates, a.State),
		a.LoginID != "" && !machineActLoginID.MatchString(a.LoginID),
		(a.From != nil) != (a.End != nil),
		offsets && (a.Sealed == "" || *a.From < 0 || *a.End < *a.From || *a.End > strictjson.MaxSafeInteger):
		return strictjson.Refuse("invalid_value", "harness answer")
	}
	f["state"] = a.State
	if a.SignedIn != nil {
		f["signed_in"] = *a.SignedIn
	}
	if a.LoginID != "" {
		f["login_id"] = a.LoginID
	}
	if offsets {
		f["from"], f["end"] = *a.From, *a.End
	}
	return nil
}

// readHarnessFields reads what is there: harnessFields refuses what may not
// be.
func (a *MachineActAnswer) readHarnessFields(f map[string]any) {
	a.State, _ = f["state"].(string)
	a.LoginID, _ = f["login_id"].(string)
	if signedIn, ok := f["signed_in"].(bool); ok {
		a.SignedIn = &signedIn
	}
	if from, ok := f["from"].(int64); ok {
		a.From = &from
	}
	if end, ok := f["end"].(int64); ok {
		a.End = &end
	}
}
