package awid

import (
	"encoding/base64"
	"regexp"

	"github.com/awebai/aw/aweb/internal/strictjson"
)

// The harness acts sign a harness in and out on a machine by running the
// harness's own command there (docs/machine-act.md; aweb-aein.11). These are
// their words on the wire, beside the agent acts'.

// MachineActAnswered is the outcome of a harness act the machine carried
// out: its answer holds a state and, where the act has a reply key, the
// command's text, sealed.
const MachineActAnswered = "answered"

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
)

// The states of a harness, by its own status command.
const (
	HarnessSignedIn    = "signed_in"
	HarnessNotSignedIn = "not_signed_in"
	HarnessSigningIn   = "login_running"
)

var (
	machineActLoginID = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
	machineActSealed  = regexp.MustCompile(`^[A-Za-z0-9+/]+$`)
	harnessStates     = []string{
		HarnessLoginRunning, HarnessLoginEndedOK, HarnessLoginEndedFailed, HarnessLoginCancelled,
		HarnessSignedIn, HarnessNotSignedIn, HarnessSigningIn,
	}
)

// MachineActTextMax is the most of a command's text one sealed body holds,
// and the most a machine keeps of it.
const MachineActTextMax = 64 << 10

// validMachineActSealed reports whether sealed has the shape of a sealed
// body: unpadded standard base64 of a sender's key, a tag and at most
// MachineActTextMax bytes between.
func validMachineActSealed(sealed string) bool {
	return len(sealed) >= base64.RawStdEncoding.EncodedLen(machineActSealOverhead) &&
		len(sealed) <= base64.RawStdEncoding.EncodedLen(machineActSealOverhead+MachineActTextMax) &&
		machineActSealed.MatchString(sealed)
}

// harnessAnswerKeys are the fields of an answer that only a harness act's
// answer has.
var harnessAnswerKeys = []string{"state", "signed_in", "login_id", "sealed", "from", "end"}

// HarnessAnswer is what a machine's answer to a harness act holds beside
// its outcome. State is the sign-in's, the harness's or the sign-out's.
// SignedIn is what the harness's own status command said once a sign-in's
// command had ended. LoginID is in clear, because the seal binds it. Sealed
// is the command's text, sealed to the act's reply key; From and End are
// the offsets of its first byte and of the end of all the command has
// printed, so that a From later than the act's `after` says the oldest
// bytes went.
type HarnessAnswer struct {
	State    string
	SignedIn *bool
	LoginID  string
	Sealed   string
	From     *int64
	End      *int64
}

// fields adds the answer's fields to f, refusing an answer no harness act
// gives.
func (h HarnessAnswer) fields(f map[string]any) error {
	offsets := h.From != nil && h.End != nil
	switch {
	case !containsString(harnessStates, h.State),
		h.LoginID != "" && !machineActLoginID.MatchString(h.LoginID),
		h.Sealed != "" && !validMachineActSealed(h.Sealed),
		(h.From != nil) != (h.End != nil),
		offsets && (h.Sealed == "" || *h.From < 0 || *h.End < *h.From || *h.End > strictjson.MaxSafeInteger):
		return strictjson.Refuse("invalid_value", "harness answer")
	}
	f["state"] = h.State
	if h.SignedIn != nil {
		f["signed_in"] = *h.SignedIn
	}
	if h.LoginID != "" {
		f["login_id"] = h.LoginID
	}
	if h.Sealed != "" {
		f["sealed"] = h.Sealed
	}
	if offsets {
		f["from"], f["end"] = *h.From, *h.End
	}
	return nil
}

// harnessAnswerOf is the harness part of an answer's fields, or nil when it
// has none. It reads what is there: fields refuses what may not be.
func harnessAnswerOf(f map[string]any) *HarnessAnswer {
	var h HarnessAnswer
	found := false
	for _, key := range harnessAnswerKeys {
		_, has := f[key]
		found = found || has
	}
	if !found {
		return nil
	}
	h.State, _ = f["state"].(string)
	h.LoginID, _ = f["login_id"].(string)
	h.Sealed, _ = f["sealed"].(string)
	if signedIn, ok := f["signed_in"].(bool); ok {
		h.SignedIn = &signedIn
	}
	if from, ok := f["from"].(int64); ok {
		h.From = &from
	}
	if end, ok := f["end"].(int64); ok {
		h.End = &end
	}
	return &h
}
