package awid

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/awebai/aw/aweb/internal/canonicaljson"
)

var (
	readersAutomation = regexp.MustCompile(`^[a-z0-9-]{1,100}$`)
	// A canonical team ID: a name that a registry takes, and a domain.
	readersTeam = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?:[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)
)

// ThreadReaders opens the thread of an automation's run to a team: the signed
// field thread_readers of the thread's first mail, whose body's last line says
// the same (docs/mail-and-chat.md, "The thread of an automation's run").
type ThreadReaders struct {
	Automation string `json:"automation"`
	Team       string `json:"team"`
}

// fields is the signed object, and whether it is one.
func (r ThreadReaders) fields() (map[string]any, bool) {
	return map[string]any{"automation": r.Automation, "team": r.Team},
		readersAutomation.MatchString(r.Automation) && readersTeam.MatchString(r.Team)
}

// BodyLine is the last line of the body that says who reads the thread.
func (r ThreadReaders) BodyLine() string {
	return "Your team " + r.Team + " can read this thread."
}

// AgreesWithBody reports whether body ends with BodyLine, as a line of its own.
func (r ThreadReaders) AgreesWithBody(body string) bool {
	return strings.HasSuffix("\n"+body, "\n"+r.BodyLine())
}

// ThreadReaders is the field that this mail's sender signed, or nil: none, or
// one that is not exactly what this client would sign. It is read from the
// signed payload alone. Whether the signature is the sender's, the body agrees
// and the mail is its thread's first is the reader's to check.
func (m InboxMessage) ThreadReaders() *ThreadReaders {
	signed := m.signedMailFields()["thread_readers"]
	var readers ThreadReaders
	if signed == nil || json.Unmarshal(signed, &readers) != nil {
		return nil
	}
	if fields, ok := readers.fields(); !ok || canonicaljson.Object(fields) != string(signed) {
		return nil
	}
	return &readers
}
