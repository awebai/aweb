package founderauth

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
)

// A person who made their organisation in the browser has an ID whose key
// the service holds (aweb-aeie). Their sign-in binds no key of this machine:
// the session names the person and the domain of their ID, and they are
// selected once their current key is read at their registry. Their machine's parent certificate is signed by the
// service's custody, once, after they approve this exact machine in the
// browser (docs/design/oats-machine-identity.md §3.2): machine/prepare gives
// the invitation, machine/issue takes the machine's request and answers the
// signed response once approved. The wire is agreed with the service
// (aweb-cloud cli_routes, the person issuance routes' shapes).

// Held is the person the session names whose key the service holds, or nil.
func (p *Profile) Held() *Person {
	if p.state.Person != nil && p.state.Person.Custody == CustodyService {
		held := *p.state.Person
		return &held
	}
	return nil
}

// Finish ends aweb auth login once the email account is proved. The account's
// person, if it has one, is checked at their registry; who signed in, with an
// ID or without one yet, becomes the one in use on this machine unless
// somebody else is.
func (p *Profile) Finish(ctx context.Context) (IdentityResult, error) {
	if err := p.bindOwn(ctx); err != nil {
		return p.result("pending"), err
	}
	result, err := p.current(ctx)
	if err != nil {
		return result, err
	}
	if p.state.Person != nil && p.Held() == nil {
		if _, err := personlocal.MatchRecord(p.ID(), p.state.Domain, p.Key(), p.state.Registry, p.state.Chain); err != nil {
			return result, err
		}
	}
	result.Selection, err = personlocal.SelectForCompletion(p.Selection())
	return result, err
}

// errNotHeld is OpenHeld's answer for a selection whose person this machine
// holds the key of.
var errNotHeld = errors.New("the selected person's key is on this machine")

// IsNotHeld reports OpenHeld's refusal of a self-held selection.
func IsNotHeld(err error) bool { return errors.Is(err, errNotHeld) }

// OpenHeld opens the sign-in of the selected person whose key the service
// holds, for a command that asks the service to act for them. A selection of
// a person whose key is on this machine is IsNotHeld.
func OpenHeld(selection personlocal.Selection, resolver awid.TXTResolver) (*Profile, error) {
	if selection.Kind != "hosted" {
		return nil, errNotHeld
	}
	p, err := OpenExisting(Options{Origin: selection.Origin, Address: selection.Address, Home: selection.Home, Registry: selection.Registry, Domain: selection.Domain, Resolver: resolver})
	if err != nil {
		return nil, err
	}
	held := p.Held()
	if held == nil {
		p.Close()
		return nil, errNotHeld
	}
	if held.ID != selection.ID || p.state.Domain != selection.Domain {
		p.Close()
		return nil, refusal("selected_person_mismatch", "This machine is signed in as another person; nothing was selected. Sign in as the person you asked for.")
	}
	return p, nil
}

// MachineInvitation is the service's invitation for this machine, to the
// held person as parent.
type MachineInvitation struct {
	ID     string `json:"invitation_id"`
	Parent struct {
		Kind string `json:"kind"`
		ID   string `json:"id"`
	} `json:"parent"`
	Domain    string `json:"domain"`
	Kind      string `json:"kind"`
	Recipient struct {
		ID  string `json:"did_aw"`
		Key string `json:"did_key"`
	} `json:"recipient"`
	ExpiresAt string `json:"expires_at"`
}

// MachinePrepare asks for the invitation for the machine subjectID with key
// subjectKey. It is checked to be exactly that: for this machine, to the held
// person, kind agent, live.
func (p *Profile) MachinePrepare(ctx context.Context, subjectID, subjectKey string) (MachineInvitation, error) {
	var answer struct {
		Invitation MachineInvitation `json:"invitation"`
		Registry   string            `json:"registry_origin"`
	}
	if p.Held() == nil {
		return answer.Invitation, errNotHeld
	}
	path, err := p.sessionPath("/machine/prepare")
	if err != nil {
		return answer.Invitation, err
	}
	if err := p.do(ctx, http.MethodPost, path, map[string]any{"subject_did_aw": subjectID, "subject_did_key": subjectKey}, false, &answer); err != nil {
		return answer.Invitation, err
	}
	i := answer.Invitation
	if !p.invited(i, answer.Registry, subjectID, subjectKey) {
		return i, refusal("invitation_binding_invalid", "The service returned an invitation for another machine, person or kind, or an expired one; nothing was requested.")
	}
	return i, nil
}

// invited reports whether i, which registry's service answered, is exactly for
// subjectID with key subjectKey, to the held person as its parent.
func (p *Profile) invited(i MachineInvitation, registry, subjectID, subjectKey string) bool {
	return i.For(subjectID, subjectKey) && i.Parent.ID == p.Held().ID && i.Domain == p.state.Domain && awid.SameRegistryOrigin(registry, p.state.Registry)
}

// For reports whether the invitation is exactly for the machine subjectID
// with key subjectKey: to a person as its parent, kind agent, live.
func (i MachineInvitation) For(subjectID, subjectKey string) bool {
	expires, err := time.Parse(time.RFC3339Nano, i.ExpiresAt)
	return uuid.MatchString(i.ID) && i.Parent.Kind == "identity" && i.Parent.ID != "" && i.Domain != "" && i.Kind == "agent" &&
		i.Recipient.ID == subjectID && i.Recipient.Key == subjectKey && err == nil && expires.After(time.Now())
}

// MachineIssue is the state of the session's one machine request.
type MachineIssue struct {
	State          string
	ApproveURL     string
	KeyFingerprint string
	ExpiresAt      time.Time
	Response       []byte
}

type machineIssueAnswer struct {
	State          string `json:"state"`
	ApproveURL     string `json:"approve_url"`
	KeyFingerprint string `json:"key_fingerprint"`
	ExpiresAt      string `json:"expires_at"`
	Response       string `json:"response_b64url"`
}

// MachineRequest gives the service the machine's request; the same bytes
// again present the same request.
func (p *Profile) MachineRequest(ctx context.Context, request []byte) (MachineIssue, error) {
	return p.machineIssue(ctx, http.MethodPost, map[string]any{"request_b64url": base64.RawURLEncoding.EncodeToString(request)})
}

// MachineIssued reads the session's machine request: pending until the
// person approves it in the browser, then issued with the signed response.
func (p *Profile) MachineIssued(ctx context.Context) (MachineIssue, error) {
	return p.machineIssue(ctx, http.MethodGet, nil)
}

func (p *Profile) machineIssue(ctx context.Context, method string, body any) (MachineIssue, error) {
	var out MachineIssue
	if p.Held() == nil {
		return out, errNotHeld
	}
	path, err := p.sessionPath("/machine/issue")
	if err != nil {
		return out, err
	}
	var answer machineIssueAnswer
	if err := p.do(ctx, method, path, body, false, &answer); err != nil {
		return out, err
	}
	return answer.issue()
}

func (answer machineIssueAnswer) issue() (MachineIssue, error) {
	var out MachineIssue
	switch answer.State {
	case "pending":
		expires, err := time.Parse(time.RFC3339Nano, answer.ExpiresAt)
		if err != nil || answer.ApproveURL == "" || answer.KeyFingerprint == "" {
			return out, fmt.Errorf("the service's pending machine request names no approval page, key or expiry")
		}
		return MachineIssue{State: "pending", ApproveURL: answer.ApproveURL, KeyFingerprint: answer.KeyFingerprint, ExpiresAt: expires}, nil
	case "issued":
		response, err := base64.RawURLEncoding.DecodeString(answer.Response)
		if err != nil || len(response) == 0 {
			return out, fmt.Errorf("the service's issued machine response is not unpadded base64url")
		}
		return MachineIssue{State: "issued", Response: response}, nil
	}
	return out, fmt.Errorf("the service answered the machine request with state %q", answer.State)
}
