package founderauth

import (
	"context"
	"encoding/base64"
	"net/http"

	"github.com/awebai/aw/aweb/awid"
)

// A held person makes a permanent agent of their own as they add a computer:
// the service's invitation, the agent's request, one yes in the browser, and
// the signed response. The service then also asks for the agent's address with
// the key that it holds (aweb-aeld.61).

// PermanentAgentAsk is the agent that a held person makes in a team, on a
// computer that they added.
type PermanentAgentAsk struct {
	Name    string
	ID      string
	Key     string
	Machine string
	// Commit is the one at which the organization's file names the agent. The
	// person's yes covers putting the file into effect as it is there.
	Commit string
}

// PermanentAgentIssue is what the agent's request has come to. An issued one
// has its Address only once the service has it registered. Refused is why the
// asking ended without an agent.
type PermanentAgentIssue struct {
	MachineIssue
	Address string
	Refused string
	// Apply is how putting the file into effect stands.
	Apply HeldApply
}

// PermanentAgentPrepare asks for the invitation for the agent, whose name the
// service holds from here. For the same agent it answers the same one, also
// when the agent is made; an apply that ended without effect is asked for anew. It is checked to be exactly that: for this agent, to
// the held person, live, under its own address.
func (p *Profile) PermanentAgentPrepare(ctx context.Context, teamID string, ask PermanentAgentAsk) (MachineInvitation, error) {
	var answer struct {
		Invitation MachineInvitation `json:"invitation"`
		Registry   string            `json:"registry_origin"`
		Address    string            `json:"address"`
	}
	if p.Held() == nil {
		return answer.Invitation, errNotHeld
	}
	path, err := p.teamPath(teamID, "/permanent-agents")
	if err != nil {
		return answer.Invitation, err
	}
	domain, _, err := awid.ParseTeamID(teamID)
	if err != nil {
		return answer.Invitation, err
	}
	body := map[string]any{"name": ask.Name, "subject_did_aw": ask.ID, "subject_did_key": ask.Key, "machine_did_aw": ask.Machine, "definition_commit": ask.Commit}
	if err := p.do(ctx, http.MethodPost, path, body, false, &answer); err != nil {
		return answer.Invitation, notAMember(err, teamID)
	}
	if !p.invited(answer.Invitation, answer.Registry, ask.ID, ask.Key) || answer.Address != domain+"/"+ask.Name {
		return MachineInvitation{}, refusal("invitation_binding_invalid", "The service returned an invitation for another agent or person, or an expired one; nothing was requested.")
	}
	return answer.Invitation, nil
}

// PermanentAgentRequest gives the service the agent's request under the
// invitation; the same bytes again present the same request.
func (p *Profile) PermanentAgentRequest(ctx context.Context, invitation string, request []byte) (PermanentAgentIssue, error) {
	return p.permanentAgentIssue(ctx, http.MethodPost, invitation, map[string]any{"request_b64url": base64.RawURLEncoding.EncodeToString(request)})
}

// PermanentAgentIssued reads what the agent's request has come to: pending
// until the person says yes in the browser, then issued, and with an address
// once the registry has it; or refused.
func (p *Profile) PermanentAgentIssued(ctx context.Context, invitation string) (PermanentAgentIssue, error) {
	return p.permanentAgentIssue(ctx, http.MethodGet, invitation, nil)
}

func (p *Profile) permanentAgentIssue(ctx context.Context, method, invitation string, body any) (PermanentAgentIssue, error) {
	if p.Held() == nil {
		return PermanentAgentIssue{}, errNotHeld
	}
	if !uuid.MatchString(invitation) {
		return PermanentAgentIssue{}, refusal("invitation_binding_invalid", "The service named no invitation to read.")
	}
	path, err := p.sessionPath("/permanent-agents/" + invitation + "/issue")
	if err != nil {
		return PermanentAgentIssue{}, err
	}
	var answer struct {
		machineIssueAnswer
		Address *string    `json:"address"`
		Code    string     `json:"code"`
		Apply   *HeldApply `json:"apply"`
	}
	if err := p.do(ctx, method, path, body, false, &answer); err != nil {
		return PermanentAgentIssue{}, err
	}
	if answer.State == "refused" && serviceCode.MatchString(answer.Code) {
		return PermanentAgentIssue{MachineIssue: MachineIssue{State: answer.State}, Refused: answer.Code}, nil
	}
	issue, err := answer.issue()
	if err != nil {
		return PermanentAgentIssue{}, err
	}
	out := PermanentAgentIssue{MachineIssue: issue}
	if answer.Apply != nil {
		if out.Apply, err = p.heldApply(*answer.Apply); err != nil {
			return PermanentAgentIssue{}, err
		}
	}
	if answer.Address != nil {
		out.Address = *answer.Address
	}
	return out, nil
}
