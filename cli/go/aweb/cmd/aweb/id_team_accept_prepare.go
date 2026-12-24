package main

import (
	"context"
	"encoding/json"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/idexchange"
	"time"
)

// The first hosted request is built only from this binding's completed guarded
// exchange, selected by a whole-index scan. An unrelated valid local chain is
// not a substitute for the original requested/approved subject.
func hostedAcceptPreparation(home string, b seatBinding, seat seatBindingSeat) (*awconfig.IDOutgoingRequest, error) {
	records, err := (awconfig.IDRequestFileStore{Dir: awconfig.IdentityRequestsDir(home)}).Requests()
	if err != nil {
		return nil, seatBindingUnavailable("read the seat's original exchange records")
	}
	var selected *awconfig.IDOutgoingRequest
	for _, r := range records {
		var requestStamp, importStamp *awid.IDEffectStamp
		if r.Effects != nil {
			requestStamp, importStamp = r.Effects.Request, r.Effects.Import
		}
		requested, err := stampedFor(requestStamp, b.BindingID, "hosted admission's request index")
		if err != nil {
			return nil, err
		}
		imported, err := stampedFor(importStamp, b.BindingID, "hosted admission's import index")
		if err != nil {
			return nil, err
		}
		if !requested && !imported {
			continue
		}
		if !requested || !imported || selected != nil {
			return nil, seatBindingMismatch("the hosted admission has no unambiguous original guarded exchange")
		}
		if r.State != awconfig.IDRequestImported || r.Response == "" {
			return nil, seatBindingMismatch("the hosted admission requires the original completed seat import")
		}
		parsed, err := awid.DecodeIDCertificateRequest([]byte(r.Request))
		if err != nil || parsed.RequestID() != r.RequestID || parsed.ID() != seat.DIDKey || parsed.SubjectKey() != seat.DIDKey || parsed.Domain() != b.Issuer.Domain || parsed.Parent().ID() != b.Issuer.ID || parsed.Kind() != awid.IDCertificateKindAgent {
			return nil, seatBindingMismatch("the retained exchange is not this binding's original seat request")
		}
		selected = r
	}
	if selected == nil {
		return nil, seatBindingMismatch("the seat keeps no original guarded exchange for hosted admission")
	}
	return selected, nil
}

func prepareHostedAcceptSubject(b seatBinding, issued issuedSeat, record *awconfig.IDOutgoingRequest, evidence *awid.IDChainEvidence) (idexchange.AdmissionSubject, error) {
	subject := awid.IDChainSubject{ID: issued.self.id, DIDKey: issued.self.record.DID}
	current := awid.VerifyIDChain(issued.self.chain, subject, evidence, b.Issuer.Domain)
	if current.IdentityValid == nil {
		return idexchange.AdmissionSubject{}, seatBindingUnavailable("the original seat's current issuing evidence is unavailable")
	}
	if !*current.IdentityValid || current.Kind == nil || *current.Kind != "agent" || current.HumanID == nil || *current.HumanID != b.Person {
		return idexchange.AdmissionSubject{}, seatBindingMismatch("the seat's current chain does not name its bound responsible person")
	}
	prepared, err := idexchange.PrepareAdmissionSubject([]byte(record.Request), []byte(record.Response), b.Issuer.ID, evidence)
	if err != nil {
		return idexchange.AdmissionSubject{}, seatBindingMismatch("the original public request and response do not prepare this seat under its current issuer")
	}
	chain, err := awid.IDChainFromBundle(prepared.Chain())
	if err != nil {
		return idexchange.AdmissionSubject{}, seatBindingMismatch("the original prepared seat chain cannot be read")
	}
	leaf, err := chain.Leaf().CertificateID()
	if err != nil || leaf != issued.leafID {
		return idexchange.AdmissionSubject{}, seatBindingMismatch("the prepared response is not the seat's installed original leaf")
	}
	return prepared, nil
}

// Inspection is a service claim under an independently selected service. It
// does not establish membership; it is compared with the independently proved
// ORIGINAL subject before the first accept is allowed to take a slot.
func matchHostedAcceptCommitment(c awid.AgentInvitationCommitment, b seatBinding, seat seatBindingSeat) error {
	if c.TeamID != b.Team.ID || c.ServerURL != b.Team.APIBase || c.SubjectID != seat.DIDKey || c.SubjectDIDKey != seat.DIDKey || c.CreatorID != b.Issuer.ID || c.SubjectIssuerDomain != b.Issuer.Domain || c.SubjectKind != "agent" || c.IdentityScope != awid.IdentityModeLocal {
		return seatBindingMismatch("the invitation is not for the bound seat, original creator/issuer and selected team/service")
	}
	if !c.ForHuman.Null && c.ForHuman.Value != b.Person {
		return seatBindingMismatch("the invitation's responsible-person condition is not the bound person")
	}
	return nil
}

// machineSeatStatement is the machine's signed word that an invitation its
// owner's act came with is for one seat, and the act's request_id.
type machineSeatStatement struct{ text, signature, requestID string }

// stateMachineSeat has this machine state, from the act in ownerAct, that
// token is for the bound seat under alias. The machine is the seat's issuer.
func stateMachineSeat(ctx context.Context, ownerAct string, token awid.HostedInvitationToken, b seatBinding, seat seatBindingSeat, alias string, resolver awid.TXTResolver) (*machineSeatStatement, error) {
	acts, err := machineActsOfThisMachine(resolver)
	if err != nil {
		return nil, err
	}
	if b.Issuer.IdentityHome != acts.home.Root {
		return nil, seatBindingMismatch("the seat was not made by this machine, which alone states the seats of its owner's acts")
	}
	text, signature, err := acts.seatStatement(ctx, ownerAct, token.Encoded(), seat.DIDKey, alias, time.Now)
	if err != nil {
		return nil, err
	}
	var stated struct {
		RequestID string `json:"request_id"`
	}
	if err := json.Unmarshal([]byte(text), &stated); err != nil {
		return nil, err
	}
	return &machineSeatStatement{text: text, signature: signature, requestID: stated.RequestID}, nil
}

// An invitation that came with a machine owner's act names no seat yet. It
// is held to what it does name: the team and service, the machine as its
// creator, the owner as the responsible person, the act and its name.
func matchMachineSeatCommitment(c awid.AgentInvitationCommitment, b seatBinding, alias, requestID string) error {
	if c.TeamID != b.Team.ID || c.ServerURL != b.Team.APIBase || c.CreatorID != b.Issuer.ID || c.SubjectKind != "agent" || c.IdentityScope != awid.IdentityModeLocal ||
		c.SubjectID != "" || c.SubjectDIDKey != "" || c.SubjectIssuerDomain != "" || c.ActRequestID == "" || c.ActRequestID != requestID {
		return seatBindingMismatch("the invitation is not the one the service gave with this act, for a seat of this machine in the selected team at the selected service")
	}
	if c.ForHuman.Null || c.ForHuman.Value != b.Person || c.AliasHint.Null || c.AliasHint.Value != alias {
		return seatBindingMismatch("the invitation is not for the act's owner and the act's name")
	}
	return nil
}
