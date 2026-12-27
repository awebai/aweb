// Package agentinvitation constructs the native fixed-subject profile's closed
// requests. Construction is not a current-authority decision or a retained
// admission attempt, and performs no I/O but TellIDIssue's sentence.
package agentinvitation

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/idexchange"
)

// Request snapshots one operation's exact body bytes, including any bearer.
// Body is the explicit cloned accessor. Callers retain these SAME bytes across
// uncertain results; reconstructing a request does not establish retry safety.
type Request struct {
	operation awid.AgentInvitationOperation
	body      func() []byte
}

func (r Request) Operation() awid.AgentInvitationOperation { return r.operation }
func (r Request) Body() json.RawMessage {
	if r.body == nil {
		return nil
	}
	return bytes.Clone(r.body())
}
func (r Request) Format(s fmt.State, _ rune) {
	fmt.Fprintf(s, "agent invitation request %d (body withheld)", r.operation)
}

// MintOptions select body fields, not starter authority. The authenticated
// starter's installed chain is carried only by the signer's existing ID-chain
// header, separately from the prepared joining subject's body chain. The
// service must positively verify that certificate-bound starter observation;
// missing proof never means no human. No human default is resolved here.
type MintOptions struct {
	ForHuman         *string
	AliasHint        string
	ExpiresInSeconds *uint64
}

// Frozen alias and global-agent name alphabets are the same ASCII selection;
// the global name owner additionally lowercases it. Sources: server's
// input_validation.py ALIAS_PATTERN and frozen Cloud namespace_registry.py:21-32.
var memberLabel = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

func subjectFields(prepared idexchange.AdmissionSubject) (map[string]any, error) {
	subject := prepared.Subject()
	if subject.ID == "" || subject.DIDKey == "" || prepared.Creator() == "" || prepared.Domain() == "" {
		return nil, errors.New("prepare the intended subject with its proved request and bound response before building an invitation")
	}
	return map[string]any{
		"subject_id": subject.ID, "subject_did_key": subject.DIDKey,
		"subject_id_chain": prepared.Chain(),
	}, nil
}

// BuildMint serializes the original prepared subject without deriving its key
// from issuer_key or replacing it with a later key. Preparation's earlier
// verification is not current authority at dispatch; that join remains the
// caller/service's job. No human default is resolved here.
func BuildMint(prepared idexchange.AdmissionSubject, options MintOptions) (Request, error) {
	fields, err := subjectFields(prepared)
	if err != nil {
		return Request{}, err
	}
	if options.ForHuman != nil {
		if !awid.RegisteredIDValid(*options.ForHuman) {
			return Request{}, errors.New("--for-human must name a canonical did:aw person; omit it to request the verified issuer default")
		}
		fields["for_human"] = *options.ForHuman
	}
	if hint := strings.TrimSpace(options.AliasHint); hint != "" {
		if !memberLabel.MatchString(hint) {
			return Request{}, errors.New("alias hint must start with an ASCII letter or digit and contain at most 64 letters, digits, underscores or hyphens")
		}
		fields["alias_hint"] = hint
	}
	if options.ExpiresInSeconds != nil {
		if *options.ExpiresInSeconds < 60 || *options.ExpiresInSeconds > 2592000 {
			return Request{}, errors.New("invite lifetime must be from 60 through 2592000 seconds; omit it for the service default")
		}
		fields["expires_in_seconds"] = *options.ExpiresInSeconds
	}
	return snapshot(awid.AgentInvitationMint, fields)
}

// IDIssueTold is an inviter who has been told that accepting gives a person
// with no ID one, which stays theirs when they leave the team. Only
// TellIDIssue gives one, so no request says that they agreed unless it was
// said.
type IDIssueTold struct{ team string }

// TellIDIssue says it on w, for an invitation into team.
func TellIDIssue(w io.Writer, team string) (IDIssueTold, error) {
	team = strings.TrimSpace(team)
	domain, _, err := awid.ParseTeamID(team)
	if err != nil {
		return IDIssueTold{}, errors.New("--team must be a canonical team ID, name:domain")
	}
	if _, err := fmt.Fprintf(w, "If they have no ID yet, %s gives them one when they accept.\n", domain); err != nil {
		return IDIssueTold{}, err
	}
	return IDIssueTold{team: team}, nil
}

// BuildMemberInvitation is a hosted team's address invitation: team is the
// canonical ID of an ordinary (not admin) team, sent as its bare name in
// the inviter's organisation; address is normalised as the hosted service
// normalises it (trimmed, lowercased); aliasHint, when given, proposes the
// person's name in the team; expiresInSeconds is 60 through 2592000, or
// the service default when nil. replace asks the service to revoke the
// outstanding invitation of that address to that team and mint another.
// told is what TellIDIssue gave for that team: the request says that the
// inviter agrees to the ID their organisation gives.
func BuildMemberInvitation(team, address, aliasHint string, expiresInSeconds *uint64, replace bool, told IDIssueTold) (Request, error) {
	if told.team == "" || told.team != strings.TrimSpace(team) {
		return Request{}, errors.New("the inviter was not told that the organisation gives an ID")
	}
	_, name, err := awid.ParseTeamID(strings.TrimSpace(team))
	if err != nil {
		return Request{}, errors.New("--team must be a canonical team ID, name:domain")
	}
	if name == "admin" {
		return Request{}, errors.New("an address invitation is for an ordinary team, not the admin team")
	}
	address = strings.ToLower(strings.TrimSpace(address))
	if at := strings.LastIndex(address, "@"); at < 1 || at == len(address)-1 || strings.ContainsAny(address, " \t\r\n") {
		return Request{}, errors.New("supply the person's email address")
	}
	fields := map[string]any{"team": name, "address": address, "issue_id": true}
	if hint := strings.TrimSpace(aliasHint); hint != "" {
		if !memberLabel.MatchString(hint) {
			return Request{}, errors.New("--name must start with an ASCII letter or digit and contain at most 64 letters, digits, underscores or hyphens")
		}
		fields["alias_hint"] = hint
	}
	if expiresInSeconds != nil {
		if *expiresInSeconds < 60 || *expiresInSeconds > 2592000 {
			return Request{}, errors.New("invite lifetime must be from 60 through 2592000 seconds; omit it for the service default")
		}
		fields["expires_in_seconds"] = *expiresInSeconds
	}
	if replace {
		fields["replace"] = true
	}
	return snapshot(awid.MemberInvitationMint, fields)
}

func tokenFields(token awid.HostedInvitationToken) (map[string]any, error) {
	encoded := token.Encoded()
	// The released serving encoder/request DTO bounds the WHOLE encoded token,
	// independently of the shareable parser's stdin and inner-bearer bounds.
	if encoded == "" || len(encoded) > 256 {
		return nil, errors.New("supply a shareable hosted invite of at most 256 encoded bytes; request a new invite if necessary")
	}
	return map[string]any{"token": encoded}, nil
}

func BuildInspect(token awid.HostedInvitationToken) (Request, error) {
	fields, err := tokenFields(token)
	if err != nil {
		return Request{}, err
	}
	return snapshot(awid.AgentInvitationInspect, fields)
}

// BuildAccept binds the wire selection to the existing prepared subject and
// derives local/global scope from that immutable identity tuple. label is the
// final local alias or global name, not mint's alias_hint. The producer takes ASCII
// labels in the frozen wire alphabet, trims them and lowercases global names
// before snapshotting; it is not the service's full input validator.
func BuildAccept(prepared idexchange.AdmissionSubject, token awid.HostedInvitationToken, label string) (Request, error) {
	fields, err := acceptFields(prepared, token, label)
	if err != nil {
		return Request{}, err
	}
	return snapshot(awid.AgentInvitationAccept, fields)
}

func acceptFields(prepared idexchange.AdmissionSubject, token awid.HostedInvitationToken, label string) (map[string]any, error) {
	fields, err := subjectFields(prepared)
	if err != nil {
		return nil, err
	}
	bearer, err := tokenFields(token)
	if err != nil {
		return nil, err
	}
	label = strings.TrimSpace(label)
	if !memberLabel.MatchString(label) {
		return nil, errors.New("select a member alias or name starting with an ASCII letter or digit and containing at most 64 letters, digits, underscores or hyphens")
	}
	fields["token"] = bearer["token"]
	if subject := prepared.Subject(); subject.ID == subject.DIDKey {
		fields["identity_scope"], fields["alias"] = "local", label
	} else {
		fields["identity_scope"], fields["name"] = "global", strings.ToLower(label)
	}
	return fields, nil
}

// BuildMachineSeatAccept is BuildAccept for a seat a machine made on its
// owner's act, accepting the invitation the service gave with that act. The
// invitation names no subject; statement, the machine's canonical
// aweb.machine-act-seat/1 text, and its signature fix it to this seat. The
// seat is the local identity a start makes, never a registered one.
func BuildMachineSeatAccept(prepared idexchange.AdmissionSubject, token awid.HostedInvitationToken, label, statement, signature string) (Request, error) {
	if subject := prepared.Subject(); subject.ID != subject.DIDKey {
		return Request{}, errors.New("a machine states only a local seat it made")
	}
	if statement == "" || len(signature) != 86 {
		return Request{}, errors.New("a machine seat accepts with its machine's signed statement")
	}
	fields, err := acceptFields(prepared, token, label)
	if err != nil {
		return Request{}, err
	}
	fields["machine_statement"], fields["machine_signature"] = statement, signature
	return snapshot(awid.AgentInvitationAccept, fields)
}

// GlobalName is label as the global member name it becomes: trimmed, in
// the frozen ASCII member alphabet, then lowercased. ok is false for any
// other label, including one that folds to a valid name.
func GlobalName(label string) (name string, ok bool) {
	label = strings.TrimSpace(label)
	if !memberLabel.MatchString(label) {
		return "", false
	}
	return strings.ToLower(label), true
}

// BuildPersonAccept is a person's acceptance of an address invitation, in the
// fixed-subject accept's closed shape: the person's registered ID, current
// key and chain, global scope and one final name. chain must certify
// subject.ID; the key is the person's current one, which a rotation may have
// changed since the chain was issued. It performs no current-authority check.
func BuildPersonAccept(subject awid.IDChainSubject, chain awid.IDChain, token awid.HostedInvitationToken, name string) (Request, error) {
	if !strings.HasPrefix(subject.ID, "did:aw:") || subject.DIDKey == "" || subject.ID == subject.DIDKey {
		return Request{}, errors.New("a person accepts with their registered did:aw and current key")
	}
	if chain.Leaf().ID() != subject.ID {
		return Request{}, errors.New("the person's chain does not certify the selected ID")
	}
	bearer, err := tokenFields(token)
	if err != nil {
		return Request{}, err
	}
	global, ok := GlobalName(name)
	if !ok {
		return Request{}, errors.New("select a member name starting with an ASCII letter or digit and containing at most 64 letters, digits, underscores or hyphens")
	}
	return snapshot(awid.AgentInvitationAccept, map[string]any{
		"token": bearer["token"], "subject_id": subject.ID, "subject_did_key": subject.DIDKey,
		"subject_id_chain": chain.Bundle(), "identity_scope": "global", "name": global,
	})
}

func snapshot(operation awid.AgentInvitationOperation, fields map[string]any) (Request, error) {
	body, err := json.Marshal(fields)
	if err != nil || len(body) > awid.MaxResponseSize {
		return Request{}, errors.New("invitation request cannot be encoded within the transport bound; keep the original preparation and check its public chain")
	}
	return Request{operation: operation, body: func() []byte { return body }}, nil
}
