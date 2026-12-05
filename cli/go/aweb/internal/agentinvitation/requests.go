// Package agentinvitation constructs the native fixed-subject profile's closed
// requests. Construction is not a current-authority decision or a retained
// admission attempt, and performs no I/O.
package agentinvitation

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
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

// MintOptions are selected input, not verified starter authority. StarterChain
// is the existing body carrier, separate from the prepared subject's chain.
// Its omission says nothing about the starter's human; the adapter/service must
// obtain current proof, bind any body/header chain to the authenticated starter,
// and compare their strict canonical representation if both are supplied.
type MintOptions struct {
	StarterChain     *awid.IDChain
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
	if options.StarterChain != nil {
		if options.StarterChain.Leaf().ID() == "" {
			return Request{}, errors.New("supply a checked starter chain or omit its body carrier; missing proof cannot mean no human")
		}
		fields["id_chain"] = options.StarterChain.Bundle()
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
	fields, err := subjectFields(prepared)
	if err != nil {
		return Request{}, err
	}
	bearer, err := tokenFields(token)
	if err != nil {
		return Request{}, err
	}
	label = strings.TrimSpace(label)
	if !memberLabel.MatchString(label) {
		return Request{}, errors.New("select a member alias or name starting with an ASCII letter or digit and containing at most 64 letters, digits, underscores or hyphens")
	}
	fields["token"] = bearer["token"]
	if subject := prepared.Subject(); subject.ID == subject.DIDKey {
		fields["identity_scope"], fields["alias"] = "local", label
	} else {
		fields["identity_scope"], fields["name"] = "global", strings.ToLower(label)
	}
	return snapshot(awid.AgentInvitationAccept, fields)
}

func snapshot(operation awid.AgentInvitationOperation, fields map[string]any) (Request, error) {
	body, err := json.Marshal(fields)
	if err != nil || len(body) > awid.MaxResponseSize {
		return Request{}, errors.New("invitation request cannot be encoded within the transport bound; keep the original preparation and check its public chain")
	}
	return Request{operation: operation, body: func() []byte { return body }}, nil
}
