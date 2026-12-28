package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/localdrafts"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// The local path for live drafts is a stopgap (docs/mail-and-chat.md, "The
// local path, a stopgap"). `aweb mail draft --local` writes each draft to the
// event streams of the same user on the same machine, and
// `aweb events stream --json --local-drafts` prints them. It is for one
// machine and one user, while the service of the agent has no live drafts.

// localDraft is the message_draft event as the local path carries it: the
// fields of the server's event, and no other.
type localDraft struct {
	Type           string  `json:"type"`
	ConversationID string  `json:"conversation_id"`
	MessageID      string  `json:"message_id"`
	InReplyTo      string  `json:"in_reply_to"`
	Seq            int     `json:"seq"`
	Kind           string  `json:"kind"`
	Text           string  `json:"text"`
	Final          bool    `json:"final"`
	FromDID        string  `json:"from_did"`
	FromStableID   *string `json:"from_stable_id"`
}

// localDraftAuthor is who a home's local drafts are from: the member that the
// selected team's certificate names, as the server names the author of a
// draft that it takes. It reads the home only, and asks no service.
type localDraftAuthor struct {
	DID      string
	StableID string
}

func readLocalDraftAuthor(home standinghome.Home, team string) (localDraftAuthor, error) {
	signed, err := standinghome.LoadSignedService(home, team)
	if err != nil {
		return localDraftAuthor{}, err
	}
	return localDraftAuthor{
		DID:      strings.TrimSpace(signed.Certificate.MemberDIDKey),
		StableID: strings.TrimSpace(signed.Certificate.MemberDIDAW),
	}, nil
}

// line is draft as the event that the author's server would publish.
func (a localDraftAuthor) line(draft awid.MessageDraft) ([]byte, error) {
	if err := draft.Validate(); err != nil {
		return nil, err
	}
	event := localDraft{
		Type:           string(awid.AgentEventMessageDraft),
		ConversationID: strings.ToLower(draft.ConversationID),
		MessageID:      strings.ToLower(draft.MessageID),
		InReplyTo:      strings.ToLower(draft.InReplyTo),
		Seq:            draft.Seq,
		Kind:           draft.Kind,
		Text:           draft.Text,
		Final:          draft.Final,
		FromDID:        a.DID,
	}
	if a.StableID != "" {
		event.FromStableID = &a.StableID
	}
	return encodeLocalDraft(event)
}

func encodeLocalDraft(event localDraft) ([]byte, error) {
	var line bytes.Buffer
	enc := json.NewEncoder(&line)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(event); err != nil {
		return nil, err
	}
	return bytes.TrimRight(line.Bytes(), "\n"), nil
}

// checkedLocalDraft is the line to print for raw, a line that a process of
// this user wrote to the stream's socket. The stream sets no field: it
// refuses a line that is not a whole and well-formed message_draft event, and
// writes the rest again from its fields, so nothing else reaches the reader.
func checkedLocalDraft(raw []byte) ([]byte, error) {
	var event localDraft
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&event); err != nil {
		return nil, err
	}
	if decoder.More() {
		return nil, errors.New("more than one JSON value")
	}
	if event.Type != string(awid.AgentEventMessageDraft) {
		return nil, fmt.Errorf("its type is %q", event.Type)
	}
	draft := awid.MessageDraft{
		ConversationID: event.ConversationID,
		MessageID:      event.MessageID,
		InReplyTo:      event.InReplyTo,
		Seq:            event.Seq,
		Kind:           event.Kind,
		Text:           event.Text,
		Final:          event.Final,
	}
	if event.Kind == "" {
		return nil, errors.New("it has no kind")
	}
	if err := draft.Validate(); err != nil {
		return nil, err
	}
	if _, err := awid.ExtractPublicKey(event.FromDID); err != nil {
		return nil, errors.New("its from_did is not a did:key")
	}
	if event.FromStableID != nil && !strings.HasPrefix(*event.FromStableID, "did:aw:") {
		return nil, errors.New("its from_stable_id is not a did:aw")
	}
	return encodeLocalDraft(event)
}

// newLocalDraftSend is the send of `aweb mail draft --local`: each draft goes
// to the local event streams, as an event from the selected home's member. A
// draft that no stream takes is lost, like one that no reader has open.
func newLocalDraftSend(cmd *cobra.Command) (send func(context.Context, awid.MessageDraft) (int, error), done func(), err error) {
	if person, err := actingPerson(cmd); err != nil {
		return nil, nil, err
	} else if person != nil {
		return nil, nil, usage("--local shows the drafts of an agent's home; run it with the agent's home")
	}
	home, err := selectedHome(cmd)
	if err != nil {
		return nil, nil, err
	}
	author, err := readLocalDraftAuthor(home, selectedTeam(cmd))
	if err != nil {
		return nil, nil, err
	}
	sender, err := localdrafts.NewSender()
	if err != nil {
		return nil, nil, err
	}
	return func(_ context.Context, draft awid.MessageDraft) (int, error) {
		line, err := author.line(draft)
		if err != nil {
			return 0, err
		}
		return sender.Send(line), nil
	}, sender.Close, nil
}
