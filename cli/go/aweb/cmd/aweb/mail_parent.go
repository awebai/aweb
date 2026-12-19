package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"unicode"

	"github.com/awebai/aw/aweb/awid"
)

const (
	parentLinePrefix = "parent: "
	maxParentWalk    = 32
)

func parentFlag(raw string) (string, error) {
	value := strings.TrimSpace(raw)
	if value == "none" || conversationUUID.MatchString(value) {
		return value, nil
	}
	return "", usage("--parent must be a lowercase conversation UUID or none")
}

// parentLine reads the first line. An invalid value leaves the current
// parent alone, even when this is an otherwise verified agent control line.
func parentLine(body string) (string, bool) {
	value, ok := strings.CutPrefix(strings.TrimLeftFunc(body, unicode.IsSpace), parentLinePrefix)
	if !ok {
		return "", false
	}
	first, _, _ := strings.Cut(value, "\n")
	return strings.TrimSpace(first), true
}

// signedParentParties accepts only a verified message bound to this exact
// conversation and its presented sender. Body text alone gives no authority.
func signedParentParties(message awid.InboxMessage) (sender, recipient string) {
	if message.DecryptError != "" || message.ThreadAct() != nil ||
		(message.VerificationStatus != awid.Verified && message.VerificationStatus != awid.VerifiedCustodial) {
		return "", ""
	}
	if envelope := message.Encrypted; envelope != nil {
		if envelope.Kind != "mail" || envelope.MessageID != message.MessageID ||
			envelope.ConversationID != message.ConversationID || envelope.From.DID != message.FromDID ||
			envelope.From.StableID != message.FromStableID || len(envelope.Recipients) != 1 {
			return "", ""
		}
		to := envelope.Recipients[0]
		return firstNonEmpty(envelope.From.StableID, envelope.From.DID), firstNonEmpty(to.StableID, to.DID)
	}
	var payload struct {
		Body string `json:"body"`
	}
	if json.Unmarshal([]byte(message.SignedPayload), &payload) != nil || payload.Body != message.Body {
		return "", ""
	}
	return message.SignedMailParties()
}

func verifiedParentAgent(ctx context.Context, c messaging, message awid.InboxMessage, sender, other string) bool {
	if c.person == nil {
		if sender != c.identity().id() {
			return false
		}
		who, err := executeWho(ctx, c.Home, "", teamServiceResolver)
		return err == nil && parentAgentIdentity(who, sender) && who.HumanID != nil && *who.HumanID == other
	}
	// A person cannot give a parent. Verify the other participant's exact
	// original message and ID presentation through the ordinary verifier.
	if other != c.identity().id() {
		return false
	}
	export, err := exportMailEnvelope([]awid.InboxMessage{message}, message.MessageID)
	if err != nil {
		return false
	}
	raw, err := json.Marshal(export)
	if err != nil {
		return false
	}
	who := verifyExportedMessage(ctx, raw, verifyOptions{TXTResolver: teamServiceResolver})
	return parentAgentIdentity(who, sender)
}

func parentAgentIdentity(who whoAnswer, sender string) bool {
	return who.ID == sender && who.Kind != nil && *who.Kind == string(awid.IDCertificateKindAgent) &&
		who.IdentityValid != nil && *who.IdentityValid
}

func foldThreadParents(ctx context.Context, c messaging, id string, rows []awid.InboxMessage, indexed *awid.ConversationItem, state *threadState) {
	self := c.identity().id()
	pair := nativeThreadPair(indexed, id, self)
	checked := map[threadIdentity]bool{}
	for _, row := range rows {
		value, isLine := parentLine(row.Body)
		if !isLine || row.ConversationID != id || row.MessageID == "" || state.parentLines[row.MessageID] {
			continue
		}
		sender, recipient := signedParentParties(row)
		if sender == "" {
			continue
		}
		if pair[0] == "" {
			peer := sender
			if sender == self {
				peer = recipient
			}
			if peer == "" || peer == self {
				continue
			}
			pair = nativeThreadPair(findConversationWithPeer(ctx, c, id, peer), id, self)
		}
		other := ""
		switch sender {
		case pair[0]:
			other = pair[1]
		case pair[1]:
			other = pair[0]
		}
		if other == "" || (recipient != "" && recipient != other) {
			continue
		}
		key := threadIdentity{row.FromDID, row.FromStableID}
		agent, known := checked[key]
		if !known {
			agent = verifiedParentAgent(ctx, c, row, sender, other)
			checked[key] = agent
		}
		if !agent {
			continue
		}
		if state.parentLines == nil {
			state.parentLines = make(map[string]bool)
		}
		state.parentLines[row.MessageID] = true
		switch {
		case value == "none":
			state.ParentConversationID = ""
		case conversationUUID.MatchString(value):
			state.ParentConversationID = value
		}
	}
}

// walkThreadParents only uses the existing participant-authorized read. A
// parent unavailable to this participant ends the walk without exposing it.
func walkThreadParents(ctx context.Context, c messaging, child, parent string, known map[string]string) (bool, error) {
	seen := make(map[string]bool)
	for hop := 0; parent != "" && hop < maxParentWalk; hop++ {
		if parent == child {
			return true, nil
		}
		if seen[parent] {
			return false, nil // The loop does not include this child.
		}
		seen[parent] = true
		next, ok := known[parent]
		if !ok {
			_, state, err := readThread(ctx, c, parent, nil)
			if err != nil {
				if code, ok := awid.HTTPStatusCode(err); ok && (code == http.StatusForbidden || code == http.StatusNotFound) {
					return false, nil
				}
				return false, err
			}
			next = state.ParentConversationID
			if known != nil {
				known[parent] = next
			}
		}
		parent = next
	}
	return false, nil
}

func checkThreadParent(ctx context.Context, c messaging, child, parent string) error {
	if c.person != nil {
		return refuse("parent_requires_agent", "only an agent can set a thread parent")
	}
	who, err := executeWho(ctx, c.Home, "", teamServiceResolver)
	if err != nil || !parentAgentIdentity(who, c.identity().id()) {
		return refuse("parent_requires_agent", "the selected agent could not be verified; nothing was sent")
	}
	if parent == "none" {
		return nil
	}
	if parent == child {
		return refuse("parent_is_thread", "a thread cannot be its own parent; nothing was sent")
	}
	loop, err := walkThreadParents(ctx, c, child, parent, nil)
	if err != nil {
		return fmt.Errorf("read parent chain: %w; nothing was sent", err)
	}
	if loop {
		return refuse("parent_loop", "--parent %s would make a loop; nothing was sent", parent)
	}
	return nil
}

type mailRequestSender func(*awid.SendMessageRequest) (*awid.SendMessageResponse, error)

func sendMailWithParent(send mailRequestSender, req *awid.SendMessageRequest, parent string, parentOnly bool) (*awid.SendMessageResponse, error) {
	if parent == "" || parentOnly {
		return send(req)
	}
	parentReq := *req
	parentReq.Body, parentReq.Priority, parentReq.ThreadAct = parentLinePrefix+parent, awid.PriorityNormal, nil
	if req.NewConversation && parent != "none" {
		opening, err := send(&parentReq)
		if err != nil {
			return nil, err
		}
		if err := newThreadAnswered(&parentReq, opening); err != nil {
			return nil, err
		}
		// Continue the exact stored thread. The initial signed recipient
		// selection, including B's stable ID, stays with the opening mail.
		req.NewConversation = false
		req.Subject = replySubject("", req.Subject)
		req.ToAlias, req.ToAddress, req.ToAgentID, req.ToDID, req.ToStableID = "", "", "", "", ""
		req.ConfirmedRecipient = nil
		resp, err := send(req)
		if err != nil {
			return nil, fmt.Errorf("thread %s exists with its parent; verify delivery before continuing with --conversation-id %s: %v", opening.ConversationID, opening.ConversationID, err)
		}
		if resp.ConversationID == "" {
			resp.ConversationID = opening.ConversationID
		}
		if resp.ConversationID != opening.ConversationID {
			return nil, fmt.Errorf("the continuation returned a different conversation ID; verify delivery in %s before sending again", opening.ConversationID)
		}
		return resp, nil
	}
	resp, err := send(req)
	if err != nil {
		return nil, err
	}
	if err := newThreadAnswered(req, resp); err != nil {
		return nil, err
	}
	if req.NewConversation {
		parentReq.Subject = replySubject("", req.Subject)
		parentReq.NewConversation = false
		parentReq.ConversationID = resp.ConversationID
		parentReq.ToAlias, parentReq.ToAddress, parentReq.ToAgentID, parentReq.ToDID, parentReq.ToStableID = "", "", "", "", ""
		parentReq.ConfirmedRecipient = nil
	}
	if _, err := send(&parentReq); err != nil {
		return nil, fmt.Errorf("mail %s was sent in thread %s; verify the parent update before retrying: %v", resp.MessageID, resp.ConversationID, err)
	}
	return resp, nil
}

// visibleParentMail is a presentation view. The JSON history still contains
// every message and continues to expose the original ordering.
func visibleParentMail(rows []awid.InboxMessage, parentLines map[string]bool) []awid.InboxMessage {
	var visible []awid.InboxMessage
	for _, row := range rows {
		if sender, _ := signedParentParties(row); sender != "" && parentLines[row.MessageID] {
			continue
		}
		visible = append(visible, row)
	}
	return visible
}

func adjustParentThreadSummary(item *awid.ConversationItem, rows []awid.InboxMessage, parentLines map[string]bool, self string) {
	if len(parentLines) == 0 {
		return
	}
	for _, row := range rows {
		if sender, _ := signedParentParties(row); parentLines[row.MessageID] && sender != "" && sender != self && row.ReadAt == nil {
			item.UnreadCount = max(0, item.UnreadCount-1)
		}
	}
	last := rows[len(rows)-1]
	if !parentLines[last.MessageID] {
		return
	}
	item.LastMessagePreview, item.LastMessageFrom, item.LastMessageAt = "", "", ""
	if visible := visibleParentMail(rows, parentLines); len(visible) != 0 {
		last = visible[len(visible)-1]
		item.LastMessageAt = last.CreatedAt
		item.LastMessageFrom = firstNonEmpty(last.FromAlias, last.FromAddress, last.FromStableID, last.FromDID)
		if last.DecryptError == "" {
			item.LastMessagePreview = strings.TrimSpace(last.Body)
		}
	}
}
