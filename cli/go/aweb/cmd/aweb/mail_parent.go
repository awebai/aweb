package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/idexchange"
	"github.com/awebai/aw/aweb/internal/registrysel"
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

// parentProof is what the check of one parent line found.
type parentProof int

const (
	// parentRefused: the line is not the thread's agent's, or carries no
	// proof that it is. It counts for nothing.
	parentRefused parentProof = iota
	// parentProven: the thread's own agent sent the line.
	parentProven
	// parentUnchecked: the proof could not be read now (DNS, a route, the
	// registry's refusal or its rate limit). It is no answer: the thread's
	// state says that its parent cannot be told, and the next read asks again.
	parentUnchecked
)

// parentCheckLife is how long one client reuses what a parent check read
// from the registry: a long-lived process sees a revoked agent lose its
// parents within it.
const parentCheckLife = 10 * time.Second

// parentChecks is what one command keeps of its parent checks, so that a list
// of threads checks each sender once and not once for each thread or line.
// It keeps the answer for each sender, a failed check's too (that one is
// unknown, never "no parent"), and one status reader for each pinned domain,
// which reuses its evidence while that is fresh (awid.IDStatusClient). Both
// live parentCheckLife at most.
type parentChecks struct {
	mu       sync.Mutex
	now      func() time.Time
	verdicts map[parentSenderKey]parentVerdict
	status   map[parentStatusKey]parentStatusReader
}

// parentSenderKey is the exact signed sender of a line and the participant it
// was checked against.
type parentSenderKey struct{ did, stableID, other string }

type parentVerdict struct {
	proof  parentProof
	reason string
	at     time.Time
}

type parentStatusKey struct {
	registry, domain string
	authority        awid.DomainAuthority
}

type parentStatusReader struct {
	status *awid.IDStatusClient
	since  time.Time
}

// newParentStatus is the status reader of one pinned domain. Tests count and
// refuse its reads.
var newParentStatus = idexchange.StatusFor

func (p *parentChecks) clock() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

// statusFor is the status reader for domain's authority at registry.
func (p *parentChecks) statusFor(registry, domain string, authority awid.DomainAuthority) (*awid.IDStatusClient, error) {
	key := parentStatusKey{registry, domain, authority}
	if p != nil {
		p.mu.Lock()
		defer p.mu.Unlock()
		if kept, ok := p.status[key]; ok && p.clock().Sub(kept.since) < parentCheckLife {
			return kept.status, nil
		}
	}
	client, err := registrysel.Client(teamServiceResolver, registry)
	if err != nil {
		return nil, err
	}
	status := newParentStatus(client, domain, authority)
	if p != nil {
		if p.status == nil {
			p.status = make(map[parentStatusKey]parentStatusReader)
		}
		p.status[key] = parentStatusReader{status: status, since: p.clock()}
	}
	return status, nil
}

// verdict is the kept answer for key, or check's, which it keeps. Every
// answer is kept, a check that could not be made too: the command asks the
// registry once for each sender.
func (p *parentChecks) verdict(key parentSenderKey, check func() (parentProof, string)) (parentProof, string) {
	p.mu.Lock()
	if kept, ok := p.verdicts[key]; ok && p.clock().Sub(kept.at) < parentCheckLife {
		p.mu.Unlock()
		return kept.proof, kept.reason
	}
	p.mu.Unlock()
	proof, reason := check()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.verdicts == nil {
		p.verdicts = make(map[parentSenderKey]parentVerdict)
	}
	p.verdicts[key] = parentVerdict{proof: proof, reason: reason, at: p.clock()}
	return proof, reason
}

// verifiedParentAgent checks that the thread's own agent sent a parent line.
// The reason says why a line could not be checked.
func verifiedParentAgent(ctx context.Context, c messaging, message awid.InboxMessage, sender, other string) (parentProof, string) {
	if c.person == nil {
		if sender != c.identity().id() {
			return parentRefused, ""
		}
		who, err := executeWho(ctx, c.Home, "", teamServiceResolver)
		if err != nil {
			return parentUnchecked, err.Error()
		}
		return parentAgentProof(who, sender, who.HumanID != nil && *who.HumanID == other)
	}
	// A person cannot give a parent. Verify the other participant's exact
	// original message and ID presentation through the ordinary verifier.
	if other != c.identity().id() {
		return parentRefused, ""
	}
	// What the line itself presents decides here, and reading again cannot
	// change it: no chain, or one that names no domain, is no proof.
	subject := awid.IDChainSubject{ID: sender, DIDKey: message.FromDID}
	plan, err := awid.IDStatusRequest(message.IDChain, subject, "")
	if err != nil {
		return parentRefused, ""
	}
	domain, _ := plan["domain"].(string)
	if domain == "" {
		return parentRefused, ""
	}
	pin, err := registrysel.DomainRegistry(ctx, teamServiceResolver, domain, c.Service.Registry)
	if err != nil {
		return parentUnchecked, err.Error()
	}
	if message.FromStableID == "" {
		// Only the existing team pin gets its configured transport.
		// Other domains use the registry selected independently by DNS.
		authority, err := registrysel.CheckPin(ctx, teamServiceResolver, domain, pin)
		if err != nil {
			return parentUnchecked, err.Error()
		}
		status, err := c.parentChecks.statusFor(c.Service.Registry, domain, authority)
		if err != nil {
			return parentUnchecked, err.Error()
		}
		who, err := executeWhoReceived(ctx, message, idexchange.WhoOptions{Status: status})
		if err != nil {
			return parentUnchecked, err.Error()
		}
		return parentAgentProof(who, sender, true)
	}
	export, err := exportMailEnvelope([]awid.InboxMessage{message}, message.MessageID)
	if err != nil {
		return parentRefused, ""
	}
	raw, err := json.Marshal(export)
	if err != nil {
		return parentRefused, ""
	}
	options := verifyOptions{TXTResolver: teamServiceResolver}
	if awid.SameRegistryOrigin(pin, c.Service.Registry) {
		options.RegistryURL = c.Service.Registry
	}
	return parentAgentProof(verifyExportedMessage(ctx, raw, options), sender, true)
}

// parentAgentProof reads a checked sender: the agent, with paired true; a
// check whose evidence could not be read; or anything else, which is no
// proof.
func parentAgentProof(who whoAnswer, sender string, paired bool) (parentProof, string) {
	switch {
	case paired && parentAgentIdentity(who, sender):
		return parentProven, ""
	case who.Outcome == string(awid.IDChainOutcomeUnavailable):
		return parentUnchecked, firstNonEmpty(who.Reason, who.Outcome)
	}
	return parentRefused, ""
}

func parentAgentIdentity(who whoAnswer, sender string) bool {
	return who.ID == sender && who.Kind != nil && *who.Kind == string(awid.IDCertificateKindAgent) &&
		who.IdentityValid != nil && *who.IdentityValid
}

// foldThreadParents takes the newest proven parent line of the thread. A line
// that could not be checked, with no proven line after it that names a
// parent, makes the parent unknown: the state says so, and the parent of the
// proven lines before it stays.
func foldThreadParents(ctx context.Context, c messaging, id string, rows []awid.InboxMessage, indexed *awid.ConversationItem, state *threadState) {
	self := c.identity().id()
	pair := nativeThreadPair(indexed, id, self)
	checks := c.parentChecks
	if checks == nil {
		checks = &parentChecks{}
	}
	unchecked := ""
	for _, row := range rows {
		value, isLine := parentLine(row.Body)
		if !isLine || row.ConversationID != id || row.MessageID == "" || state.parentLines[row.MessageID].sender != "" {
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
		proof, reason := checks.verdict(parentSenderKey{row.FromDID, row.FromStableID, other}, func() (parentProof, string) {
			return verifiedParentAgent(ctx, c, row, sender, other)
		})
		if proof == parentUnchecked {
			unchecked = fmt.Sprintf("parent line %s cannot be checked now (%s)", row.MessageID, reason)
			continue
		}
		if proof != parentProven {
			continue
		}
		if state.parentLines == nil {
			state.parentLines = make(map[string]verifiedParentLine)
		}
		state.parentLines[row.MessageID] = verifiedParentLine{sender: sender, body: row.Body}
		switch {
		case value == "none":
			state.ParentConversationID, unchecked = "", ""
		case conversationUUID.MatchString(value):
			state.ParentConversationID, unchecked = value, ""
		}
	}
	if unchecked != "" && state.Unknown == "" {
		state.Unknown, state.parentUnknown = unchecked, true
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

type verifiedParentLine struct {
	sender string
	body   string
}

func (line verifiedParentLine) matches(row awid.InboxMessage) bool {
	if line.sender == "" || line.body != row.Body {
		return false
	}
	sender, _ := signedParentParties(row)
	return sender == line.sender
}

// visibleParentMail is a presentation view. The JSON history still contains
// every message and continues to expose the original ordering.
func visibleParentMail(rows []awid.InboxMessage, parentLines map[string]verifiedParentLine) []awid.InboxMessage {
	visible := make([]awid.InboxMessage, 0, len(rows))
	for _, row := range rows {
		if parentLines[row.MessageID].matches(row) {
			continue
		}
		visible = append(visible, row)
	}
	return visible
}

func adjustParentThreadSummary(item *awid.ConversationItem, rows []awid.InboxMessage, parentLines map[string]verifiedParentLine, self string) {
	if len(parentLines) == 0 {
		return
	}
	for _, row := range rows {
		line := parentLines[row.MessageID]
		if row.ReadAt == nil && line.sender != self && line.matches(row) {
			item.UnreadCount = max(0, item.UnreadCount-1)
		}
	}
	last := rows[len(rows)-1]
	if !parentLines[last.MessageID].matches(last) {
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

// Inbox metadata alone cannot establish the child's participant pair. Read
// the ordinary authorized thread only for a verified candidate and reuse its
// proof for the rest of the listing.
func inboxWithoutParentLines(ctx context.Context, c messaging, rows []awid.InboxMessage, known map[string]map[string]verifiedParentLine) []awid.InboxMessage {
	visible := make([]awid.InboxMessage, 0, len(rows))
	for _, row := range rows {
		if _, prefix := parentLine(row.Body); prefix && row.ConversationID != "" {
			if sender, _ := signedParentParties(row); sender != "" {
				lines, seen := known[row.ConversationID]
				if !seen {
					_, state, err := readThread(ctx, c, row.ConversationID, nil)
					if err == nil {
						lines = state.parentLines
					}
					known[row.ConversationID] = lines
				}
				if lines[row.MessageID].matches(row) {
					continue
				}
			}
		}
		visible = append(visible, row)
	}
	return visible
}
