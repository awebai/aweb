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

// parentStatusLife is how long one command reuses what its parent checks
// read from the registry: a process that runs for a long time reads again,
// and sees a revoked agent lose its parents.
const parentStatusLife = 10 * time.Second

// parentStatus is the registry's status evidence that one command's parent
// checks read: a list of threads asks the registry once for each distinct
// status request, and not once for each thread. It keeps one reader for each
// checked registry authority, for parentStatusLife at most. Only the
// registry's answer is reused: each line is still checked against its own
// chain and signed parties.
type parentStatus struct {
	mu      sync.Mutex
	now     func() time.Time
	readers map[parentStatusKey]*parentStatusReader
}

type parentStatusKey struct {
	registry, domain string
	authority        awid.DomainAuthority
}

// parentEvidence reads the status evidence of one exact status request.
type parentEvidence interface {
	ReadIDChainEvidence(context.Context, map[string]any, awid.IDChainSubject, string) (*awid.IDChainEvidence, error)
}

// newParentStatus is the status client of one checked authority. It reuses
// the evidence of each exact request while it is fresh, and keeps no failure
// (awid.IDStatusClient). Tests count its reads and see their failures.
var newParentStatus = func(registry *awid.RegistryClient, domain string, authority awid.DomainAuthority) parentEvidence {
	return idexchange.StatusFor(registry, domain, authority)
}

func (p *parentStatus) clock() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

// reader is the status reader for domain's checked authority at registry.
func (p *parentStatus) reader(registry, domain string, authority awid.DomainAuthority) (*parentStatusReader, error) {
	key := parentStatusKey{registry, domain, authority}
	if p != nil {
		p.mu.Lock()
		defer p.mu.Unlock()
		if kept := p.readers[key]; kept != nil && p.clock().Sub(kept.since) < parentStatusLife {
			return kept, nil
		}
	}
	client, err := registrysel.Client(teamServiceResolver, registry)
	if err != nil {
		return nil, err
	}
	reader := &parentStatusReader{evidence: newParentStatus(client, domain, authority)}
	if p != nil {
		reader.since = p.clock()
		if p.readers == nil {
			p.readers = make(map[parentStatusKey]*parentStatusReader)
		}
		p.readers[key] = reader
	}
	return reader, nil
}

// parentStatusReader reads the status evidence of one checked authority.
// Beside the status client's reuse of good evidence, it keeps the failure of
// each exact request that could not be read, so the command does not ask
// again.
type parentStatusReader struct {
	evidence parentEvidence
	since    time.Time
	mu       sync.Mutex
	failed   map[string]error
}

func (r *parentStatusReader) read(ctx context.Context, bundle map[string]any, subject awid.IDChainSubject, domain string) (*awid.IDChainEvidence, error) {
	key := parentStatusRequest(bundle, subject, domain)
	if key != "" {
		r.mu.Lock()
		failure, failed := r.failed[key]
		r.mu.Unlock()
		if failed {
			return nil, failure
		}
	}
	evidence, err := r.evidence.ReadIDChainEvidence(ctx, bundle, subject, domain)
	if err != nil && key != "" {
		r.mu.Lock()
		if r.failed == nil {
			r.failed = make(map[string]error)
		}
		r.failed[key] = err
		r.mu.Unlock()
	}
	return evidence, err
}

// parentStatusCall is idexchange.Status for the check of one line. It keeps
// the failure of the line's status read: the line's reason says it.
type parentStatusCall struct {
	reader *parentStatusReader
	err    error
}

func (c *parentStatusCall) IDChainEvidence(ctx context.Context, bundle map[string]any, subject awid.IDChainSubject, domain string) *awid.IDChainEvidence {
	evidence, err := c.reader.read(ctx, bundle, subject, domain)
	if err != nil {
		c.err = err
		// The status client's own evidence for a read that failed.
		return &awid.IDChainEvidence{Status: map[string]any{}, NamespaceAuthority: map[string]any{}}
	}
	return evidence
}

// parentStatusRequest is the exact status request that subject's chain asks
// of the registry, or "" for a chain that asks none: the status client then
// refuses it without the registry.
func parentStatusRequest(bundle map[string]any, subject awid.IDChainSubject, domain string) string {
	request, err := awid.IDStatusRequest(bundle, subject, domain)
	if err != nil || request == nil {
		return ""
	}
	key, err := awid.CanonicalJSONValue(request)
	if err != nil {
		return ""
	}
	return key
}

// parentProof is what the check of one parent line found.
type parentProof int

const (
	// parentLineRefused: a definite answer that the line is not the thread's
	// agent's, or a line that carries no proof that it is. It stays mail.
	parentLineRefused parentProof = iota
	// parentLineProven: the thread's own agent sent the line.
	parentLineProven
	// parentLineUnchecked: the proof could not be read now (DNS, the
	// registry's route, its refusal or its rate limit). The thread keeps its
	// last verified parent and says so (threadState.ParentUnchecked).
	parentLineUnchecked
)

// uncheckedParentLine is the newest parent line that could not be checked,
// with no verified line after it that set or cleared the parent. Reason is
// one word: parentRegistryLimited or parentRegistryUnreachable.
type uncheckedParentLine struct {
	MessageID string `json:"message_id"`
	Reason    string `json:"reason"`
}

// checkParentLine checks one parent line. Tests give the answers.
var checkParentLine = verifiedParentAgent

// verifiedParentAgent checks that the thread's own agent sent a parent line.
// For a line that could not be checked, the reason says why.
func verifiedParentAgent(ctx context.Context, c messaging, message awid.InboxMessage, sender, other string) (parentProof, string) {
	if c.person == nil {
		if sender != c.identity().id() {
			return parentLineRefused, ""
		}
		who, err := executeWho(ctx, c.Home, "", teamServiceResolver)
		if err != nil {
			return parentLineUnchecked, uncheckedParentReason(err)
		}
		return parentAgentProof(who, sender, who.HumanID != nil && *who.HumanID == other, nil)
	}
	// A person cannot give a parent. Verify the other participant's exact
	// original message and ID presentation through the ordinary verifier.
	if other != c.identity().id() {
		return parentLineRefused, ""
	}
	// What the line presents decides here, and reading again cannot change
	// it: no ID chain, or one that names no domain, is no proof.
	subject := awid.IDChainSubject{ID: sender, DIDKey: message.FromDID}
	plan, err := awid.IDStatusRequest(message.IDChain, subject, "")
	if err != nil {
		return parentLineRefused, ""
	}
	domain, _ := plan["domain"].(string)
	if domain == "" {
		return parentLineRefused, ""
	}
	pin, err := registrysel.DomainRegistry(ctx, teamServiceResolver, domain, c.Service.Registry)
	if err != nil {
		return parentLineUnchecked, uncheckedParentReason(err)
	}
	if message.FromStableID == "" {
		// Only the existing team pin gets its configured transport.
		// Other domains use the registry selected independently by DNS.
		authority, err := registrysel.CheckPin(ctx, teamServiceResolver, domain, pin)
		if err != nil {
			return parentLineUnchecked, uncheckedParentReason(err)
		}
		reader, err := c.parentStatus.reader(c.Service.Registry, domain, authority)
		if err != nil {
			return parentLineUnchecked, uncheckedParentReason(err)
		}
		status := &parentStatusCall{reader: reader}
		who, err := executeWhoReceived(ctx, message, idexchange.WhoOptions{Status: status})
		if err != nil {
			return parentLineUnchecked, uncheckedParentReason(err)
		}
		return parentAgentProof(who, sender, true, status.err)
	}
	export, err := exportMailEnvelope([]awid.InboxMessage{message}, message.MessageID)
	if err != nil {
		return parentLineRefused, ""
	}
	raw, err := json.Marshal(export)
	if err != nil {
		return parentLineRefused, ""
	}
	options := verifyOptions{TXTResolver: teamServiceResolver}
	if awid.SameRegistryOrigin(pin, c.Service.Registry) {
		options.RegistryURL = c.Service.Registry
	}
	return parentAgentProof(verifyExportedMessage(ctx, raw, options), sender, true, nil)
}

// parentAgentProof reads a checked sender: the agent, with paired true; a
// check whose evidence could not be read (failure is the failed read, when
// known); or anything else, a definite answer that it is not the agent.
func parentAgentProof(who whoAnswer, sender string, paired bool, failure error) (parentProof, string) {
	switch {
	case paired && parentAgentIdentity(who, sender):
		return parentLineProven, ""
	case who.Outcome == string(awid.IDChainOutcomeUnavailable):
		return parentLineUnchecked, uncheckedParentReason(failure)
	}
	return parentLineRefused, ""
}

// The reasons of a parent line that could not be checked: one short word
// each, never the text of an error.
const (
	// parentRegistryLimited: the registry refused the status read with HTTP
	// 429, its rate limit.
	parentRegistryLimited = "registry_limited"
	// parentRegistryUnreachable: the status could not be read in any other
	// way: DNS, the registry's route, the connection, another HTTP status,
	// or an answer that holds no usable evidence.
	parentRegistryUnreachable = "registry_unreachable"
)

// uncheckedParentReason is the reason for a status read that failed with err.
func uncheckedParentReason(err error) string {
	if code, ok := awid.HTTPStatusCode(err); ok && code == http.StatusTooManyRequests {
		return parentRegistryLimited
	}
	return parentRegistryUnreachable
}

func parentAgentIdentity(who whoAnswer, sender string) bool {
	return who.ID == sender && who.Kind != nil && *who.Kind == string(awid.IDCertificateKindAgent) &&
		who.IdentityValid != nil && *who.IdentityValid
}

// foldThreadParents takes the newest verified parent line of the thread. A
// newer setting or clear that could not be checked leaves that parent, and
// the state names the line (ParentUnchecked) until a verified line after it
// sets or clears the parent. Only a verified line is a line: any other stays
// mail.
func foldThreadParents(ctx context.Context, c messaging, id string, rows []awid.InboxMessage, indexed *awid.ConversationItem, state *threadState) {
	self := c.identity().id()
	pair := nativeThreadPair(indexed, id, self)
	type lineCheck struct {
		proof  parentProof
		reason string
	}
	checked := map[threadIdentity]lineCheck{}
	var unchecked *uncheckedParentLine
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
		key := threadIdentity{row.FromDID, row.FromStableID}
		check, known := checked[key]
		if !known {
			check.proof, check.reason = checkParentLine(ctx, c, row, sender, other)
			checked[key] = check
		}
		valid := value == "none" || conversationUUID.MatchString(value)
		switch check.proof {
		case parentLineUnchecked:
			// A setting or clear that could not be checked: the parent
			// stays, and the state says so. The line stays mail.
			if valid {
				unchecked = &uncheckedParentLine{MessageID: row.MessageID, Reason: check.reason}
			}
			continue
		case parentLineRefused:
			continue
		}
		if state.parentLines == nil {
			state.parentLines = make(map[string]verifiedParentLine)
		}
		state.parentLines[row.MessageID] = verifiedParentLine{sender: sender, body: row.Body}
		switch {
		case value == "none":
			state.ParentConversationID, unchecked = "", nil
		case conversationUUID.MatchString(value):
			state.ParentConversationID, unchecked = value, nil
		}
	}
	state.ParentUnchecked = unchecked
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
