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
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/termtext"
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

// rowParentLine is the parent line that row says, read as typedThreadLine
// rules: its typed field when it carries one (no line when the field is no
// parent line, or its body says otherwise), and else its body's first line
// (parentLine). A typed clear is "none", as the body says it.
func rowParentLine(row awid.InboxMessage) (string, bool) {
	line, source := typedThreadLine(row)
	switch {
	case source == lineFromBody:
		return parentLine(row.Body)
	case source == lineNone || line.Key != awid.LineParent:
		return "", false
	case line.Value == nil:
		return "none", true
	}
	return *line.Value, true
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
// chain and signed parties. The agent's check of itself is made once for
// the command too (checkSelf).
type parentStatus struct {
	mu      sync.Mutex
	now     func() time.Time
	readers map[parentStatusKey]*parentStatusReader
	selfMu  sync.Mutex
	self    *parentSelf
}

// parentSelf is the agent's check of itself, as one command made it.
type parentSelf struct {
	who   whoAnswer
	err   error
	since time.Time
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

// status is the command's status reader for a home's own chain
// (executeWhoReading).
func (p *parentStatus) status(registry, domain string, authority awid.DomainAuthority) (idexchange.Status, error) {
	reader, err := p.reader(registry, domain, authority)
	if err != nil {
		return nil, err
	}
	return reader, nil
}

// checkSelf is the agent's check of its own identity (executeWho), made once
// for each command and kept for parentStatusLife at most, so that a send and
// the parent lines that its walk reads cost one status read. Its status read
// goes through the command's reader. A check whose evidence could not be got
// is kept as that, never as a refusal.
func (p *parentStatus) checkSelf(ctx context.Context, home standinghome.Home) (whoAnswer, error) {
	if p == nil {
		return executeWho(ctx, home, "", teamServiceResolver)
	}
	p.selfMu.Lock()
	defer p.selfMu.Unlock()
	if kept := p.self; kept != nil && p.clock().Sub(kept.since) < parentStatusLife {
		return kept.who, kept.err
	}
	who, err := executeWhoReading(ctx, home, "", teamServiceResolver, p.status)
	p.self = &parentSelf{who: who, err: err, since: p.clock()}
	return who, err
}

// selfProof reads the agent's check of itself: the agent itself; a check
// that failed or whose evidence could not be got; or a definite answer that
// it is not that agent.
func selfProof(who whoAnswer, err error, self string) parentProof {
	if err != nil {
		return parentLineUnavailable
	}
	return parentAgentProof(who, self, true)
}

// parentStatusReader is idexchange.Status for one checked authority. Beside
// the status client's reuse of good evidence, it keeps the failure of each
// exact request that could not be read, so the command does not ask again.
type parentStatusReader struct {
	evidence parentEvidence
	since    time.Time
	mu       sync.Mutex
	failed   map[string]error
}

func (r *parentStatusReader) IDChainEvidence(ctx context.Context, bundle map[string]any, subject awid.IDChainSubject, domain string) *awid.IDChainEvidence {
	evidence, err := r.read(ctx, bundle, subject, domain)
	if err != nil {
		// The status client's own evidence for a read that failed.
		return &awid.IDChainEvidence{Status: map[string]any{}, NamespaceAuthority: map[string]any{}}
	}
	return evidence
}

// read is the evidence of one exact request, or the failure of the read,
// kept for the reader's life.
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
	// agent's (a mismatch of the sender or of the responsible person), or a
	// line that carries no proof that it is. It stays ordinary mail.
	parentLineRefused parentProof = iota
	// parentLineProven: the thread's own agent sent the line.
	parentLineProven
	// parentLineUnavailable: the evidence could not be got now (DNS, the
	// registry's route, its refusal or its rate limit, or the agent's check
	// of itself). The thread keeps its last verified parent and says so
	// (threadParentCheck).
	parentLineUnavailable
)

// The parent fields of a thread's state: their names and their shape are
// here and nowhere else in the code (threadState embeds threadParentCheck).

// threadParentCheck is what a thread's state says of its parent lines,
// beside parent_conversation_id. ParentSourceID is the last verified parent
// line, whether it set or cleared the parent: with no parent, it tells a
// verified clear from no verified line yet. ParentCheck is the newest parent
// line after it whose evidence could not be got, absent when nothing is
// pending.
type threadParentCheck struct {
	ParentSourceID string            `json:"parent_source_id,omitempty"`
	ParentCheck    *parentCheckState `json:"parent_check,omitempty"`
}

// parentCheckUnavailable is the status of a parent line whose evidence could
// not be got now.
const parentCheckUnavailable = "unavailable"

// parentCheckCycle is the status of a verified parent line whose parent the
// client dropped: the parent is the thread itself, or its chain of parents
// comes back to the thread (walkThreadParents). The parent was read, and
// refused.
const parentCheckCycle = "cycle"

// parentCheckState names a parent line that gives no parent although it is
// not a verified clear: its evidence could not be got (unavailable), or its
// parent would close a loop (cycle). The HTTP status of a failed read is
// never in it.
type parentCheckState struct {
	MessageID string `json:"message_id"`
	Status    string `json:"status"`
}

// unavailableParent is the parent check of line messageID.
func unavailableParent(messageID string) *parentCheckState {
	return &parentCheckState{MessageID: messageID, Status: parentCheckUnavailable}
}

// text is the line that the text of a thread's state gives it, under the
// parent.
func (check *parentCheckState) text() string {
	if check.Status == parentCheckCycle {
		return fmt.Sprintf("Parent line %s gives no parent: its parent would close a loop of parents.\n", termtext.Line(check.MessageID))
	}
	return fmt.Sprintf("Parent line %s could not be verified now (%s), so the parent may be out of date.\n", termtext.Line(check.MessageID), termtext.Line(check.Status))
}

// parentLineCheck checks one parent line's sender (verifiedParentAgent).
type parentLineCheck func(ctx context.Context, c messaging, message awid.InboxMessage, sender, other string) parentProof

// verifiedParentAgent checks that the thread's own agent sent a parent line.
func verifiedParentAgent(ctx context.Context, c messaging, message awid.InboxMessage, sender, other string) parentProof {
	if c.person == nil {
		if sender != c.identity().id() {
			return parentLineRefused
		}
		who, err := c.parentStatus.checkSelf(ctx, c.Home)
		if err != nil {
			return parentLineUnavailable
		}
		return parentAgentProof(who, sender, who.HumanID != nil && *who.HumanID == other)
	}
	// A person cannot give a parent. Verify the other participant's exact
	// original message and ID presentation through the ordinary verifier.
	if other != c.identity().id() {
		return parentLineRefused
	}
	// What the line presents decides here, and reading again cannot change
	// it: no ID chain, or one that names no domain, is no proof.
	subject := awid.IDChainSubject{ID: sender, DIDKey: message.FromDID}
	plan, err := awid.IDStatusRequest(message.IDChain, subject, "")
	if err != nil {
		return parentLineRefused
	}
	domain, _ := plan["domain"].(string)
	if domain == "" {
		return parentLineRefused
	}
	pin, err := registrysel.DomainRegistry(ctx, teamServiceResolver, domain, c.Service.Registry)
	if err != nil {
		return parentLineUnavailable
	}
	if message.FromStableID == "" {
		// Only the existing team pin gets its configured transport.
		// Other domains use the registry selected independently by DNS.
		authority, err := registrysel.CheckPin(ctx, teamServiceResolver, domain, pin)
		if err != nil {
			return parentLineUnavailable
		}
		reader, err := c.parentStatus.reader(c.Service.Registry, domain, authority)
		if err != nil {
			return parentLineUnavailable
		}
		who, err := executeWhoReceived(ctx, message, idexchange.WhoOptions{Status: reader})
		if err != nil {
			return parentLineUnavailable
		}
		return parentAgentProof(who, sender, true)
	}
	export, err := exportMailEnvelope([]awid.InboxMessage{message}, message.MessageID)
	if err != nil {
		return parentLineRefused
	}
	raw, err := json.Marshal(export)
	if err != nil {
		return parentLineRefused
	}
	options := verifyOptions{TXTResolver: teamServiceResolver}
	if awid.SameRegistryOrigin(pin, c.Service.Registry) {
		options.RegistryURL = c.Service.Registry
	}
	return parentAgentProof(verifyExportedMessage(ctx, raw, options), sender, true)
}

// parentAgentProof reads a checked sender: the agent, with paired true; a
// check whose evidence could not be got; or anything else, a definite answer
// that it is not the agent.
func parentAgentProof(who whoAnswer, sender string, paired bool) parentProof {
	switch {
	case paired && parentAgentIdentity(who, sender):
		return parentLineProven
	case who.Outcome == string(awid.IDChainOutcomeUnavailable):
		return parentLineUnavailable
	}
	return parentLineRefused
}

func parentAgentIdentity(who whoAnswer, sender string) bool {
	return who.ID == sender && who.Kind != nil && *who.Kind == string(awid.IDCertificateKindAgent) &&
		who.IdentityValid != nil && *who.IdentityValid
}

// foldThreadParents takes the newest verified parent line of the thread: it
// sets or clears the parent, and is its source. A newer setting or clear
// whose evidence could not be got leaves the parent and its source, and the
// state names the line (parent_check) until a verified line after it sets or
// clears the parent. Only a verified line is a line: any other stays mail.
func foldThreadParents(ctx context.Context, c messaging, id string, rows []awid.InboxMessage, indexed *awid.ConversationItem, state *threadState) {
	foldParentLines(ctx, c, id, rows, indexed, state, verifiedParentAgent)
}

// foldParentLines is foldThreadParents over what check answers for each
// line's sender: the fold itself reads no evidence.
func foldParentLines(ctx context.Context, c messaging, id string, rows []awid.InboxMessage, indexed *awid.ConversationItem, state *threadState, check parentLineCheck) {
	self := c.identity().id()
	pair := nativeThreadPair(indexed, id, self)
	checked := map[threadIdentity]parentProof{}
	for _, row := range rows {
		value, isLine := rowParentLine(row)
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
		proof, known := checked[key]
		if !known {
			proof = check(ctx, c, row, sender, other)
			checked[key] = proof
		}
		valid := value == "none" || conversationUUID.MatchString(value)
		switch proof {
		case parentLineUnavailable:
			// A setting or clear whose evidence could not be got: the
			// parent and its source stay, and the state says so. The line
			// stays mail.
			if valid {
				state.ParentCheck = unavailableParent(row.MessageID)
			}
			continue
		case parentLineRefused:
			continue
		}
		if state.parentLines == nil {
			state.parentLines = make(map[string]verifiedParentLine)
		}
		state.parentLines[row.MessageID] = verifiedParentLine{sender: sender, body: row.Body}
		if valid {
			state.ParentConversationID, state.ParentSourceID, state.ParentCheck = "", row.MessageID, nil
			if value != "none" {
				state.ParentConversationID = value
			}
		}
	}
}

// dropLoopParent drops a parent that would close a loop. The thread keeps
// the source of the dropped parent, and parent_check names its line, with
// the status cycle. A newer line whose evidence could not be got stays the
// check: it may still change the parent.
func (state *threadState) dropLoopParent() {
	if state.ParentCheck == nil && state.ParentSourceID != "" {
		state.ParentCheck = &parentCheckState{MessageID: state.ParentSourceID, Status: parentCheckCycle}
	}
	state.ParentConversationID = ""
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

// exitParentCheckUnavailable is the exit status of a --parent whose agent
// could not be checked now: sysexits' EX_TEMPFAIL, a failure that the same
// command can get past when it runs again.
const exitParentCheckUnavailable = 75

// checkParentAgent is the check that only the selected agent sets a parent,
// before anything is sent. A check whose evidence could not be got (DNS, the
// registry's route, its refusal or its rate limit) refuses apart from a
// definite answer that this is not an agent: it can be tried again.
func checkParentAgent(ctx context.Context, c messaging) error {
	if c.person != nil {
		return refuse("parent_requires_agent", "only an agent can set a thread parent")
	}
	who, err := c.parentStatus.checkSelf(ctx, c.Home)
	switch selfProof(who, err, c.identity().id()) {
	case parentLineProven:
		return nil
	case parentLineUnavailable:
		return &refusal{code: "parent_check_unavailable", exit: exitParentCheckUnavailable,
			message: "the selected agent could not be checked now; nothing was sent; run the command again"}
	}
	if hint := movedMachineHint(who); hint != "" {
		return refuse("parent_requires_agent", "the selected agent could not be verified; nothing was sent. %s", hint)
	}
	return refuse("parent_requires_agent", "the selected agent could not be verified; nothing was sent")
}

func checkThreadParent(ctx context.Context, c messaging, child, parent string) error {
	if err := checkParentAgent(ctx, c); err != nil {
		return err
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

// sendMailWithParent sends req, and with parent its parent line: first, as
// the mail that opens a new thread, else after it. A mail under a chosen
// message ID (req.SettleByMessageID) gives its parent line the ID derived
// from it (parentLineMessageID), so that a retry writes no second line
// either; a conflict or an unknown outcome of either mail is the command's
// result, named by the mail's own ID.
func sendMailWithParent(send mailRequestSender, req *awid.SendMessageRequest, parent string, parentOnly bool) (*awid.SendMessageResponse, error) {
	resp, err := sendMailAndParent(send, req, parent, parentOnly)
	if err != nil && req.SettleByMessageID {
		return nil, chosenSendError(err)
	}
	return resp, err
}

func sendMailAndParent(send mailRequestSender, req *awid.SendMessageRequest, parent string, parentOnly bool) (*awid.SendMessageResponse, error) {
	if parent == "" || parentOnly {
		return send(req)
	}
	parentReq := *req
	parentReq.Body, parentReq.Priority, parentReq.ThreadAct = parentLinePrefix+parent, awid.PriorityNormal, nil
	if req.SettleByMessageID {
		parentReq.MessageID = parentLineMessageID(req.MessageID)
	}
	if req.NewConversation && parent != "none" {
		opening, err := send(&parentReq)
		if err != nil {
			if req.SettleByMessageID && isChosenSendOutcome(err) {
				return nil, chosenSendResultError(err, req.MessageID, "", "the parent line that opens the thread")
			}
			return nil, err
		}
		if err := newThreadAnswered(&parentReq, opening); err != nil {
			return nil, err
		}
		// Continue the exact stored thread. The initial signed recipient
		// selection, including B's stable ID, stays with the opening mail.
		// A retry's opening line was sent before, in the thread it opened
		// then: the mail goes there.
		req.NewConversation = false
		req.ConversationID = opening.ConversationID
		req.Subject = replySubject("", req.Subject)
		req.ToAlias, req.ToAddress, req.ToAgentID, req.ToDID, req.ToStableID = "", "", "", "", ""
		req.ConfirmedRecipient = nil
		resp, err := send(req)
		if err != nil {
			if req.SettleByMessageID && isChosenSendOutcome(err) {
				return nil, err
			}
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
		if req.SettleByMessageID && isChosenSendOutcome(err) {
			return nil, chosenSendResultError(err, resp.MessageID, resp.ConversationID, fmt.Sprintf("mail %s is in thread %s, and its parent line", resp.MessageID, resp.ConversationID))
		}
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
