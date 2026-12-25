package main

import (
	"context"
	"strings"
	"sync"

	"github.com/awebai/aw/aweb/awid"
)

// The person of a thread, and the view of a thread without its lines
// (mail_lines.go). Which parent line counts is mail_parent.go's.

// personIDCache memoizes the resolved person ID for one messaging client so
// commands that inspect multiple threads or re-read a thread call executeWho
// at most once.
type personIDCache struct {
	// lock is held while the person is read, so that a command can ask for
	// them beside its other reads.
	lock sync.Mutex
	done bool
	id   string
}

// resolveThreadPersonID returns personID when known, or else the addressee of
// any verified ThreadAsk in messages (which is always the person). Returns ""
// when the person cannot be established.
func resolveThreadPersonID(messages []awid.InboxMessage, personID string) string {
	if personID != "" {
		return personID
	}
	for _, msg := range messages {
		if msg.VerificationStatus != awid.Verified && msg.VerificationStatus != awid.VerifiedCustodial {
			continue
		}
		if act := msg.ThreadAct(); act != nil && act.Act == awid.ThreadAsk && act.ToStableID != "" {
			return act.ToStableID
		}
	}
	return ""
}

// isPersonSender reports whether msg counts as sent by personID. A mail that
// failed its check (failed, identity_mismatch) or has no signature to check
// (unverified) is not counted as the person's. Every other mail with their name
// is, so that no word of theirs is lost: also a row that is not checked yet, a
// mail whose evidence cannot be got now, one whose signature names no
// conversation (verified_legacy), and one that this reader cannot decrypt (its
// status is failed too). A caller that acts on what the person said asks for a
// verified mail itself.
func isPersonSender(msg awid.InboxMessage, personID string) bool {
	switch msg.VerificationStatus {
	case awid.IdentityMismatch, awid.Unverified:
		return false
	case awid.Failed:
		if msg.DecryptError == "" {
			return false
		}
	}
	return namesPersonSender(msg, personID)
}

// namesPersonSender reports whether msg names personID as its sender, whatever
// its check says.
func namesPersonSender(msg awid.InboxMessage, personID string) bool {
	return personID != "" && (msg.FromStableID == personID || msg.FromDID == personID)
}

// isMessageFrom reports whether msg was sent by id.
func isMessageFrom(msg awid.InboxMessage, id threadIdentity) bool {
	if id.id() == "" {
		return false
	}
	if id.is(threadIdentity{msg.FromDID, msg.FromStableID}) {
		return true
	}
	if sender, _ := msg.SignedMailParties(); sender != "" && sender == id.id() {
		return true
	}
	return false
}

// filterVisibleMessages returns messages with the mails that count as lines
// (isLine: lineCounts) left out, in their order.
func filterVisibleMessages(messages []awid.InboxMessage, isLine func(awid.InboxMessage) bool) []awid.InboxMessage {
	out := make([]awid.InboxMessage, 0, len(messages))
	for _, msg := range messages {
		if isLine(msg) {
			continue
		}
		out = append(out, msg)
	}
	return out
}

// setPersonID seeds the cached person ID when a command already resolved it
// (for example, mail ask after executeWho).
func (m messaging) setPersonID(id string) {
	if m.personCache != nil {
		m.personCache.lock.Lock()
		defer m.personCache.lock.Unlock()
		m.personCache.done = true
		m.personCache.id = strings.TrimSpace(id)
	}
}

// threadPersonID returns the stable ID (or DID) of the person associated with
// this messaging client, or "" when none can be established. The result is
// cached for the lifetime of m so executeWho runs at most once per command.
func (m messaging) threadPersonID(ctx context.Context) string {
	if m.person != nil || m.seatPerson {
		return m.identity().id()
	}
	if m.personCache != nil {
		m.personCache.lock.Lock()
		defer m.personCache.lock.Unlock()
		if m.personCache.done {
			return m.personCache.id
		}
	}
	id := ""
	if m.Home.Root != "" {
		if who, err := executeWho(ctx, m.Home, "", teamServiceResolver); err == nil && who.Outcome == "nearest_human" && who.HumanID != nil {
			id = strings.TrimSpace(*who.HumanID)
		}
	}
	if m.personCache != nil {
		m.personCache.done = true
		m.personCache.id = id
	}
	return id
}

// applyVisibleThreadSummary adjusts a conversation's unread count and last
// message summary when its full message list holds mails that count as lines
// (isLine: lineCounts). Only incoming unread lines (not sent by reader) are
// subtracted from item.UnreadCount, because the server's unread_count counts
// only incoming unread mail. quietExcluded is the list's
// quiet_lines_excluded: the service already left its quiet lines, the
// typed ones, out of unread_count, so only a line read from the body is
// subtracted. A typed line that the service counted after all (its rule
// found no person and agent in the thread) stays counted: a count may be
// high, never low.
func applyVisibleThreadSummary(item *awid.ConversationItem, messages []awid.InboxMessage, isLine func(awid.InboxMessage) bool, reader threadIdentity, quietExcluded bool) {
	if len(messages) == 0 {
		return
	}
	unreadHidden := 0
	for _, msg := range messages {
		if msg.ReadAt == nil && !isMessageFrom(msg, reader) && isLine(msg) {
			if _, source := typedThreadLine(msg); quietExcluded && source == lineTyped {
				continue
			}
			unreadHidden++
		}
	}
	if unreadHidden > 0 {
		if item.UnreadCount > unreadHidden {
			item.UnreadCount -= unreadHidden
		} else {
			item.UnreadCount = 0
		}
	}
	if !isLine(messages[len(messages)-1]) {
		return
	}
	for i := len(messages) - 1; i >= 0; i-- {
		if isLine(messages[i]) {
			continue
		}
		last := messages[i]
		item.LastMessageAt = last.CreatedAt
		item.LastMessageFrom = firstNonEmpty(last.FromAlias, last.FromAddress, last.FromStableID, last.FromDID)
		if last.DecryptError != "" {
			item.LastMessagePreview = ""
		} else {
			item.LastMessagePreview = strings.TrimSpace(last.Body)
		}
		return
	}
	item.LastMessagePreview = ""
}
