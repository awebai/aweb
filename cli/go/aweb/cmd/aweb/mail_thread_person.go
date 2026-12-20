package main

import (
	"context"
	"strings"

	"github.com/awebai/aw/aweb/awid"
)

// The person of a thread, and the view of a thread without its lines
// (mail_lines.go). Which parent line counts is mail_parent.go's.

// personIDCache memoizes the resolved person ID for one messaging client so
// commands that inspect multiple threads or re-read a thread call executeWho
// at most once.
type personIDCache struct {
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

// isPersonSender reports whether msg was sent by personID.
func isPersonSender(msg awid.InboxMessage, personID string) bool {
	if personID == "" {
		return false
	}
	if msg.FromStableID == personID || msg.FromDID == personID {
		return true
	}
	if sender, _ := msg.SignedMailParties(); sender != "" && sender == personID {
		return true
	}
	return false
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

// filterVisibleMessages returns messages with their lines (isThreadLine)
// omitted, preserving order. oneThread says that messages are one thread's,
// so a line in it is hidden also when it is not the person's own mail
// (personInThread); an inbox's messages are of many threads.
func filterVisibleMessages(messages []awid.InboxMessage, personID string, oneThread bool) []awid.InboxMessage {
	personID = resolveThreadPersonID(messages, personID)
	inThread := oneThread && personInThread(messages, personID)
	out := make([]awid.InboxMessage, 0, len(messages))
	for _, msg := range messages {
		if isThreadLine(msg, personID, inThread) {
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
		m.personCache.done = true
		m.personCache.id = strings.TrimSpace(id)
	}
}

// threadPersonID returns the stable ID (or DID) of the person associated with
// this messaging client, or "" when none can be established. The result is
// cached for the lifetime of m so executeWho runs at most once per command.
func (m messaging) threadPersonID(ctx context.Context) string {
	if m.person != nil {
		return m.identity().id()
	}
	if m.personCache != nil && m.personCache.done {
		return m.personCache.id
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
// message summary when its full message list contains lines (isThreadLine).
// Only incoming unread lines (not sent by reader) are subtracted from
// item.UnreadCount, because the server's unread_count counts only incoming
// unread mail.
func applyVisibleThreadSummary(item *awid.ConversationItem, messages []awid.InboxMessage, personID string, reader threadIdentity) {
	if len(messages) == 0 {
		return
	}
	personID = resolveThreadPersonID(messages, personID)
	if personID == "" {
		return
	}
	inThread := personInThread(messages, personID)
	unreadHidden := 0
	for _, msg := range messages {
		if msg.ReadAt == nil && !isMessageFrom(msg, reader) && isThreadLine(msg, personID, inThread) {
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
	if !isThreadLine(messages[len(messages)-1], personID, inThread) {
		return
	}
	for i := len(messages) - 1; i >= 0; i-- {
		if isThreadLine(messages[i], personID, inThread) {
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
