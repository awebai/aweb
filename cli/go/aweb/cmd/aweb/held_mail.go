package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/spf13/cobra"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/termtext"
	streampolicy "github.com/awebai/aw/aweb/run"
)

// The mail of a person whose key their service holds, on their own computer
// (docs/mail-and-chat.md, "A held person's own computer"). The service runs
// their client and gives its lines and answers to their signed-in session, so
// the commands here print what the service's client read, and mark none of it
// read. They do nothing else: what sends as the person is refused where it opens
// the person's custody (founderauth, service_custody).

// heldMail is the mail of the held person in one team.
type heldMail struct {
	selection personlocal.Selection
	person    founderauth.Person
	team      string
	// asks, for a person at a terminal, is where they are told which page
	// lets this computer read; nil answers the refusal instead.
	asks io.Writer
}

// heldReadingPoll is how often a read that waits for the person's answer in
// their browser is tried again.
var heldReadingPoll = 3 * time.Second

// heldReadingWait is how long it waits for that answer.
const heldReadingWait = 30 * time.Minute

// readerAtTerminal is whether a person is at this terminal, and no agent.
var readerAtTerminal = humanAtTerminal

// heldMailOf is the mail that cmd reads when the person who acts in it
// (actingPerson) is one whose key their service holds, and nil for everyone
// else.
func heldMailOf(cmd *cobra.Command) (*heldMail, error) {
	person, err := actingPerson(cmd)
	if err != nil || person == nil {
		return nil, err
	}
	selection, err := personlocal.Selected()
	if err != nil || !founderauth.KeyIsHeld(selection) {
		return nil, nil
	}
	ctx := commandContext(cmd)
	held, selection, err := heldSignIn(ctx, person.ID, person.Domain, teamServiceResolver)
	if err != nil || held == nil {
		return nil, heldRefusal(err)
	}
	defer held.Close()
	h := &heldMail{selection: selection, person: *held.Held(), team: selectedTeam(cmd)}
	if readerAtTerminal() == nil {
		h.asks = cmd.ErrOrStderr()
	}
	if h.team == "" {
		if h.team, err = onlyHeldTeam(ctx, held); err != nil {
			return nil, heldRefusal(err)
		}
	}
	_, err = fmt.Fprintf(cmd.ErrOrStderr(), "Reading as you in %s, through %s, which holds your key.\n", h.team, selection.Origin)
	return h, err
}

// onlyHeldTeam is the team a command reads when none is named: the person's
// one team. An organisation's admin team counts only for a person in no other.
func onlyHeldTeam(ctx context.Context, held *founderauth.Profile) (string, error) {
	organisations, err := held.Organisations(ctx)
	if err != nil {
		return "", err
	}
	var teams, admin []string
	for _, o := range organisations {
		for _, team := range o.Teams {
			if team == o.AdminTeamID {
				admin = append(admin, team)
			} else {
				teams = append(teams, team)
			}
		}
	}
	if len(teams) == 0 {
		teams = admin
	}
	switch len(teams) {
	case 0:
		return "", refuse("no_team_membership", "You are in no team yet, so you have no mail. Ask an admin of an organization to add you to one.")
	case 1:
		return teams[0], nil
	}
	slices.Sort(teams)
	return "", usage("you are in more than one team; name one with --team:\n\n  %s", strings.Join(teams, "\n  "))
}

// ask makes one request in the person's sign-in. Where this computer may not
// read their mail yet, a person at the terminal is told the page where they
// allow it, and the request is made again until they have; one that failed
// meanwhile and may come back doesn't end the wait.
func (h *heldMail) ask(ctx context.Context, request func(*founderauth.Profile) error) error {
	told, until := false, time.Now().Add(heldReadingWait)
	for {
		err := h.once(ctx, request)
		var refused *founderauth.Error
		notYet := h.asks != nil && errors.As(err, &refused) && refused.Code == codeReadingNotAllowed && refused.ApproveURL != ""
		if !notYet && !(told && founderauth.MayComeBack(err)) || !time.Now().Before(until) {
			return err
		}
		if !told {
			told = true
			if _, err := io.WriteString(h.asks, heldReadingQuestion(h.team, refused.ApproveURL)); err != nil {
				return err
			}
		}
		if !sleepUntil(ctx, heldReadingPoll) {
			return err
		}
	}
}

// heldReadingQuestion tells the person the page where they let this computer
// read their mail in team.
func heldReadingQuestion(team, page string) string {
	return fmt.Sprintf("This computer may not read your mail in %s yet. Allow it in your browser:\n  %s\nWaiting for your answer…\n", termtext.Line(team), termtext.Line(page))
}

// codeReadingNotAllowed is the service's refusal of a read that the person has
// not allowed this computer, or has taken back.
const codeReadingNotAllowed = "reading_not_allowed"

// once makes one request in the person's sign-in, which is open for that
// request only: another command waits for it, and none waits for a stream or
// for the person's answer.
func (h *heldMail) once(ctx context.Context, request func(*founderauth.Profile) error) error {
	held, err := whileHeld(ctx, personCustodyHeld, func() (*founderauth.Profile, error) {
		return founderauth.OpenHeld(h.selection, teamServiceResolver)
	})
	if err != nil {
		return heldRefusal(err)
	}
	defer held.Close()
	return heldRefusal(request(held))
}

// heldThreadAnswer is a thread as `mail show --json` of the service's client
// prints it.
type heldThreadAnswer struct {
	*awid.InboxResponse
	Thread threadState `json:"thread"`
}

// heldThread is one thread as the service answers it: raw as it came, and
// read.
type heldThread struct {
	raw json.RawMessage
	heldThreadAnswer
	// isLine says of a mail that it is a line of the thread (lineCounts).
	isLine func(awid.InboxMessage) bool
}

// thread reads the newest mails of a thread, or those before one of them.
func (h *heldMail) thread(ctx context.Context, conversationID string, newest int, before string) (heldThread, error) {
	t := heldThread{heldThreadAnswer: heldThreadAnswer{InboxResponse: &awid.InboxResponse{}}}
	if err := h.ask(ctx, func(p *founderauth.Profile) (err error) {
		t.raw, err = p.HeldMailThread(ctx, h.team, conversationID, newest, before)
		return err
	}); err != nil {
		return t, err
	}
	if err := json.Unmarshal(t.raw, &t.heldThreadAnswer); err != nil {
		return t, fmt.Errorf("the service's answer is not a mail thread: %w", err)
	}
	var pair [2]string
	for _, msg := range t.Messages {
		if sender, recipient := msg.SignedMailParties(); sender != "" && recipient != "" {
			pair = [2]string{sender, recipient}
			break
		}
	}
	t.isLine = threadLines(h.person.ID, pair, threadIdentity{did: h.person.Key, stableID: h.person.ID})
	return t, nil
}

// heldLine is one line of the person's stream: raw as the service gave it,
// and what this client reads of it.
type heldLine struct {
	raw    json.RawMessage
	Type   string                `json:"type"`
	Code   string                `json:"code"`
	Cursor string                `json:"cursor"`
	Thread awid.ConversationItem `json:"thread"`
	// event is the line's event, for a line of `aweb events stream --json`,
	// and nil for a line that only `aweb mail sync` has.
	event *awid.AgentEvent
}

func readHeldLine(data string) (heldLine, error) {
	line := heldLine{raw: json.RawMessage(data)}
	if err := json.Unmarshal(line.raw, &line); err != nil {
		return line, err
	}
	switch line.Type {
	case "ready", "replay", "thread", "mail", "withheld", "synced", "error", "keepalive":
		return line, nil
	}
	line.event = &awid.AgentEvent{}
	return line, json.Unmarshal(line.raw, line.event)
}

// heldMailSilence is how long a stream may give no line before it counts as
// cut: the service gives one, a keepalive if nothing else, every 25 seconds.
const heldMailSilence = 75 * time.Second

// errHeldMailCut is a stream that ended and did not say why.
var errHeldMailCut = errors.New("the service's stream of your mail was cut")

// stream gives each line of one stream to each, until the stream is cut
// (errHeldMailCut), it says why it ended, each fails, or ctx ends.
func (h *heldMail) stream(ctx context.Context, since string, mails bool, each func(heldLine) error) error {
	ctx, cut := context.WithCancel(ctx)
	defer cut()
	var stream *awid.SSEStream
	if err := h.ask(ctx, func(p *founderauth.Profile) (err error) {
		stream, err = p.OpenHeldMail(ctx, h.team, since, mails)
		return err
	}); err != nil {
		return err
	}
	defer stream.Close()
	silent := time.AfterFunc(heldMailSilence, cut)
	defer silent.Stop()
	for {
		event, err := stream.Next()
		if err != nil {
			return errHeldMailCut
		}
		silent.Reset(heldMailSilence)
		line, err := readHeldLine(event.Data)
		if err != nil {
			return errHeldMailCut
		}
		if line.Type == "error" && line.Code == "mail_unavailable" {
			// Only the service says this, of itself: to a program it is the
			// read that failed and is tried again.
			line.Code = syncReadFailed
			line.raw, _ = json.Marshal(syncErrorLine{Type: "error", Code: syncReadFailed, Reason: "mail_unavailable", Message: "the service could not read your mail; this is tried again"})
		}
		if err := each(line); err != nil {
			return err
		}
		if line.Type == "error" && slices.Contains([]string{"session_ended", "not_a_member", codeReadingNotAllowed}, line.Code) {
			return heldRefusal(founderauth.HeldMailEnded(h.selection, h.team, line.Code))
		}
	}
}

// follow keeps a stream of the person's mail open and gives each of its lines
// to each: a stream that is cut is opened again from its last synced line. An
// event is given once. A word on again, once the stream has caught up, opens
// it again at once, which is a catch-up. It ends with ctx, with the process
// that started this one, and with a failure that no other stream can mend.
func (h *heldMail) follow(ctx context.Context, since string, mails bool, again <-chan struct{}, each func(heldLine) error) error {
	startedBy := os.Getppid()
	printed := newPrintedEvents(printedEventsLimit)
	var delay streampolicy.StreamTransientDelay
	ready := false
	for {
		one, cut := context.WithCancel(ctx)
		var caughtUp, asked atomic.Bool
		go func() {
			for {
				select {
				case <-one.Done():
					return
				case <-again:
					if caughtUp.Load() {
						asked.Store(true)
						cut()
						return
					}
				}
			}
		}()
		var outputErr error
		err := h.stream(one, since, mails, func(line heldLine) error {
			switch {
			case line.Type == "ready":
				if ready {
					return nil
				}
				ready = true
			case line.Type == "synced":
				since = line.Cursor
				caughtUp.Store(true)
				delay.Reset()
			case line.event != nil && !printed.firstTime(line.event):
				return nil
			}
			outputErr = each(line)
			return outputErr
		})
		cut()
		switch {
		case ctx.Err() != nil:
			return nil
		case outputErr != nil:
			return outputErr
		case asked.Load():
			continue
		case !errors.Is(err, errHeldMailCut) && (!ready || !founderauth.MayComeBack(err)):
			return err
		case os.Getppid() != startedBy:
			return nil
		}
		if !sleepUntil(ctx, delay.Next(err, time.Now(), rand.Float64())) {
			return nil
		}
	}
}

// threads is every thread of the person's mail in the team, the one with the
// newest activity first.
func (h *heldMail) threads(ctx context.Context) ([]awid.ConversationItem, error) {
	threads := []awid.ConversationItem{}
	all := errors.New("every thread is read")
	err := h.stream(ctx, "", false, func(line heldLine) error {
		switch line.Type {
		case "thread":
			threads = append(threads, line.Thread)
		case "synced":
			return all
		}
		return nil
	})
	if !errors.Is(err, all) {
		if errors.Is(err, errHeldMailCut) {
			err = heldRefusal(founderauth.HeldMailEnded(h.selection, h.team, "mail_unavailable"))
		}
		return nil, err
	}
	slices.SortStableFunc(threads, func(a, b awid.ConversationItem) int {
		return strings.Compare(threadActivityTime(b.LastMessageAt), threadActivityTime(a.LastMessageAt))
	})
	return threads, nil
}

// heldThreadPage is how many mails of a thread one request reads for the
// inbox.
const heldThreadPage = 200

// unread is the person's unread mail in the team, the newest first, and which
// of it counts as a line of its thread. It reads the threads that have any.
func (h *heldMail) unread(ctx context.Context) (mails []awid.InboxMessage, lines map[string]bool, err error) {
	threads, err := h.threads(ctx)
	if err != nil {
		return nil, nil, err
	}
	mails, lines = []awid.InboxMessage{}, map[string]bool{}
	for _, thread := range threads {
		left, before := thread.UnreadCount, ""
		for left > 0 {
			page, err := h.thread(ctx, thread.ConversationID, heldThreadPage, before)
			if err != nil {
				return nil, nil, err
			}
			for _, msg := range page.Messages {
				if msg.ReadAt != nil || msg.MessageID == "" || isPersonSender(msg, h.person.ID) {
					continue
				}
				mails, left = append(mails, msg), left-1
				if page.isLine(msg) {
					lines[msg.MessageID] = true
				}
			}
			if !page.HasMore || len(page.Messages) == 0 {
				break
			}
			before = page.Messages[0].MessageID
		}
	}
	slices.SortStableFunc(mails, func(a, b awid.InboxMessage) int { return strings.Compare(b.CreatedAt, a.CreatedAt) })
	return mails, lines, nil
}

// selectionOf is cmd's mailbox selection, whose person acts in their browser.
func (h *heldMail) selectionOf(cmd *cobra.Command) mailSelection {
	s := mailSelectionOf(cmd)
	s.browser = h.selection.Origin
	return s
}

// notForHeld refuses the flags of cmd that the service answers no question
// for, with what to run instead.
func notForHeld(cmd *cobra.Command, instead string, flags ...string) error {
	for _, flag := range flags {
		if cmd.Flags().Changed(flag) {
			return usage("--%s is not read for a person whose key their service holds: %s", flag, instead)
		}
	}
	return nil
}

// runInbox is `mail inbox` for the held person: their unread mail. It
// stays unread: a mark made here would show on the person's other devices, and
// a program can run this.
func (h *heldMail) runInbox(cmd *cobra.Command, countOnly bool, limit int) error {
	if err := notForHeld(cmd, "`aweb mail threads` lists your threads, and `aweb mail show --conversation-id ID` shows one with the mail you have read.", "show-all", "cursor"); err != nil {
		return err
	}
	ctx := commandContext(cmd)
	mails, lines, err := h.unread(ctx)
	if err != nil {
		return err
	}
	isLine := func(msg awid.InboxMessage) bool { return lines[msg.MessageID] }
	if countOnly {
		return printUnreadCount(cmd, len(filterVisibleMessages(mails, isLine)))
	}
	resp := &awid.InboxResponse{Messages: mails}
	if limit > 0 && len(mails) > limit {
		resp.Messages, resp.HasMore = mails[:limit], true
	}
	return printOutput(cmd, resp, func(any) string {
		visible := *resp
		visible.Messages = filterVisibleMessages(resp.Messages, isLine)
		return formatMailInbox(&visible, inboxContinuation{mailSelection: h.selectionOf(cmd), limit: limit})
	})
}

// runShow is `mail show --conversation-id` for the held person.
func (h *heldMail) runShow(cmd *cobra.Command, conversationID string, newest int, before string) error {
	if err := notForHeld(cmd, "show the mail's thread with --conversation-id, and --newest N for its last mails.", "message-id", "envelope", "limit"); err != nil {
		return err
	}
	if newest == 0 {
		newest = heldThreadPage
	}
	thread, err := h.thread(commandContext(cmd), conversationID, newest, before)
	if err != nil {
		return err
	}
	return printOutput(cmd, thread.raw, func(any) string {
		visible := *thread.InboxResponse
		visible.Messages = filterVisibleMessages(thread.Messages, thread.isLine)
		return formatMailShowResponse(&visible, "", h.selectionOf(cmd)) + formatThreadState(thread.Thread)
	})
}

// runThreads is `mail threads` for the held person.
func (h *heldMail) runThreads(cmd *cobra.Command, limit int, withState bool) error {
	if err := notForHeld(cmd, "give --limit N for more threads.", "cursor", "rows-only"); err != nil {
		return err
	}
	ctx := commandContext(cmd)
	threads, err := h.threads(ctx)
	if err != nil {
		return err
	}
	if limit > 0 && len(threads) > limit {
		threads = threads[:limit]
	}
	if !withState {
		return printOutput(cmd, &awid.ConversationsResponse{Conversations: threads}, func(v any) string {
			return formatMailThreadsWith(v, nil, h.selection.Origin)
		})
	}
	answer, states := mailThreadsAnswer{Conversations: []mailThreadItem{}}, map[string]threadState{}
	for _, item := range threads {
		thread, err := h.thread(ctx, item.ConversationID, 1, "")
		if err != nil {
			return err
		}
		answer.Conversations = append(answer.Conversations, mailThreadItem{ConversationItem: item, Thread: thread.Thread})
		states[item.ConversationID] = thread.Thread
	}
	return printOutput(cmd, answer, func(any) string {
		return formatMailThreadsWith(&awid.ConversationsResponse{Conversations: threads}, states, h.selection.Origin)
	})
}

// runEvents is `events stream` for the held person: the events among the
// lines of their mail.
func (h *heldMail) runEvents(ctx context.Context, lines *eventOutput, asJSON, keepalive bool, out, errOut io.Writer) error {
	return h.follow(ctx, "", false, nil, func(line heldLine) error {
		switch {
		case line.Type == "keepalive" && keepalive:
			lines.keepalive()
			return lines.failed()
		case line.event == nil:
			return nil
		case asJSON:
			return lines.line(line.raw)
		}
		output, diagnostic := &eventTextWriter{Writer: out}, &eventTextWriter{Writer: errOut}
		writeEventText(output, diagnostic, line.event)
		return errors.Join(output.err, diagnostic.err)
	})
}

// runHeld is the sync of a held person: the service's lines out, and of the
// lines in, a sync op opens the stream again and a send is refused
// (mailSync.send).
func (s *mailSync) runHeld(ctx context.Context, in io.Reader, since string, keepalive bool) error {
	ctx, cancel := context.WithCancel(ctx)
	sends, answered := make(chan syncOp, 64), make(chan struct{})
	started := false
	defer func() {
		cancel()
		if started {
			<-answered
		}
	}()
	return s.service.follow(ctx, since, true, s.asked, func(line heldLine) error {
		if line.Type == "keepalive" {
			if keepalive {
				s.lines.keepalive()
			}
			return s.failed()
		}
		s.emit(line.raw)
		if line.Type == "ready" {
			// The lines in are read once the stream is open: a refusal is this
			// command's answer also when its stdin is closed already.
			started = true
			go s.readLines(ctx, in, sends)
			go func() {
				defer close(answered)
				s.answerSends(ctx, sends)
				// stdin closed, and every send that it gave is answered.
				cancel()
			}()
		}
		return s.failed()
	})
}

// codeNeedsBrowser is why nothing here acts as a person whose key their
// service holds.
const codeNeedsBrowser = "needs_browser"

// errNeedsBrowser is a send of a person whose key their service holds.
var errNeedsBrowser = refuse(codeNeedsBrowser, "the service holds your key, so nothing on this computer can send as you, and nothing was sent; write it in your browser, signed in to the service")

// connected is `team connect` for the held person, whom the service connects
// itself: whether it has.
func (h *heldMail) connected(ctx context.Context) (connectOutput, error) {
	out := connectOutput{Status: "connected", TeamID: h.team, AwebURL: h.selection.Origin, StableID: h.person.ID}
	open, stop := context.WithCancel(ctx)
	defer stop()
	h.asks = nil // Connected or not is no question of reading here.
	yes := errors.New("the service reads the person's mail")
	err := h.stream(open, "", false, func(line heldLine) error {
		if line.Type == "error" {
			return nil
		}
		return yes
	})
	if errors.Is(err, yes) {
		return out, nil
	}
	if errors.Is(err, errHeldMailCut) {
		err = heldRefusal(founderauth.HeldMailEnded(h.selection, h.team, "mail_unavailable"))
	}
	var refused *founderauth.Error
	if errors.As(err, &refused) && refused.Code == codeReadingNotAllowed {
		// The service says so only of a team whose mail it reads.
		return out, nil
	}
	if !errors.As(err, &refused) || refused.Code != "team_membership_missing" {
		return connectOutput{}, err
	}
	// The mail of a team is refused so to a member too, until they are
	// connected.
	if err := h.ask(ctx, func(p *founderauth.Profile) error {
		_, _, err := p.HeldMembership(ctx, h.team)
		return err
	}); err != nil {
		return connectOutput{}, err
	}
	return connectOutput{}, refuse("not_connected_yet", "you are a member of %s and the service has not connected you to its mail yet. It does that itself, and nothing on this computer can: run the same command again in a minute.", h.team)
}

func formatHeldConnected(v any) string {
	return fmt.Sprintf("You are connected to %s. The service, which holds your key, did it: nothing is left to do here.\n", v.(connectOutput).TeamID)
}
