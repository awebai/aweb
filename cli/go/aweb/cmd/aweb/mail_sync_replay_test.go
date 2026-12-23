package main

import (
	"context"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// mailSyncWorld is a founded world behind the fault proxy, with its founder's
// sync arguments and the helper agent who mails the founder.
type mailSyncWorld struct {
	w         foundedWorld
	proxy     *mailSyncFaults
	asFounder []string
	founder   string
	agent     func(args ...string) commandRun
}

func newMailSyncWorld(t *testing.T, ctx context.Context) mailSyncWorld {
	t.Helper()
	proxy := &mailSyncFaults{}
	origin := proxy.serve(t)
	w := newFoundedWorld(t, ctx, "AW_COMMAND_SERVER_PUBLIC_ORIGIN="+strings.Replace(origin, "127.0.0.1", "localhost", 1))
	proxy.backend = strings.TrimSuffix(w.stack.ServerListenerURL, "/api")
	founder, team, run := w.mailing(t, ctx)
	return mailSyncWorld{
		w: w, proxy: proxy, founder: founder.ID,
		asFounder: []string{"--team", team, "--human", founder.ID, "--human-domain", founder.Domain},
		agent:     helperAgent(t, ctx, w, founder, team, run),
	}
}

func (m mailSyncWorld) send(t *testing.T, subject, body string) threadRun {
	t.Helper()
	return m.agent("send", "--to-did", m.founder, "--subject", subject, "--body", body).thread(t)
}

func mailSyncIsMail(messageID string) func(map[string]any) bool {
	return func(line map[string]any) bool {
		mail, _ := line["mail"].(map[string]any)
		return line["type"] == "mail" && mail["message_id"] == messageID
	}
}

func mailSyncIsType(kind string) func(map[string]any) bool {
	return func(line map[string]any) bool { return line["type"] == kind }
}

// mailSyncPrinted counts the mail lines of each message in lines.
func mailSyncPrinted(lines []map[string]any) map[string]int {
	printed := map[string]int{}
	for _, line := range lines {
		if mail, _ := line["mail"].(map[string]any); line["type"] == "mail" {
			id, _ := mail["message_id"].(string)
			printed[id]++
		}
	}
	return printed
}

// The change watch loses no mail when its stream drops: it opens the stream
// again from its cursor, and each mail sent meanwhile is printed once, with
// no replay.
func TestMailSyncLosesNoMailWhenItsStreamDrops(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	m := newMailSyncWorld(t, ctx)
	run := startMailSyncRun(t, ctx, m.asFounder...)
	run.until("first synced line", mailSyncIsType("synced"))
	before := m.send(t, "Before the drop", "Mail before the drop.")
	run.until("mail line before the drop", mailSyncIsMail(before.MessageID))
	run.until("synced line after it", mailSyncIsType("synced"))

	opened := m.proxy.opened.Load()
	m.proxy.cut()
	during := []threadRun{
		m.send(t, "During the drop", "Mail while the stream is down."),
		m.send(t, "Also during the drop", "More mail while the stream is down."),
	}
	m.proxy.down.Store(false)
	for _, sent := range during {
		run.until("mail line sent during the drop", mailSyncIsMail(sent.MessageID))
	}
	run.until("synced line after them", mailSyncIsType("synced"))
	lines := append(slices.Clone(run.seen), run.end()...)
	if m.proxy.opened.Load() <= opened {
		t.Fatalf("the stream was not opened again after the drop")
	}
	printed := mailSyncPrinted(lines)
	for _, sent := range append([]threadRun{before}, during...) {
		if printed[sent.MessageID] != 1 {
			t.Fatalf("mail %s was printed %d times; lines: %v", sent.MessageID, printed[sent.MessageID], lines)
		}
	}
	// One replay: the start without a cursor, before its first synced line.
	if replays := slices.IndexFunc(lines, mailSyncIsType("replay")); replays < 0 || replays > slices.IndexFunc(lines, mailSyncIsType("synced")) {
		t.Fatalf("the start without a cursor printed no replay line before its first synced line: %v", lines)
	}
	if count := len(slices.DeleteFunc(slices.Clone(lines), func(line map[string]any) bool { return line["type"] != "replay" })); count != 1 {
		t.Fatalf("%d replay lines; want the start's one: %v", count, lines)
	}
}

// A cursor that the service no longer serves, its change rows older than the
// retention, is answered by a replay: the replay line, then every mail of
// the person's threads, once each, then a synced line with a new cursor.
func TestMailSyncReplaysWhenItsCursorIsNoLongerServed(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	m := newMailSyncWorld(t, ctx)
	first := m.send(t, "Before the cursor", "The first mail.")
	run := startMailSyncRun(t, ctx, m.asFounder...)
	cursor := ""
	for _, line := range run.until("mail line of the first mail", mailSyncIsMail(first.MessageID)) {
		if line["type"] == "synced" {
			cursor, _ = line["cursor"].(string)
		}
	}
	synced := run.until("synced line after it", mailSyncIsType("synced"))
	cursor, _ = synced[len(synced)-1]["cursor"].(string)
	run.end()
	later := m.send(t, "After the cursor", "A mail after the cursor.")

	// Every change row of this stack's disposable database is aged past the
	// retention, as a week without a start would leave them.
	if host := os.Getenv("PGHOST"); !isLoopbackHost(host) || !strings.HasPrefix(m.w.stack.Database, "aw_command_") {
		t.Fatalf("aging change rows requires the disposable loopback database, PGHOST=%q", host)
	}
	age := exec.CommandContext(ctx, "psql", "-X", "-qAt", "-d", m.w.stack.Database, "-v", "ON_ERROR_STOP=1",
		"-c", "UPDATE aweb.recipient_changes SET created_at = created_at - interval '8 days'")
	if out, err := age.CombinedOutput(); err != nil {
		t.Fatalf("age the change rows: %v: %s", err, out)
	}

	again := startMailSyncRun(t, ctx, append(m.asFounder, "--since", cursor)...)
	read := again.until("synced line after the replay", mailSyncIsType("synced"))
	again.end()
	replayAt := slices.IndexFunc(read, mailSyncIsType("replay"))
	if replayAt < 0 {
		t.Fatalf("a cursor whose changes are past the retention printed no replay line: %v", read)
	}
	printed := mailSyncPrinted(read[replayAt:])
	for _, sent := range []threadRun{first, later} {
		if printed[sent.MessageID] != 1 {
			t.Fatalf("the replay printed mail %s %d times; lines: %v", sent.MessageID, printed[sent.MessageID], read)
		}
	}
	if next, _ := read[len(read)-1]["cursor"].(string); next == "" || next == cursor {
		t.Fatalf("the replay ended with the synced line %v; want a new cursor", read[len(read)-1])
	}
}

// A read of one thread prints the watch's lines for its mail, oldest first,
// then a thread_read line with the thread; with newest, only the newest
// mails, and thread_read says that older mail exists. A read that fails says
// so with the thread.
func TestMailSyncReadsOneThreadAgain(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	m := newMailSyncWorld(t, ctx)
	opened := m.send(t, "Read again", "The first mail of the thread.")
	ids := []string{opened.MessageID}
	for _, body := range []string{"The second mail.", "The third mail."} {
		ids = append(ids, m.agent("send", "--conversation-id", opened.ConversationID, "--body", body).thread(t).MessageID)
	}
	run := startMailSyncRun(t, ctx, m.asFounder...)
	run.until("mail line of the last mail", mailSyncIsMail(ids[2]))
	run.until("synced line after it", mailSyncIsType("synced"))

	read := func(op string) []map[string]any {
		t.Helper()
		if _, err := run.write.Write([]byte(op + "\n")); err != nil {
			t.Fatal(err)
		}
		return run.until("end of the op "+op, func(line map[string]any) bool {
			return line["type"] == "thread_read" || line["type"] == "error" || line["type"] == "sent"
		})
	}
	mailsOf := func(lines []map[string]any) []string {
		var got []string
		for _, line := range lines {
			if mail, _ := line["mail"].(map[string]any); line["type"] == "mail" && mail["conversation_id"] == opened.ConversationID {
				id, _ := mail["message_id"].(string)
				got = append(got, id)
			}
		}
		return got
	}

	whole := read(`{"op":"read","conversation_id":"` + opened.ConversationID + `"}`)
	end := whole[len(whole)-1]
	if !slices.Equal(mailsOf(whole), ids) || end["type"] != "thread_read" || end["conversation_id"] != opened.ConversationID || end["older"] != false {
		t.Fatalf("the read of the whole thread printed %v; want its three mails in order and thread_read with older false", whole)
	}
	newest := read(`{"op":"read","conversation_id":"` + opened.ConversationID + `","newest":2}`)
	end = newest[len(newest)-1]
	if !slices.Equal(mailsOf(newest), ids[1:]) || end["type"] != "thread_read" || end["older"] != true {
		t.Fatalf("the read of the newest two printed %v; want the last two mails in order and thread_read with older true", newest)
	}
	for _, op := range []string{
		`{"op":"read","conversation_id":"` + opened.ConversationID + `","newest":0}`,
		`{"op":"read","conversation_id":"` + opened.ConversationID + `","newest":501}`,
		`{"op":"read","conversation_id":"` + opened.ConversationID + `","newest":null}`,
		`{"op":"sync","newest":null}`,
		`{"op":"read","conversation_id":"` + opened.ConversationID + `","id":"1"}`,
		`{"op":"read"}`,
	} {
		if refused := read(op); refused[len(refused)-1]["code"] != "bad_line" {
			t.Fatalf("the read %s printed %v; want bad_line", op, refused)
		}
	}
	// newest belongs to a read: a send that carries it is refused, and sends
	// nothing, so the same send without it is the first under its ID.
	keyed := "d1111111-2222-4333-8444-555555555555"
	send := `{"op":"send","id":"n","conversation_id":"` + opened.ConversationID + `","body":"Keyed.","message_id":"` + keyed + `"`
	for _, newest := range []string{"2", "null"} {
		if refused := read(send + `,"newest":` + newest + `}`); refused[len(refused)-1]["code"] != "bad_line" {
			t.Fatalf("a send with newest %s printed %v; want bad_line", newest, refused)
		}
	}
	if sent := read(send + `}`); sent[len(sent)-1]["type"] != "sent" || sent[len(sent)-1]["result"] != "sent" {
		t.Fatalf("the send after the refused one printed %v; want sent, the first under its ID", sent)
	}
	unknown := "c9999999-2222-4333-8444-555555555555"
	failed := read(`{"op":"read","conversation_id":"` + unknown + `"}`)
	if end := failed[len(failed)-1]; end["code"] != "read_failed" || end["conversation_id"] != unknown {
		t.Fatalf("the read of a thread the person is not in printed %v; want read_failed with the thread", failed)
	}
	run.end()
}

// A catch-up during a replay prints no synced line: a program takes the next
// synced line for the replay's end, which comes only when the watch has the
// whole history. The replay's synced line answers the catch-up too.
func TestMailSyncCatchUpDuringAReplayPrintsNoSyncedLine(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	m := newMailSyncWorld(t, ctx)
	first := m.send(t, "Before the replay", "The first mail.")
	run := startMailSyncRun(t, ctx, m.asFounder...)
	run.until("mail line of the first mail", mailSyncIsMail(first.MessageID))
	run.until("synced line after it", mailSyncIsType("synced"))

	// The stream drops, and the cursor that the watch opens it again from is
	// past the retention: a replay, whose read of the thread is held.
	stalled, release := m.proxy.stallThread(first.ConversationID)
	defer func() {
		if release != nil {
			release()
		}
	}()
	m.proxy.cut()
	during := m.send(t, "During the drop", "A mail while the stream is down.")
	if host := os.Getenv("PGHOST"); !isLoopbackHost(host) || !strings.HasPrefix(m.w.stack.Database, "aw_command_") {
		t.Fatalf("aging change rows requires the disposable loopback database, PGHOST=%q", host)
	}
	age := exec.CommandContext(ctx, "psql", "-X", "-qAt", "-d", m.w.stack.Database, "-v", "ON_ERROR_STOP=1",
		"-c", "UPDATE aweb.recipient_changes SET created_at = created_at - interval '8 days'")
	if out, err := age.CombinedOutput(); err != nil {
		t.Fatalf("age the change rows: %v: %s", err, out)
	}
	m.proxy.down.Store(false)
	run.until("replay line", mailSyncIsType("replay"))
	select {
	case <-stalled:
	case <-ctx.Done():
		t.Fatal("the replay did not read the thread")
	}
	replayAt := len(run.seen) - 1
	for _, op := range []string{`{"op":"sync"}`, `{"op":"send","id":"marker","to":"helper","subject":"Marker","body":"After the catch-up."}`} {
		if _, err := run.write.Write([]byte(op + "\n")); err != nil {
			t.Fatal(err)
		}
	}
	run.until("sent line of the marker", func(line map[string]any) bool { return line["type"] == "sent" && line["id"] == "marker" })
	if early := slices.IndexFunc(run.seen[replayAt:], mailSyncIsType("synced")); early >= 0 {
		t.Fatalf("a catch-up during the replay printed a synced line before the replay had the history: %v", run.seen[replayAt:])
	}
	release()
	release = nil
	run.until("the replay's synced line", mailSyncIsType("synced"))
	replayed := run.seen[replayAt:]
	if printed := mailSyncPrinted(replayed); printed[during.MessageID] != 1 || printed[first.MessageID] != 0 {
		t.Fatalf("the replay printed %v; want the mail sent during the drop once, and not the first, which this process printed", replayed)
	}
	run.end()
}
