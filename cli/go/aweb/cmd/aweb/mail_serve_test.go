package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// startMailServe runs one `aweb mail serve` for the test, and gives its socket.
func startMailServe(t *testing.T, maxReaders int) string {
	t.Helper()
	// A socket's path is short: the test's own directory may be too long.
	dir, err := os.MkdirTemp("/tmp", "aweb-serve")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "reader.sock")
	ctx, stop := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- serveMail(ctx, socket, maxReaders) }()
	t.Cleanup(func() {
		stop()
		select {
		case err := <-ended:
			if err != nil {
				t.Errorf("mail serve ended with %v", err)
			}
		case <-time.After(30 * time.Second):
			t.Error("mail serve did not end")
		}
	})
	for limit := time.Now().Add(10 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if conn, err := net.Dial("unix", socket); err == nil {
			conn.Close()
			return socket
		}
		if time.Now().After(limit) {
			t.Fatal("mail serve does not listen")
		}
	}
}

// ask opens a connection with request, and gives the lines that come.
func ask(t *testing.T, socket string, request map[string]any) *syncRun {
	t.Helper()
	conn, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	run := &syncRun{t: t, in: conn, lines: make(chan map[string]any, 4096), stderr: &syncBuffer{}}
	go func() {
		defer close(run.lines)
		scanner := bufio.NewScanner(conn)
		scanner.Buffer(make([]byte, 0, 1<<20), 16<<20)
		for scanner.Scan() {
			var line map[string]any
			if err := json.Unmarshal(scanner.Bytes(), &line); err != nil {
				t.Errorf("a line out is not JSON: %q", scanner.Text())
				return
			}
			run.lines <- line
		}
	}()
	line, _ := json.Marshal(request)
	run.write(string(line))
	return run
}

// answers is every line of a connection that the reader closes.
func (r *syncRun) answers() []map[string]any {
	r.t.Helper()
	var all []map[string]any
	limit := time.After(45 * time.Second)
	for {
		select {
		case line, open := <-r.lines:
			if !open {
				return all
			}
			all = append(all, line)
		case <-limit:
			r.t.Fatalf("the connection did not close; its lines: %v", all)
		}
	}
}

func without(lines []map[string]any, kind string) []map[string]any {
	return slices.DeleteFunc(slices.Clone(lines), lineIs(kind))
}

// One process reads for two people at once, each under their own grant
// (docs/mail-and-chat.md, "The same copy from a service"): each connection has
// that person's lines and no other's, as their own `aweb mail sync` prints
// them; one thread reads as their own `aweb mail show` does; and nothing is
// written to disk. Real service and registry.
func TestMailServeReadsForTwoPeopleAtOnce(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	every := mailSyncEvery
	mailSyncEvery = 200 * time.Millisecond
	t.Cleanup(func() { mailSyncEvery = every })

	w := newFoundedWorld(t, ctx)
	founder, teamID, run := w.mailing(t, ctx)
	resolver, base := w.stack.TXTResolver(), w.stack.ServerURL
	invited, err := inviteToTeam(ctx, teamInviteRequest{
		Recipient: w.person.Person.StableID, HumanDomain: w.person.Domain, Team: teamID, Name: "bob",
	}, resolver, founderTeamController(w.home, resolver))
	if err != nil {
		t.Fatalf("invite: %v", err)
	}
	if _, err := executeTeamJoin(ctx, personTerminal(w.person), invited.Invitation, resolver); err != nil {
		t.Fatalf("Bob joins: %v", err)
	}
	if _, err := executePersonConnect(ctx, personTerminal(w.person), base, teamID, resolver); err != nil {
		t.Fatalf("Bob connects: %v", err)
	}
	asBob := []string{"--team", teamID, "--human", w.person.Person.StableID, "--human-domain", w.person.Domain}
	asFounder := []string{"--team", teamID, "--human", founder.ID, "--human-domain", founder.Domain}
	sends := func(args ...string) (messageID, conversationID string) {
		t.Helper()
		out := run(args...)
		var answer struct {
			MessageID      string `json:"message_id"`
			ConversationID string `json:"conversation_id"`
		}
		if err := json.Unmarshal(out.stdout, &answer); err != nil || out.exit != 0 {
			t.Fatalf("%v: exit %d, %s %s", args, out.exit, out.stdout, out.stderr)
		}
		return answer.MessageID, answer.ConversationID
	}
	a1, threadA := sends(append([]string{"mail", "send", "--to", "founder", "--subject", "First matter", "--body", "From Bob"}, asBob...)...)
	a2, _ := sends(append([]string{"mail", "reply", a1, "--body", "From the founder"}, asFounder...)...)
	a3, _ := sends(append([]string{"mail", "reply", a2, "--body", "Again, from Bob"}, asBob...)...)
	b1, threadB := sends(append([]string{"mail", "send", "--to", "bob", "--subject", "Second matter", "--body", "The founder asks"}, asFounder...)...)

	founderSeat, revokeFounder := mintReadingSeat(t, ctx, founder.ID, founder.Domain, "founder", teamID)
	bobSeat, _ := mintReadingSeat(t, ctx, w.person.Person.StableID, w.person.Domain, "bob", teamID)
	socket := startMailServe(t, mailServeMaxReaders)
	home, _ := os.UserHomeDir()
	pins, _ := defaultKnownAgentsPathUnder(home)

	// ---- two streams at once, each that person's own ----
	mine := startMailSync(t, asFounder...)
	want := mine.until("the founder's own synced line", lineIs("synced"))
	mine.ends()
	before, _ := os.ReadFile(pins)
	streams := map[string]*syncRun{}
	for name, seat := range map[string]map[string]any{"founder": founderSeat, "bob": bobSeat} {
		streams[name] = ask(t, socket, map[string]any{"v": 1, "op": "sync", "seat": seat})
	}
	got := map[string][]map[string]any{}
	for name, stream := range streams {
		got[name] = stream.until("the synced line of "+name, lineIs("synced"))
		// Both are in both threads.
		if shapes := shape(without(got[name], "state")); !slices.Equal(shapes, shape(want)) || len(shapes) != 9 {
			t.Fatalf("%s's stream printed\n%v\nthe founder's own sync printed\n%v", name, shapes, shape(want))
		}
	}
	for _, id := range []string{a1, a2, a3, b1} {
		if served, own := mailOf(t, got["founder"], id), mailOf(t, want, id); !reflect.DeepEqual(served, own) {
			t.Fatalf("the founder's mail %s served\n%v\ntheir own\n%v", id, served, own)
		}
	}
	if own := mailOf(t, got["bob"], a2); own["verification_status"] != string(awid.Verified) || own["to_did"] == mailOf(t, got["bob"], a1)["to_did"] {
		t.Fatalf("the founder's mail at Bob's: %v", own)
	}
	// Each reader says what it learned of its senders, before the synced line.
	lines := got["founder"]
	state := lines[slices.IndexFunc(lines, lineIs("state"))]["state"]
	if at := slices.IndexFunc(lines, lineIs("state")); at != len(lines)-2 {
		t.Fatalf("the state line is line %d of %v", at, shape(lines))
	}
	if after, _ := os.ReadFile(pins); len(before) == 0 || string(after) != string(before) {
		t.Fatal("the reader wrote the user's trust pins")
	}

	// ---- a mail that comes in reaches both, on the open connections ----
	for name := range streams {
		streams[name].until(name+"'s open stream", lineIs("connected"))
	}
	b2, _ := sends(append([]string{"mail", "reply", b1, "--body", "Bob answers"}, asBob...)...)
	arrived := func(line map[string]any) bool {
		mail, _ := line["mail"].(map[string]any)
		return line["type"] == "mail" && mail["message_id"] == b2
	}
	streams["founder"].until("the new mail at the founder's", arrived)
	streams["bob"].until("the person's own new mail at Bob's", arrived)

	// ---- a next connection starts from the state and the cursor ----
	cursor, _ := lines[len(lines)-1]["cursor"].(string)
	next := ask(t, socket, map[string]any{"v": 1, "op": "sync", "seat": founderSeat, "since": cursor, "state": []any{state}})
	resumed := next.until("the synced line after the cursor", lineIs("synced"))
	if shapes := shape(resumed); slices.Contains(shapes, "replay") || slices.Contains(shapes, "state") || !slices.Contains(shapes, "mail "+b2) {
		t.Fatalf("resumed with the state and the cursor: %v", shapes)
	}
	next.in.Close()

	// ---- the first catch-up's window ----
	window := func(recent int) []map[string]any {
		t.Helper()
		run := ask(t, socket, map[string]any{"v": 1, "op": "sync", "seat": bobSeat, "recent": recent})
		defer run.in.Close()
		return without(run.until("the synced line of the window", lineIs("synced")), "state")
	}
	if shapes := shape(window(1)); !slices.Equal(shapes, []string{"ready", "replay", "thread " + threadB, "mail " + b2, "thread " + threadA, "mail " + a3, "synced"}) {
		t.Fatalf("recent 1: %v", shapes)
	}
	for recent, more := range map[int]bool{0: true, 1: true, 2: true, 3: false} {
		for _, line := range window(recent) {
			thread, _ := line["thread"].(map[string]any)
			if line["type"] != "thread" || thread["conversation_id"] != threadA {
				continue
			}
			if has, _ := line["has_more"].(bool); has != more || thread["title"] != "First matter" {
				t.Fatalf("recent %d: the line of a thread of 3 mails is %v", recent, line)
			}
		}
	}

	// ---- one thread ----
	showTo := func(seat, request map[string]any) map[string]any {
		t.Helper()
		request["v"], request["op"], request["seat"] = 1, "show", seat
		all := without(ask(t, socket, request).answers(), "state")
		if len(all) != 1 {
			t.Fatalf("show %v answered %v", request, all)
		}
		return all[0]
	}
	show := func(request map[string]any) map[string]any { t.Helper(); return showTo(founderSeat, request) }
	for name, person := range map[string]struct {
		seat map[string]any
		own  []string
	}{"founder": {founderSeat, asFounder}, "bob": {bobSeat, asBob}} {
		own := run(append([]string{"mail", "show", "--conversation-id", threadA, "--newest", "2", "--json"}, person.own...)...)
		var want map[string]any
		if err := json.Unmarshal(own.stdout, &want); err != nil {
			t.Fatalf("%s's own read: %v, %s", name, err, own.stderr)
		}
		if served := showTo(person.seat, map[string]any{"conversation_id": threadA, "newest": 2}); !reflect.DeepEqual(served, want) || served["has_more"] != true {
			t.Fatalf("one thread served to %s\n%v\nas they read it\n%v", name, served, want)
		}
	}
	older := show(map[string]any{"conversation_id": threadA, "newest": 2, "before": a2})
	messages, _ := older["messages"].([]any)
	if len(messages) != 1 || messages[0].(map[string]any)["message_id"] != a1 || older["has_more"] == true {
		t.Fatalf("the mail before %s: %v", a2, older)
	}
	if elsewhere := show(map[string]any{"conversation_id": threadA, "before": b1}); elsewhere["type"] != "error" || elsewhere["code"] != codeMailNotInThread {
		t.Fatalf("before a mail of another thread: %v", elsewhere)
	}
	if unknown := show(map[string]any{"conversation_id": "00000000-0000-4000-8000-000000000000"}); unknown["type"] != "error" || unknown["code"] == codeBadRequest {
		t.Fatalf("an unknown thread: %v", unknown)
	}

	// ---- marking read ----
	acked := ask(t, socket, map[string]any{"v": 1, "op": "ack", "seat": founderSeat, "message_id": a3}).answers()
	if answer := acked[len(acked)-1]; answer["message_id"] != a3 || answer["type"] == "error" {
		t.Fatalf("ack answered %v", acked)
	}

	// ---- the grant is renewed on the open connection, then ends ----
	bobAgain, _ := mintReadingSeat(t, ctx, w.person.Person.StableID, w.person.Domain, "bob", teamID)
	line, _ := json.Marshal(map[string]any{"op": "seat", "seat": bobAgain})
	streams["founder"].write(string(line))
	if refused := streams["founder"].until("the refusal of another person's seat", lineIs("error")); refused[len(refused)-1]["code"] != codeBadSeat {
		t.Fatalf("another person's seat: %v", refused[len(refused)-1])
	}
	founderAgain, revokeAgain := mintReadingSeat(t, ctx, founder.ID, founder.Domain, "founder", teamID)
	line, _ = json.Marshal(map[string]any{"op": "seat", "seat": founderAgain})
	streams["founder"].write(string(line))
	streams["founder"].write(`{"op":"sync"}`)
	streams["founder"].until("a catch-up under the new grant", lineIs("synced"))
	revokeFounder()
	streams["founder"].write(`{"op":"sync"}`)
	if after := streams["founder"].until("a catch-up after the first grant's end", lineIs("synced")); slices.ContainsFunc(after, lineIs("error")) {
		t.Fatalf("the end of the replaced grant reached the stream: %v", after)
	}
	// The end of the grant that it has now, however soon after the renewal,
	// is the last line.
	revokeAgain()
	streams["founder"].write(`{"op":"sync"}`)
	ended := streams["founder"].answers()
	if last := ended[len(ended)-1]; last["type"] != "error" || last["reason"] != "grant_revoked" || slices.ContainsFunc(ended[:len(ended)-1], lineIs("error")) {
		t.Fatalf("the stream after its grant was revoked: %v", ended)
	}
	if refused := ask(t, socket, map[string]any{"v": 1, "op": "sync", "seat": founderAgain}).answers(); refused[len(refused)-1]["reason"] != "grant_revoked" {
		t.Fatalf("a stream under a revoked grant: %v", refused)
	}
	// Bob's stream is untouched by it.
	streams["bob"].write(`{"op":"sync"}`)
	streams["bob"].until("Bob's catch-up after the founder's grant ended", lineIs("synced"))

	status := ask(t, socket, map[string]any{"v": 1, "op": "status"}).answers()
	if len(status) != 1 || status[0]["type"] != "status" || status[0]["readers"].(float64) < 1 || status[0]["max_readers"] != float64(mailServeMaxReaders) {
		t.Fatalf("status: %v", status)
	}
}

// Many connections at once take exactly the places there are, and one that is
// refused is never counted, not for a moment either.
func TestMailServeCountsOnlyThePlacesItGives(t *testing.T) {
	p := &mailServer{maxReaders: 7}
	for range 2000 {
		var taken atomic.Int64
		var all sync.WaitGroup
		for range 40 {
			all.Go(func() {
				if p.reserve() {
					taken.Add(1)
				}
				if counted := p.readers.Load(); counted > p.maxReaders {
					t.Errorf("%d places of %d", counted, p.maxReaders)
				}
			})
		}
		all.Wait()
		if taken.Load() != p.maxReaders || t.Failed() {
			t.Fatalf("%d connections took a place of %d", taken.Load(), p.maxReaders)
		}
		p.readers.Store(0)
	}
}

// A process that serves as many sync connections as it takes says so to the
// next one, which asks another process; it still answers one-thread reads, and
// a stream that ends makes room.
func TestMailServeRefusesASyncAboveItsCap(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	founder, teamID, _ := w.mailing(t, ctx)
	seat, _ := mintReadingSeat(t, ctx, founder.ID, founder.Domain, "founder", teamID)
	socket := startMailServe(t, 1)
	sync := map[string]any{"v": 1, "op": "sync", "seat": seat}
	first := ask(t, socket, sync)
	first.until("the first stream's synced line", lineIs("synced"))
	if refused := ask(t, socket, sync).answers(); len(refused) != 1 || refused[0]["code"] != codeReadersFull {
		t.Fatalf("a second stream of a process that takes one: %v", refused)
	}
	shown := ask(t, socket, map[string]any{"v": 1, "op": "show", "seat": seat, "conversation_id": "00000000-0000-4000-8000-000000000000"}).answers()
	if len(shown) != 1 || shown[0]["code"] == codeReadersFull {
		t.Fatalf("a one-thread read beside a full process: %v", shown)
	}
	first.in.Close()
	for limit := time.Now().Add(30 * time.Second); ; {
		status := ask(t, socket, map[string]any{"v": 1, "op": "status"}).answers()
		if len(status) != 1 || status[0]["max_readers"] != 1.0 {
			t.Fatalf("status: %v", status)
		}
		if status[0]["readers"] == 0.0 {
			break
		}
		if time.Now().After(limit) {
			t.Fatal("the place of a stream that ended was not freed")
		}
	}
	next := ask(t, socket, sync)
	next.until("the synced line of the next stream", lineIs("synced"))
	next.in.Close()
}

// A service renews a grant before it ends. The streams that are open under the
// first one are closed by the server when that one expires, long after the
// renewal: the reader opens them again under the grant it has, and a mail that
// comes in after it still arrives.
func TestMailServeOutlivesARenewedGrant(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w, agent, _, _ := personAndHelper(t, ctx)
	previous := teamServiceResolver
	teamServiceResolver = w.op.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = previous })
	to := w.person.Person.StableID
	// The shortest that the server mints.
	const life = 60 * time.Second
	began := time.Now()
	short, _ := mintReadingSeatFor(t, ctx, to, w.person.Domain, "person", w.op.teamID, int(life/time.Second))
	next, _ := mintReadingSeat(t, ctx, to, w.person.Domain, "person", w.op.teamID)
	stream := ask(t, startMailServe(t, mailServeMaxReaders), map[string]any{"v": 1, "op": "sync", "seat": short})
	stream.until("the synced line", lineIs("synced"))
	stream.until("the open stream", lineIs("connected"))
	line, _ := json.Marshal(map[string]any{"op": "seat", "seat": next})
	stream.write(string(line))

	// The second connected line is the event stream open again.
	stream.limit = 2 * life
	again := stream.until("the stream open again after the first grant's end", lineIs("connected"))
	if time.Since(began) < life {
		t.Fatalf("the stream opened again before the first grant ended: %v", again)
	}
	mail := agent("send", "--to-did", to, "--subject", "After", "--body", "The first grant has ended.").thread(t)
	arrived := stream.until("the mail after the first grant's end", func(line map[string]any) bool {
		got, _ := line["mail"].(map[string]any)
		return line["type"] == "mail" && got["message_id"] == mail.MessageID
	})
	if slices.ContainsFunc(append(again, arrived...), lineIs("error")) {
		t.Fatalf("the end of the replaced grant is an error of the stream: %v", append(again, arrived...))
	}
}

// What a request may not say is one error line, and the connection closes. No
// service is asked anything.
func TestMailServeRefusesABadRequest(t *testing.T) {
	socket := startMailServe(t, mailServeMaxReaders)
	for name, request := range map[string]string{
		"no JSON":                      `sync`,
		"another version":              `{"v":2,"op":"status"}`,
		"no op":                        `{"v":1}`,
		"an unknown field":             `{"v":1,"op":"status","who":"me"}`,
		"a field twice":                `{"v":1,"op":"status","op":"sync"}`,
		"a seat with status":           `{"v":1,"op":"status","seat":{}}`,
		"a sync with no seat":          `{"v":1,"op":"sync"}`,
		"a window after a cursor":      `{"v":1,"op":"sync","seat":{},"since":"s4.x","recent":1}`,
		"a window that is too large":   `{"v":1,"op":"sync","seat":{},"recent":51}`,
		"a show with a cursor":         `{"v":1,"op":"show","seat":{},"since":"s4.x","conversation_id":"00000000-0000-4000-8000-000000000000"}`,
		"a show of no thread":          `{"v":1,"op":"show","seat":{}}`,
		"more mails than a show gives": `{"v":1,"op":"show","seat":{},"newest":501,"conversation_id":"00000000-0000-4000-8000-000000000000"}`,
		"an ack of no mail":            `{"v":1,"op":"ack","seat":{}}`,
		"a sync that names a thread":   `{"v":1,"op":"sync","seat":{},"conversation_id":"00000000-0000-4000-8000-000000000000"}`,
	} {
		t.Run(name, func(t *testing.T) {
			conn, err := net.Dial("unix", socket)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			fmt.Fprintln(conn, request)
			run := &syncRun{t: t, in: conn, lines: make(chan map[string]any, 8), stderr: &syncBuffer{}}
			go func() {
				defer close(run.lines)
				for scanner := bufio.NewScanner(conn); scanner.Scan(); {
					var line map[string]any
					_ = json.Unmarshal(scanner.Bytes(), &line)
					run.lines <- line
				}
			}()
			if answer := run.answers(); len(answer) != 1 || answer[0]["code"] != codeBadRequest {
				t.Fatalf("%s answered %v", request, answer)
			}
		})
	}
	seat := map[string]any{"v": 1, "grant_id": "g"}
	if answer := ask(t, socket, map[string]any{"v": 1, "op": "sync", "seat": seat}).answers(); len(answer) != 1 || answer[0]["code"] != codeBadSeat {
		t.Fatalf("an incomplete seat answered %v", answer)
	}
}

// A connection that gives no request, and one that takes no line, end by
// themselves: neither holds the reader's memory for longer.
func TestMailServeEndsASilentConnection(t *testing.T) {
	wait := mailServeRequestWait
	mailServeRequestWait = 100 * time.Millisecond
	t.Cleanup(func() { mailServeRequestWait = wait })
	conn, err := net.Dial("unix", startMailServe(t, mailServeMaxReaders))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	run := &syncRun{t: t, in: conn, lines: make(chan map[string]any, 8), stderr: &syncBuffer{}}
	go func() {
		defer close(run.lines)
		for scanner := bufio.NewScanner(conn); scanner.Scan(); {
			var line map[string]any
			_ = json.Unmarshal(scanner.Bytes(), &line)
			run.lines <- line
		}
	}()
	if answer := run.answers(); len(answer) != 1 || answer[0]["code"] != codeBadRequest {
		t.Fatalf("a silent connection answered %v", answer)
	}

	write := mailServeWriteWait
	mailServeWriteWait = 100 * time.Millisecond
	t.Cleanup(func() { mailServeWriteWait = write })
	ours, theirs := net.Pipe()
	defer theirs.Close()
	defer ours.Close()
	if _, err := (&deadlineWriter{conn: ours}).Write([]byte("a line that nobody takes\n")); !os.IsTimeout(err) {
		t.Fatalf("a write that nobody takes: %v", err)
	}
}

// A person's grant reads a thread's parent as the person does: the agent's
// parent line is checked as another's, not as the reader's own. And the reader
// connects where it is told to, while what is signed names the service.
func TestMailServeReadsAThreadsParentAsThePerson(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w, agent, person, _ := personAndHelper(t, ctx)
	previous := teamServiceResolver
	teamServiceResolver = w.op.stack.TXTResolver()
	t.Cleanup(func() { teamServiceResolver = previous })
	to := w.person.Person.StableID
	parent := agent("send", "--to-did", to, "--subject", "Parent", "--body", "Top.").thread(t).ConversationID
	child := agent("send", "--to-did", to, "--subject", "Child", "--body", "Work starts.", "--parent", parent).thread(t).ConversationID
	if got := person("show", "--conversation-id", child).thread(t).Thread.ParentConversationID; got != parent {
		t.Fatalf("the person reads parent %q; want %q", got, parent)
	}

	seat, _ := mintReadingSeat(t, ctx, to, w.person.Domain, "person", w.op.teamID)
	service, err := url.Parse(seat["aweb_url"].(string))
	if err != nil {
		t.Fatal(err)
	}
	var through atomic.Int64
	proxy := httptest.NewServer(&httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		through.Add(1)
		if r.In.Host != service.Host {
			t.Errorf("the reader named the host %q, not the service's", r.In.Host)
		}
		r.SetURL(&url.URL{Scheme: service.Scheme, Host: service.Host})
		r.Out.Host = r.In.Host
	}})
	t.Cleanup(proxy.Close)
	request := map[string]any{"v": 1, "op": "show", "seat": seat, "conversation_id": child, "connect_url": proxy.URL}
	answer := without(ask(t, startMailServe(t, mailServeMaxReaders), request).answers(), "state")
	if len(answer) != 1 {
		t.Fatalf("show answered %v", answer)
	}
	if thread, _ := answer[0]["thread"].(map[string]any); thread["parent_conversation_id"] != parent {
		t.Fatalf("the grant's reader reads the thread as %v; want parent %s", answer[0]["thread"], parent)
	}
	if through.Load() == 0 {
		t.Fatal("no request went to connect_url")
	}
}
