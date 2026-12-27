package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// heldMailDoor is the hosted service's mail for its signed-in person, as this
// client meets it: the session's routes, over the reader that the service runs,
// `aweb mail serve`, which reads as the person from their grant seat at a real
// server and registry.
type heldMailDoor struct {
	t *testing.T
	// socket is the reader's, and seat the seat that reads as the person in
	// team.
	socket, team string
	seat         map[string]any
	mu           sync.Mutex
	// noScope: the sign-in was not given the scope to read.
	noScope bool
	// page, when set, is where the person has yet to let this computer read,
	// and asked counts the reads refused for it. Every second one fails.
	page  string
	asked int
	ended bool
	// open ends the open streams: with the session's last line, or cut.
	open map[chan bool]bool
	// last is the code of a session's last line, session_ended when empty.
	last string
	// streams are the queries that a stream was opened with.
	streams []string
}

// end ends the open streams: over says that the session did.
func (d *heldMailDoor) end(over bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.ended = d.ended || over
	for stream := range d.open {
		stream <- over
		delete(d.open, stream)
	}
}

func (d *heldMailDoor) opened() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.streams)
}

func (d *heldMailDoor) refuse(w http.ResponseWriter, status int, code string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"code": code})
}

// serve answers the session's mail routes and its end, and says whether the
// request was one of them.
func (d *heldMailDoor) serve(w http.ResponseWriter, r *http.Request) bool {
	session := "/api/v1/cli/sessions/" + hostedIssuerSession
	if r.Method == http.MethodDelete && r.URL.Path == session {
		d.end(true)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "{}")
		return true
	}
	rest, mail := strings.CutPrefix(r.URL.Path, session+"/teams/")
	team, what, _ := strings.Cut(rest, "/mail/")
	if !mail || what == "" {
		return false
	}
	d.mu.Lock()
	ended, noScope, page := d.ended, d.noScope, d.page
	if !ended && !noScope && team == d.team && page != "" {
		d.asked++
	}
	fails := d.asked%2 == 0
	d.mu.Unlock()
	switch {
	case ended:
		d.refuse(w, http.StatusNotFound, "session_gone")
		return true
	case noScope:
		d.refuse(w, http.StatusForbidden, "scope_missing")
		return true
	case team != d.team:
		d.refuse(w, http.StatusNotFound, "not_a_member")
		return true
	case page != "" && fails:
		d.refuse(w, http.StatusServiceUnavailable, "mail_unavailable")
		return true
	case page != "":
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(map[string]any{"code": "reading_not_allowed", "approve_url": page})
		return true
	}
	if thread, found := strings.CutPrefix(what, "threads/"); found && r.Method == http.MethodGet {
		newest, err := strconv.Atoi(r.URL.Query().Get("newest"))
		if err != nil {
			d.refuse(w, http.StatusUnprocessableEntity, "bad_request")
			return true
		}
		request := map[string]any{"op": "show", "conversation_id": thread, "newest": newest}
		if before := r.URL.Query().Get("before"); before != "" {
			request["before"] = before
		}
		conn, lines := d.read(request)
		defer conn.Close()
		for line := range lines {
			switch kindOf(line) {
			case "state":
			case "error":
				d.refuse(w, http.StatusNotFound, "not_found")
				return true
			default:
				_, _ = io.WriteString(w, line)
				return true
			}
		}
		d.refuse(w, http.StatusServiceUnavailable, "mail_unavailable")
		return true
	}
	if what == "stream" && r.Method == http.MethodGet {
		d.stream(w, r)
		return true
	}
	return false
}

// read gives the reader one request, and the lines that it answers.
func (d *heldMailDoor) read(request map[string]any) (net.Conn, <-chan string) {
	conn, err := net.Dial("unix", d.socket)
	if err != nil {
		d.t.Errorf("the reader: %v", err)
		none := make(chan string)
		close(none)
		return &net.TCPConn{}, none
	}
	request["v"], request["seat"] = 1, d.seat
	line, _ := json.Marshal(request)
	_, _ = conn.Write(append(line, '\n'))
	lines := make(chan string, 4096)
	go func() {
		defer close(lines)
		scanner := bufio.NewScanner(conn)
		scanner.Buffer(make([]byte, 0, 1<<20), 16<<20)
		for scanner.Scan() {
			lines <- scanner.Text()
		}
	}()
	return conn, lines
}

func kindOf(line string) string {
	var kind struct {
		Type string `json:"type"`
	}
	_ = json.Unmarshal([]byte(line), &kind)
	return kind.Type
}

func (d *heldMailDoor) stream(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	stop := make(chan bool, 1)
	d.mu.Lock()
	d.streams = append(d.streams, query.Encode())
	d.open[stop] = true
	d.mu.Unlock()
	defer func() {
		d.mu.Lock()
		defer d.mu.Unlock()
		delete(d.open, stop)
	}()
	request := map[string]any{"op": "sync", "keepalive": true}
	if since := query.Get("since"); since != "" {
		request["since"] = since
	}
	if query.Has("recent") {
		request["recent"], _ = strconv.Atoi(query.Get("recent"))
	}
	conn, lines := d.read(request)
	defer conn.Close()
	w.Header().Set("Content-Type", "text/event-stream")
	give := func(line string) {
		_, _ = fmt.Fprintf(w, "data: %s\n\n", line)
		w.(http.Flusher).Flush()
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case over := <-stop:
			if over {
				d.mu.Lock()
				code := d.last
				d.mu.Unlock()
				if code == "" {
					code = "session_ended"
				}
				give(`{"type":"error","code":"` + code + `"}`)
			}
			return
		case line, more := <-lines:
			if !more {
				return
			}
			if kindOf(line) != "state" {
				give(line)
			}
		}
	}
}

// A person whose key their service holds reads their mail on their own
// computer, where nothing can sign as them: what the service reads for them is
// what they see, from a person's terminal and from a program that names them,
// and no command here sends as them. Signing the computer out ends it.
func TestAPersonWhoseKeyTheServiceHoldsReadsTheirMailAndSendsNone(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	every := mailSyncEvery
	mailSyncEvery = 200 * time.Millisecond
	t.Cleanup(func() { mailSyncEvery = every })

	w := newFoundedWorld(t, ctx)
	founder, teamID, run := w.mailing(t, ctx)
	resolver, base := w.stack.TXTResolver(), w.stack.ServerURL
	bob := w.person.Person
	invited, err := inviteToTeam(ctx, teamInviteRequest{Recipient: bob.StableID, HumanDomain: w.person.Domain, Team: teamID, Name: "bob"}, resolver, founderTeamController(w.home, resolver))
	if err != nil {
		t.Fatalf("invite: %v", err)
	}
	if _, err := executeTeamJoin(ctx, personTerminal(w.person), invited.Invitation, resolver); err != nil {
		t.Fatalf("Bob joins: %v", err)
	}
	if _, err := executePersonConnect(ctx, personTerminal(w.person), base, teamID, resolver); err != nil {
		t.Fatalf("Bob connects: %v", err)
	}
	seat, _ := mintReadingSeat(t, ctx, bob.StableID, w.person.Domain, "bob", teamID)
	door := &heldMailDoor{t: t, team: teamID, seat: seat, socket: startMailServe(t), open: map[chan bool]bool{}}

	// The founder keeps her own client, on another computer as it were.
	hers := &personSelection{ID: founder.ID, Domain: founder.Domain, Show: &bytes.Buffer{}}
	personAt(hers)
	mail, err := personMessaging(ctx, hers, teamID, "write to Bob")
	if err != nil {
		t.Fatalf("the founder's client: %v", err)
	}
	defer mail.Close()

	// Bob signs in here, and his key is the service's.
	noHomeSelected(t)
	h := &heldPersonService{t: t, person: w.person, resolver: resolver, mail: door,
		organizations: []map[string]any{{"domain": w.domain, "registry_origin": bob.RegistryURL, "person_id": bob.StableID, "custody": "service", "admin_team_id": teamID, "teams": []string{teamID}}}}
	signInHeld(t, ctx, h)
	asBob := []string{"--human", bob.StableID, "--human-domain", w.person.Domain}
	decoded := func(what string, args ...string) map[string]any {
		t.Helper()
		out := run(args...)
		var answer map[string]any
		if err := json.Unmarshal(out.stdout, &answer); err != nil || out.exit != 0 {
			t.Fatalf("%s: exit %d, %s %s", what, out.exit, out.stdout, out.stderr)
		}
		return answer
	}
	sent := func(body, thread string) (messageID, conversationID string) {
		t.Helper()
		request := &awid.SendMessageRequest{ConversationID: thread, Body: body}
		if thread == "" {
			request.ToAlias, request.Subject = "bob", "First matter"
		}
		answer, err := mail.Client.SendMessage(ctx, request)
		if err != nil {
			t.Fatalf("the founder's mail: %v", err)
		}
		return answer.MessageID, answer.ConversationID
	}
	read := func(args ...string) (exit int, stdout, stderr string) {
		var out, errs bytes.Buffer
		exit = runCLI(args, &out, &errs)
		return exit, out.String(), errs.String()
	}
	first, thread := sent("One for Bob", "")

	// ---- the sign-in alone reads nothing: he lets this computer read ----
	allow := func(page string) {
		door.mu.Lock()
		defer door.mu.Unlock()
		door.page, door.asked = page, 0
	}
	asked := func() int {
		door.mu.Lock()
		defer door.mu.Unlock()
		return door.asked
	}
	page := h.origin + "/computers/0123/reading?team=crew"
	allow(page)
	// A program, or an agent's session, is told the page and not kept waiting.
	if exit, stdout, stderr := read("mail", "inbox"); exit == 0 || !strings.Contains(stdout+stderr, page) || asked() != 1 {
		t.Fatalf("a read that is not allowed: exit %d, %d requests, %s%s", exit, asked(), stdout, stderr)
	}
	// Whether he is connected asks him nothing.
	allow(page)
	if exit, stdout, stderr := read("team", "connect"); exit != 0 || !strings.Contains(stdout, "You are connected") {
		t.Fatalf("team connect before he allows the reading: exit %d, %s%s", exit, stdout, stderr)
	}
	atTerminal, poll := readerAtTerminal, heldReadingPoll
	readerAtTerminal, heldReadingPoll = func() error { return nil }, 20*time.Millisecond
	allow(page)
	waited := make(chan string, 1)
	go func() {
		exit, stdout, stderr := read("mail", "inbox", "--count-only")
		waited <- fmt.Sprintf("%d %s%s", exit, stdout, stderr)
	}()
	for deadline := time.Now().Add(30 * time.Second); asked() < 3; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the command at his terminal asked %d times", asked())
		}
	}
	allow("")
	if said := <-waited; !strings.HasPrefix(said, "0 1 unread message\n") || strings.Count(said, page) != 1 {
		t.Fatalf("the read that he allowed meanwhile: %s", said)
	}
	// A page anywhere else is not shown to him, nor waited for.
	allow("https://evil.example/computers/0123/reading")
	if exit, stdout, stderr := read("mail", "inbox"); exit == 0 || strings.Contains(stdout+stderr, "evil") || asked() != 1 {
		t.Fatalf("a page of another origin: exit %d, %d requests, %s%s", exit, asked(), stdout, stderr)
	}
	allow("")
	readerAtTerminal, heldReadingPoll = atTerminal, poll

	// ---- at the terminal, with nothing named: his one team ----
	for _, c := range []struct {
		args []string
		want []string
	}{
		{[]string{"mail", "inbox", "--count-only"}, []string{"1 unread message\n"}},
		{[]string{"mail", "threads"}, []string{"First matter", "1 unread", "in your browser, at " + h.origin}},
		{[]string{"mail", "threads", "--state"}, []string{"First matter"}},
		{[]string{"mail", "inbox"}, []string{"1 new message", "One for Bob", "in your browser, at " + h.origin}},
		// Reading marks nothing read: it is there again.
		{[]string{"mail", "inbox"}, []string{"1 new message", "One for Bob"}},
		{[]string{"mail", "show", "--conversation-id", thread}, []string{"One for Bob", "in your browser, at " + h.origin}},
		{[]string{"team", "connect"}, []string{"You are connected to " + teamID}},
	} {
		exit, stdout, stderr := read(c.args...)
		for _, want := range c.want {
			if exit != 0 || !strings.Contains(stdout, want) {
				t.Errorf("%v: exit %d, no %q in\n%s%s", c.args, exit, want, stdout, stderr)
			}
		}
		// Nothing here offers a command that would send as him.
		if strings.Contains(stdout, "mail reply") || strings.Contains(stdout, "mail send") {
			t.Errorf("%v offers a send:\n%s", c.args, stdout)
		}
	}

	// The events stream, up to the mail that waits.
	following, stop := context.WithCancel(ctx)
	defer stop()
	events, eventsOut := io.Pipe()
	stream := newRootCommand(eventsOut, io.Discard)
	stream.SetArgs(append([]string{"events", "stream", "--json"}, asBob...))
	streamed := make(chan error, 1)
	go func() {
		err := stream.ExecuteContext(following)
		_ = eventsOut.Close()
		streamed <- err
	}()
	waits := false
	for scanner := bufio.NewScanner(events); scanner.Scan(); {
		var line map[string]any
		if err := json.Unmarshal(scanner.Bytes(), &line); err != nil || slices.Contains([]any{"ready", "thread", "mail", "synced", "replay"}, line["type"]) {
			t.Errorf("the events stream printed %s", scanner.Text())
		}
		if line["type"] == string(awid.AgentEventActionableMail) && line["message_id"] == first {
			waits = true
			stop()
		}
	}
	if err := <-streamed; err != nil || !waits {
		t.Fatalf("the events stream ended with %v; the mail that waits was told: %v", err, waits)
	}

	// ---- a program that names him: the service's lines ----
	program := startMailSync(t, asBob...)
	start := program.until("the first synced line", lineIs("synced"))
	if shapes := shape(start); !slices.Equal(shapes, []string{"ready", "replay", "thread " + thread, "mail " + first, "synced"}) {
		t.Fatalf("the program was given %v", shapes)
	}
	program.until("the open stream", lineIs("connected"))
	second, _ := sent("Two for Bob", thread)
	isMail := func(id string) func(map[string]any) bool {
		return func(line map[string]any) bool {
			mail, _ := line["mail"].(map[string]any)
			return line["type"] == "mail" && mail["message_id"] == id
		}
	}
	arrived := program.until("the mail that comes in", isMail(second))
	if mail := mailOf(t, arrived, second); mail["body"] != "Two for Bob" || mail["verification_status"] != string(awid.Verified) {
		t.Fatalf("the mail that came in: %v", mail)
	}

	// A stream that is cut is opened again from its last synced line, and the
	// program sees one sync: no second ready line.
	before := len(door.opened())
	door.end(false)
	third, _ := sent("Three for Bob", thread)
	again := program.until("the mail after the cut", isMail(third))
	if slices.Contains(shape(again), "ready") {
		t.Fatalf("a cut stream started again: %v", shape(again))
	}
	if opened := door.opened(); len(opened) <= before || !strings.HasPrefix(opened[before], "since=") {
		t.Fatalf("the streams were opened with %q", opened)
	}

	// ---- nothing here sends as him ----
	program.write(`{"op":"send","id":"s-1","conversation_id":"` + thread + `","body":"From the computer"}`)
	refused := program.until("the answer to the send", func(line map[string]any) bool { return line["id"] == "s-1" })
	if answer := refused[len(refused)-1]; answer["type"] != "error" || answer["code"] != syncNotSent || answer["reason"] != "needs_browser" {
		t.Fatalf("a send from the stream was answered %v", answer)
	}
	for _, send := range [][]string{
		{"mail", "send", "--to", "founder", "--subject", "S", "--body", "B"},
		{"mail", "reply", first, "--body", "B"},
		{"mail", "resolve", thread},
		{"mail", "reopen", thread},
	} {
		out := run(append(send, append(asBob, "--team", teamID)...)...)
		if said := string(out.stdout) + string(out.stderr); out.exit == 0 || !strings.Contains(said, "in the browser, at "+h.origin) {
			t.Errorf("%v: exit %d, %s", send, out.exit, said)
		}
	}
	// Who tries to chat is sent to where they write and read, with whom they named.
	domain, team, err := awid.ParseTeamID(teamID)
	if err != nil {
		t.Fatal(err)
	}
	for want, chat := range map[string][]string{
		"No message was sent.\nTo write to founder in " + team + " at " + domain + ", open this page": {"chat", "send-and-wait", "--start-conversation", "--team", teamID, "founder", "hello"},
		"To read your messages, open this page":                                                       {"chat", "pending"},
		"No message was sent.\nTo write to an agent, open this page":                                  {"chat", "send", "--session-id", "00000000-0000-4000-8000-000000000000", "--body", "hello"},
	} {
		out := run(chat...)
		if said := string(out.stdout) + string(out.stderr); out.exit == 0 || !strings.Contains(said, want) || !strings.Contains(said, "\n\n    "+h.origin+"\n\nOpen Messages") || strings.Contains(said, "aweb mail send") ||
			strings.Contains(said, "New thread") != strings.Contains(want, "To write to") || strings.Contains(said, "NAME") {
			t.Errorf("%v: exit %d, %s", chat, out.exit, said)
		}
	}
	shown := decoded("the thread, for a program", append([]string{"mail", "show", "--conversation-id", thread, "--json"}, asBob...)...)
	if mails, _ := shown["messages"].([]any); len(mails) != 3 {
		t.Fatalf("the thread has %d mails, want the founder's 3: %v", len(mails), shown)
	}

	// ---- he takes the reading back, with a stream open ----
	taken := startMailSync(t, asBob...)
	taken.until("the open stream", lineIs("connected"))
	door.mu.Lock()
	door.last = "reading_not_allowed"
	door.mu.Unlock()
	allow(page)
	// The program's stream ends too: both read on the same right.
	door.end(true)
	taken.until("the word that it was taken back", func(line map[string]any) bool { return line["code"] == "reading_not_allowed" })
	err = <-taken.exit
	taken.exit <- err
	if err == nil || !strings.Contains(err.Error(), "taken back in your browser") {
		t.Fatalf("the sync whose reading was taken back ended with %v", err)
	}
	door.mu.Lock()
	door.last, door.ended = "", false
	door.mu.Unlock()
	allow("")
	program = startMailSync(t, asBob...)
	program.until("the open stream", lineIs("connected"))

	// ---- the computer is signed out, with the stream open ----
	if out := run("auth", "logout"); out.exit != 0 {
		t.Fatalf("sign out: exit %d, %s %s", out.exit, out.stdout, out.stderr)
	}
	over := program.until("the end of the session", func(line map[string]any) bool { return line["code"] == "session_ended" })
	if last := over[len(over)-1]; last["type"] != "error" {
		t.Fatalf("the last line is %v", last)
	}
	select {
	case err := <-program.exit:
		program.exit <- err
		if err == nil {
			t.Fatal("the sync of a sign-in that ended says nothing of it")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the sync goes on after its sign-in ended")
	}
	if out := run(append([]string{"mail", "inbox"}, asBob...)...); out.exit == 0 {
		t.Fatalf("the inbox after the sign-out: %s", out.stdout)
	}
}

// A sign-in without the scope to read reads nothing, and says so.
func TestAHeldPersonsSignInWithoutTheScopeReadsNoMail(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	_, teamID, run := w.mailing(t, ctx)
	door := &heldMailDoor{t: t, team: teamID, noScope: true, open: map[chan bool]bool{}}
	signInHeld(t, ctx, &heldPersonService{t: t, person: w.person, resolver: w.stack.TXTResolver(), mail: door})
	noHomeSelected(t)
	for _, read := range [][]string{
		{"mail", "inbox"}, {"mail", "threads"},
		{"mail", "show", "--conversation-id", "5c4d9a52-9f0c-4f2f-8a53-0c1f6e6f7a10"},
		{"mail", "sync"}, {"events", "stream"}, {"team", "connect"},
	} {
		out := run(append(read, "--json", "--team", teamID)...)
		if said := string(out.stdout) + string(out.stderr); out.exit == 0 || !strings.Contains(said, "scope_missing") {
			t.Errorf("%v: exit %d, %s", read, out.exit, said)
		}
	}
	if streams := door.opened(); len(streams) != 0 {
		t.Fatalf("the service read: %v", streams)
	}
}
