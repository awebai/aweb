package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
)

// heldMailDoor is the hosted service's mail for its signed-in person, as this
// client meets it: the session's routes, over a real reader. The service reads
// as the person from a grant seat (docs/identity.md, "A grant held by a
// service"), and so does this: each line and answer is what `aweb mail` gives
// from such a seat, at a real server and registry.
type heldMailDoor struct {
	t *testing.T
	// seat is the grant seat that reads as the person in team.
	seat, team string
	mu         sync.Mutex
	// noScope: the sign-in was not given the scope to read.
	noScope bool
	ended   bool
	// open ends the open streams: with the session's last line, or cut.
	open map[chan bool]bool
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
	ended, noScope := d.ended, d.noScope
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
	}
	seat := []string{"--json", "--identity-home", d.seat}
	answer := func(args ...string) {
		var stdout, stderr bytes.Buffer
		if exit := runCLI(append(args, seat...), &stdout, &stderr); exit != 0 {
			d.refuse(w, http.StatusNotFound, "not_found")
			return
		}
		_, _ = w.Write(stdout.Bytes())
	}
	if thread, found := strings.CutPrefix(what, "threads/"); found && r.Method == http.MethodGet {
		args := []string{"mail", "show", "--conversation-id", thread, "--newest", r.URL.Query().Get("newest")}
		if before := r.URL.Query().Get("before"); before != "" {
			args = append(args, "--before", before)
		}
		answer(args...)
		return true
	}
	if what == "stream" && r.Method == http.MethodGet {
		d.stream(w, r)
		return true
	}
	return false
}

func (d *heldMailDoor) stream(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	stop := make(chan bool, 1)
	d.mu.Lock()
	d.streams = append(d.streams, query.Encode())
	d.open[stop] = true
	d.mu.Unlock()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	root := newRootCommand(outW, io.Discard)
	root.SetIn(inR)
	args := []string{"mail", "sync", "--json", "--keepalive", "--identity-home", d.seat}
	if since := query.Get("since"); since != "" {
		args = append(args, "--since", since)
	}
	root.SetArgs(args)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = root.Execute()
		_ = outW.Close()
	}()
	lines := make(chan string)
	go func() {
		defer close(lines)
		scanner := bufio.NewScanner(outR)
		scanner.Buffer(make([]byte, 0, 1<<20), 1<<20)
		for scanner.Scan() {
			lines <- scanner.Text()
		}
	}()
	defer func() {
		_ = inW.Close()
		for range lines {
		}
		<-done
	}()
	w.Header().Set("Content-Type", "text/event-stream")
	give := func(line string) {
		_, _ = fmt.Fprintf(w, "data: %s\n\n", line)
		w.(http.Flusher).Flush()
	}
	first := query.Get("recent") == "0"
	for {
		select {
		case <-r.Context().Done():
			d.mu.Lock()
			delete(d.open, stop)
			d.mu.Unlock()
			return
		case over := <-stop:
			if over {
				give(`{"type":"error","code":"session_ended"}`)
			}
			return
		case line, more := <-lines:
			if !more {
				return
			}
			var kind struct {
				Type string `json:"type"`
			}
			_ = json.Unmarshal([]byte(line), &kind)
			if kind.Type == "synced" {
				first = false
			}
			// recent=0: no mail before the first synced line.
			if first && (kind.Type == "mail" || kind.Type == "withheld") {
				continue
			}
			give(line)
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
	door := &heldMailDoor{t: t, team: teamID, seat: mintReadingSeat(t, ctx, run, personTerminal(w.person), teamID, "bob"), open: map[chan bool]bool{}}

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
	shown := decoded("the thread, for a program", append([]string{"mail", "show", "--conversation-id", thread, "--json"}, asBob...)...)
	if mails, _ := shown["messages"].([]any); len(mails) != 3 {
		t.Fatalf("the thread has %d mails, want the founder's 3: %v", len(mails), shown)
	}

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

// mintReadingSeat has the person mint a reading grant for a key that is not
// theirs, and writes the grant seat of its holder.
func mintReadingSeat(t *testing.T, ctx context.Context, run func(args ...string) commandRun, person *personSelection, teamID, alias string) string {
	t.Helper()
	own, err := personMessaging(ctx, person, teamID, "mint a reading grant")
	if err != nil {
		t.Fatalf("the person's client: %v", err)
	}
	defer own.Close()
	public, session, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	scopes := []string{"mail.read", "events.read", "contacts.read", "contacts.write"}
	grant, err := own.Client.MintIdentityGrant(ctx, &aweb.IdentityGrantMintRequest{GrantDIDKey: awid.ComputeDIDKey(public), Scopes: scopes, TTLSeconds: 900, Label: "https://service.test"})
	if err != nil {
		t.Fatalf("mint the reading grant: %v", err)
	}
	raw, _ := json.Marshal(map[string]any{
		"v": 1, "grant_id": grant.GrantID, "team_id": teamID, "aweb_url": own.Service.Base,
		"registry_url": own.Service.Registry, "identity_registry_url": own.Service.IdentityRegistry,
		"expires_at": grant.ExpiresAt, "scopes": scopes,
		"subject":     map[string]any{"did_aw": person.ID, "did_key": own.DID(), "alias": alias, "kind": "human"},
		"session_key": base64.RawStdEncoding.EncodeToString(session.Seed()),
	})
	file, seat := filepath.Join(t.TempDir(), "seat.json"), filepath.Join(t.TempDir(), "seat")
	if err := os.WriteFile(file, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if written := run("id", "grant", "seat", "--from", file, "--out", seat); written.exit != 0 {
		t.Fatalf("write the seat: exit %d, %s %s", written.exit, written.stdout, written.stderr)
	}
	return seat
}
