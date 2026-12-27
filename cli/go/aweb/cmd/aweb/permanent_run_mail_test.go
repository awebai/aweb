package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/custodypath"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A permanent agent hears and answers while it runs as any other agent does.
// Its run speaks by a grant, in <home>/.aweb-permanent-grant, with no key of
// the agent's: the agent's keeper signs and opens for it. All ways are tested
// on the real service.

// permanentRunWorld is a permanent agent with its keeper, the grant of a run of
// its, and bob, who writes to it.
type permanentRunWorld struct {
	t               *testing.T
	ctx             context.Context
	w               *teamWorld
	resident, bob   standinghome.Home
	grant           standinghome.Home
	grantID, socket string
	env             []string
}

func newPermanentRunWorld(t *testing.T) *permanentRunWorld {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	t.Cleanup(cancel)
	t.Setenv("HOME", canonicalDir(t))
	w := newServiceTeam(t, ctx).teamWorld
	p := &permanentRunWorld{t: t, ctx: ctx, w: w, socket: socketPath(t), env: []string{clientZoneEnv + "=" + w.stack.zoneAddress(), "SSL_CERT_FILE=" + w.stack.RegistryCAFile}}
	resident, key, _ := registeredMember(t, ctx, w, "resident", "agent")
	publishAtRegistryAsOf(t, ctx, w, resident, key, func() time.Time { return time.Now().Add(-80 * 24 * time.Hour) })
	p.resident = resident
	p.bob, _, _ = keyedMember(t, ctx, w, "bob")
	startCustodyCompanion(t, ctx, buildCustodyCompanion(t, ctx), resident, w.teamID, p.socket, p.env)
	p.mint(seatPath(t))
	return p
}

// mint makes the grant of the agent's next run in out.
func (p *permanentRunWorld) mint(out string) {
	p.t.Helper()
	minted, err := executeGrantMint(p.ctx, p.resident, p.w.teamID, grantMintRequest{Scopes: permanentWorkerScopes, TTL: grantNeverTTL, Out: out, CustodySocket: p.socket}, p.w.stack.TXTResolver())
	if err != nil {
		p.t.Fatal(err)
	}
	p.grant, p.grantID = resolvedSeat(p.t, out), minted.GrantID
}

func (p *permanentRunWorld) as(home standinghome.Home, args ...string) awebRun {
	p.t.Helper()
	return runAweb(p.t, p.ctx, awebBinary(p.t), canonicalDir(p.t), "http://127.0.0.1:9", p.env, append([]string{"--identity-home", home.Root, "--team", p.w.teamID}, args...)...)
}

// writes has bob send the agent a mail and a chat in which he waits, with
// flags. The answer of his wait comes on the channel that it returns.
func (p *permanentRunWorld) writes(round string, flags ...string) (texts []string, waited <-chan awebRun) {
	p.t.Helper()
	mail := round + ", a mail"
	if run := p.as(p.bob, append([]string{"mail", "send", "--to-address", p.w.domain + "/resident", "--subject", round, "--body-file", bodyFile(p.t, mail)}, flags...)...); run.exit != 0 {
		p.t.Fatalf("%s: exit %d: %s%s", mail, run.exit, run.stdout, run.stderr)
	}
	answer, chat := make(chan awebRun, 1), round+", are you there?"
	question := bodyFile(p.t, chat)
	go func() {
		answer <- p.as(p.bob, append([]string{"chat", "send-and-wait", p.w.domain + "/resident", "--start-conversation", "--wait", "90", "--body-file", question, "--json"}, flags...)...)
	}()
	return []string{mail, chat}, answer
}

// answers has the running agent reply to the mail and to the chat, by their
// message IDs in the order of writes, and checks that bob reads each as the
// agent's own, verified.
func (p *permanentRunWorld) answers(round string, ids []string, waited <-chan awebRun, flags ...string) {
	p.t.Helper()
	reply := round + ", a reply"
	run := p.as(p.grant, append([]string{"mail", "reply", ids[0], "--body-file", bodyFile(p.t, reply), "--json"}, flags...)...)
	var sent struct {
		MessageID string `json:"message_id"`
	}
	if err := json.Unmarshal(run.stdout, &sent); err != nil || run.exit != 0 {
		p.t.Fatalf("%s: exit %d: %s%s", reply, run.exit, run.stdout, run.stderr)
	}
	if shown := shownMessage(p.t, p.ctx, awebBinary(p.t), p.bob, p.w.teamID, sent.MessageID); shown.Body != reply || shown.VerificationStatus != string(awid.Verified) {
		p.t.Fatalf("bob reads %+v, want %q, verified", shown, reply)
	}
	text := round + ", yes"
	if run := p.as(p.grant, append([]string{"chat", "send-and-leave", "bob", "--body-file", bodyFile(p.t, text)}, flags...)...); run.exit != 0 {
		p.t.Fatalf("answer the chat: exit %d: %s%s", run.exit, run.stdout, run.stderr)
	}
	if run := <-waited; run.exit != 0 || !strings.Contains(string(run.stdout), text) || !strings.Contains(string(run.stdout), `"verification_status":"verified"`) {
		p.t.Fatalf("bob waited for the answer: exit %d: %s%s", run.exit, run.stdout, run.stderr)
	}
}

// Pi's extension, as the framework gives it to pi: it asks its client who the
// agent is, and only then opens the channel. The mail and the chat come into
// the session by themselves.
func TestPisExtensionBringsAPermanentRunItsMailAndChat(t *testing.T) {
	p := newPermanentRunWorld(t)
	var status workspaceStatusOutput
	run := p.as(p.grant, "workspace", "status", "--json")
	if run.exit != 0 || json.Unmarshal(run.stdout, &status) != nil || status.SelectedTeam != p.w.teamID || status.Workspace.Alias != "resident" {
		t.Fatalf("a run asks who it is: exit %d: %s%s", run.exit, run.stdout, run.stderr)
	}
	for _, member := range status.Team {
		if member.Alias == "resident" {
			t.Fatalf("a run sees itself beside itself: %+v", status.Team)
		}
	}

	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal(err)
	}
	extension, err := filepath.Abs("../../../../../framework/oats-package/capabilities/aweb-messaging/pi-extension/index.js")
	if err != nil {
		t.Fatal(err)
	}
	dir := canonicalDir(t)
	presented := filepath.Join(dir, "presented")
	writeFileMode(t, filepath.Join(dir, "pi.cjs"), "const PI_PRESENTED = "+strconv.Quote(presented)+";\n"+standInPi, 0o600)
	pi := exec.CommandContext(p.ctx, node, filepath.Join(dir, "pi.cjs"), "--extension", extension)
	pi.Dir = dir
	pi.Env = append(append(callerEnvironment(), p.env...), "AWEB_DELIVERY=channel", "AWEB_STANDING_PI_EXTENSION="+extension,
		"AWEB_STANDING_CLIENT="+awebBinary(t), "AWEB_STANDING_IDENTITY_HOME="+p.grant.Root)
	input, err := pi.StdinPipe() // Open for as long as the session is.
	if err != nil {
		t.Fatal(err)
	}
	if err := pi.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = input.Close()
		_ = pi.Process.Kill()
		_ = pi.Wait()
	})
	texts, _ := p.writes("pi")
	until := time.Now().Add(time.Minute)
	for _, text := range texts {
		for {
			heard, _ := os.ReadFile(presented)
			if strings.Contains(string(heard), text) {
				break
			}
			if time.Now().After(until) {
				t.Fatalf("%q did not come into the session in a minute; it has: %s", text, heard)
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
}

// Every command that an agent is told to run, by the text in its home, its
// skill and pi's welcome, answers under the grant of a permanent agent's run.
func TestAPermanentRunDoesWhatItIsTold(t *testing.T) {
	p := newPermanentRunWorld(t)
	texts, waited := p.writes("told")
	var inbox awid.InboxResponse
	run := p.as(p.grant, "mail", "inbox", "--json")
	if run.exit != 0 || json.Unmarshal(run.stdout, &inbox) != nil || len(inbox.Messages) != 1 || inbox.Messages[0].Body != texts[0] {
		t.Fatalf("its inbox: exit %d: %s%s", run.exit, run.stdout, run.stderr)
	}
	id := inbox.Messages[0].MessageID
	for _, args := range [][]string{
		{"workspace", "status"}, {"mail", "show", "--message-id", id, "--json"}, {"chat", "pending"},
		{"mail", "send", "--to", "bob", "--subject", "told", "--body-file", bodyFile(t, "told")},
		{"mail", "reply", id, "--body-file", bodyFile(t, "answered")}, {"mail", "ack", id},
		{"chat", "send-and-leave", "bob", "--body-file", bodyFile(t, "here")},
	} {
		if run := p.as(p.grant, args...); run.exit != 0 {
			t.Errorf("%v: exit %d: %s%s", args, run.exit, run.stdout, run.stderr)
		}
	}
	if run := <-waited; run.exit != 0 {
		t.Errorf("bob waited: exit %d: %s%s", run.exit, run.stdout, run.stderr)
	}

	// Who it is, it can ask also while its custody is away, as in the seconds
	// after the background service was changed.
	away := copiedHome(t, p.grant.Root)
	record, err := awconfig.LoadGrantHome(away.Root)
	if err != nil {
		t.Fatal(err)
	}
	record.Custody.SocketPath = filepath.Join(away.Root, "nobody.sock")
	if err := awconfig.SaveGrantHomeTo(awconfig.GrantHomeStatePath(away.Root), record); err != nil {
		t.Fatal(err)
	}
	if run := p.as(away, "workspace", "status"); run.exit != 0 {
		t.Errorf("who it is, without its custody: exit %d: %s%s", run.exit, run.stdout, run.stderr)
	}
	// Refused: another team than the grant's, a grant that may not read the
	// team, by the service, and a grant that has ended.
	refused := func(what, want string, run awebRun) {
		t.Helper()
		if said := string(run.stdout) + string(run.stderr); run.exit == 0 || !strings.Contains(said, want) {
			t.Errorf("%s: exit %d, want %q: %s", what, run.exit, want, said)
		}
	}
	refused("another team", "bound to team "+p.w.teamID, runAweb(t, p.ctx, awebBinary(t), canonicalDir(t), "http://127.0.0.1:9", p.env,
		"--identity-home", p.grant.Root, "--team", "ops:"+p.w.domain, "workspace", "status"))
	narrow := seatPath(t)
	if _, err := executeGrantMint(p.ctx, p.resident, p.w.teamID, grantMintRequest{Scopes: []string{"mail.read"}, TTL: 5 * time.Minute, Out: narrow}, p.w.stack.TXTResolver()); err != nil {
		t.Fatal(err)
	}
	refused("a grant for mail alone", "outside grant scope", p.as(resolvedSeat(t, narrow), "workspace", "status"))
	p.end()
	refused("an ended grant", `"code":"grant_revoked"`, p.as(p.grant, "workspace", "status", "--json"))
}

// An agent asks its person while it runs, by its grant, as every agent does:
// a question with choices reaches the person, verified, and their choice comes
// back; it closes one by the person's words, takes one back, and settles the
// thread. Its custody signs each of these, and nothing else that looks so.
func TestAPermanentRunAsksItsPerson(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	t.Cleanup(cancel)
	t.Setenv("HOME", canonicalDir(t))
	w := newServiceTeam(t, ctx).teamWorld
	person, key, _ := registeredMember(t, ctx, w, "person", "human")
	chain, err := standinghome.LoadInstalledChain(person.Root)
	if err != nil {
		t.Fatal(err)
	}
	identity := readPermanentMailIdentity(t, person)
	p := &permanentRunWorld{t: t, ctx: ctx, w: w, socket: socketPath(t), env: []string{clientZoneEnv + "=" + w.stack.zoneAddress(), "SSL_CERT_FILE=" + w.stack.RegistryCAFile}}
	p.resident, _, _ = registeredMemberUnder(t, ctx, w, "resident", "agent", &idHolder{id: identity.StableID, didKey: identity.DID, key: key, chain: chain})
	startCustodyCompanion(t, ctx, buildCustodyCompanion(t, ctx), p.resident, w.teamID, p.socket, p.env)
	p.mint(seatPath(t))
	mail := func(home standinghome.Home, args ...string) commandRun {
		return runCommandLine(t, w.stack.TXTResolver(), home.Root, append([]string{"mail"}, args...)...)
	}

	address := w.domain + "/person"
	asked := mail(p.grant, "ask", "--subject", "Colour", "--body", "Which one?", "--choice", "Red", "--choice", "Blue").thread(t)
	if got := message(t, mail(person, "inbox").inbox(t), asked.MessageID); got.VerificationStatus != awid.Verified || got.Body != "Which one?\n\n1. Red\n2. Blue\n" || got.FromStableID != p.residentID(t) {
		t.Fatalf("the person received %+v", got)
	}
	chosen := mail(person, "answer", asked.MessageID, "2").thread(t)
	if got := message(t, mail(p.grant, "inbox").inbox(t), chosen.MessageID); got.VerificationStatus != awid.Verified || got.Body != "2. Blue" || got.FromStableID != identity.StableID {
		t.Fatalf("the run received %+v", got)
	}
	states := func(want ...string) {
		t.Helper()
		for who, home := range map[string]standinghome.Home{"the run": p.grant, "the person": person} {
			var got []string
			for _, question := range mail(home, "show", "--conversation-id", asked.ConversationID).thread(t).Thread.Questions {
				got = append(got, string(question.State))
			}
			if !slices.Equal(got, want) {
				t.Fatalf("%s reads the questions as %v, want %v", who, got, want)
			}
		}
	}
	states("answered")
	when := mail(p.grant, "ask", "--conversation-id", asked.ConversationID, "--body", "And when?", "--choice", "Now").thread(t)
	words := mail(person, "reply", when.MessageID, "--body", "On Tuesday.").thread(t)
	states("answered", "open")
	mail(p.grant, "answered", when.MessageID, "--by", words.MessageID).thread(t)
	sure := mail(p.grant, "ask", "--conversation-id", asked.ConversationID, "--body", "Sure?", "--choice", "Yes").thread(t)
	mail(p.grant, "withdraw", sure.MessageID).thread(t)
	states("answered", "answered", "withdrawn")
	for _, c := range []struct {
		act      string
		resolved bool
	}{{"resolve", true}, {"reopen", false}, {"resolve", true}} {
		mail(p.grant, c.act, asked.ConversationID).thread(t)
		if read := mail(person, "show", "--conversation-id", asked.ConversationID).thread(t).Thread; read.Resolved != c.resolved {
			t.Fatalf("after %s the person reads %+v", c.act, read)
		}
	}
	// A question under its parent, and one for a Task.
	mail(p.grant, "ask", "--subject", "Oats", "--body", "More?", "--choice", "Yes", "--parent", asked.ConversationID, "--task", "oats").thread(t)
	mail(p.grant, "send", "--to", address, "--subject", "Barley", "--body", "I begin.", "--task", "barley").thread(t)

	p.custodyRefuses(identity)

	// A background service of an earlier version signs no act: refused before
	// anything goes, with the ordinary mail that works.
	earlier := copiedHome(t, p.grant.Root)
	withoutThreadActs(t, earlier, p.socket)
	held := len(mail(person, "inbox", "--show-all").inbox(t).Messages)
	for _, c := range []struct {
		args []string
		says string
	}{
		{[]string{"ask", "--subject", "Colour", "--body", "Which one?", "--choice", "Red"}, `can't send a question with choices. Ask in an ordinary mail: aweb mail send --to `},
		{[]string{"answered", "Q", "--by", "WORDS"}, "can't close a question. Say in an ordinary mail that the person's words answer it: aweb mail reply WORDS --body"},
		{[]string{"withdraw", "Q"}, "can't withdraw a question. Say in an ordinary mail that you no longer need the answer: aweb mail reply Q --body"},
		{[]string{"resolve", "THREAD"}, "can't resolve a thread. Say in an ordinary mail that the matter is finished: aweb mail send --conversation-id THREAD --body"},
		{[]string{"reopen", "THREAD"}, "can't reopen a thread. Go on in an ordinary mail: aweb mail send --conversation-id THREAD --body"},
	} {
		run := mail(earlier, c.args...)
		var said cliErrorEnvelope
		if run.exit == 0 || json.Unmarshal(run.stdout, &said) != nil || !strings.Contains(said.Error.Message, "is an earlier version, and with it a permanent agent "+c.says) {
			t.Errorf("%v: exit %d: %s", c.args, run.exit, run.stdout)
		}
	}
	if got := mail(person, "inbox", "--show-all").inbox(t); held == 0 || len(got.Messages) != held {
		t.Fatalf("a refused act was sent: %+v", got.Messages)
	}

	// A run that an earlier aweb started has no copy of the certificate.
	old := copiedHome(t, p.grant.Root)
	if _, err := os.Stat(standinghome.SeatChainPath(p.grant.Root)); err != nil {
		t.Fatalf("the run's copy: %v", err)
	}
	if run := mail(old, "send", "--to", address, "--subject", "Oats", "--body", "More.", "--parent", asked.ConversationID); run.exit == 0 || !strings.Contains(string(run.stdout), "stop and start the agent once") {
		t.Fatalf("a run without the copy: exit %d: %s", run.exit, run.stdout)
	}
}

func (p *permanentRunWorld) residentID(t *testing.T) string {
	t.Helper()
	return readPermanentMailIdentity(t, p.resident).StableID
}

// custodyRefuses asks the agent's custody itself, past our client, for what it
// must not sign: person is whom the agent answers to.
func (p *permanentRunWorld) custodyRefuses(person awconfig.WorktreeIdentity) {
	t := p.t
	t.Helper()
	seat, err := standinghome.LoadGrantSeat(p.grant, "")
	if err != nil {
		t.Fatal(err)
	}
	resident := readPermanentMailIdentity(t, p.resident)
	custody := &awid.UnixCustodyClient{SocketPath: p.socket}
	audience, err := custody.ServiceAudience(p.ctx)
	if err != nil {
		t.Fatal(err)
	}
	id := func() string {
		id, err := awid.GenerateUUID4()
		if err != nil {
			t.Fatal(err)
		}
		return id
	}
	const ask = `{"act":"ask","choices":["Red"],"v":2}`
	request := func(change func(*awid.ThreadActSignRequest)) *awid.ThreadActSignRequest {
		req := &awid.ThreadActSignRequest{Version: 1, Operation: awid.CustodySignThreadAct, GrantID: seat.Grant.GrantID,
			SessionDIDKey: awid.ComputeDIDKey(seat.SessionKey.Public().(ed25519.PublicKey)), TeamID: p.w.teamID,
			SubjectDIDAW: resident.StableID, SubjectDIDKey: resident.DID, Audience: audience, Act: json.RawMessage(ask),
			Mail: awid.ThreadActMail{To: person.StableID, ToDID: person.DID, ToStableID: person.StableID, Subject: "S", Body: "B", MessageID: id(), ConversationID: id()}}
		change(req)
		if err := awid.SignThreadActCustodyProof(seat.SessionKey, req); err != nil {
			t.Fatal(err)
		}
		return req
	}
	good := request(func(*awid.ThreadActSignRequest) {})
	signed, err := custody.SignThreadAct(p.ctx, good)
	if err != nil || string(signed.Act) != ask || !strings.Contains(signed.SignedPayload, `"thread_act":`+ask) {
		t.Fatalf("a question to its person: %+v, %v", signed, err)
	}
	// The same request again is the same answer; its nonce for another isn't.
	if again, err := custody.SignThreadAct(p.ctx, good); err != nil || again.Signature != signed.Signature {
		t.Errorf("the same request again: %+v, %v", again, err)
	}
	for what, c := range map[string]struct {
		change func(*awid.ThreadActSignRequest)
		want   string
	}{
		"another request on a used nonce": {func(r *awid.ThreadActSignRequest) { r.Nonce = good.Nonce }, "replay"},
		"a question to somebody else": {func(r *awid.ThreadActSignRequest) {
			r.Mail.To, r.Mail.ToDID, r.Mail.ToStableID = resident.StableID, resident.DID, resident.StableID
		}, "not_your_person"},
		"a person's answer": {func(r *awid.ThreadActSignRequest) {
			r.Act = json.RawMessage(`{"act":"answer","choice":1,"question":"Q","text":"Red"}`)
		}, "message_not_allowed"},
		"an act it doesn't know": {func(r *awid.ThreadActSignRequest) { r.Act = json.RawMessage(`{"act":"approve"}`) }, "message_not_allowed"},
		"a field more in the act": {func(r *awid.ThreadActSignRequest) {
			r.Act = json.RawMessage(`{"act":"ask","choices":["Red"],"note":"x","v":2}`)
		}, "message_not_allowed"},
		"another spelling of the act": {func(r *awid.ThreadActSignRequest) { r.Act = json.RawMessage(`{"choices":["Red"],"act":"ask","v":2}`) }, "message_not_allowed"},
		"six choices": {func(r *awid.ThreadActSignRequest) {
			r.Act = json.RawMessage(`{"act":"ask","choices":["1","2","3","4","5","6"],"v":2}`)
		}, "message_not_allowed"},
		"a recipient shown as another":  {func(r *awid.ThreadActSignRequest) { r.Mail.To = "bob" }, "message_not_allowed"},
		"a recipient with no stable ID": {func(r *awid.ThreadActSignRequest) { r.Mail.To, r.Mail.ToStableID = person.DID, "" }, "message_not_allowed"},
		"no conversation":               {func(r *awid.ThreadActSignRequest) { r.Mail.ConversationID = "" }, "message_not_allowed"},
		"another custody's request":     {func(r *awid.ThreadActSignRequest) { r.Audience = "local-resident-custody:other" }, ""},
		"another agent's request":       {func(r *awid.ThreadActSignRequest) { r.SubjectDIDAW = person.StableID }, ""},
	} {
		if out, err := custody.SignThreadAct(p.ctx, request(c.change)); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %+v, %v, want %q", what, out, err, c.want)
		}
	}
	changed := *request(func(*awid.ThreadActSignRequest) {})
	changed.Mail.Body = "another body"
	if out, err := custody.SignThreadAct(p.ctx, &changed); err == nil {
		t.Errorf("a body changed after the session signed: %+v", out)
	}
}

// withoutThreadActs has the grant in seat speak with the custody at socket as
// one of an earlier version is: it doesn't name the operation.
func withoutThreadActs(t *testing.T, seat standinghome.Home, socket string) {
	t.Helper()
	between := socketPath(t)
	if err := custodypath.Prepare(between); err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("unix", between)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(between, 0o600); err != nil {
		t.Fatal(err)
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) { r.Out.URL.Scheme, r.Out.URL.Host = "http", "custody" },
		Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", socket)
		}},
		ModifyResponse: func(r *http.Response) error {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				return err
			}
			body = bytes.Replace(body, []byte(`,"`+awid.CustodyThreadActOp+`"`), nil, 1)
			r.Body, r.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
			r.Header.Set("Content-Length", strconv.Itoa(len(body)))
			return nil
		},
	}
	server := &http.Server{Handler: proxy}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	record, err := awconfig.LoadGrantHome(seat.Root)
	if err != nil {
		t.Fatal(err)
	}
	record.Custody.SocketPath = between
	if err := awconfig.SaveGrantHomeTo(awconfig.GrantHomeStatePath(seat.Root), record); err != nil {
		t.Fatal(err)
	}
}

// Claude's way: aweb's own channel.
func TestTheChannelBringsAPermanentRunItsMailAndChat(t *testing.T) {
	p := newPermanentRunWorld(t)
	// Its team sees when it was last here, as any other agent: only the
	// channel's heartbeat, under the run's grant, moves that.
	lastSeen := func() string {
		t.Helper()
		var status workspaceStatusOutput
		if run := p.as(p.bob, "workspace", "status", "--json"); run.exit != 0 || json.Unmarshal(run.stdout, &status) != nil {
			t.Fatalf("bob's team: exit %d: %s%s", run.exit, run.stdout, run.stderr)
		}
		for _, member := range status.Team {
			if member.Alias == "resident" {
				return derefString(member.LastSeen)
			}
		}
		t.Fatalf("bob's team has no resident: %+v", status.Team)
		return ""
	}
	connected := lastSeen()
	texts, waited := p.writes("channel")
	ids := p.hears(texts)
	if here := lastSeen(); here <= connected {
		t.Fatalf("its team last saw it at %s, and it ran since %s", here, connected)
	}
	p.answers("channel", ids, waited)
	// The run has ended: nothing goes out under its grant.
	p.end()
	for _, args := range [][]string{{"mail", "reply", ids[0]}, {"chat", "send-and-leave", "bob"}} {
		if run := p.as(p.grant, append(args, "--body-file", bodyFile(t, "after the end"))...); run.exit == 0 || !strings.Contains(string(run.stderr), "grant") {
			t.Errorf("%v after the end: exit %d: %s%s", args, run.exit, run.stdout, run.stderr)
		}
	}
}

// hears reads what bob wrote from the run's channel, and gives the message IDs in
// the order of texts.
func (p *permanentRunWorld) hears(texts []string) []string {
	p.t.Helper()
	ids := make([]string, len(texts))
	for id, line := range readChannel(p.t, p.ctx, p.w.stack, p.grant, len(texts), time.Minute) {
		i := slices.Index(texts, line.Content)
		if i < 0 || line.Meta["trust_status"] != string(awid.Verified) || line.Meta["from"] != "bob" {
			p.t.Fatalf("the channel gives the run %+v", line)
		}
		ids[i] = id
	}
	return ids
}

// Encrypted mail and chat reach a run as open ones do: its keeper opens them and
// encrypts the answers. The key was made 80 days ago and ends in 10; the keeper
// has renewed it, and has left nothing in the agent's home that aweb does not
// know.
func TestAPermanentRunReadsAndAnswersEncryptedMailAndChat(t *testing.T) {
	p := newPermanentRunWorld(t)
	texts, waited := p.writes("encrypted", "--e2ee")
	ids := p.hears(texts)
	p.answers("encrypted", ids, waited, "--e2ee")

	stored, err := standinghome.LoadSignedService(p.resident, p.w.teamID)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := aweb.NewWithCertificate(stored.Base, stored.SigningKey, stored.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	var inbox, chats json.RawMessage
	if err := reader.Get(p.ctx, "/v1/messages/inbox?unread_only=false", &inbox); err != nil {
		t.Fatal(err)
	}
	if err := reader.Get(p.ctx, "/v1/chat/sessions", &chats); err != nil {
		t.Fatal(err)
	}
	if held := string(inbox) + string(chats); strings.Contains(held, "a mail") || strings.Contains(held, "are you there") || !strings.Contains(held, awid.ContentModeEncryptedV2) {
		t.Errorf("the service can read what was sent encrypted: %s", held)
	}

	// The keeper opens for the run only what the service holds for the agent, and
	// only while the run lasts.
	var mail awid.InboxMessage
	if err := reader.Get(p.ctx, "/v1/messages/"+ids[0], &mail); err != nil || mail.Encrypted == nil {
		t.Fatalf("the stored mail: %+v, %v", mail, err)
	}
	worker, _, err := grantSeatClient(p.ctx, p.grant, p.w.teamID)
	if err != nil {
		t.Fatal(err)
	}
	opens := func(envelope awid.E2EEMessageEnvelope) error {
		_, err := worker.DecryptE2EEEnvelopeWithContext(p.ctx, &envelope)
		return err
	}
	if err := opens(*mail.Encrypted); err != nil {
		t.Fatalf("the keeper opens the stored mail: %v", err)
	}
	changed := *mail.Encrypted
	changed.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := opens(changed); err == nil || !strings.Contains(err.Error(), "stored_message_mismatch") {
		t.Errorf("the keeper given a changed envelope: %v", err)
	}
	p.end()
	if err := opens(*mail.Encrypted); err == nil || !strings.Contains(err.Error(), "grant") {
		t.Errorf("the keeper after the run's end: %v", err)
	}

	key, err := standinghome.LoadActiveEncryptionKey(p.resident.Root)
	if err != nil {
		t.Fatal(err)
	}
	if ends, err := time.Parse(time.RFC3339, key.Assertion.ExpiresAt); err != nil || time.Until(ends) < 80*24*time.Hour {
		t.Errorf("the agent's key ends %s, %v: the keeper has not renewed it", key.Assertion.ExpiresAt, err)
	}
	if _, err := standinghome.Resolve("", &p.resident.Root); err != nil {
		t.Errorf("the agent's home after its keeper: %v", err)
	}
}

// end ends the grant of the run.
func (p *permanentRunWorld) end() {
	p.t.Helper()
	if run := p.as(p.resident, "id", "grant", "revoke", p.grantID); run.exit != 0 {
		p.t.Fatalf("end the grant: exit %d: %s", run.exit, run.stderr)
	}
}

// The way of every other harness: the wake service types it into the session.
// The agent's next start puts a new grant where the last one was: the start
// takes the agent off the wake service first and puts it back with the new one,
// so that nothing goes on with the grant that has ended.
func TestTheWakeBringsAPermanentRunItsMailAndChat(t *testing.T) {
	p := newPermanentRunWorld(t)
	userHome, instance := canonicalDir(t), canonicalDir(t)
	home := filepath.Join(instance, permanentGrantDir)
	if err := os.Rename(p.grant.Root, home); err != nil {
		t.Fatal(err)
	}
	p.grant = resolvedSeat(t, home)
	typed := filepath.Join(instance, "typed")
	bin, framework := releaseLayout(t, p.ctx, writeTerminalOATS(t, instance, typed))
	wake := func(args ...string) {
		t.Helper()
		if run := runAweb(t, p.ctx, bin, instance, "http://127.0.0.1:1", []string{"HOME=" + userHome}, append([]string{"wake"}, args...)...); run.exit != 0 {
			t.Fatalf("wake %v: exit %d; stdout=%s stderr=%s", args, run.exit, run.stdout, run.stderr)
		}
	}
	register := []string{"register", "--home", instance, "--identity-home", home, "--delivery", "session"}
	wake(register...)
	env := append(callerEnvironment(), append(p.env, "HOME="+userHome, "USERPROFILE="+userHome, "XDG_CONFIG_HOME="+userHome, "XDG_STATE_HOME="+userHome)...)
	broker := startWakeRun(t, p.ctx, bin, instance, env, "--framework-node", framework.Node)
	hearsAndAnswers := func(round string) {
		t.Helper()
		texts, waited := p.writes(round)
		ids := make([]string, len(texts))
		for deadline := time.Now().Add(time.Minute); slices.Contains(ids, ""); time.Sleep(200 * time.Millisecond) {
			data, _ := os.ReadFile(typed)
			for _, event := range strings.Split(string(data), "\x1e") {
				for i, text := range texts {
					if _, id, found := strings.Cut(event, "- message_id: "); found && strings.Contains(event, text) {
						if !strings.Contains(event, "- from: bob\n") || !strings.Contains(event, "- trust_status: verified\n") {
							t.Fatalf("the wake typed\n%s", event)
						}
						ids[i], _, _ = strings.Cut(id, "\n")
					}
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("of %q the wake typed\n%s\nbroker stderr:\n%s", texts, data, broker.stderr)
			}
		}
		p.answers(round, ids, waited)
	}
	hearsAndAnswers("the first run")

	wake("deregister", "--home", instance)
	p.end()
	if err := os.RemoveAll(home); err != nil {
		t.Fatal(err)
	}
	p.mint(home)
	wake(register...)
	hearsAndAnswers("the second run")
	broker.stop(t)
}
