package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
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

// Claude's and pi's way: aweb's own channel.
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
