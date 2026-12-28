package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// After `aweb refresh` moves an agent's client (framework/docs/upgrading.md),
// the agent runs a client other than the one its seat binding names: a move
// never writes the binding again, and the binding keeps the client of the
// start. An undo of the move goes back to that client. Here the seat is made
// by the guards, with a binding that names one client; two clients are
// installed, each its own executable run in its own process: the old one at
// the path the binding names, and the new one elsewhere. After the move, the
// new client reads the seat (`who`), sends mail and replies to it. After the
// undo, the old client reads the seat and sends mail. The wake registration
// (which names no client) is the one the start made, and a retire's commands
// remove it and the membership. (The wake's delivery worker runs the broker's
// own executable, never a client that a registration or a binding names:
// internal/wake, selfExecutable.)
func TestAMovedClientRunsTheSeatThatItsBindingNamesAnotherClientFor(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	w := newSeatBindingMembershipWorldWith(t, ctx, "AW_COMMAND_STANDING=true")
	binding, key, receipt, admitted := w.connectedByGuard(t, ctx, "d4e5f6a7-b8c9-4d0e-9fab-c1d2e3f4a5b6")
	seat := binding["seat_home"].(string)
	teamID := w.binding.Team.ID
	running, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	oldClient := binding["client"].(map[string]any)["path"].(string)
	newClient := filepath.Join(canonicalDir(t), "new-build", "aweb")
	if oldClient == running {
		t.Fatalf("the binding must name a client of its own: %s", oldClient)
	}
	for _, client := range []string{oldClient, newClient} {
		if err := os.MkdirAll(filepath.Dir(client), 0o755); err != nil {
			t.Fatal(err)
		}
		copyExecutable(t, running, client)
	}

	// The start's last step: the guarded wake registration.
	registration := wakeRegistrationFile(t, binding, nil)
	if run := guardedWake(t, registration, w.wakeEffect(t, binding, key, receipt, admitted, registration)); run.exit != 0 {
		t.Fatalf("wake register: exit %d; %s %s", run.exit, run.stdout, run.stderr)
	}
	_, saved := storedRegistration(t, binding)
	if bytes.Contains(saved, []byte(oldClient)) {
		t.Fatalf("the wake registration names the client: %s", saved)
	}

	// Another member of the team, to write to, whose commands run in this process.
	tw := w.op.teamWorld(t)
	readerKey := newKey(t)
	readerCert := tw.admit(t, ctx, "reader", readerKey)
	connectMember(t, ctx, w.op.base, readerKey, readerCert)
	readerHome := boundMember(t, tw, "reader", readerKey, readerCert, w.op.base)
	reader := func(args ...string) commandRun {
		return runCommandLine(t, w.op.stack.TXTResolver(), readerHome.Root, append([]string{"--team", teamID}, args...)...)
	}
	// The agent's commands, as its launch runs them: the client the launch
	// names, in its own process, with the seat as its identity home.
	agent := func(client string, args ...string) commandRun {
		r := runAweb(t, ctx, client, canonicalDir(t), w.op.base, []string{clientZoneEnv + "=" + w.op.stack.zoneAddress()},
			append(append([]string{"--identity-home", seat}, args...), "--json")...)
		return commandRun{stdout: r.stdout, stderr: r.stderr, exit: r.exit}
	}
	sentBy := func(r commandRun) sendAnswer {
		t.Helper()
		var answer sendAnswer
		if r.exit != 0 || json.Unmarshal(r.stdout, &answer) != nil || answer.MessageID == "" {
			t.Fatalf("exit %d; stdout=%s stderr=%s", r.exit, r.stdout, r.stderr)
		}
		return answer
	}
	type message struct{ Subject, Body, VerificationStatus string }
	shown := func(id string) message {
		t.Helper()
		r := reader("mail", "show", "--message-id", id)
		var answer mailShowAnswer
		if r.exit != 0 || json.Unmarshal(r.stdout, &answer) != nil || len(answer.Messages) != 1 {
			t.Fatalf("mail show %s: exit %d; stdout=%s stderr=%s", id, r.exit, r.stdout, r.stderr)
		}
		m := answer.Messages[0]
		return message{m.Subject, m.Body, m.VerificationStatus}
	}
	whoIs := func(client string) string {
		t.Helper()
		r := agent(client, "who")
		var answer struct {
			ID string `json:"id"`
		}
		if r.exit != 0 || json.Unmarshal(r.stdout, &answer) != nil || answer.ID == "" {
			t.Fatalf("%s who: exit %d; stdout=%s stderr=%s", client, r.exit, r.stdout, r.stderr)
		}
		return answer.ID
	}
	seatKey, err := awid.LoadSigningKey(filepath.Join(seat, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}

	// After the move: the new client.
	seatID := whoIs(newClient)
	sent := sentBy(agent(newClient, "--team", teamID, "mail", "send", "--to-did", didOf(readerKey), "--subject", "after the move", "--body-file", bodyFile(t, "sent by the moved client")))
	if got := shown(sent.MessageID); got.Body != "sent by the moved client" || got.VerificationStatus != "verified" {
		t.Fatalf("the reader received %+v", got)
	}
	asked := sentBy(reader("mail", "send", "--to-did", didOf(seatKey), "--subject", "a question", "--body-file", bodyFile(t, "can you read me?")))
	replied := sentBy(agent(newClient, "--team", teamID, "mail", "reply", asked.MessageID, "--body-file", bodyFile(t, "yes, with the moved client")))
	if replied.ConversationID != asked.ConversationID {
		t.Fatalf("the reply went to conversation %s, not %s", replied.ConversationID, asked.ConversationID)
	}
	if got := shown(replied.MessageID); got.Subject != "Re: a question" || got.Body != "yes, with the moved client" || got.VerificationStatus != "verified" {
		t.Fatalf("the reader received %+v", got)
	}

	// After the undo: the old client, the one the binding names.
	if id := whoIs(oldClient); id != seatID {
		t.Fatalf("the old client reads the seat as %s, the new one as %s", id, seatID)
	}
	back := sentBy(agent(oldClient, "--team", teamID, "mail", "send", "--to-did", didOf(readerKey), "--subject", "after the undo", "--body-file", bodyFile(t, "sent by the client of the start")))
	if got := shown(back.MessageID); got.Body != "sent by the client of the start" || got.VerificationStatus != "verified" {
		t.Fatalf("the reader received %+v", got)
	}

	// A retire's commands: the wake registration goes, then the membership, by
	// the route this team has (the home that holds the team's key removes the
	// certificate).
	var stdout, stderr bytes.Buffer
	if exit := runCLI([]string{"wake", "deregister", "--home", binding["instance_home"].(string), "--json"}, &stdout, &stderr); exit != 0 {
		t.Fatalf("wake deregister: exit %d; %s %s", exit, stdout.String(), stderr.String())
	}
	for name := range wakeStoreTree(t) {
		if strings.HasPrefix(name, "registry.d/") {
			t.Fatalf("the wake store still holds a registration: %s", name)
		}
	}
	certificateID := admitted["admission"].(map[string]any)["certificate_id"].(string)
	if out, err := tw.removeMember(ctx, t, w.op.home, certificateID, w.op.pin(t)); err != nil || out.Status != "revoked" {
		t.Fatalf("remove-member: %+v, %v", out, err)
	}
	if status := certificateStatus(t, ctx, tw, certificateID); status != "revoked" {
		t.Fatalf("the seat's certificate is %s, want revoked", status)
	}
}
