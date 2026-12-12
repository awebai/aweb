package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

func TestGrantWorkerReadsAndAcknowledgesResidentInbox(t *testing.T) {
	t.Setenv("HOME", canonicalDir(t))
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	bin := buildAweb(t, ctx)
	w := newServiceTeam(t, ctx).teamWorld
	resident, residentKey, _ := registeredMember(t, ctx, w, "resident", "agent")
	mint := func(scopes ...string) (string, string) {
		t.Helper()
		out := seatPath(t)
		minted, err := executeGrantMint(ctx, resident, w.teamID, grantMintRequest{
			Scopes: scopes, TTL: 5 * time.Minute, Out: out,
		}, w.stack.TXTResolver())
		if err != nil || minted.Address != w.domain+"/resident" {
			t.Fatalf("mint for addressed resident: %v (%+v)", err, minted)
		}
		return out, minted.GrantID
	}
	readHome, readID := mint("mail.read")
	writeHome, _ := mint("mail.read", "mail.send")
	otherHome, _ := mint("coord.read")
	grant, err := awconfig.LoadGrantHome(readHome)
	if err != nil {
		t.Fatal(err)
	}
	_, senderKey, sender := member(t, ctx, w, "sender")
	sent, err := sender.SendMessage(ctx, &awid.SendMessageRequest{ToAlias: "resident", Subject: "worker mail", Body: "for the permanent mailbox"})
	if err != nil {
		t.Fatal(err)
	}

	worker := func(home, team string, args ...string) awebRun {
		t.Helper()
		argv := append([]string{"--identity-home", home, "--team", team, "--json"}, args...)
		return runAweb(t, ctx, bin, canonicalDir(t), "http://127.0.0.1:9", nil, argv...)
	}
	inbox := func(home string) []awid.InboxMessage {
		t.Helper()
		run := worker(home, w.teamID, "mail", "inbox")
		var answer awid.InboxResponse
		if run.exit != 0 || json.Unmarshal(run.stdout, &answer) != nil {
			t.Fatalf("grant inbox: exit=%d stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
		}
		return answer.Messages
	}
	messages := inbox(readHome)
	if len(messages) != 1 || messages[0].MessageID != sent.MessageID || messages[0].Body != "for the permanent mailbox" ||
		messages[0].FromDID != didOf(senderKey) || messages[0].VerificationStatus != "verified" || messages[0].ToStableID != grant.Subject.DIDAW {
		t.Fatalf("worker inbox did not present the exact verified resident mail: %+v", messages)
	}
	if stillUnread := inbox(writeHome); len(stillUnread) != 1 || stillUnread[0].MessageID != sent.MessageID {
		t.Fatal("a read-only grant acknowledged mail")
	}
	if remaining := inbox(writeHome); len(remaining) != 0 {
		t.Fatal("presented mail is still unread")
	}
	if run := worker(readHome, "other:"+w.domain, "mail", "inbox"); run.exit != 2 || !strings.Contains(string(run.stdout), "bound to team "+w.teamID) {
		t.Fatalf("wrong team: exit=%d stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
	}
	if run := worker(readHome, w.teamID, "id", "grant", "list"); run.exit != 2 || !strings.Contains(string(run.stdout), "this is a grant seat") {
		t.Fatalf("resident administration: exit=%d stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
	}
	if run := worker(otherHome, w.teamID, "mail", "inbox", "--show-all"); run.exit != 2 || !strings.Contains(string(run.stdout), `"detail":"outside grant scope"`) {
		t.Fatalf("inbox outside grant scope: exit=%d stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
	}
	g := &grantWorld{ctx: ctx, w: w, bin: bin, resident: resident, key: residentKey}
	decodeGrantRevoke(t, g.run(t, resident, "revoke", readID))
	if run := worker(readHome, w.teamID, "mail", "inbox", "--show-all"); run.exit != 2 || !strings.Contains(string(run.stdout), `"detail":"grant revoked"`) {
		t.Fatalf("revoked grant inbox: exit=%d stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
	}
	// Preserve a live server row while exercising the earlier, local expiry check.
	active, err := awconfig.LoadGrantHome(writeHome)
	if err != nil {
		t.Fatal(err)
	}
	active.ExpiresAt = time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
	if err := awconfig.SaveGrantHomeTo(filepath.Join(writeHome, standinghome.GrantFile), active); err != nil {
		t.Fatal(err)
	}
	if run := worker(writeHome, w.teamID, "mail", "inbox"); run.exit != 2 || !strings.Contains(string(run.stdout), `"code":"grant_expired"`) {
		t.Fatalf("locally expired grant inbox: exit=%d stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
	}
}
