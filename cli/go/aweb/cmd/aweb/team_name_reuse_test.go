package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// namedSeat is seat admitted to op's team under name, with its certificate
// installed and not yet connected.
func namedSeat(t *testing.T, ctx context.Context, op serviceOperator, seat standinghome.Home, name string) (standinghome.Home, teamAddMemberOutput) {
	t.Helper()
	resolver := op.stack.TXTResolver()
	added, err := executeTeamAddMember(ctx, resolvedHome(t, op.home), teamAddMemberRequest{
		Team: "crew", Namespace: op.domain, DID: didKeyOfHome(t, seat), Name: name, Local: true, Registry: op.pin(t),
	}, resolver)
	if err != nil {
		t.Fatalf("add %s to the team: %v", name, err)
	}
	if _, err := executeTeamFetchCert(ctx, seat, op.domain, "crew", added.CertificateID, false, resolver); err != nil {
		t.Fatalf("install %s's certificate: %v", name, err)
	}
	return seat, added
}

// A removed agent's name can be used again (aweb-aein.38). The team removes
// an agent; a new agent admitted under the same name connects, as a new
// member that reads nothing of the old one's mail.
func TestARemovedAgentsNameIsUsedAgain(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx)
	resolver := w.op.stack.TXTResolver()
	machine, machineID, _ := w.person.machineUnderPerson(t, ctx)
	first, added := namedSeat(t, ctx, w.op, w.person.seatUnderMachine(t, ctx, machine, machineID), "worker")
	connected, err := executeWorkspaceConnect(ctx, first, w.op.base, w.op.teamID, resolver)
	if err != nil {
		t.Fatalf("connect the first worker: %v", err)
	}
	const body = "Only the first worker reads this."
	sent := runCommandLine(t, resolver, w.agent, "mail", "send", "--to", "worker", "--subject", "Before the removal", "--body", body).thread(t)
	show := func(home string) commandRun {
		return runCommandLine(t, resolver, home, "mail", "show", "--conversation-id", sent.ConversationID)
	}
	if run := show(first.Root); run.exit != 0 || !strings.Contains(string(run.stdout), body) {
		t.Fatalf("the first worker could not read its mail: exit %d %s %s", run.exit, run.stdout, run.stderr)
	}

	if _, err := executeTeamRemoveMember(ctx, resolvedHome(t, w.op.home), teamRemoveMemberRequest{
		Team: "crew", Namespace: w.op.domain, CertificateID: added.CertificateID, Registry: w.op.pin(t),
	}, resolver); err != nil {
		t.Fatalf("remove the first worker: %v", err)
	}

	// No wait: the connect reads the holder's standing live.
	second, _ := namedSeat(t, ctx, w.op, w.person.seatUnderMachine(t, ctx, machine, machineID), "worker")
	again, err := executeWorkspaceConnect(ctx, second, w.op.base, w.op.teamID, resolver)
	if err != nil {
		t.Fatalf("a new agent could not take the removed agent's name: %v", err)
	}
	if again.Alias != "worker" || again.WorkspaceID == "" || again.WorkspaceID == connected.WorkspaceID {
		t.Fatalf("the new worker connected as %+v; the first was %+v", again, connected)
	}
	if run := show(second.Root); run.exit == 0 || strings.Contains(string(run.stdout)+string(run.stderr), body) {
		t.Fatalf("the new worker read the removed worker's conversation: exit %d %s %s", run.exit, run.stdout, run.stderr)
	}
	inbox := runCommandLine(t, resolver, second.Root, "mail", "inbox", "--show-all")
	if inbox.exit != 0 || strings.Contains(string(inbox.stdout), body) || strings.Contains(string(inbox.stdout), sent.ConversationID) {
		t.Fatalf("the new worker's inbox: exit %d %s %s", inbox.exit, inbox.stdout, inbox.stderr)
	}
	const fresh = "For the new worker."
	if run := runCommandLine(t, resolver, w.agent, "mail", "send", "--to", "worker", "--subject", "After", "--body", fresh); run.exit != 0 {
		t.Fatalf("mail to the name after the new worker connected: %s %s", run.stdout, run.stderr)
	}
	inbox = runCommandLine(t, resolver, second.Root, "mail", "inbox", "--show-all")
	if inbox.exit != 0 || !strings.Contains(string(inbox.stdout), fresh) || strings.Contains(string(inbox.stdout), body) {
		t.Fatalf("the new worker's inbox after new mail: exit %d %s %s", inbox.exit, inbox.stdout, inbox.stderr)
	}
}

// A name reaches whoever holds it now (docs/aweb-sot.md). An agent is removed
// and a new one connects under its name: the first mail and chat to the name,
// plain and encrypted, reach the new one at once, while the server's cached
// revocation list may still be the one from before the removal. Neither the
// old nor the new one's permanent ID, nor the sender's, changes that.
func TestANameReachesItsNewHolderAtOnce(t *testing.T) {
	for _, standing := range []string{"false", "true"} {
		t.Run("standing="+standing, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
			defer cancel()
			w := newTeamWorld(t, ctx, "AWEB_MEMBER_STANDING="+standing)
			t.Setenv("HOME", canonicalDir(t))
			resolver := w.stack.TXTResolver()
			controller := w.controllerHome(t)
			run := func(home standinghome.Home, args ...string) commandRun {
				t.Helper()
				r := runCommandLine(t, resolver, home.Root, append([]string{"--team", w.teamID}, args...)...)
				if r.exit != 0 {
					t.Fatalf("%q: exit %d %s %s", args, r.exit, r.stdout, r.stderr)
				}
				return r
			}
			join := func(name string, permanent bool, addressName string) (standinghome.Home, ed25519.PrivateKey) {
				t.Helper()
				var home standinghome.Home
				var key ed25519.PrivateKey
				if permanent {
					home, key, _ = registeredMemberNamed(t, ctx, w, name, addressName, "agent", nil, string(awid.AddressClaimCustodySelf))
				} else {
					home, key, _ = member(t, ctx, w, name)
				}
				run(home, "id", "encryption-key", "setup")
				return home, key
			}
			type sent struct {
				MessageID string `json:"message_id"`
				SessionID string `json:"session_id"`
			}
			localSender, _ := join("sender-local", false, "")
			permanentSender, _ := join("sender-permanent", true, "sender-permanent")
			senders := map[string]standinghome.Home{"sender-local": localSender, "sender-permanent": permanentSender}
			// write sends the name one of each from each sender.
			write := func(name, when string) (mails map[string]string, sessions map[string]string) {
				t.Helper()
				mails, sessions = map[string]string{}, map[string]string{}
				for from, home := range senders {
					for _, mode := range []string{"--plaintext", "--e2ee"} {
						body := when + " " + from + " " + mode
						var mail, chat sent
						if err := json.Unmarshal(run(home, "mail", "send", "--to", name, "--subject", when, "--body", body, mode).stdout, &mail); err != nil || mail.MessageID == "" {
							t.Fatalf("mail to %s: %+v %v", name, mail, err)
						}
						if err := json.Unmarshal(run(home, "chat", "send-and-leave", name, "chat "+body, mode, "--start-conversation").stdout, &chat); err != nil || chat.SessionID == "" {
							t.Fatalf("chat to %s: %+v %v", name, chat, err)
						}
						mails[mail.MessageID] = body
						sessions[chat.SessionID] = "chat " + body
					}
				}
				return mails, sessions
			}
			kind := map[bool]string{false: "local", true: "permanent"}
			for _, was := range []bool{false, true} {
				for _, is := range []bool{false, true} {
					name := kind[was] + "-then-" + kind[is]
					oldHome, oldKey := join(name, was, name)
					write(name, "before")
					cert, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(oldHome.Root, w.teamID)
					if err != nil {
						t.Fatal(err)
					}
					if _, err := w.removeMember(ctx, t, controller, cert.CertificateID, w.stack.RegistryURL); err != nil {
						t.Fatal(err)
					}
					removed := time.Now()
					// The address stays the old identity's, so the new one has its own.
					newHome, _ := join(name, is, "new-"+name)
					mails, sessions := write(name, "after")
					t.Logf("%s: all sent %.1fs after the removal", name, time.Since(removed).Seconds())

					inbox := string(run(newHome, "mail", "inbox", "--show-all").stdout)
					for id, body := range mails {
						if !strings.Contains(inbox, id) || !strings.Contains(inbox, body) {
							t.Errorf("%s: the new holder cannot read %q (%s): %s", name, body, id, inbox)
						}
					}
					if strings.Contains(inbox, "before ") {
						t.Errorf("%s: the new holder reads the old one's mail: %s", name, inbox)
					}
					if len(mails) != 4 || len(sessions) != 4 {
						t.Fatalf("%s: want four mails and four chats, got %v %v", name, mails, sessions)
					}
					for id, body := range sessions {
						if history := string(run(newHome, "chat", "history", "--session-id", id).stdout); !strings.Contains(history, body) {
							t.Errorf("%s: the new holder cannot read %q: %s", name, body, history)
						}
					}

					old, err := awid.NewWithIdentity(w.stack.ServerURL, oldKey, didOf(oldKey))
					if err != nil {
						t.Fatal(err)
					}
					if was {
						old.SetStableID(awid.ComputeStableID(oldKey.Public().(ed25519.PublicKey)))
					}
					// Its own keys open what it was sent before.
					oldEncryption, err := standinghome.LoadActiveEncryptionKey(oldHome.Root)
					if err != nil {
						t.Fatal(err)
					}
					old.SetE2EEKey(oldEncryption.Assertion, oldEncryption.Private)
					theirs, err := old.Inbox(ctx, awid.InboxParams{Limit: 100})
					if err != nil {
						t.Fatal(err)
					}
					if len(theirs.Messages) != 4 {
						t.Errorf("%s: the removed holder has %d mails, want the four from before", name, len(theirs.Messages))
					}
					for _, m := range theirs.Messages {
						if body, ok := mails[m.MessageID]; ok {
							t.Errorf("%s: %q reached the removed holder", name, body)
						}
					}
					chats, err := old.ChatListSessions(ctx)
					if err != nil {
						t.Fatal(err)
					}
					for _, c := range chats.Sessions {
						if body, ok := sessions[c.SessionID]; ok {
							t.Errorf("%s: %q reached the removed holder", name, body)
						}
					}
				}
			}
		})
	}
}
