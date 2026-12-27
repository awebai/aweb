package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

// noRegistryAnswer is the service's refusal of a first message to an address
// while the registry does not say who holds it
// (server/tests/test_registered_address_first.py).
const noRegistryAnswer = `{"detail":"The registry that says who holds acme.com/bob did not answer. Nothing was sent; send it again later.","reason":"recipient_registry_unavailable"}`

// addressesAway is the fixture's setting under which its registry can fail
// each read of an address, and the switch for it.
func addressesAway(t *testing.T) (setting string, away func(bool)) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "addresses-away")
	return "AW_COMMAND_REGISTRY_AWAY_FILE=" + path, func(on bool) {
		t.Helper()
		var err error
		if on {
			err = os.WriteFile(path, nil, 0o600)
		} else {
			err = os.Remove(path)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

// A first mail or chat to an address is not sent while the registry does not
// say who holds it, and the command's answer says so: the reason is the same
// whether the client or the service asked. A teammate's name needs no such
// read.
func TestASendToAnAddressSaysThatTheRegistryIsAway(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	setting, away := addressesAway(t)
	w := newTeamWorld(t, ctx, setting)
	alice, _, _ := keyedMember(t, ctx, w, "alice")
	_, _, bob := keyedMember(t, ctx, w, "bob")
	aweb := func(args ...string) (commandRun, cliErrorBody) {
		t.Helper()
		run := runCommandLine(t, w.stack.TXTResolver(), alice.Root, append([]string{"--team", w.teamID}, append(args, "--json")...)...)
		var failed cliErrorEnvelope
		_ = json.Unmarshal(run.stdout, &failed)
		return run, failed.Error
	}
	mail := func(to string) []string {
		return []string{"mail", "send", "--to", to, "--subject", "To " + to, "--body", "Hello"}
	}
	chat := func(to string) []string {
		return []string{"chat", "send-and-leave", to, "Hello", "--start-conversation"}
	}
	address := w.domain + "/bob"
	if run, _ := aweb(mail(address)...); run.exit != 0 {
		t.Fatalf("a mail to a teammate by an address that nobody holds: exit %d; %s %s", run.exit, run.stdout, run.stderr)
	}
	away(true)
	for name, args := range map[string][]string{"mail": mail(w.domain + "/zoe"), "chat": chat(w.domain + "/zoe")} {
		run, failed := aweb(args...)
		if run.exit == 0 || failed.Reason != awid.ErrorCodeRecipientRegistryUnavailable || failed.Code == "error" {
			t.Errorf("%s: exit %d; %s %s", name, run.exit, run.stdout, run.stderr)
		}
	}
	for name, args := range map[string][]string{"mail": mail("bob"), "chat": chat("bob")} {
		if run, _ := aweb(args...); run.exit != 0 {
			t.Errorf("%s to a teammate's name: exit %d; %s %s", name, run.exit, run.stdout, run.stderr)
		}
	}
	away(false)
	for _, to := range []string{"zoe", w.domain + "/zoe"} {
		for name, args := range map[string][]string{"mail": mail(to), "chat": chat(to)} {
			if run, failed := aweb(args...); run.exit == 0 || failed.Reason != awid.ErrorCodeRecipientIdentityNotFound {
				t.Errorf("%s to %s, whom nobody is: exit %d; %s %s", name, to, run.exit, run.stdout, run.stderr)
			}
		}
	}
	if got := threadsTitled(t, ctx, bob, "To "+w.domain+"/zoe"); got != 0 {
		t.Errorf("%d mails were sent", got)
	}
}

// mail sync answers not_sent for such a send, with the reason, and the same
// send goes once when the registry is back. An answer without that code does
// not say that nothing was sent.
func TestMailSyncSendsOnceWhenTheRegistryIsBack(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	setting, away := addressesAway(t)
	proxy, _, _, asFounder, run := syncBehindIDProxy(t, ctx, setting)
	w, bob := proxy.world, proxy.world.person.Person
	resolver := w.stack.TXTResolver()
	registry, err := registrysel.Client(resolver, w.pin)
	if err != nil {
		t.Fatal(err)
	}
	controller, err := orgcreate.LoadProtectedKey(filepath.Join(w.home, "controller.key"))
	if err != nil {
		t.Fatal(err)
	}
	address := w.domain + "/bob"
	if _, err := registry.RegisterAddressAt(ctx, w.pin, w.domain, "bob", bob.StableID, bob.DIDKey, controller); err != nil {
		t.Fatal(err)
	}
	sync := startMailSync(t, asFounder...)
	sync.until("synced line", lineIs("synced"))
	id := newMessageID(t)
	sends := 0
	send := func() map[string]any {
		t.Helper()
		sends++
		op, err := json.Marshal(syncOp{Op: "send", ID: "try-" + string(rune('0'+sends)), To: address, Subject: "By address", Body: "Once", MessageID: id})
		if err != nil {
			t.Fatal(err)
		}
		sync.write(string(op))
		lines := sync.until("the answer", func(line map[string]any) bool {
			return (line["type"] == "sent" || line["type"] == "error") && line["id"] == "try-"+string(rune('0'+sends))
		})
		return lines[len(lines)-1]
	}
	notSent := func(what string, line map[string]any) {
		t.Helper()
		if line["type"] != "error" || line["code"] != syncNotSent || line["reason"] != awid.ErrorCodeRecipientRegistryUnavailable {
			t.Errorf("%s: %v", what, line)
		}
	}
	away(true)
	notSent("the registry is away", send())
	mail := append([]string{"mail", "send", "--to", address, "--subject", "By address", "--body", "Once", "--message-id", id}, asFounder...)
	var failed cliErrorEnvelope
	if own := run(mail...); json.Unmarshal(own.stdout, &failed) != nil || own.exit != 2 ||
		failed.Error.Code != awid.ErrorCodeRecipientRegistryUnavailable || failed.Error.Reason != awid.ErrorCodeRecipientRegistryUnavailable {
		t.Errorf("mail send, whose own read failed: exit %d; %s %s", own.exit, own.stdout, own.stderr)
	}
	away(false)
	proxy.set(func(p *idProxy) { p.refusal, p.refusalStatus = noRegistryAnswer, http.StatusServiceUnavailable })
	notSent("the service could not ask it", send())
	plain := run(mail...)
	failed = cliErrorEnvelope{}
	if err := json.Unmarshal(plain.stdout, &failed); err != nil || plain.exit != 2 || failed.Error.Code != "http_error" ||
		failed.Error.HTTPStatus != http.StatusServiceUnavailable || failed.Error.Reason != awid.ErrorCodeRecipientRegistryUnavailable {
		t.Errorf("mail send: exit %d; %s %s", plain.exit, plain.stdout, plain.stderr)
	}
	proxy.set(func(p *idProxy) { p.refusal, p.refusalStatus = `{"detail":"later"}`, http.StatusServiceUnavailable })
	if line := send(); line["code"] != syncUnknownOutcome {
		t.Errorf("another 503: %v", line)
	}
	proxy.set(func(p *idProxy) { p.refusal = "" })
	if line := send(); line["type"] != "sent" || line["message_id"] != id {
		t.Errorf("the registry is back: %v", line)
	}
	if line := send(); line["type"] != "sent" || line["result"] != resultSentBefore {
		t.Errorf("once more: %v", line)
	}
	if got := stackSQL(t, ctx, w.stack, "SELECT count(*) FROM aweb.messages WHERE message_id = :'id'::uuid OR subject = 'By address';", "id="+id); got != "1" {
		t.Errorf("%s mails are stored", got)
	}
}

// A name that no current member holds and an address that nobody holds are
// refused with one reason, by the commands and by mail sync.
func TestARecipientWhomNobodyIsHasItsReason(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	proxy, _, _, asFounder, run := syncBehindIDProxy(t, ctx)
	const reason = awid.ErrorCodeRecipientIdentityNotFound
	recipients := map[string]string{"name": "zoe", "address": proxy.world.domain + "/zoe"}
	for by, to := range recipients {
		var failed cliErrorEnvelope
		answer := run(append([]string{"mail", "send", "--to", to, "--subject", "To nobody", "--body", "Hello"}, asFounder...)...)
		if err := json.Unmarshal(answer.stdout, &failed); err != nil || answer.exit == 0 || failed.Error.Reason != reason {
			t.Errorf("mail send by %s: exit %d; %s %s", by, answer.exit, answer.stdout, answer.stderr)
		}
	}
	sync := startMailSync(t, asFounder...)
	sync.until("synced line", lineIs("synced"))
	for by, to := range recipients {
		op, err := json.Marshal(syncOp{Op: "send", ID: by, To: to, Subject: "To nobody", Body: "Hello"})
		if err != nil {
			t.Fatal(err)
		}
		sync.write(string(op))
		lines := sync.until("the answer", func(line map[string]any) bool { return line["id"] == by })
		if last := lines[len(lines)-1]; last["type"] != "error" || last["reason"] != reason {
			t.Errorf("mail sync by %s: %v", by, last)
		}
	}
}
