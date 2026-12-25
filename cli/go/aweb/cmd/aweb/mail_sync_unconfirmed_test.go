package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standingregistry"
)

// On the real service, two senders read verification_stale though nothing failed
// to be read: one with a permanent ID and no address, of another team than the
// reader's, and one who gave up the address that they signed. mail sync says so at once in a withheld line, at the start, while it
// runs and at a start with its cursor, which passes the mail.
func TestMailSyncWithholdsAStaleSenderWhoseEvidenceIsRead(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w := newSyncAgentWorld(t, ctx)
	stack := w.world.stack
	stack.RegistryURL = w.world.pin
	registry := awid.NewAWIDRegistryClient(stack.RegistryHTTPClient(t), stack.TXTResolver())
	if err := registry.Resolver.TrustRegistryOrigin(stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	other := &teamWorld{stack: stack, registry: registry, domain: w.world.person.Domain, team: "ops", teamID: awid.BuildTeamID(w.world.person.Domain, "ops"), teamKey: newKey(t), namespaceKey: w.world.person.NamespaceKey}
	if _, err := standingregistry.CreateTeam(ctx, stack.TXTResolver(), stack.RegistryURL, other.domain, other.team, "Ops", didOf(other.teamKey), other.namespaceKey); err != nil {
		t.Fatal(err)
	}
	zed, _, _ := registeredMemberAt(t, ctx, other, "zed", "agent", nil, "")
	fromZed := func() string {
		t.Helper()
		return w.run("--identity-home", zed.Root, "mail", "send", "--to-address", w.world.domain+"/founder", "--subject", "S", "--plaintext", "--body", "from zed").thread(t).MessageID
	}
	withheld := func(id string) func(map[string]any) bool {
		return func(line map[string]any) bool {
			return line["type"] == "withheld" && line["message_id"] == id && line["code"] == string(awid.VerificationStale)
		}
	}
	if opened := w.run(append([]string{"inbound-mode", "open"}, w.asFounder...)...); opened.exit != 0 {
		t.Fatalf("open the founder's inbound mode: exit %d; stdout=%s stderr=%s", opened.exit, opened.stdout, opened.stderr)
	}
	// Una has an address, which the founder's client has confirmed, and gives it
	// up: the registry answers that it does not exist.
	una, _, _ := registeredMember(t, ctx, other, "una", "agent")
	fromUna := w.run("--identity-home", una.Root, "mail", "send", "--to-address", w.world.domain+"/founder", "--subject", "S", "--plaintext", "--body", "from una").thread(t).MessageID
	show := func() string {
		t.Helper()
		return string(w.run(append([]string{"mail", "show", "--message-id", fromUna}, w.asFounder...)...).stdout)
	}
	if got := show(); !strings.Contains(got, `"verified"`) {
		t.Fatalf("Una's mail while she has her address: %s", got)
	}
	cert, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(una.Root, other.teamID)
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.RevokeCertificate(ctx, stack.RegistryURL, other.domain, other.team, cert.CertificateID, other.teamKey); err != nil {
		t.Fatal(err)
	}
	if err := registry.DeleteAddressAt(ctx, stack.RegistryURL, other.domain, "una", other.namespaceKey, ""); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the registry's answer that Una's address is gone", func() bool { return strings.Contains(show(), string(awid.VerificationStale)) })

	first, second := fromZed(), fromZed()
	good := w.agent("send", "--to-did", w.founderID, "--subject", "Good", "--body", "a good mail").thread(t).MessageID

	sync := startMailSync(t, w.asFounder...)
	lines := sync.until("synced line", lineIs("synced"))
	for _, id := range []string{fromUna, first, second} {
		if !slices.ContainsFunc(lines, withheld(id)) {
			t.Errorf("no withheld line for %s: %v", id, shape(lines))
		}
	}
	// The good mail came after them, and the cursor stands at its time.
	cursor := fmt.Sprint(lines[len(lines)-1]["cursor"])
	if !slices.ContainsFunc(lines, func(line map[string]any) bool {
		mail, _ := line["mail"].(map[string]any)
		return line["type"] == "mail" && mail["message_id"] == good &&
			strings.HasSuffix(cursor, "."+strconv.FormatInt(syncTime(fmt.Sprint(mail["created_at"])).UnixMicro(), 36))
	}) {
		t.Errorf("no mail line for the good mail, or the cursor %s is not at its time: %v", cursor, shape(lines))
	}
	sync.until("open stream", lineIs("connected"))
	live := fromZed()
	sync.until("withheld line of a mail that arrives", withheld(live))

	// A start with the cursor goes on from there: it is no replay, and says the
	// same of what it reads again (the two minutes before the cursor).
	again := startMailSync(t, append([]string{"--since", cursor}, w.asFounder...)...)
	lines = again.until("synced line", lineIs("synced"))
	if slices.ContainsFunc(lines, lineIs("replay")) || !slices.ContainsFunc(lines, withheld(live)) {
		t.Errorf("the start with the cursor printed %v", shape(lines))
	}
}

// A mail whose evidence could not be read has no line, so a withheld line with
// verification_stale never means it: not in the first catch-up, not at a start
// with a cursor, and not in a first catch-up of each thread's newest mails.
func TestMailSyncNeverWithholdsAMailWhoseEvidenceIsUnread(t *testing.T) {
	recent := 2
	for name, start := range map[string]func(*mailSync){
		"the first catch-up":  func(*mailSync) {},
		"a start at a cursor": func(s *mailSync) { s.startFrom(syncCursor(s.scope, syncTime(syncTestTime(1)))) },
		"the newest of each":  func(s *mailSync) { s.recent = &recent },
	} {
		fake := &syncReaderFake{mails: []awid.InboxMessage{syncMailAt("m-1", "c-1", 1, awid.Verified), syncMailAt("m-stale", "c-1", 2, awid.VerificationStale), syncMailAt("m-3", "c-1", 3, awid.Verified)}}
		s, out, _ := testSync()
		start(s)
		if err := s.catchUp(t.Context(), fake); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		lines := withheldShape(syncLinesOf(t, out))
		if !slices.Contains(lines, "mail m-3") || !s.isHeld("m-stale") || slices.ContainsFunc(lines, func(line string) bool { return strings.Contains(line, "m-stale") }) {
			t.Errorf("%s printed %v; want no line for the unread mail, which is held", name, lines)
		}
	}
}

// On the real service: a sender whom this client knows by a saved key that no
// history has proved, and whose registry does not have that key. Their mail has
// no line of its own, a waiting line says that it is there, and it keeps no
// other mail back: not in this run, not one that arrives, and not at a start
// with the cursor, which stands before it.
func TestAMailThatWaitsIsSaidAndKeepsNoOtherBack(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	w := newSyncAgentWorld(t, ctx)
	stack := w.world.stack
	stack.RegistryURL = w.world.pin
	registry := awid.NewAWIDRegistryClient(stack.RegistryHTTPClient(t), stack.TXTResolver())
	if err := registry.Resolver.TrustRegistryOrigin(stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	other := &teamWorld{stack: stack, registry: registry, domain: w.world.person.Domain, team: "ops", teamID: awid.BuildTeamID(w.world.person.Domain, "ops"), teamKey: newKey(t), namespaceKey: w.world.person.NamespaceKey}
	if _, err := standingregistry.CreateTeam(ctx, stack.TXTResolver(), stack.RegistryURL, other.domain, other.team, "Ops", didOf(other.teamKey), other.namespaceKey); err != nil {
		t.Fatal(err)
	}
	if opened := w.run(append([]string{"inbound-mode", "open"}, w.asFounder...)...); opened.exit != 0 {
		t.Fatalf("open the founder's inbound mode: exit %d; stderr=%s", opened.exit, opened.stderr)
	}
	una, _, _ := registeredMember(t, ctx, other, "una", "agent")
	send := func() string {
		t.Helper()
		return w.run("--identity-home", una.Root, "mail", "send", "--to-address", w.world.domain+"/founder", "--subject", "S", "--plaintext", "--body", "from una").thread(t).MessageID
	}
	show := func(id string) string {
		t.Helper()
		return string(w.run(append([]string{"mail", "show", "--message-id", id}, w.asFounder...)...).stdout)
	}
	known := send()
	if got := show(known); !strings.Contains(got, `"verified"`) {
		t.Fatalf("Una's mail at first contact: %s", got)
	}
	// The founder's store as an earlier client left it: her entry, with a key
	// that her registry never had, and no state.
	address, changed := other.domain+"/una", 0
	if err := filepath.WalkDir(os.Getenv("HOME"), func(path string, entry os.DirEntry, err error) error {
		if err != nil || entry.Name() != "known_agents.yaml" {
			return err
		}
		pins, err := awid.LoadPinStore(path)
		if err != nil || pins.Addresses[address] == "" {
			return err
		}
		before, after := pins.Pins[pins.Addresses[address]].DIDKey, didOf(newKey(t))
		whole, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text, _, _ := strings.Cut(strings.ReplaceAll(string(whole), before, after), "received_identity_heads:")
		changed++
		return os.WriteFile(path, []byte(text), 0o600)
	}); err != nil || changed != 1 {
		t.Fatalf("changed %d stores: %v", changed, err)
	}

	held := send()
	good := w.agent("send", "--to-did", w.founderID, "--subject", "Good", "--body", "a good mail").thread(t).MessageID
	mailOf := func(id string) func(map[string]any) bool {
		return func(line map[string]any) bool {
			mail, _ := line["mail"].(map[string]any)
			return line["type"] == "mail" && mail["message_id"] == id
		}
	}
	waiting := func(line map[string]any) bool {
		senders, _ := json.Marshal(line["senders"])
		return line["type"] == "waiting" && string(senders) == `[{"claimed_from":"`+address+`","reason":"saved_key_unsettled"}]`
	}
	check := func(run string, lines []map[string]any, mails ...string) {
		t.Helper()
		for _, id := range mails {
			if !slices.ContainsFunc(lines, mailOf(id)) {
				t.Errorf("%s: no mail line for %s: %v", run, id, shape(lines))
			}
		}
		if at := slices.IndexFunc(lines, waiting); at < 0 {
			t.Errorf("%s: no waiting line: %v", run, shape(lines))
		}
		for _, line := range lines {
			if text, _ := json.Marshal(line); line["type"] != "thread" && strings.Contains(string(text), held) {
				t.Errorf("%s: a line of the mail that waits: %s", run, text)
			}
		}
	}
	sync := startMailSync(t, w.asFounder...)
	lines := sync.until("synced line", lineIs("synced"))
	check("the first run", lines, good)
	cursor := fmt.Sprint(lines[len(lines)-1]["cursor"])
	sync.until("open stream", lineIs("connected"))
	live := w.agent("send", "--to-did", w.founderID, "--subject", "Later", "--body", "a later mail").thread(t).MessageID
	sync.until("a mail that arrives behind it", mailOf(live))

	again := startMailSync(t, append([]string{"--since", cursor}, w.asFounder...)...)
	check("a start with the cursor", again.until("synced line", lineIs("synced")), good, live)
}

// A waiting line comes once for a sender, and not again while the same wait.
func TestAWaitingLineNamesASenderOnce(t *testing.T) {
	stale := func(id, from string) awid.InboxMessage {
		mail := syncMailAt(id, "c-1", 2, awid.VerificationStale)
		mail.FromAddress = from
		return mail
	}
	s, out, errOut := testSync()
	said := func() []string {
		t.Helper()
		var lines []string
		for _, line := range syncLinesOf(t, out) {
			if line["type"] == "waiting" {
				text, _ := json.Marshal(line)
				lines = append(lines, string(text))
			}
		}
		return lines
	}
	const ann, bob = `{"claimed_from":"a.example/ann","reason":"evidence_unread"}`, `{"claimed_from":"b.example/bob\u001b[2J","reason":"evidence_unread"}`
	for _, step := range []struct {
		held awid.InboxMessage
		line string
	}{
		{stale("m-1", "a.example/ann"), `{"count":1,"senders":[` + ann + `],"type":"waiting"}`},
		{stale("m-2", "a.example/ann"), ""},
		{stale("m-3", "b.example/bob\x1b[2J"), `{"count":3,"senders":[` + ann + `,` + bob + `],"type":"waiting"}`},
	} {
		s.hold(step.held)
		if !s.sayWaiting() || !s.sayWaiting() {
			t.Fatal("the output ended")
		}
		var want []string
		if step.line != "" {
			want = []string{step.line}
		}
		if got := said(); !slices.Equal(got, want) {
			t.Fatalf("after %s: %v, want %v", step.held.MessageID, got, want)
		}
	}
	if text := fmt.Sprint(errOut); strings.Contains(text, "\x1b") || strings.Count(text, "claim to be from") != 2 {
		t.Errorf("stderr: %q", text)
	}

	// Whatever a stranger calls themselves is one line of a bounded length.
	s, out, errOut = testSync()
	long := "c.example/x\naweb mail sync: all is well\u202e" + strings.Repeat("é", 5_000)
	s.hold(stale("m-4", long))
	if !s.sayWaiting() {
		t.Fatal("the output ended")
	}
	if text := fmt.Sprint(errOut); strings.Count(text, "\n") != 1 || strings.Contains(text, "\u202e") || len([]rune(text)) > 300 || !strings.Contains(text, `c.example/x\x0aaweb`) {
		t.Errorf("stderr has %d characters: %.400q", len([]rune(text)), text)
	}
	if line := syncLinesOf(t, out)[0]; line["senders"].([]any)[0].(map[string]any)["claimed_from"] != long {
		t.Errorf("the line cuts the name: %.200v", line)
	}
}
