package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/standingregistry"
)

// channelLine is one awakening as `aweb channel stdio` writes it.
type channelLine struct {
	Content string            `json:"content"`
	Meta    map[string]string `json:"meta"`
}

// readChannel runs home's channel, with a delivery history of its own, and a
// home directory of its own unless one is given, and
// gives the first awakening of each message until it has want of them or
// limit has passed.
func readChannel(t *testing.T, ctx context.Context, stack realStack, home standinghome.Home, want int, limit time.Duration, userHome ...string) map[string]channelLine {
	t.Helper()
	userHome = append(userHome, t.TempDir())
	ctx, stop := context.WithTimeout(ctx, limit)
	defer stop()
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	preload := filepath.Join(t.TempDir(), "dns.cjs")
	if err := os.WriteFile(preload, []byte(fmt.Sprintf("require('node:dns').setServers([%q]);\n", stack.zoneAddress())), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, executable, "--identity-home", home.Root, "channel", "stdio")
	cmd.Env = append(os.Environ(), "HOME="+userHome[0], clientZoneEnv+"="+stack.zoneAddress(),
		"SSL_CERT_FILE="+stack.RegistryCAFile, "NODE_EXTRA_CA_CERTS="+stack.RegistryCAFile, "NODE_OPTIONS=--require="+preload)
	cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
	cmd.WaitDelay = 5 * time.Second
	var diagnostics bytes.Buffer
	cmd.Stderr = &diagnostics
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	got := map[string]channelLine{}
	scan := bufio.NewScanner(stdout)
	scan.Buffer(nil, 1<<20)
	for (want == 0 || len(got) < want) && scan.Scan() {
		var line channelLine
		if err := json.Unmarshal(scan.Bytes(), &line); err != nil {
			t.Fatalf("channel line %s: %v", scan.Text(), err)
		}
		if id := line.Meta["message_id"]; id != "" {
			if _, seen := got[id]; !seen {
				got[id] = line
			}
		}
	}
	_ = input.Close()
	stop()
	_ = cmd.Wait()
	if len(got) < want {
		t.Fatalf("the channel gave %d of %d messages: %s", len(got), want, diagnostics.String())
	}
	return got
}

// On the real service, the channel tells an agent who a message is from by
// what the service confirms (docs/identity.md, "Name and address rules"): a
// sender with no permanent ID by name and team, never under an address; an
// agent with no address still with the person who answers for it. What it
// says of a member who has ended is pinned as it is today.
func TestTheChannelShowsASenderAsTheServiceConfirmsThem(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	w := newTeamWorld(t, ctx)
	bobHome, bobKey, _ := registeredMember(t, ctx, w, "bob", "agent")
	publishAtRegistry(t, ctx, w, bobHome, bobKey)

	ops := *w
	ops.team, ops.teamID, ops.teamKey = "ops", awid.BuildTeamID(w.domain, "ops"), newKey(t)
	if _, err := standingregistry.CreateTeam(ctx, w.stack.TXTResolver(), w.stack.RegistryURL, w.domain, ops.team, "Ops", didOf(ops.teamKey), w.namespaceKey); err != nil {
		t.Fatal(err)
	}

	type sender struct {
		home         standinghome.Home
		name, teamID string
		// shown is the name that the reader's agent is given: that of a teammate
		// alone, and of a member of another team with that team.
		shown string
	}
	senders := map[string]sender{}
	for who, in := range map[string]struct {
		world       *teamWorld
		name, shown string
	}{"yara of crew": {w, "yara", "yara"}, "yara of ops": {&ops, "yara", ops.teamID + "/yara"}, "ended before": {w, "early", "early"}, "ended after": {w, "late", "late"}} {
		home, _, _ := keyedMember(t, ctx, in.world, in.name)
		senders[who] = sender{home, in.name, in.world.teamID, in.shown}
	}
	// Ada is a person's agent with a permanent ID and no address.
	personHome, personKey, _ := registeredMember(t, ctx, w, "pat", "human")
	chain, err := awconfig.LoadInstalledIDChain(personHome.Root)
	if err != nil || chain == nil {
		t.Fatalf("the person's chain: %v", err)
	}
	person := idHolder{id: awid.ComputeStableID(personKey.Public().(ed25519.PublicKey)), didKey: didOf(personKey), key: personKey, chain: chain.Bundle}
	adaHome, adaKey, _ := registeredMemberAt(t, ctx, w, "ada", "agent", &person, "")
	publishAtRegistry(t, ctx, w, adaHome, adaKey)
	senders["ada"] = sender{adaHome, "ada", w.teamID, "ada"}

	type sent struct{ who, form string }
	messages := map[string]sent{}
	send := func(who string) {
		t.Helper()
		for _, form := range []string{"mail plain", "mail encrypted", "chat plain", "chat encrypted"} {
			args := []string{"chat", "send-and-leave", w.domain + "/bob", "--start-conversation"}
			if strings.HasPrefix(form, "mail") {
				args = []string{"mail", "send", "--to-address", w.domain + "/bob", "--subject", "Hello"}
			}
			flag := "--e2ee"
			if strings.HasSuffix(form, "plain") {
				flag = "--plaintext"
			}
			run := runCommandLine(t, w.stack.TXTResolver(), senders[who].home.Root, append(args, flag, "--body-file", bodyFile(t, "the text"))...)
			var answer struct {
				MessageID string `json:"message_id"`
			}
			if err := json.Unmarshal(run.stdout, &answer); err != nil || run.exit != 0 || answer.MessageID == "" {
				t.Fatalf("%s, %s: %v: exit %d; stdout=%s stderr=%s", who, form, err, run.exit, run.stdout, run.stderr)
			}
			messages[answer.MessageID] = sent{who, form}
		}
	}
	end := func(who string) {
		t.Helper()
		cert, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(senders[who].home.Root, w.teamID)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.registry.RevokeCertificate(ctx, w.stack.RegistryURL, w.domain, w.team, cert.CertificateID, w.teamKey); err != nil {
			t.Fatalf("end %s: %v", who, err)
		}
	}
	for who := range senders {
		if who != "ended before" {
			send(who)
		}
	}
	first := readChannel(t, ctx, w.stack, bobHome, len(messages), 2*time.Minute)
	for id, line := range first {
		m, ours := messages[id]
		if !ours {
			t.Errorf("the channel gave a message nobody sent: %+v", line)
			continue
		}
		from := senders[m.who]
		what := m.who + ", " + m.form
		if line.Meta["trust_status"] != string(awid.Verified) || line.Content != "the text" {
			t.Errorf("%s: %+v, want verified with its text", what, line)
		}
		if line.Meta["from"] != from.shown || line.Meta["sender_team_id"] != from.teamID {
			t.Errorf("%s: shown as %q of %q, want %q of %q", what, line.Meta["from"], line.Meta["sender_team_id"], from.shown, from.teamID)
		}
		var answers struct {
			Outcome string  `json:"outcome"`
			HumanID *string `json:"human_id"`
		}
		if err := json.Unmarshal([]byte(line.Meta["responsibility"]), &answers); err != nil {
			t.Errorf("%s: responsibility %q: %v", what, line.Meta["responsibility"], err)
		} else if m.who == "ada" && (answers.Outcome != "nearest_human" || answers.HumanID == nil || *answers.HumanID != person.id) {
			t.Errorf("%s: responsibility %s, want nearest_human %s", what, line.Meta["responsibility"], person.id)
		}
		// A host acknowledges the mail it has given its agent.
		if strings.HasPrefix(m.form, "mail") {
			if run := runCommandLine(t, w.stack.TXTResolver(), bobHome.Root, "mail", "ack", id); run.exit != 0 {
				t.Fatalf("%s: acknowledge: exit %d; stderr=%s", what, run.exit, run.stderr)
			}
		}
	}

	// TODAY: the service calls a member who has ended inactive, as it does one
	// revoked for cause, from when its revocation evidence is read again (up to
	// 60 s, awid/registry.py _TEAM_REVOCATIONS_CACHE_TTL_SECONDS). From then on
	// the text of what they sent and nobody read is withheld; what was read
	// does not come again.
	send("ended before")
	end("ended before")
	end("ended after")
	bobCert, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(bobHome.Root, w.teamID)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := awid.NewWithCertificate(w.stack.ServerURL, bobKey, bobCert)
	if err != nil {
		t.Fatal(err)
	}
	for ended := time.Now(); ; time.Sleep(time.Second) {
		standing := map[string]string{}
		for _, who := range []string{"ended before", "ended after"} {
			var member struct {
				Standing string `json:"standing"`
			}
			if err := bob.Get(ctx, "/v1/agents/by-alias/"+senders[who].name, &member); err != nil {
				t.Fatalf("%s's standing: %v", who, err)
			}
			standing[who] = member.Standing
		}
		if standing["ended before"] == "inactive" && standing["ended after"] == "inactive" {
			t.Logf("the service calls them inactive after %s", time.Since(ended).Round(time.Second))
			break
		}
		if time.Since(ended) > 90*time.Second {
			t.Fatalf("90 s after they ended, the service says %v", standing)
		}
	}
	after := readChannel(t, ctx, w.stack, bobHome, 0, 20*time.Second)
	for id, m := range messages {
		line, came := after[id]
		if m.who != "ended before" {
			if came {
				t.Errorf("%s, %s was read, and came again: %+v", m.who, m.form, line)
			}
			continue
		}
		if !came || line.Meta["trust_status"] != string(awid.IdentityMismatch) || line.Meta["content_withheld"] != "true" || strings.Contains(line.Content, "the text") || line.Meta["from"] != senders[m.who].name+" (team not known)" {
			t.Errorf("%s, %s: came %v, %+v", m.who, m.form, came, line)
		}
	}

	// An answer reaches the yara who wrote, and only that one.
	answered := ""
	for id, m := range messages {
		if m == (sent{"yara of ops", "mail encrypted"}) {
			answered = id
		}
	}
	if run := runCommandLine(t, w.stack.TXTResolver(), bobHome.Root, "mail", "reply", answered, "--body-file", bodyFile(t, "for the yara of ops")); run.exit != 0 {
		t.Fatalf("the answer: exit %d; stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
	}
	for who, want := range map[string]bool{"yara of ops": true, "yara of crew": false} {
		run := runCommandLine(t, w.stack.TXTResolver(), senders[who].home.Root, "mail", "inbox", "--show-all")
		if run.exit != 0 || strings.Contains(string(run.stdout), "for the yara of ops") != want {
			t.Errorf("%s has the answer: want %v; exit %d stdout=%s stderr=%s", who, want, run.exit, run.stdout, run.stderr)
		}
	}
	// A chat too, by its session, as the turn says. The name that it shows
	// reaches nobody, and is refused with the way to answer.
	chat := map[string]channelLine{}
	for id, m := range messages {
		if m.form == "chat plain" {
			chat[m.who] = first[id]
		}
	}
	outsider := chat["yara of ops"].Meta
	text := bodyFile(t, "in the chat, for the yara of ops")
	if run := runCommandLine(t, w.stack.TXTResolver(), bobHome.Root, "chat", "send", "--session-id", outsider["session_id"], "--plaintext", "--body-file", text); run.exit != 0 {
		t.Fatalf("the answer: exit %d; stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
	}
	byName := bodyFile(t, "to the name")
	for _, args := range [][]string{
		{"mail", "send", "--to", outsider["from"], "--subject", "S"},
		{"mail", "send", "--to-address", outsider["from"], "--subject", "S"},
		{"mail", "send", "--to", "yara (team not known)", "--subject", "S"},
		{"chat", "send-and-leave", outsider["from"], "--start-conversation"},
		{"chat", "send-and-wait", outsider["from"]},
		{"chat", "extend-wait", outsider["from"]},
	} {
		run := runCommandLine(t, w.stack.TXTResolver(), bobHome.Root, append(args, "--plaintext", "--body-file", byName)...)
		if message, _ := run.refusal(t)["message"].(string); run.exit == 0 || !strings.Contains(message, "aweb mail reply <message-id>") || !strings.Contains(message, "--session-id") {
			t.Errorf("%v: exit %d; stdout=%s stderr=%s", args, run.exit, run.stdout, run.stderr)
		}
	}
	for who, want := range map[string]bool{"yara of ops": true, "yara of crew": false} {
		got := string(runCommandLine(t, w.stack.TXTResolver(), senders[who].home.Root, "chat", "pending").stdout) +
			string(runCommandLine(t, w.stack.TXTResolver(), senders[who].home.Root, "mail", "inbox", "--show-all").stdout) +
			string(runCommandLine(t, w.stack.TXTResolver(), senders[who].home.Root, "chat", "history", "--session-id", chat[who].Meta["session_id"]).stdout)
		if strings.Contains(got, "in the chat, for the yara of ops") != want || strings.Contains(got, "to the name") {
			t.Errorf("%s has the answer: want %v, and nothing by the name; %s", who, want, got)
		}
	}
}

// An agent that is its key alone, with an ID chain from its person over their
// machine, comes with that person, in every form, by name and team and with
// no address.
func TestTheChannelNamesThePersonOfAnAgentWithOnlyAKey(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx).connected(t, ctx)
	machine, machineID, _ := w.person.machineUnderPerson(t, ctx)
	seat := func(name string) standinghome.Home {
		t.Helper()
		home := w.person.seatUnderMachine(t, ctx, machine, machineID)
		joined(t, ctx, w.op, home, name)
		key, err := awid.LoadSigningKey(filepath.Join(home.Root, "signing.key"))
		if err != nil {
			t.Fatal(err)
		}
		cert, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(home.Root, w.op.teamID)
		if err != nil {
			t.Fatal(err)
		}
		client, err := awid.NewWithCertificate(w.op.base, key, cert)
		if err != nil {
			t.Fatal(err)
		}
		publishKey(t, ctx, home, key, client, time.Now)
		return home
	}
	helper, bob := seat("helper"), seat("bob")
	forms := map[string]string{}
	for _, form := range []string{"mail --plaintext", "mail --e2ee", "chat --plaintext", "chat --e2ee"} {
		kind, flag, _ := strings.Cut(form, " ")
		args := map[string][]string{"mail": {"mail", "send", "--to", "bob", "--subject", "Hello"}, "chat": {"chat", "send-and-leave", "bob", "--start-conversation"}}[kind]
		run := runCommandLine(t, w.op.stack.TXTResolver(), helper.Root, append(args, flag, "--body-file", bodyFile(t, "the text"))...)
		var answer struct {
			MessageID string `json:"message_id"`
		}
		if err := json.Unmarshal(run.stdout, &answer); err != nil || run.exit != 0 || answer.MessageID == "" {
			t.Fatalf("%s: %v: exit %d; stdout=%s stderr=%s", form, err, run.exit, run.stdout, run.stderr)
		}
		forms[answer.MessageID] = form
	}
	for id, line := range readChannel(t, ctx, w.op.stack, bob, len(forms), 90*time.Second) {
		var answers struct {
			Outcome string  `json:"outcome"`
			HumanID *string `json:"human_id"`
		}
		if err := json.Unmarshal([]byte(line.Meta["responsibility"]), &answers); err != nil {
			t.Errorf("%s: responsibility %q: %v", forms[id], line.Meta["responsibility"], err)
		}
		if line.Meta["trust_status"] != string(awid.Verified) || line.Content != "the text" || line.Meta["from"] != "helper" || line.Meta["sender_team_id"] != w.op.teamID ||
			answers.Outcome != "nearest_human" || answers.HumanID == nil || *answers.HumanID != w.person.Person.StableID {
			t.Errorf("%s: %+v, want it verified, from helper of %s, with the person %s", forms[id], line, w.op.teamID, w.person.Person.StableID)
		}
	}
}

// The wake types the same into a session: two members of one name in two
// teams, each verified, by name and team and under no address.
func TestTheWakeShowsASenderAsTheServiceConfirmsThem(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	w := newTeamWorld(t, ctx)
	bob, bobKey, _ := registeredMember(t, ctx, w, "bob", "agent")
	publishAtRegistry(t, ctx, w, bob, bobKey)
	ops := *w
	ops.team, ops.teamID, ops.teamKey = "ops", awid.BuildTeamID(w.domain, "ops"), newKey(t)
	if _, err := standingregistry.CreateTeam(ctx, w.stack.TXTResolver(), w.stack.RegistryURL, w.domain, ops.team, "Ops", didOf(ops.teamKey), w.namespaceKey); err != nil {
		t.Fatal(err)
	}
	want, names := map[string]string{}, map[string]string{}
	for _, world := range []*teamWorld{w, &ops} {
		yara, _, _ := keyedMember(t, ctx, world, "yara")
		for _, form := range []string{"mail --plaintext", "mail --e2ee", "chat --plaintext", "chat --e2ee"} {
			kind, flag, _ := strings.Cut(form, " ")
			args := map[string][]string{"mail": {"mail", "send", "--to-address", w.domain + "/bob", "--subject", "Hello"}, "chat": {"chat", "send-and-leave", w.domain + "/bob", "--start-conversation"}}[kind]
			text := "from " + world.team + ", " + form
			if run := runCommandLine(t, w.stack.TXTResolver(), yara.Root, append(args, flag, "--body-file", bodyFile(t, text))...); run.exit != 0 {
				t.Fatalf("%s: exit %d; stdout=%s stderr=%s", text, run.exit, run.stdout, run.stderr)
			}
			want[text] = world.teamID
			names[text] = map[bool]string{true: "yara", false: ops.teamID + "/yara"}[world == w]
		}
	}

	userHome, instance := canonicalDir(t), canonicalDir(t)
	typed := filepath.Join(instance, "typed")
	bin, framework := releaseLayout(t, ctx, writeTerminalOATS(t, instance, typed))
	register := runAweb(t, ctx, bin, instance, "http://127.0.0.1:1", []string{"HOME=" + userHome},
		"wake", "register", "--home", instance, "--identity-home", bob.Root, "--delivery", "session")
	if register.exit != 0 {
		t.Fatalf("register: exit %d; stdout=%s stderr=%s", register.exit, register.stdout, register.stderr)
	}
	env := append(callerEnvironment(), "HOME="+userHome, "USERPROFILE="+userHome, "XDG_CONFIG_HOME="+userHome, "XDG_STATE_HOME="+userHome)
	broker := startWakeRun(t, ctx, bin, instance, env, "--framework-node", framework.Node)
	shown := map[string]string{}
	for deadline := time.Now().Add(2 * time.Minute); len(shown) < len(want); time.Sleep(200 * time.Millisecond) {
		data, _ := os.ReadFile(typed)
		for _, event := range strings.Split(string(data), "\x1e") {
			for text := range want {
				if strings.Contains(event, text) {
					shown[text] = event
				}
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the wake typed %d of %d messages:\n%s\nbroker stderr:\n%s", len(shown), len(want), data, broker.stderr)
		}
	}
	for text, teamID := range want {
		event := shown[text]
		for _, line := range []string{"- from: " + names[text] + "\n", "- sender_team_id: " + teamID + "\n", "- trust_status: verified\n"} {
			if !strings.Contains(event, line) {
				t.Errorf("%s: the wake typed no %q:\n%s", text, line, event)
			}
		}
		if strings.Contains(strings.ReplaceAll(event, ops.teamID+"/yara", ""), w.domain+"/yara") {
			t.Errorf("%s: the wake typed an address of a sender who has none:\n%s", text, event)
		}
	}
	broker.stop(t)
}

// An agent with no address that writes to an ID signs its own key in the place
// of a name. That says nothing false of it: the mail is verified, by name and
// team, in the channel and in mail show.
func TestAMailWhoseLabelIsTheSendersOwnKeyIsVerified(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonTeamWorld(t, ctx).connected(t, ctx)
	machine, machineID, _ := w.person.machineUnderPerson(t, ctx)
	seats := map[string]standinghome.Home{}
	for _, name := range []string{"helper", "bob"} {
		seats[name] = w.person.seatUnderMachine(t, ctx, machine, machineID)
		joined(t, ctx, w.op, seats[name], name)
	}
	helper, bob := didKeyOfHome(t, seats["helper"]), didKeyOfHome(t, seats["bob"])
	run := runCommandLine(t, w.op.stack.TXTResolver(), seats["helper"].Root, "mail", "send", "--to-did", bob, "--subject", "Hello", "--plaintext", "--body-file", bodyFile(t, "the text"))
	var sent struct {
		MessageID string `json:"message_id"`
	}
	if err := json.Unmarshal(run.stdout, &sent); err != nil || run.exit != 0 || sent.MessageID == "" {
		t.Fatalf("send: %v: exit %d; stdout=%s stderr=%s", err, run.exit, run.stdout, run.stderr)
	}

	line := readChannel(t, ctx, w.op.stack, seats["bob"], 1, 60*time.Second)[sent.MessageID]
	if line.Meta["trust_status"] != string(awid.Verified) || line.Content != "the text" || line.Meta["from"] != "helper" || line.Meta["sender_team_id"] != w.op.teamID {
		t.Errorf("the channel: %+v, want it verified, from helper of %s", line, w.op.teamID)
	}

	run = runCommandLine(t, w.op.stack.TXTResolver(), seats["bob"].Root, "mail", "show", "--message-id", sent.MessageID)
	var shown struct {
		Messages []struct {
			Body               string                  `json:"body"`
			FromAlias          string                  `json:"from_alias"`
			SignedPayload      string                  `json:"signed_payload"`
			VerificationStatus awid.VerificationStatus `json:"verification_status"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(run.stdout, &shown); err != nil || run.exit != 0 || len(shown.Messages) != 1 {
		t.Fatalf("mail show: %v: exit %d; stdout=%s stderr=%s", err, run.exit, run.stdout, run.stderr)
	}
	message := shown.Messages[0]
	if message.VerificationStatus != awid.Verified || message.Body != "the text" || message.FromAlias != "helper" {
		t.Errorf("mail show: %+v, want it verified, from helper", message)
	}
	var signed struct {
		From string `json:"from"`
	}
	if err := json.Unmarshal([]byte(message.SignedPayload), &signed); err != nil || signed.From != helper {
		t.Fatalf("the mail signs the label %q (%v), want the sender's own key %s: this test is then of another case", signed.From, err, helper)
	}
}

// Mail that the wake must hold stands in nobody's way: a chat of a verified
// sender is typed, one that waited with the held mail and one that comes while
// it is held.
func TestAHeldMailDoesNotKeepAChatFromTheWake(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	w := newTeamWorld(t, ctx)
	bob, bobKey, _ := registeredMember(t, ctx, w, "bob", "agent")
	publishAtRegistry(t, ctx, w, bob, bobKey)
	ops := *w
	ops.team, ops.teamID, ops.teamKey = "ops", awid.BuildTeamID(w.domain, "ops"), newKey(t)
	if _, err := standingregistry.CreateTeam(ctx, w.stack.TXTResolver(), w.stack.RegistryURL, w.domain, ops.team, "Ops", didOf(ops.teamKey), w.namespaceKey); err != nil {
		t.Fatal(err)
	}
	// Nobody of bob's team can confirm sam: a member of another, with a
	// permanent ID and no address.
	sam, samKey, _ := registeredMemberAt(t, ctx, &ops, "sam", "agent", nil, "")
	publishAtRegistry(t, ctx, &ops, sam, samKey)
	yara, _, _ := keyedMember(t, ctx, w, "yara")
	send := func(from standinghome.Home, text string, args ...string) {
		t.Helper()
		if run := runCommandLine(t, w.stack.TXTResolver(), from.Root, append(args, "--plaintext", "--body-file", bodyFile(t, text))...); run.exit != 0 {
			t.Fatalf("%s: exit %d; stdout=%s stderr=%s", text, run.exit, run.stdout, run.stderr)
		}
	}
	address := w.domain + "/bob"
	for _, text := range []string{"held one", "held two", "held three"} {
		send(sam, text, "mail", "send", "--to-address", address, "--subject", "Hello")
	}
	send(yara, "the waiting chat", "chat", "send-and-leave", address, "--start-conversation")

	userHome, instance := canonicalDir(t), canonicalDir(t)
	typed := filepath.Join(instance, "typed")
	bin, framework := releaseLayout(t, ctx, writeTerminalOATS(t, instance, typed))
	register := runAweb(t, ctx, bin, instance, "http://127.0.0.1:1", []string{"HOME=" + userHome},
		"wake", "register", "--home", instance, "--identity-home", bob.Root, "--delivery", "session")
	if register.exit != 0 {
		t.Fatalf("register: exit %d; stdout=%s stderr=%s", register.exit, register.stdout, register.stderr)
	}
	env := append(callerEnvironment(), "HOME="+userHome, "USERPROFILE="+userHome, "XDG_CONFIG_HOME="+userHome, "XDG_STATE_HOME="+userHome)
	broker := startWakeRun(t, ctx, bin, instance, env, "--framework-node", framework.Node)
	waitFor := func(what string, since time.Time, there func(string) bool) {
		t.Helper()
		for deadline := time.Now().Add(90 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			data, _ := os.ReadFile(typed)
			if there(string(data)) {
				t.Logf("%s after %s", what, time.Since(since).Round(100*time.Millisecond))
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("%s: not in 90 s; typed:\n%s\nbroker stderr:\n%s", what, data, broker.stderr)
			}
		}
	}
	held := func(data string) bool {
		return strings.Contains(data, "[aweb] Messages wait that were not shown: 3 ")
	}
	started := time.Now()
	waitFor("the waiting chat was typed", started, func(data string) bool { return strings.Contains(data, "the waiting chat") })
	waitFor("the line for all three was typed", started, held)
	sentAt := time.Now()
	send(yara, "the chat that came later", "chat", "send-and-leave", address)
	waitFor("the later chat was typed", sentAt, func(data string) bool { return strings.Contains(data, "the chat that came later") })
	data, _ := os.ReadFile(typed)
	if strings.Contains(string(data), "held one") || strings.Contains(string(data), "held two") || strings.Contains(string(data), "held three") {
		t.Fatalf("the text of a held mail was typed:\n%s", data)
	}
	broker.stop(t)
}
