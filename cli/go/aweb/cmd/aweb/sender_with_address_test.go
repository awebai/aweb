package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/standingregistry"
)

// On the real service, a sender with a registered address is shown as verified,
// by that address, however they name the one they write to, by name or by
// address, of the reader's team or of another of the same domain, and the wake
// types it. A message to a name signs a name: the address is the service's word
// until the registry confirms it, and one that is another's counts for nothing.
// A reader who comes from 0.1.8 knows the senders: confirmed at their address,
// with no saved state of their ID.
func TestASenderWithAnAddressIsVerifiedHoweverTheyWrite(t *testing.T) {
	for _, known := range []bool{false, true} {
		t.Run(fmt.Sprintf("known=%v", known), func(t *testing.T) { testSenderWithAnAddress(t, known) })
	}
}

func testSenderWithAnAddress(t *testing.T, known bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	var mu sync.Mutex
	falseAddress := map[string]string{} // what the service gives as the address of this message's sender
	var rewrite func(value any) bool
	rewrite = func(value any) (changed bool) {
		switch node := value.(type) {
		case map[string]any:
			if id, _ := node["message_id"].(string); falseAddress[id] != "" && node["from_did"] != nil {
				node["from_address"], changed = falseAddress[id], true
			}
			for _, child := range node {
				changed = rewrite(child) || changed
			}
		case []any:
			for _, child := range node {
				changed = rewrite(child) || changed
			}
		}
		return changed
	}
	// Here one address asks for everybody, more in a minute than one reader does.
	w := newRewrittenWorld(t, ctx, func(answer any) bool {
		mu.Lock()
		defer mu.Unlock()
		return rewrite(answer)
	}, "AWID_RATE_LIMITS=did_log=1000,did_key=1000,did_head=1000,address_get=1000,namespace_get=1000")
	bob, bobKey, _ := registeredMember(t, ctx, w, "bob", "agent")
	publishAtRegistry(t, ctx, w, bob, bobKey)
	ops := *w
	ops.team, ops.teamID, ops.teamKey = "ops", awid.BuildTeamID(w.domain, "ops"), newKey(t)
	if _, err := standingregistry.CreateTeam(ctx, w.stack.TXTResolver(), w.stack.RegistryURL, w.domain, ops.team, "Ops", didOf(ops.teamKey), w.namespaceKey); err != nil {
		t.Fatal(err)
	}
	entries, addresses := "pins:\n", "addresses:\n"
	member := func(world *teamWorld, name string) (standinghome.Home, ed25519.PrivateKey) {
		home, key, _ := registeredMemberAt(t, ctx, world, name, "agent", nil, string(awid.AddressClaimCustodySelf))
		publishAtRegistry(t, ctx, world, home, key)
		id := awid.ComputeStableID(key.Public().(ed25519.PublicKey))
		entries += fmt.Sprintf("    %[1]s:\n        address: %[2]s/%[3]s\n        stable_id: %[1]s\n        did_key: %[4]s\n        confirmed_by: registry\n        first_seen: \"2026-12-01T00:00:00Z\"\n        last_seen: \"2026-12-01T00:00:00Z\"\n        server: \"\"\n", id, w.domain, name, didOf(key))
		addresses += fmt.Sprintf("    %s/%s: %s\n", w.domain, name, id)
		return home, key
	}
	adele, adeleKey := member(w, "adele")
	dana, _ := member(&ops, "dana")
	keyedMember(t, ctx, w, "dana") // One of the reader's own team has her name, and is not her.
	bobs, danas, adeles := w.domain+"/bob", w.domain+"/dana", w.domain+"/adele"

	// Adele opens a chat of three, over the two teams.
	cert, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(adele.Root, w.teamID)
	if err != nil {
		t.Fatal(err)
	}
	adeleClient, err := awid.NewWithCertificate(w.stack.ServerURL, adeleKey, cert)
	if err != nil {
		t.Fatal(err)
	}
	group, err := adeleClient.ChatCreateSession(ctx, &awid.ChatCreateSessionRequest{ToAddresses: []string{bobs, danas}, Message: "a chat of three"})
	if err != nil {
		t.Fatal(err)
	}

	type message struct {
		text, from string // from is how the reader is shown the sender, "" when they are not confirmed
	}
	send := func(round string) map[string]message {
		t.Helper()
		sent := map[string]message{}
		for _, m := range []struct {
			who, from, row string
			home           standinghome.Home
			args           []string
			both           bool // plain and encrypted
		}{
			{"a teammate, mail to a name", adeles, "", adele, []string{"mail", "send", "--to", "bob", "--subject", "S"}, true},
			{"a teammate, mail to an address", adeles, "", adele, []string{"mail", "send", "--to-address", bobs, "--subject", "S"}, true},
			{"a teammate, chat to a name", adeles, "", adele, []string{"chat", "send-and-leave", "bob", "--start-conversation"}, true},
			{"another team, mail to a name", danas, "", dana, []string{"mail", "send", "--to", "crew~bob", "--subject", "S"}, false},
			{"another team, mail to an address", danas, "", dana, []string{"mail", "send", "--to-address", bobs, "--subject", "S"}, true},
			{"another team, chat to a name", danas, "", dana, []string{"chat", "send-and-leave", "crew~bob", "--start-conversation"}, false},
			{"another team, chat to an address", danas, "", dana, []string{"chat", "send-and-leave", bobs, "--start-conversation"}, true},
			{"another team, in a chat of three", danas, "", dana, []string{"chat", "send", "--session-id", group.SessionID}, false},
			{"a teammate, mail to a name, with another's address in the row", "adele", danas, adele, []string{"mail", "send", "--to", "bob", "--subject", "S"}, false},
			{"another team, mail to a name, with another's address in the row", "", adeles, dana, []string{"mail", "send", "--to", "crew~bob", "--subject", "S"}, false},
		} {
			if known && m.row != "" {
				continue // Only a saved state helps a known sender whom nobody gives an address.
			}
			flags := []string{"--plaintext"}
			if m.both {
				flags = append(flags, "--e2ee")
			}
			for _, flag := range flags {
				text := round + " of " + m.who + " " + flag + "."
				run := runCommandLine(t, w.stack.TXTResolver(), m.home.Root, append(append([]string{}, m.args...), flag, "--body-file", bodyFile(t, text))...)
				var answer struct {
					MessageID string `json:"message_id"`
				}
				if err := json.Unmarshal(run.stdout, &answer); err != nil || run.exit != 0 || answer.MessageID == "" {
					t.Fatalf("%s %s: %v: exit %d; stdout=%s stderr=%s", m.who, flag, err, run.exit, run.stdout, run.stderr)
				}
				mu.Lock()
				falseAddress[answer.MessageID] = m.row
				mu.Unlock()
				sent[answer.MessageID] = message{text, m.from}
			}
		}
		return sent
	}
	// The home directory of a reader: a new one, or one with the store of 0.1.8.
	storeOf := func() string {
		userHome := canonicalDir(t)
		if known {
			store := filepath.Join(userHome, ".config", "aweb-standing")
			if err := os.MkdirAll(store, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(store, "known_agents.yaml"), []byte(entries+addresses), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return userHome
	}

	sent, shown := send("text"), map[string]bool{}
	for id, line := range readChannel(t, ctx, w.stack, bob, len(sent)+1, 2*time.Minute, storeOf()) {
		m, ours := sent[id]
		if !ours {
			continue // Adele's first word in the chat of three.
		}
		if m.from == "" {
			if line.Meta["verified"] == "true" || strings.Contains(fmt.Sprint(line), adeles) {
				t.Errorf("the channel, %s %+v", m.text, line)
			}
			continue
		}
		if line.Meta["trust_status"] != string(awid.Verified) || line.Content != m.text || line.Meta["from"] != m.from || strings.Contains(line.Meta["responsibility"], "subject_mismatch") {
			t.Errorf("the channel, %s %+v; want verified from %s", m.text, line, m.from)
		}
		shown[m.from] = true
	}
	// An agent that writes a new mail takes the sender as the turn shows them.
	for from := range shown {
		if run := runCommandLine(t, w.stack.TXTResolver(), bob.Root, "mail", "send", "--to", from, "--subject", "S", "--body-file", bodyFile(t, "to "+from)); run.exit != 0 {
			t.Errorf("mail send --to %q: exit %d; stdout=%s stderr=%s", from, run.exit, run.stdout, run.stderr)
		}
	}

	userHome, instance := storeOf(), canonicalDir(t)
	typed := filepath.Join(instance, "typed")
	bin, framework := releaseLayout(t, ctx, writeTerminalOATS(t, instance, typed))
	if register := runAweb(t, ctx, bin, instance, "http://127.0.0.1:1", []string{"HOME=" + userHome},
		"wake", "register", "--home", instance, "--identity-home", bob.Root, "--delivery", "session"); register.exit != 0 {
		t.Fatalf("register: exit %d; stdout=%s stderr=%s", register.exit, register.stdout, register.stderr)
	}
	// The wake looks the domain up where the test has it.
	preload := filepath.Join(t.TempDir(), "dns.cjs")
	if err := os.WriteFile(preload, []byte(fmt.Sprintf("require('node:dns').setServers([%q]);\n", w.stack.zoneAddress())), 0o600); err != nil {
		t.Fatal(err)
	}
	env := append(callerEnvironment(), clientZoneEnv+"="+w.stack.zoneAddress(), "SSL_CERT_FILE="+w.stack.RegistryCAFile, "NODE_EXTRA_CA_CERTS="+w.stack.RegistryCAFile, "NODE_OPTIONS=--require="+preload,
		"HOME="+userHome, "USERPROFILE="+userHome, "XDG_CONFIG_HOME="+userHome, "XDG_STATE_HOME="+userHome)
	broker := startWakeRun(t, ctx, bin, instance, env, "--framework-node", framework.Node)
	defer broker.stop(t)
	woken := send("wake")
	var missing []string
	for deadline := time.Now().Add(40 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		data, _ := os.ReadFile(typed)
		missing = nil
		for _, m := range woken {
			if is := strings.Contains(string(data), m.text); is && m.from == "" {
				t.Fatalf("the wake typed %q:\n%s", m.text, data)
			} else if !is && m.from != "" {
				missing = append(missing, m.text)
			}
		}
		if len(missing) == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the wake did not type %q; it typed:\n%.1500s", missing, data)
		}
	}
}
