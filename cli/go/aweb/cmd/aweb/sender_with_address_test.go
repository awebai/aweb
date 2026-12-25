package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/standingregistry"
)

// On the real service, a sender with a registered address is shown as verified
// however they name the one they write to, by name or by address, of the
// reader's team or of another of the same domain, and the wake types it.
func TestASenderWithAnAddressIsVerifiedHoweverTheyWrite(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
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
	member := func(world *teamWorld, name string) standinghome.Home {
		home, key, _ := registeredMemberAt(t, ctx, world, name, "agent", nil, string(awid.AddressClaimCustodySelf))
		publishAtRegistry(t, ctx, world, home, key)
		return home
	}
	adele, dana := member(w, "adele"), member(&ops, "dana")
	address := w.domain + "/bob"
	sent, shown := map[string]string{}, map[string]string{}
	send := func(round string) {
		t.Helper()
		for _, m := range []struct {
			who  string
			home standinghome.Home
			args []string
		}{
			{"a teammate, mail to a name", adele, []string{"mail", "send", "--to", "bob", "--subject", "S"}},
			{"a teammate, mail to an address", adele, []string{"mail", "send", "--to-address", address, "--subject", "S"}},
			{"a teammate, chat to a name", adele, []string{"chat", "send-and-leave", "bob", "--start-conversation"}},
			{"another team, mail to an address", dana, []string{"mail", "send", "--to-address", address, "--subject", "S"}},
			{"another team, chat to an address", dana, []string{"chat", "send-and-leave", address, "--start-conversation"}},
		} {
			for _, flag := range []string{"--plaintext", "--e2ee"} {
				run := runCommandLine(t, w.stack.TXTResolver(), m.home.Root, append(append([]string{}, m.args...), flag, "--body-file", bodyFile(t, round+" of "+m.who+" "+flag+"."))...)
				var answer struct {
					MessageID string `json:"message_id"`
				}
				if err := json.Unmarshal(run.stdout, &answer); err != nil || run.exit != 0 || answer.MessageID == "" {
					t.Fatalf("%s %s: %v: exit %d; stdout=%s stderr=%s", m.who, flag, err, run.exit, run.stdout, run.stderr)
				}
				sent[answer.MessageID] = m.who + " " + flag
			}
		}
	}
	send("text")
	for id, line := range readChannel(t, ctx, w.stack, bob, len(sent), 2*time.Minute) {
		if line.Meta["trust_status"] != string(awid.Verified) || line.Content != "text of "+sent[id]+"." {
			t.Errorf("the channel, %s: %s, %q", sent[id], line.Meta["trust_status"], line.Content)
		}
		shown[line.Meta["from"]] = sent[id]
	}

	// An agent that writes a new mail takes the sender as the turn shows them.
	for from, what := range shown {
		if run := runCommandLine(t, w.stack.TXTResolver(), bob.Root, "mail", "send", "--to", from, "--subject", "S", "--body-file", bodyFile(t, "to "+from)); run.exit != 0 {
			t.Errorf("%s: mail send --to %q: exit %d; stderr=%s", what, from, run.exit, run.stderr)
		}
	}
	t.Logf("shown as: %v", shown)

	userHome, instance := canonicalDir(t), canonicalDir(t)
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
	env := append(callerEnvironment(), clientZoneEnv+"="+w.stack.zoneAddress(), "SSL_CERT_FILE="+w.stack.RegistryCAFile, "NODE_EXTRA_CA_CERTS="+w.stack.RegistryCAFile, "NODE_OPTIONS=--require="+preload, "HOME="+userHome, "USERPROFILE="+userHome, "XDG_CONFIG_HOME="+userHome, "XDG_STATE_HOME="+userHome)
	broker := startWakeRun(t, ctx, bin, instance, env, "--framework-node", framework.Node)
	defer broker.stop(t)
	send("wake")
	missing := []string{}
	for deadline := time.Now().Add(40 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		data, _ := os.ReadFile(typed)
		missing = missing[:0]
		for _, what := range sent {
			if !strings.Contains(string(data), "wake of "+what+".") {
				missing = append(missing, what)
			}
		}
		if len(missing) == 0 {
			return
		}
	}
	data, _ := os.ReadFile(typed)
	t.Errorf("the wake did not type: %q; it typed:\n%.1500s", missing, data)
}
