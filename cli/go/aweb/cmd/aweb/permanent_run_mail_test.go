package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// Mail reaches a permanent agent while it runs as it reaches any other agent.
// Its run speaks by a grant, in <home>/.aweb-permanent-grant, with no key of
// the agent's. Both ways are tested on the real service.

func (s *seatWorld) mailToResident(t *testing.T, body string) string {
	t.Helper()
	sent, err := s.bobSDK.SendMessage(s.ctx, &awid.SendMessageRequest{ToAlias: "resident", Subject: "tonight", Body: body})
	if err != nil {
		t.Fatal(err)
	}
	return sent.MessageID
}

// Claude's and pi's way: aweb's own channel.
func TestTheChannelBringsAPermanentRunItsMail(t *testing.T) {
	s := newSeatWorld(t, strings.Join(permanentWorkerScopes, ","))
	id := s.mailToResident(t, "please look at the report")
	line := readChannel(t, s.ctx, s.w.stack, s.seat, 1, time.Minute)[id]
	if line.Content != "please look at the report" || line.Meta["trust_status"] != string(awid.Verified) || line.Meta["from"] != "bob" {
		t.Fatalf("the channel gives the run %+v", line)
	}
}

// The way of every other harness: the wake service types it into the session.
// The agent's next start puts a new grant where the last one was: the start
// takes the agent off the wake service first and puts it back with the new one,
// so that nothing goes on with the grant that has ended.
func TestTheWakeBringsAPermanentRunItsMail(t *testing.T) {
	s := newSeatWorld(t, strings.Join(permanentWorkerScopes, ","))
	userHome, instance := canonicalDir(t), canonicalDir(t)
	grant := filepath.Join(instance, permanentGrantDir)
	if err := os.Rename(s.seat.Root, grant); err != nil {
		t.Fatal(err)
	}
	typed := filepath.Join(instance, "typed")
	bin, framework := releaseLayout(t, s.ctx, writeTerminalOATS(t, instance, typed))
	wake := func(args ...string) {
		t.Helper()
		if run := runAweb(t, s.ctx, bin, instance, "http://127.0.0.1:1", []string{"HOME=" + userHome}, append([]string{"wake"}, args...)...); run.exit != 0 {
			t.Fatalf("wake %v: exit %d; stdout=%s stderr=%s", args, run.exit, run.stdout, run.stderr)
		}
	}
	register := []string{"register", "--home", instance, "--identity-home", grant, "--delivery", "session"}
	wake(register...)
	env := append(callerEnvironment(), "HOME="+userHome, "USERPROFILE="+userHome, "XDG_CONFIG_HOME="+userHome, "XDG_STATE_HOME="+userHome)
	broker := startWakeRun(t, s.ctx, bin, instance, env, "--framework-node", framework.Node)
	arrives := func(body string) {
		t.Helper()
		s.mailToResident(t, body)
		for deadline := time.Now().Add(time.Minute); ; time.Sleep(200 * time.Millisecond) {
			data, _ := os.ReadFile(typed)
			for _, event := range strings.Split(string(data), "\x1e") {
				if strings.Contains(event, body) {
					if !strings.Contains(event, "- from: bob\n") || !strings.Contains(event, "- trust_status: verified\n") {
						t.Fatalf("the wake typed\n%s", event)
					}
					return
				}
			}
			if time.Now().After(deadline) {
				t.Fatalf("%q was not typed:\n%s\nbroker stderr:\n%s", body, data, broker.stderr)
			}
		}
	}
	arrives("the first run reads this")

	wake("deregister", "--home", instance)
	if run := s.run(t, s.resident, "revoke", s.grantID); run.exit != 0 {
		t.Fatalf("end the first grant: %s", run.stderr)
	}
	if err := os.RemoveAll(grant); err != nil {
		t.Fatal(err)
	}
	s.mint(t, s.resident, grantMintRequest{Scopes: []string{strings.Join(permanentWorkerScopes, ",")}, TTL: grantNeverTTL, Out: grant})
	wake(register...)
	arrives("the second run reads this")
	broker.stop(t)
}
