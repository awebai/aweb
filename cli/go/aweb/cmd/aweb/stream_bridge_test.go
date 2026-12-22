package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestStreamBridgeOnTheRealStack runs aweb.messaging's stream bridge
// (framework/oats-package/capabilities/aweb-messaging/lib/stream-bridge.mjs)
// with this client against the real server and registry. The suite is
// framework/test/aweb-messaging-stream-bridge.stack.mjs. Here the world is
// made: two seats of one machine under a registered person, both members of
// the team. One seat, `helper`, runs the bridge. The other, `asker`, mails it
// and reads what reaches it: the drafts on its event stream and the mails in
// its conversation. Only Claude is a stand-in: an outside program, which the
// suite scripts.
func TestStreamBridgeOnTheRealStack(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	op := newServiceOperatorWith(t, ctx, "/api", "AW_COMMAND_STANDING=true", "AWEB_MEMBER_STANDING=true")
	op.register(t, op.base).answer(t, registerKeys...)
	op.setServer(t, op.base).answer(t, serverKeys...)
	person := registeredPerson(t, ctx, op.stack, op.stack.RegistryURL, op.domain, op.controller)
	machine, machineID, _ := person.machineUnderPerson(t, ctx)
	helper := person.seatUnderMachine(t, ctx, machine, machineID)
	joined(t, ctx, op, helper, "helper")
	asker := person.seatUnderMachine(t, ctx, machine, machineID)
	joined(t, ctx, op, asker, "asker")
	// Both publish an encryption key, so the asker may mail the helper encrypted and the helper may answer so.
	for _, seat := range []string{helper.Root, asker.Root} {
		if r := op.run(t, seat, "id", "encryption-key", "setup"); r.exit != 0 {
			t.Fatalf("encryption key of %s: exit %d\n%s%s", seat, r.exit, r.stdout, r.stderr)
		}
	}

	client, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// The channel's node resolves the stack's names through the stack's zone.
	preload := filepath.Join(t.TempDir(), "dns.cjs")
	if err := os.WriteFile(preload, fmt.Appendf(nil, "require('node:dns').setServers([%q]);\n", op.stack.zoneAddress()), 0o600); err != nil {
		t.Fatal(err)
	}
	world, err := json.Marshal(map[string]any{
		"client": client,
		"seat":   helper.Root,
		"alias":  "helper",
		"asker":  asker.Root,
		"env": map[string]string{
			clientZoneEnv:         op.stack.zoneAddress(),
			"SSL_CERT_FILE":       op.stack.RegistryCAFile,
			"NODE_EXTRA_CA_CERTS": op.stack.RegistryCAFile,
			"NODE_OPTIONS":        "--require=" + preload,
			"HOME":                os.Getenv("HOME"),
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	suite, err := filepath.Abs("../../../../../framework/test/aweb-messaging-stream-bridge.stack.mjs")
	if err != nil {
		t.Fatal(err)
	}
	args := []string{"--test", "--test-reporter=spec", "--test-concurrency=1"}
	if pattern := os.Getenv("AWEB_STREAM_BRIDGE_TESTS"); pattern != "" {
		args = append(args, "--test-name-pattern="+pattern)
	}
	node := exec.CommandContext(ctx, "node", append(args, suite)...)
	node.Dir = filepath.Dir(suite)
	node.Env = append(os.Environ(), "AWEB_STREAM_BRIDGE_WORLD="+string(world))
	out, err := node.CombinedOutput()
	if err != nil {
		t.Fatalf("the stream bridge's suite failed: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
