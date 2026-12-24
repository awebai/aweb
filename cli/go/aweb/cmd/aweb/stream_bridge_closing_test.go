//go:build unix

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

// TestStreamBridgeWhereThreadsCloseOnTheRealStack runs the stream bridge with
// this client against the real server and registry, for an agent whose
// organisation has threads that close by themselves, with mails of its person.
// The suite is framework/test/aweb-messaging-stream-bridge-closing.stack.mjs.
// Here the world is made: a person, their agent `lead` with its record, and
// two threads in which the person wrote last. One names a Task in progress;
// in the other nothing will be owed once the agent has answered.
func TestStreamBridgeWhereThreadsCloseOnTheRealStack(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	h := newHelperWorld(t, ctx)
	person := h.w.person.Person.StableID
	seat, lead := h.newSeat("lead")
	o := newCoordinatorsOrg(t, "")
	o.threadsClosing(t, true)
	o.answer(t, "definition", map[string]any{"valid": true, "problems": []any{}, "definition": map[string]any{"organization": "acme.com", "teams": []any{}, "threadsCloseByThemselves": true,
		"taskReader": taskReaderScript(t, `echo '{"kind":"task","name":"The count","state":"in_progress","steps":[{"name":"Mend it","state":"in_progress"}]}'`)}})
	o.answer(t, "rows", []any{})
	record := leadRecord()
	record["instance"], record["topLevelThreads"] = "lead", true
	record["workspace"] = map[string]any{"deployment": o.folder}
	writeAgentRecord(t, seat.Root, record)
	thread := func(subject, says string, more ...string) map[string]string {
		t.Helper()
		id := lead(append([]string{"send", "--to-did", person, "--subject", subject, "--body", "I start."}, more...)...).thread(t).ConversationID
		return map[string]string{"conversation_id": id, "message_id": h.person("send", "--conversation-id", id, "--body", says).thread(t).MessageID}
	}
	working := thread("Fix the count", "Is it done?", "--task", "task-1")
	done := thread("The title", "Is the title right?")

	client, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	framework, err := json.Marshal(o.framework)
	if err != nil {
		t.Fatal(err)
	}
	zone := h.w.op.stack.zoneAddress()
	preload := filepath.Join(t.TempDir(), "dns.cjs")
	if err := os.WriteFile(preload, fmt.Appendf(nil, "require('node:dns').setServers([%q]);\n", zone), 0o600); err != nil {
		t.Fatal(err)
	}
	world, err := json.Marshal(map[string]any{
		"client": client, "seat": seat.Root, "working": working, "done": done,
		"env": map[string]string{
			clientZoneEnv:         zone,
			clientFrameworkEnv:    string(framework),
			"SSL_CERT_FILE":       h.w.op.stack.RegistryCAFile,
			"NODE_EXTRA_CA_CERTS": h.w.op.stack.RegistryCAFile,
			"NODE_OPTIONS":        "--require=" + preload,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	suite, err := filepath.Abs(filepath.Join(processDirectory, "../../../../../framework/test/aweb-messaging-stream-bridge-closing.stack.mjs"))
	if err != nil {
		t.Fatal(err)
	}
	node := exec.CommandContext(ctx, "node", "--test", "--test-reporter=spec", suite)
	node.Dir = filepath.Dir(suite)
	node.Env = append(os.Environ(), "AWEB_STREAM_BRIDGE_WORLD="+string(world))
	out, err := node.CombinedOutput()
	if err != nil {
		t.Fatalf("the suite failed: %v\n%s", err, out)
	}
	t.Logf("%s", out)
}
