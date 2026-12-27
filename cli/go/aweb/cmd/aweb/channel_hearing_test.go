package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// An agent whose channel cannot open its stream says so in its home, by the
// kernel that its start named, with the reason; and takes it
// back once the stream is open.
func TestTheChannelSaysThatItsAgentCannotHear(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newTeamWorld(t, ctx)
	bob, _, _ := keyedMember(t, ctx, w, "bob")
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal(err)
	}
	dir, instance := canonicalDir(t), canonicalDir(t)
	kernel, asked, preload := filepath.Join(dir, "kernel.mjs"), filepath.Join(dir, "asked"), filepath.Join(dir, "preload.cjs")
	for path, content := range map[string]string{
		kernel: fmt.Sprintf("import { appendFileSync } from 'node:fs';\nappendFileSync(%q, process.argv.slice(2).join(' ') + '\\n');\n", asked),
		preload: fmt.Sprintf(`require('node:dns').setServers([%q]);
const reach = globalThis.fetch;
globalThis.fetch = (at, init) => process.env.DEAF && String(at).includes('/events/stream')
  ? Promise.reject(new TypeError('fetch failed', { cause: new Error('unable to verify the first certificate') })) : reach(at, init);
`, w.stack.zoneAddress()),
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	listen := func(env ...string) string {
		t.Helper()
		_ = os.Remove(asked)
		run, stop := context.WithTimeout(ctx, time.Minute)
		defer stop()
		executable, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(run, executable, "--identity-home", bob.Root, "channel", "stdio")
		cmd.Env = append(append(os.Environ(), "HOME="+t.TempDir(), clientZoneEnv+"="+w.stack.zoneAddress(), "SSL_CERT_FILE="+w.stack.RegistryCAFile,
			"NODE_OPTIONS=--require="+preload, "AWEB_STANDING_KERNEL="+kernel, "AWEB_STANDING_NODE="+node, "OATS_INSTANCE_HOME="+instance), env...)
		cmd.Cancel = func() error { return cmd.Process.Signal(os.Interrupt) }
		cmd.WaitDelay = 5 * time.Second
		input, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		said := ""
		for said == "" && run.Err() == nil {
			time.Sleep(100 * time.Millisecond)
			data, _ := os.ReadFile(asked)
			said = string(data)
		}
		_ = input.Close()
		stop()
		_ = cmd.Wait()
		return said
	}
	for _, c := range []struct{ env, want string }{
		{"DEAF=1", "instance waiting set --reason attention --message=It cannot hear its mail: the service's certificate is not trusted --producer aweb.messaging --home " + instance + " --json\n"},
		{"DEAF=", "instance waiting clear --producer aweb.messaging --home " + instance + " --json\n"},
	} {
		said := listen(c.env)
		if said != c.want {
			t.Errorf("%s: the channel said %q, want %q", c.env, said, c.want)
		}
	}
}
