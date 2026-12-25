package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/standinghome"
)

// In a plain terminal in an agent's directory, as `aweb spawn` makes it, the
// client acts as that agent: its mail is read and sent there with no option.
func TestAnAgentsDirectoryActsAsTheAgent(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	t.Setenv("HOME", canonicalDir(t))
	w := newTeamWorld(t, ctx)
	yara, _, _ := keyedMember(t, ctx, w, "yara")
	bob, _, _ := keyedMember(t, ctx, w, "bob")
	if run := runCommandLine(t, w.stack.TXTResolver(), yara.Root, "mail", "send", "--to", "bob", "--subject", "Hello", "--plaintext", "--body-file", bodyFile(t, "for bob")); run.exit != 0 {
		t.Fatalf("exit %d: %s", run.exit, run.stderr)
	}
	directory := canonicalDir(t)
	if err := os.Rename(bob.Root, filepath.Join(directory, standinghome.SeatDirName)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("AGENTS.md", filepath.Join(directory, "CLAUDE.md")); err != nil {
		t.Fatal(err)
	}
	here := func(args ...string) awebRun {
		t.Helper()
		return runAweb(t, ctx, awebBinary(t), directory, w.stack.ServerURL, []string{clientZoneEnv + "=" + w.stack.zoneAddress(), "SSL_CERT_FILE=" + w.stack.RegistryCAFile}, args...)
	}
	if run := here("mail", "inbox"); run.exit != 0 || !strings.Contains(string(run.stdout), "for bob") {
		t.Fatalf("mail inbox: exit %d; stdout=%s stderr=%s", run.exit, run.stdout, run.stderr)
	}
	run := here("--identity-home", directory, "mail", "inbox")
	if said := string(run.stdout) + string(run.stderr); run.exit == 0 || !strings.Contains(said, "run the command in that directory") || strings.Contains(said, "symbolic link") {
		t.Fatalf("naming the directory: exit %d; %s", run.exit, said)
	}
}
