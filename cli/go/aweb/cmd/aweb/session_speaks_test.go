package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/pflag"

	"github.com/awebai/aw/aweb/internal/standinghome"
)

// The harness of an agent lets the commands of its messages run unasked by how
// their line begins. So in its session the client itself holds them to the
// agent's own identity, wherever the line names another one; every other
// command, which the harness asks for, may name one, as the framework does
// when an agent starts a helper.
func TestInItsSessionAnAgentsMessagesAreItsOwn(t *testing.T) {
	dir := canonicalDir(t)
	seat, other, linked := filepath.Join(dir, "seat"), filepath.Join(dir, "other"), filepath.Join(dir, "linked")
	for _, home := range []string{seat, other} {
		if err := os.Mkdir(home, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(seat, linked); err != nil {
		t.Fatal(err)
	}
	refused := func(args ...string) bool {
		t.Helper()
		root := newRootCommand(io.Discard, io.Discard)
		cmd, flags, err := root.Find(args)
		if err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		if err := cmd.ParseFlags(flags); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		err = seatSpeaksAsItself(cmd)
		var not *refusal
		if err != nil && (!errors.As(err, &not) || not.code != "person_required" || !strings.HasPrefix(not.message, "Nothing was done: ")) {
			t.Fatalf("%v: %v", args, err)
		}
		return err != nil
	}
	send := []string{"mail", "send", "--to", "bob", "--body", "hi"}
	// A person's own terminal, and one that a start of ours has not set up.
	if refused(append(send, "--identity-home", other)...) {
		t.Fatal("a person's terminal is held to an agent")
	}
	t.Setenv(standinghome.EnvVar, seat)
	if refused(append(send, "--identity-home", other)...) {
		t.Fatal("a terminal without a session is held to an agent")
	}
	t.Setenv("CODEX_THREAD_ID", "session")
	for _, own := range [][]string{send, append(send, "--identity-home", seat), append(send, "--identity-home", linked), {"mail", "inbox"}, {"workspace", "status"}} {
		if refused(own...) {
			t.Errorf("%v: the agent's own message is refused", own)
		}
	}
	for command := range unaskedCommands {
		words := strings.Fields(command)[1:]
		if found, _, err := newRootCommand(io.Discard, io.Discard).Find(words); err != nil || found.CommandPath() != command {
			t.Errorf("%s is no command of aweb: %v", command, err)
		}
		if !refused(append(words, "--identity-home", other)...) {
			t.Errorf("%s acts as another identity", command)
		}
		if !refused(append([]string{"--identity-home", other}, words...)...) {
			t.Errorf("%s acts as another identity named before it", command)
		}
	}
	// By the command line, before the other home is even read: it is empty.
	var out, errOut strings.Builder
	if exit := runCLI(append(send, "--subject", "hi", "--identity-home", other, "--json"), &out, &errOut); exit != 2 || !strings.Contains(out.String(), `"code":"person_required"`) {
		t.Errorf("the command line: exit %d: %s%s", exit, out.String(), errOut.String())
	}
	if !refused("mail", "inbox", "--human", "did:aw:somebody") {
		t.Error("an agent reads a person's mail unasked")
	}
	// What the harness asks for, the framework among its callers.
	for _, asked := range [][]string{{"id", "show"}, {"id", "grant", "mint"}, {"wake", "register"}, {"mail", "serve"}} {
		if refused(append(asked, "--identity-home", other)...) {
			t.Errorf("%v with another home is refused", asked)
		}
	}
}

// What an agent sends unasked comes from its own folders: its home, its work
// tree and the temporary folder, by the file's real path.
func TestInItsSessionAnAgentSendsOnlyItsOwnFiles(t *testing.T) {
	// The temporary folder is an agent's too, so nothing here may lie in it.
	person, err := os.MkdirTemp(".", "session-files-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(person) })
	person = canonicalOrSame(absolute(t, person))
	t.Setenv("TMPDIR", canonicalDir(t))
	home, tree := filepath.Join(person, "home"), filepath.Join(person, "tree")
	files := map[string]string{"secret": filepath.Join(person, "id_ed25519"), "own": filepath.Join(home, "answer.md"), "work": filepath.Join(tree, "report.md"), "temporary": filepath.Join(os.TempDir(), "note.md")}
	for _, dir := range []string{home, tree} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, path := range files {
		writeFileMode(t, path, name, 0o600)
	}
	for link, target := range map[string]string{filepath.Join(home, "work"): tree, filepath.Join(home, "innocent.md"): files["secret"]} {
		if err := os.Symlink(target, link); err != nil {
			t.Fatal(err)
		}
	}
	if body, err := resolveMailBody("", files["secret"]); err != nil || body != "secret" {
		t.Fatalf("a person's own terminal: %q, %v", body, err)
	}
	t.Setenv("CLAUDECODE", "1")
	t.Setenv(standinghome.EnvVar, filepath.Join(home, standinghome.SeatDirName))
	t.Setenv("OATS_INSTANCE_HOME", home)
	for name, path := range map[string]string{"own": files["own"], "work": filepath.Join(home, "work", "report.md"), "temporary": files["temporary"]} {
		if body, err := resolveMailBody("", path); err != nil || body != name {
			t.Errorf("%s: %q, %v", name, body, err)
		}
	}
	refusal := func(path string) string {
		t.Helper()
		body, err := resolveMailBody("", path)
		var not *refusal
		if !errors.As(err, &not) {
			t.Errorf("%s: %q, %v", path, body, err)
			return ""
		}
		return not.code + ": " + not.message
	}
	const outside = "file_outside_agent: Nothing was sent. The message file '%s' is outside this agent's folders. If you meant to share it, copy it into the agent's home folder and try again with that copy."
	second := filepath.Join(home, "second.md")
	if err := os.Link(files["secret"], second); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{files["secret"], filepath.Join(home, "innocent.md"), second, filepath.Join(home, "..", "id_ed25519"), "/dev/stdin"} {
		if got, want := refusal(path), fmt.Sprintf(outside, filepath.Base(path)); got != want {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
	// The rule holds as well where the session names only the agent's identity.
	t.Setenv("OATS_INSTANCE_HOME", "")
	if got, want := refusal(files["secret"]), fmt.Sprintf(outside, "id_ed25519"); got != want {
		t.Errorf("without the home's name: %q", got)
	}
	if body, err := resolveMailBody("", files["own"]); err != nil || body != "own" {
		t.Errorf("without the home's name: %q, %v", body, err)
	}
	// Its own keys lie in its home, and are never sent, by whatever name.
	seat, grant := filepath.Join(home, standinghome.SeatDirName), filepath.Join(home, ".aweb-permanent-grant")
	for path, text := range map[string]string{
		filepath.Join(seat, "signing.key"): "k", filepath.Join(seat, standinghome.MarkerFile): "{}", filepath.Join(seat, "deeper", "notes.md"): "n",
		filepath.Join(grant, standinghome.GrantFile): "g", filepath.Join(home, ".aw", "identity.yaml"): "i",
		filepath.Join(home, "signing.key"): "copied", filepath.Join(home, "harmless.md"): strings.Repeat("words\n", 2000) + "-----BEGIN OPENSSH PRIVATE KEY-----\nx",
		filepath.Join(home, ".aweb-stream", "unsent", "reply.md"): "an answer that was not sent",
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		writeFileMode(t, path, text, 0o600)
	}
	for _, path := range []string{filepath.Join(seat, "signing.key"), filepath.Join(seat, "deeper", "notes.md"), filepath.Join(grant, standinghome.GrantFile),
		filepath.Join(home, ".aw", "identity.yaml"), filepath.Join(home, "signing.key"), filepath.Join(home, "harmless.md")} {
		if got := refusal(path); !strings.HasPrefix(got, "file_is_key: Nothing was sent. The message file '"+filepath.Base(path)+"' holds a private key") {
			t.Errorf("%s: %q", path, got)
		}
	}
	if err := os.Remove(filepath.Join(home, "signing.key")); err != nil {
		t.Fatal(err)
	}
	// What the stream bridge kept for the agent to send again.
	if _, err := resolveMailBody("", filepath.Join(home, ".aweb-stream", "unsent", "reply.md")); err != nil {
		t.Error(err)
	}
}

// Nothing on the line of an unasked command chooses for the agent but what is
// known here; a new flag has to be looked at before it is added.
func TestTheUnaskedCommandsHaveNoOtherChoice(t *testing.T) {
	known := strings.Fields("before body body-file by choice conversation-id count-only cursor domains draft-message-id dropped e2ee encrypt envelope final help human human-domain identity-home in-reply-to json kind leave limit local message-id newest offset on parent plaintext priority reason registry rows-only seq session session-id show-all start-conversation started state status stdin subject task team text title to to-address to-did unread unread-only wait")
	for command := range unaskedCommands {
		cmd, _, err := newRootCommand(io.Discard, io.Discard).Find(strings.Fields(command)[1:])
		if err != nil {
			t.Fatal(err)
		}
		cmd.InitDefaultHelpFlag()
		check := func(flag *pflag.Flag) {
			if !slices.Contains(known, flag.Name) {
				t.Errorf("%s has --%s: %s", command, flag.Name, flag.Usage)
			}
		}
		cmd.Flags().VisitAll(check)
		cmd.InheritedFlags().VisitAll(check)
	}
}

// The seat of a session stands before the folder that a command runs in.
func TestTheSeatOfASessionStandsBeforeTheFolder(t *testing.T) {
	dir := canonicalDir(t)
	seat, elsewhere := filepath.Join(dir, "seat"), filepath.Join(dir, "elsewhere")
	for _, home := range []string{seat, filepath.Join(elsewhere, standinghome.SeatDirName)} {
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := standinghome.WriteMarker(home); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(elsewhere)
	if home, err := standinghome.Resolve("", nil); err != nil || home.Root != filepath.Join(elsewhere, standinghome.SeatDirName) {
		t.Fatalf("without a session: %+v, %v", home, err)
	}
	t.Setenv(standinghome.EnvVar, seat)
	if home, err := standinghome.Resolve("", nil); err != nil || home.Root != seat {
		t.Fatalf("in another agent's folder: %+v, %v", home, err)
	}
}

func absolute(t *testing.T, path string) string {
	t.Helper()
	path, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

// Standard input has no path to be judged by, so in a session it is no file.
func TestInItsSessionADraftComesFromNoFile(t *testing.T) {
	path := filepath.Join(canonicalDir(t), "drafts.jsonl")
	writeFileMode(t, path, "{}\n", 0o600)
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	if fileInSession(file) {
		t.Fatal("a person's own terminal")
	}
	t.Setenv("CLAUDECODE", "1")
	t.Setenv(standinghome.EnvVar, "/an/agent")
	if !fileInSession(file) || fileInSession(reader) {
		t.Fatal("a session takes a file, or refuses a program")
	}
}

// The commands that the start lets an agent run unasked are those that the
// client holds to the agent.
func TestTheUnaskedCommandsAreThoseOfTheStart(t *testing.T) {
	raw, err := os.ReadFile("../../../../../framework/oats-package/capabilities/aweb-messaging/lib/unasked-commands.json")
	if err != nil {
		t.Fatal(err)
	}
	var start, client []string
	if err := json.Unmarshal(raw, &start); err != nil {
		t.Fatal(err)
	}
	for command := range unaskedCommands {
		client = append(client, strings.TrimPrefix(command, "aweb "))
	}
	slices.Sort(start)
	slices.Sort(client)
	if !slices.Equal(start, client) {
		t.Fatalf("the start: %q\nthe client: %q", start, client)
	}
}
