package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
)

// A new organization in a folder that is not in Git, as aweb org create leaves
// it: the person names an agent that the file doesn't, says yes once, and it is
// added, committed, applied and made. The yes covers what was shown; where
// something else waits, nothing is written.
func TestOneYesAddsAnAgentThatTheFileDoesNotName(t *testing.T) {
	for _, marker := range agentRuntimeMarkers {
		t.Setenv(marker, "")
	}
	org := foundOrg(t)
	ctx, resolver := t.Context(), org.stack.TXTResolver()
	owner, _ := selectedFounder(t, org.foundedWorld)
	if err := serveTeam(ctx, awid.BuildTeamID(org.domain, "main"), org.stack.ServerURL, false, resolver, founderTeamAuthority(org.home, resolver)); err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	set := exec.CommandContext(ctx, self, "org", "set-delivery-origin", "--domain", org.domain, "--origin", strings.TrimSuffix(org.stack.ServerURL, "/api"), "--founder-home", org.home)
	set.Dir, set.Env = org.directory, append(callerEnvironment(), clientZoneEnv+"="+org.stack.zoneAddress())
	if out, err := set.CombinedOutput(); err != nil {
		t.Fatalf("set the delivery origin: %v %s", err, out)
	}
	file := filepath.Join(org.directory, "aweb-org.yaml")
	read := func() string {
		t.Helper()
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	git := func(args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, "git", append([]string{"-C", org.directory, "-c", "user.name=t", "-c", "user.email=t@example.test"}, args...)...).CombinedOutput()
		if err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	// Nobody's Git settings, so no name for a commit.
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")

	questions, yes, whileReading := []string{}, false, func() {}
	maker := permanentAgentMaker{resolver: resolver, person: func() *personSelection {
		person := noKeychain(t, owner.ID, owner.Domain, &bytes.Buffer{})
		person.Address = owner.Address
		person.Terminal = func() error { return nil }
		person.Confirm = func(question string) (bool, error) {
			questions = append(questions, question)
			whileReading()
			return yes, nil
		}
		return person
	}}
	start := func(name string) (string, error) {
		t.Helper()
		definition, problems, err := readOrgDefinition(ctx)
		if err != nil || len(problems) > 0 {
			t.Fatalf("read the file: %v, %v", problems, err)
		}
		questions = nil
		var out bytes.Buffer
		m := maker
		m.out = &out
		err = m.start(ctx, definition, "main", orgPermanentAgent{Name: name, Address: org.domain + "/" + name, Soul: "aweb-agent", Owner: &owner.ID})
		return out.String(), err
	}
	inGit := func() bool { _, err := os.Stat(filepath.Join(org.directory, ".git")); return err == nil }
	refused := func(what, code string, err error, says ...string) {
		t.Helper()
		if refusalCode(err) != code {
			t.Fatalf("%s: %v", what, err)
		}
		for _, text := range says {
			if !strings.Contains(err.Error(), text) {
				t.Fatalf("%s: %v, without %q", what, err, text)
			}
		}
	}
	created := read()
	writeFileMode(t, filepath.Join(org.directory, "private.txt"), "mine\n", 0o600)

	// No Git on the computer: said before anything is made.
	definition, _, err := readOrgDefinition(ctx)
	if err != nil {
		t.Fatal(err)
	}
	path := os.Getenv("PATH")
	t.Setenv("PATH", canonicalDir(t))
	err = maker.start(ctx, definition, "main", orgPermanentAgent{Name: "librarian", Address: org.domain + "/librarian", Soul: "aweb-agent", Owner: &owner.ID})
	t.Setenv("PATH", path)
	refused("no Git on the computer", "git_missing", err, "Install it")

	// A computer that isn't added, and then one without the service: told
	// before the question, and nothing is made.
	words := strings.Fields("aweb-agent --team main --permanent librarian")
	maker.computer = func(ctx context.Context) error { return computerForPermanentAgents(ctx, resolver, words) }
	untouched := func(what string) {
		t.Helper()
		if read() != created || inGit() || len(questions) != 0 {
			t.Fatalf("%s: it asked %q, or changed the file or folder", what, questions)
		}
		if _, _, err := org.client(t).GetNamespaceAddressAt(ctx, org.pin, org.domain, "librarian"); !registryHasNo(err) {
			t.Fatalf("%s: the registry has the agent: %v", what, err)
		}
		if homes, err := awconfig.PathInUserState("permanent-agents"); err != nil {
			t.Fatal(err)
		} else if _, err := os.Lstat(homes); !os.IsNotExist(err) {
			t.Fatalf("%s: a home was made: %v", what, err)
		}
	}
	yes = true
	_, err = start("librarian")
	refused("a computer that isn't added", "machine_not_added", err, "Run aweb machine add first, then this command again. Nothing was created.")
	untouched("a computer that isn't added")
	adding := noKeychain(t, owner.ID, owner.Domain, &bytes.Buffer{})
	adding.Terminal = func() error { return nil }
	adding.Confirm = func(string) (bool, error) { return true, nil }
	if _, err := executeMachineAdd(ctx, adding, owner.Registry, resolver); err != nil {
		t.Fatalf("add the computer: %v", err)
	}
	t.Setenv("XDG_CONFIG_HOME", "")
	_, err = start("librarian")
	refused("a computer without the service", "background_service_unavailable", err, "isn't installed on this computer", "Nothing was created.")
	for _, raw := range []string{"plist", "lstat", ".service"} {
		if strings.Contains(err.Error(), raw) {
			t.Fatalf("the refusal shows %q: %v", raw, err)
		}
	}
	untouched("a computer without the service")
	maker.computer, yes = nil, false

	// A no leaves everything as it was.
	_, err = start("librarian")
	refused("a no", "permanent_agent_not_made", err, "wasn't created or started")
	if read() != created || inGit() || len(questions) != 1 {
		t.Fatalf("a no changed something: %q, in Git: %v, asked %q", read(), inGit(), questions)
	}
	for _, shown := range []string{"librarian: {soul: aweb-agent, owner: " + owner.ID + "}", "I'll start a Git history in ", "commit only aweb-org.yaml. The commit stays on this computer.",
		"@" + org.domain + " as the author of this commit only", "lets each team see which of its agents are running", "Create and start " + org.domain + "/librarian in main on this computer, "} {
		if !strings.Contains(questions[0], shown) {
			t.Fatalf("the question doesn't show %q:\n%s", shown, questions[0])
		}
	}

	// The file changes while they read: nothing is written.
	yes = true
	whileReading = func() { writeFileMode(t, file, created+"# a note\n", 0o644) }
	_, err = start("librarian")
	refused("a file that changed meanwhile", "organization_changed", err)
	if read() != created+"# a note\n" || inGit() {
		t.Fatalf("a change of theirs was lost, or a repository was made: %q", read())
	}
	whileReading = func() {}
	_, err = start("librarian")
	refused("a file that isn't in Git and isn't org create's", "permanent_agent_not_declared", err, "librarian: {soul: aweb-agent", "aweb org plan")
	writeFileMode(t, file, created, 0o644)

	// A run that stopped after it wrote the file: the next asks again, and
	// goes on by one yes, to one commit.
	with, _, err := definitionWithAgent(ctx, []byte(created), "main", orgPermanentAgent{Name: "librarian", Soul: "aweb-agent", Owner: &owner.ID})
	if err != nil || with == nil {
		t.Fatalf("the entry: %s, %v", with, err)
	}
	writeFileMode(t, file, string(with), 0o644)
	// aweb keeps the keys it writes out of a person's commits.
	keys := []string{filepath.Join(".aweb-founder", "other.test", "founder.key"), filepath.Join(".aw", "signing.key"), filepath.Join("agents", "dev", "instances", "dev-1", ".aw", "signing.key"),
		filepath.Join("elsewhere", "encryption-keys", "sha256-"+strings.Repeat("a", 64)+".x25519.key"), filepath.Join("elsewhere", "signing.key"), filepath.Join("elsewhere", "credential-update.json")}
	for _, key := range keys {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(org.directory, key)), 0o700); err != nil {
			t.Fatal(err)
		}
		writeFileMode(t, filepath.Join(org.directory, key), "a key\n", 0o600)
	}
	said, err := start("librarian")
	if err != nil || len(questions) != 1 || !strings.Contains(questions[0], "isn't committed yet") {
		t.Fatalf("one yes: %q, %v, asked %q", said, err, questions)
	}
	for _, line := range []string{"Added librarian to aweb-org.yaml and committed it.", "You created " + org.domain + "/librarian in team main.", "Applied aweb-org.yaml.\nDoes your organization have another computer?", "Starting librarian."} {
		if !strings.Contains(said, line) {
			t.Fatalf("it doesn't say %q: %q", line, said)
		}
	}
	if files := git("ls-files"); files != "aweb-org.yaml" || git("rev-list", "--count", "HEAD") != "1" {
		t.Fatalf("committed %q in %s commits", files, git("rev-list", "--count", "HEAD"))
	}
	if author := git("log", "-1", "--format=%ae"); !strings.HasSuffix(author, "@"+org.domain) || !strings.Contains(questions[0], "I'll use "+author+" as") {
		t.Fatalf("the commit is by %s; asked:\n%s", author, questions[0])
	}
	if all := git("add", "-A", "--dry-run"); strings.Contains(all, "key") || strings.Contains(all, "credential") || !strings.Contains(all, "private.txt") {
		t.Fatalf("git add of everything would take along:\n%s", all)
	}
	if head := git("rev-parse", "HEAD"); org.published(t)["definition_commit"] != head {
		t.Fatalf("applied %v, not %s", org.published(t)["definition_commit"], head)
	}
	if local, err := exec.CommandContext(ctx, "git", "-C", org.directory, "config", "--local", "user.email").Output(); err == nil {
		t.Fatalf("a Git setting was made: %s", local)
	}
	if again, err := start("librarian"); err != nil || again != "" || len(questions) != 0 {
		t.Fatalf("the same command again: %q, %v, asked %q", again, err, questions)
	}

	// The second agent, with other work staged: that stays staged.
	writeFileMode(t, filepath.Join(org.directory, "draft.txt"), "draft\n", 0o644)
	git("add", "draft.txt")
	if said, err = start("scribe"); err != nil || len(questions) != 1 || strings.Contains(questions[0], "each team see") || !strings.Contains(questions[0], "just that change") {
		t.Fatalf("the second agent: %q, %v, asked %q", said, err, questions)
	}
	if staged, changed := git("diff", "--cached", "--name-only"), git("show", "--name-only", "--format=", "HEAD"); staged != "draft.txt" || changed != "aweb-org.yaml" {
		t.Fatalf("staged %q, committed %q", staged, changed)
	}

	// With a remote the person is told to push, and which branch.
	remote := canonicalDir(t)
	git("init", "-q", "--bare", remote)
	git("remote", "add", "origin", remote)
	git("push", "-q", "origin", "HEAD")
	branch := git("symbolic-ref", "--short", "HEAD")
	if said, err = start("painter"); err != nil || !strings.Contains(questions[0], "just that change on branch "+branch+". The commit stays on this computer until you push it.") || !strings.Contains(said, "Push "+branch+", so that your other computers know painter too. Don't squash it") {
		t.Fatalf("with a remote: %q, %v, asked %q", said, err, questions)
	}
	git("push", "-q", "origin", "HEAD")
	if note := pushNote(ctx, git("rev-parse", "HEAD"), "this"); note != "" {
		t.Fatalf("a commit that is pushed: %q", note)
	}

	// Somebody else applies a file that can't be read here, after the yes and
	// before the apply: theirs is not replaced unasked.
	theirs := org.published(t)
	theirs["definition_commit"] = strings.Repeat("ab", 20)
	race := writerFunc(func(line []byte) (int, error) {
		if strings.Contains(string(line), "You created ") {
			if err := orgcreate.Apply(ctx, org.home, org.domain, org.client(t), theirs, nil); err != nil {
				t.Error(err)
			}
			yes = false
		}
		return len(line), nil
	})
	raced := maker
	raced.out = race
	definition, _, err = readOrgDefinition(ctx)
	if err != nil {
		t.Fatal(err)
	}
	questions = nil
	err = raced.start(ctx, definition, "main", orgPermanentAgent{Name: "racer", Address: org.domain + "/racer", Soul: "aweb-agent", Owner: &owner.ID})
	refused("two applies at one time", "definition_not_applied", err, "racer joined main")
	if len(questions) != 2 || !strings.Contains(questions[1], "can't be read here") || org.published(t)["definition_commit"] != theirs["definition_commit"] {
		t.Fatalf("their file was replaced, or nobody was asked: %q, %v", questions, org.published(t)["definition_commit"])
	}
	yes = true
	if said, err = start("racer"); err != nil {
		t.Fatalf("go on after it: %q, %v", said, err)
	}

	// Their hook refuses the commit: the file is as it was, and nothing is made.
	before := read()
	writeFileMode(t, filepath.Join(org.directory, ".git", "hooks", "pre-commit"), "#!/bin/sh\necho not today >&2\nexit 1\n", 0o755)
	_, err = start("poet")
	refused("a hook that refuses", "definition_not_committed", err, "not today", "as it was")
	if read() != before || git("status", "--porcelain", "--", "aweb-org.yaml") != "" || git("diff", "--cached", "--name-only") != "draft.txt" {
		t.Fatalf("after a refused commit: %s", git("status", "--porcelain"))
	}
	if err := os.Remove(filepath.Join(org.directory, ".git", "hooks", "pre-commit")); err != nil {
		t.Fatal(err)
	}

	// Another committed change waits, one that no record holds: it is named,
	// and nothing is written.
	writeFileMode(t, file, strings.Replace(before, "capabilities: []", "capabilities: [tasks]", 1), 0o644)
	git("commit", "-q", "-m", "a capability", "--", "aweb-org.yaml")
	if planned, err := org.plan(t); err != nil || !strings.Contains(planned, "give every agent the capability tasks\n1 change, not applied yet. Apply it with aweb org apply.") {
		t.Fatalf("the plan: %q, %v", planned, err)
	}
	waiting := read()
	_, err = start("poet")
	refused("another change that waits", "permanent_agent_not_declared", err, "other changes that aren't applied yet", "poet: {soul: aweb-agent", "aweb org plan")
	if read() != waiting || len(questions) != 0 {
		t.Fatalf("it wrote or asked: %q", questions)
	}
	// The person adds the entry themselves: now it is shown before the yes.
	with, _, err = definitionWithAgent(ctx, []byte(waiting), "main", orgPermanentAgent{Name: "poet", Soul: "aweb-agent", Owner: &owner.ID})
	if err != nil || with == nil {
		t.Fatal(err)
	}
	writeFileMode(t, file, string(with), 0o644)
	git("commit", "-q", "-m", "poet", "--", "aweb-org.yaml")
	if said, err = start("poet"); err != nil || len(questions) != 2 || !strings.Contains(questions[1], "give every agent the capability tasks") {
		t.Fatalf("a change that no record holds: %q, %v, asked %q", said, err, questions)
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(line []byte) (int, error) { return f(line) }

// The file that org create left is taken for its own at the first permanent
// agent, whichever aweb wrote it; one line that a person changed makes it theirs.
func TestTheFileOfAnyOrgCreateTakesAPermanentAgent(t *testing.T) {
	created := orgcreate.Definition("acme", "acme.example", true)
	for generation, file := range orgcreate.Generations(created) {
		if !createdDefinition(&orgDefinition{Organization: "acme.example", source: file}) {
			t.Errorf("generation %d is taken for a person's:\n%s", generation, file)
		}
	}
	theirs := bytes.Replace(created, []byte("\n  # report-automations: true"), []byte("\n  report-automations: true"), 1)
	if createdDefinition(&orgDefinition{Organization: "acme.example", source: theirs}) {
		t.Error("a file that a person changed is taken for org create's")
	}
}
