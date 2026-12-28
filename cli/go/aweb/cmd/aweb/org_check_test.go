//go:build unix

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
	"github.com/awebai/aw/aweb/internal/orgcreate"
)

// orgClient is the installed aweb beside the repository's own framework, and
// the directory its commands run in.
type orgClient struct {
	aweb, path, dir string
	framework       frameworkbundle.Framework
}

func newOrgClient(t *testing.T) orgClient {
	t.Helper()
	release, framework := repositoryFrameworkIn(t)
	return orgClient{aweb: buildBoundAweb(t, t.Context(), release, framework.Binding),
		path: filepath.Dir(framework.Node), dir: canonicalDir(t), framework: framework}
}

// repositoryFramework is this repository's framework, installed as a
// release with its own node.
func repositoryFramework(t *testing.T) frameworkbundle.Framework {
	t.Helper()
	_, framework := repositoryFrameworkIn(t)
	return framework
}

// repositoryFrameworkIn is repositoryFramework and the release directory it
// is installed in.
func repositoryFrameworkIn(t *testing.T) (string, frameworkbundle.Framework) {
	t.Helper()
	release := frameworktest.Dir(t)
	root := filepath.Join(release, "framework")
	source, err := filepath.Abs("../../../../../framework")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(source, "node_modules", "yaml")); err != nil {
		t.Fatalf("the framework's dependencies are not installed: run npm ci in %s", source)
	}
	for _, name := range []string{frameworkbundle.LauncherName, "package.json", "package-catalog.json", "bin", "lib", "packages/record", "packages/client", "node_modules/yaml", "node_modules/croner"} {
		copyTree(t, filepath.Join(source, name), filepath.Join(root, name))
	}
	// The schemas a read of a soul or a workspace checks against, which the kernel reads from its docs.
	schemas, err := filepath.Glob(filepath.Join(source, "docs", "*.schema.json"))
	if err != nil || len(schemas) == 0 {
		t.Fatalf("the framework's schemas: %v", err)
	}
	for _, schema := range schemas {
		copyTree(t, schema, filepath.Join(root, "docs", filepath.Base(schema)))
	}
	if err := os.Chmod(filepath.Join(root, frameworkbundle.LauncherName), 0o755); err != nil {
		t.Fatal(err)
	}
	digest, err := frameworkbundle.Digest(root)
	if err != nil {
		t.Fatal(err)
	}
	return release, frameworkbundle.Framework{Binding: frameworktest.Binding(digest),
		Launcher: filepath.Join(root, frameworkbundle.LauncherName), Node: frameworktest.Node(t, release)}
}

func copyTree(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.WalkDir(from, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		target := filepath.Join(to, relative)
		if entry.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, raw, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (c orgClient) write(t *testing.T, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(c.dir, name), []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (c orgClient) run(t *testing.T, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	return c.runIn(t, []string{"PATH=" + c.path, "HOME=" + t.TempDir()}, args...)
}

// runIn runs aweb with exactly env.
func (c orgClient) runIn(t *testing.T, env []string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	command := exec.CommandContext(t.Context(), c.aweb, args...)
	command.Dir = c.dir
	command.Env = env
	var out, errOut bytes.Buffer
	command.Stdout, command.Stderr = &out, &errOut
	err := command.Run()
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatal(err)
	}
	return command.ProcessState.ExitCode(), out.String(), errOut.String()
}

func TestOrgCheckSaysWhatTheFileDeclaresOrWhatIsWrongAndWhere(t *testing.T) {
	c := newOrgClient(t)

	code, out, errOut := c.run(t, "org", "check")
	if code != 2 || out != "" || !strings.Contains(errOut, "no aweb-org.yaml here") {
		t.Fatalf("no file: exit %d, %q, %q", code, out, errOut)
	}

	c.write(t, "aweb-org.yaml", string(orgcreate.Definition("Acme", "acme.com", true)))
	code, out, errOut = c.run(t, "org", "check")
	// This host has read nothing, so whether main has a soul that may hold top-level threads is not known.
	if code != 0 || out != "aweb-org.yaml is valid: acme.com, 2 teams (admin, main).\nNot checked: whether the souls it names exist.\n"+
		"Not checked: whether team main has a soul that may hold top-level threads: this host has not read package oats.framework (not locked here).\n" || errOut != "" {
		t.Fatalf("the file org create writes: exit %d, %q, %q", code, out, errOut)
	}
	code, out, errOut = c.run(t, "org", "check", "--json")
	var valid map[string]any
	if err := json.Unmarshal([]byte(out), &valid); err != nil || code != 0 || errOut != "" {
		t.Fatalf("valid --json: exit %d, %q, %q, %v", code, out, errOut, err)
	}
	if valid["status"] != "valid" || valid["organization"] != "acme.com" || len(valid["teams"].([]any)) != 2 ||
		!strings.Contains(out, `"warnings":[]`) || !strings.Contains(out, `"top_level_threads":{"teams":[{"team":"main","topLevelThreads":null,"unread":["package oats.framework (not locked here)"]}]}`) {
		t.Fatalf("valid --json: %s", out)
	}

	c.write(t, "aweb-org.yaml", "organization: acme.com\nteams:\n  admin: { souls: [engineer], operations: [teams.rotate] }\n")
	if code, out, _ = c.run(t, "org", "check"); code != 0 || !strings.Contains(out, "\nNot checked: whether the souls, operations it names exist.") {
		t.Fatalf("souls it did not read: exit %d, %q", code, out)
	}

	if code, out, _ = c.run(t, "org", "check", "--json"); code != 0 || !strings.Contains(out, `"not_checked":["souls","operations"]`) ||
		!strings.Contains(out, `"top_level_threads":{"teams":[]}`) {
		t.Fatalf("souls it did not read --json: exit %d, %q", code, out)
	}

	c.write(t, "aweb-org.yaml", "organization: acme.com\npeople: []\nteams:\n  admin: {}\n  Product: {}\n")
	code, out, errOut = c.run(t, "org", "check")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if code != 2 || errOut != "" || len(lines) != 3 || !strings.HasPrefix(lines[0], "aweb-org.yaml:2  people is not a field here.") ||
		!strings.HasPrefix(lines[1], `aweb-org.yaml:5  "Product" is not a team's name`) || lines[2] != "2 problems. Nothing was changed." {
		t.Fatalf("invalid: exit %d, %q, %q", code, out, errOut)
	}
	code, out, _ = c.run(t, "org", "check", "--json")
	var invalid struct {
		Status   string
		Problems []orgProblem
	}
	if err := json.Unmarshal([]byte(out), &invalid); err != nil || code != 2 || invalid.Status != "invalid" || len(invalid.Problems) != 2 || invalid.Problems[1].Pointer != "/teams/Product" {
		t.Fatalf("invalid --json: exit %d, %q, %v", code, out, err)
	}
}

// The framework is proved before it reads the file: a changed one never runs.
func TestOrgCheckRefusesAChangedFramework(t *testing.T) {
	c := newOrgClient(t)
	c.write(t, "aweb-org.yaml", string(orgcreate.Definition("Acme", "acme.com", true)))
	reader := filepath.Join(filepath.Dir(c.framework.Launcher), "lib", "org-definition.mjs")
	if err := os.WriteFile(reader, []byte("export function parseOrgDefinition() { return {valid: true, definition: {}, problems: []}; }\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut := c.run(t, "org", "check", "--json")
	if code != 2 || !strings.Contains(out, `"code":"framework_refused"`) {
		t.Fatalf("exit %d, %q, %q", code, out, errOut)
	}
}

// A team none of whose souls may hold top-level threads is warned of, and the
// check still passes; a team with one is not. The souls are read from this
// host's cache only, as a start of the framework last read them there.
func TestOrgCheckWarnsForATeamNoSoulOfWhichMayHoldTopLevelThreads(t *testing.T) {
	c := newOrgClient(t)
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	base := t.TempDir()
	bare, seed := filepath.Join(base, "souls.git"), filepath.Join(base, "seed")
	gitIn := func(dir string, args ...string) {
		t.Helper()
		command := exec.CommandContext(t.Context(), gitPath, args...)
		command.Dir = dir
		command.Env = []string{"PATH=" + filepath.Dir(gitPath), "HOME=" + base, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com"}
		if out, err := command.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	for name, extra := range map[string]string{"helper": "", "coord": "threads: { topLevel: true }\n"} {
		dir := filepath.Join(seed, "souls", name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		soul := "schemaVersion: 2\nname: " + name + "\ndescription: A soul.\nwork: directory\nmessaging: none\n" + extra
		if err := os.WriteFile(filepath.Join(dir, "soul.yaml"), []byte(soul), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "AGENTS.md"), []byte("# "+name+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	gitIn(base, "init", "-q", "--bare", bare)
	gitIn(bare, "symbolic-ref", "HEAD", "refs/heads/main")
	gitIn(base, "init", "-q", "-b", "main", seed)
	gitIn(seed, "add", "-A")
	gitIn(seed, "commit", "-qm", "souls")
	gitIn(seed, "push", "-q", bare, "HEAD:main")
	definition := "organization: acme.com\nrepositories: [file://" + bare + "]\nteams:\n  admin: {}\n" +
		"  product: { souls: [souls/helper] }\n  coordination: { souls: [souls/helper, souls/coord] }\n  quiet: {}\n"
	c.write(t, "aweb-org.yaml", definition)
	env := []string{"PATH=" + c.path + string(os.PathListSeparator) + filepath.Dir(gitPath), "HOME=" + filepath.Join(base, "home"),
		"OATS_REMOTE_CACHE=" + filepath.Join(base, "cache"), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"}

	// Not read on this host yet: neither team is known, and nothing is warned of.
	code, out, errOut := c.runIn(t, env, "org", "check")
	if code != 0 || errOut != "" || strings.Contains(out, "Warning:") ||
		!strings.Contains(out, "\nNot checked: whether team product has a soul that may hold top-level threads: this host has not read local/"+bare+" (cannot-read") ||
		!strings.Contains(out, "\nNot checked: whether team coordination has a soul that may hold top-level threads: ") {
		t.Fatalf("not read yet: exit %d, %q, %q", code, out, errOut)
	}

	// The same for the warm coordinator that a team names.
	teams := "organization: acme.com\nrepositories: [file://" + bare + "]\nteams:\n  admin: {}\n  coordination: { souls: [souls/helper, souls/coord], warm-coordinator: %s }\n"
	c.write(t, "aweb-org.yaml", fmt.Sprintf(teams, "souls/coord"))
	code, out, errOut = c.runIn(t, env, "org", "check")
	if code != 0 || errOut != "" || !strings.Contains(out, "\nNot checked: whether souls/coord, the warm coordinator of team coordination, may hold top-level threads: this host has not read local/"+bare+" (cannot-read") {
		t.Fatalf("a warm coordinator not read yet: exit %d, %q, %q", code, out, errOut)
	}
	c.write(t, "aweb-org.yaml", definition)

	// A read of the souls by the framework, online, as a start makes.
	reader := exec.CommandContext(t.Context(), c.framework.Node, c.framework.Launcher, "souls", "--json")
	reader.Dir, reader.Env = c.dir, env
	if raw, err := reader.CombinedOutput(); err != nil || !strings.Contains(string(raw), `"name":"coord"`) {
		t.Fatalf("souls --json: %v\n%s", err, raw)
	}
	code, out, errOut = c.runIn(t, env, "org", "check")
	want := "aweb-org.yaml is valid: acme.com, 4 teams (admin, product, coordination, quiet).\nNot checked: whether the souls it names exist.\n" +
		"Warning: team product: no soul may hold top-level threads.\n"
	if code != 0 || out != want || errOut != "" {
		t.Fatalf("read: exit %d, %q, %q", code, out, errOut)
	}
	code, out, errOut = c.runIn(t, env, "org", "check", "--json")
	if code != 0 || errOut != "" || !strings.Contains(out, `"warnings":["team product: no soul may hold top-level threads"]`) ||
		!strings.Contains(out, `"top_level_threads":{"teams":[{"team":"product","topLevelThreads":false},{"team":"coordination","topLevelThreads":true}]}`) {
		t.Fatalf("read --json: exit %d, %q, %q", code, out, errOut)
	}

	// A warm coordinator is a soul of the team, and one that may hold
	// top-level threads.
	c.write(t, "aweb-org.yaml", fmt.Sprintf(teams, "souls/coord"))
	code, out, errOut = c.runIn(t, env, "org", "check")
	if code != 0 || out != "aweb-org.yaml is valid: acme.com, 2 teams (admin, coordination).\nNot checked: whether the souls it names exist.\n" || errOut != "" {
		t.Fatalf("a warm coordinator: exit %d, %q, %q", code, out, errOut)
	}
	code, out, _ = c.runIn(t, env, "org", "check", "--json")
	if code != 0 || !strings.Contains(out, `"warmCoordinator":"souls/coord"`) || !strings.Contains(out, `"warmCoordinator":{"soul":"souls/coord","topLevelThreads":true}`) {
		t.Fatalf("a warm coordinator --json: exit %d, %q", code, out)
	}
	c.write(t, "aweb-org.yaml", fmt.Sprintf(teams, "souls/helper"))
	code, out, _ = c.runIn(t, env, "org", "check")
	if code != 2 || out != "aweb-org.yaml  the warm coordinator of team coordination is souls/helper, and no soul.yaml of it says threads: { topLevel: true }. "+
		"Name a soul of the team that says it, or remove warm-coordinator:.\n1 problem. Nothing was changed.\n" {
		t.Fatalf("a warm coordinator that may not: exit %d, %q", code, out)
	}
	code, out, _ = c.runIn(t, env, "org", "check", "--json")
	if code != 2 || !strings.Contains(out, `"status":"invalid"`) || !strings.Contains(out, `"pointer":"/teams/coordination/warm-coordinator"`) {
		t.Fatalf("a warm coordinator that may not --json: exit %d, %q", code, out)
	}
	// Also by its plain name, which a package that is not read here could have.
	c.write(t, "aweb-org.yaml", "organization: acme.com\nrepositories: [file://"+bare+"]\nteams:\n  admin: {}\n  coordination: { souls: [helper, coord], warm-coordinator: helper }\n")
	if code, out, _ = c.runIn(t, env, "org", "check"); code != 2 || !strings.HasPrefix(out, "aweb-org.yaml  the warm coordinator of team coordination is helper, and no soul.yaml of it says") {
		t.Fatalf("a warm coordinator that may not, by its plain name: exit %d, %q", code, out)
	}
	// A list of them: each soul is answered for, and the one that may not is
	// named at its place.
	c.write(t, "aweb-org.yaml", fmt.Sprintf(teams, "[souls/coord, souls/helper]"))
	code, out, _ = c.runIn(t, env, "org", "check", "--json")
	if code != 2 || !strings.Contains(out, `"pointer":"/teams/coordination/warm-coordinator/1"`) || strings.Contains(out, "is souls/coord") ||
		!strings.Contains(out, "a warm coordinator of team coordination is souls/helper, and no soul.yaml of it says") || !strings.Contains(out, "or take it out of warm-coordinator:.") {
		t.Fatalf("a list with one that may not: exit %d, %q", code, out)
	}
	c.write(t, "aweb-org.yaml", fmt.Sprintf(teams, "[souls/coord]"))
	code, out, _ = c.runIn(t, env, "org", "check", "--json")
	if code != 0 || !strings.Contains(out, `"warmCoordinator":"souls/coord","warmCoordinators":["souls/coord"]`) || !strings.Contains(out, `"warmCoordinators":[{"soul":"souls/coord","topLevelThreads":true}]`) {
		t.Fatalf("a list of one: exit %d, %q", code, out)
	}
	c.write(t, "aweb-org.yaml", fmt.Sprintf(teams, "[souls/coord, souls/coord]"))
	if code, out, _ = c.runIn(t, env, "org", "check"); code != 2 || !strings.HasPrefix(out, "aweb-org.yaml:5  warm-coordinator names souls/coord two times.") {
		t.Fatalf("a soul named two times: exit %d, %q", code, out)
	}
	c.write(t, "aweb-org.yaml", fmt.Sprintf(teams, "souls/nobody"))
	code, out, _ = c.runIn(t, env, "org", "check")
	if code != 2 || !strings.HasPrefix(out, "aweb-org.yaml:5  ") || !strings.Contains(out, "souls/nobody") {
		t.Fatalf("a warm coordinator that is no soul of the team: exit %d, %q", code, out)
	}
}

// An organization without a repository: the check says which of its defaults an
// agent starts without, or that it has not read them, in words and as JSON, and
// also when no team lists a soul yet.
func TestOrgCheckSaysWhichDefaultsWaitForARepository(t *testing.T) {
	c := newOrgClient(t)
	const defaults = "packages: { acme.pkg: \"git:github.com/acme/pkg@0000000000000000000000000000000000000000\" }\ndefaults: { capabilities: [acme-notes] }\n"
	for name, main := range map[string]string{"a team with a soul": "{ souls: [aweb-agent] }", "no soul yet": "{}"} {
		c.write(t, "aweb-org.yaml", "organization: acme.com\n"+defaults+"teams:\n  main: "+main+"\n")
		code, out, errOut := c.run(t, "org", "check")
		if code != 0 || errOut != "" || !strings.Contains(out, "\nNot checked: whether the default acme-notes (E_PACKAGE_MISSING) needs a repository.\n") {
			t.Errorf("%s: exit %d, %q, %q", name, code, out, errOut)
		}
		code, out, errOut = c.run(t, "org", "check", "--json")
		if code != 0 || errOut != "" || !strings.Contains(out, `"defaults":{"withoutRepository":[],"unread":["acme-notes (E_PACKAGE_MISSING)"]}`) {
			t.Errorf("%s, --json: exit %d, %q, %q", name, code, out, errOut)
		}
	}
	// Without defaults there is nothing to say.
	c.write(t, "aweb-org.yaml", "organization: acme.com\nteams:\n  main: {}\n")
	if code, out, _ := c.run(t, "org", "check", "--json"); code != 0 || !strings.Contains(out, `"defaults":null`) || !strings.Contains(out, `"top_level_threads":{"teams":[]}`) {
		t.Errorf("no defaults, --json: exit %d, %q", code, out)
	}
	warnings, unchecked := (&orgDefaults{WithoutRepository: []string{"acme-notes"}}).said("acme.com")
	want := "an agent whose soul comes from a package starts without acme-notes, unless the soul itself names it: acme.com has no repository to keep it in. List one under repositories"
	if len(warnings) != 1 || warnings[0] != want || len(unchecked) != 0 {
		t.Errorf("a default that waits: %q, %q", warnings, unchecked)
	}
}
