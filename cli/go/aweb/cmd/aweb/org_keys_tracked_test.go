package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Where Git has the keys of this organization the person is told, until it has
// them no more. The files stay, and nothing else is a reason.
func TestThePersonIsToldThatGitHasTheirOrganizationsKeys(t *testing.T) {
	guidePath, err := filepath.Abs("../../../../../docs/own-domain-install.md")
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", canonicalDir(t))
	dir := canonicalDir(t)
	git := func(args ...string) {
		t.Helper()
		if out, err := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.test"}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, out)
		}
	}
	write := func(path string) string {
		t.Helper()
		path = filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			t.Fatal(err)
		}
		writeFileMode(t, path, "a key\n", 0o600)
		return path
	}
	writeFileMode(t, filepath.Join(dir, "aweb-org.yaml"), "organization: acme.test\nteams: mid-edit\n", 0o644)
	below := filepath.Join(dir, "docs")
	if err := os.Mkdir(below, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(below)
	said := func() string {
		var out bytes.Buffer
		sayOrganizationKeysTracked(&out)
		return out.String()
	}
	key := write(".aweb-founder/acme.test/founder.key")
	if got := said(); got != "" {
		t.Fatalf("in no repository: %q", got)
	}
	git("init", "-q")
	if got := said(); got != "" {
		t.Fatalf("not tracked: %q", got)
	}
	// Another organization's is not this one's.
	write(".aweb-founder/other.test/founder.key")
	git("add", "-f", ".aweb-founder/other.test")
	if got := said(); got != "" {
		t.Fatalf("another organization's: %q", got)
	}
	for _, name := range []string{"admin.key", "main.key", "controller.key"} {
		write(".aweb-founder/acme.test/" + name)
	}
	git("add", "-f", ".aweb-founder")
	git("commit", "-qm", "all")
	before := version
	t.Cleanup(func() { version = before })
	for build, then := range map[string]string{
		"":          `Then, what else to do is in the guide "Your own domain, on aweb's servers", under "If Git has your organization's keys".`,
		"0.1.11rc1": `Then, what else to do is in the guide "Your own domain, on aweb's servers", under "If Git has your organization's keys".`,
		"0.1.11":    "Then, what else to do: https://github.com/awebai/aweb/blob/aweb-v0.1.11/docs/own-domain-install.md#if-git-has-your-organizations-keys",
	} {
		version = build
		want := "Git has the keys of your organization acme.test: .aweb-founder/acme.test/admin.key, .aweb-founder/acme.test/controller.key, .aweb-founder/acme.test/founder.key, and 1 more. " +
			"Whoever has this repository, or a copy of it, controls your organization. aweb can't replace these keys yet. First take the repository away from everybody who isn't you. " + then + "\n"
		if got := said(); got != want {
			t.Errorf("%q:\n%s\nwant\n%s", build, got, want)
		}
	}
	guide, err := os.ReadFile(guidePath)
	if err != nil || !strings.HasPrefix(string(guide), "# Your own domain, on aweb's servers\n") || !strings.Contains(string(guide), "\n## "+organizationKeysGuide+"\n") {
		t.Errorf("the guide has no such section: %v", err)
	}
	git("rm", "-rq", "--cached", ".aweb-founder")
	if got := said(); got != "" {
		t.Fatalf("after it was taken out: %q", got)
	}
	if _, err := os.Stat(key); err != nil {
		t.Fatal(err)
	}
}
