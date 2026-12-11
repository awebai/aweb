//go:build !windows

package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A detached real subprocess has no controlling terminal. Preparation must
// stay local even when no account, keychain or network service exists.
func TestOrgFounderOfflineCLI(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	dir := canonicalDir(t)
	bin := filepath.Join(dir, "aweb")
	buildFounderNative(t, ctx, bin)
	home := filepath.Join(dir, "founder")
	run := func(args ...string) (map[string]any, string, error) {
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Dir = dir
		configureHumanInitWithoutTerminal(cmd)
		cmd.Env = append(os.Environ(), "HOME="+dir, "AW_CONFIG_DIR="+filepath.Join(dir, "config"), "AW_AGENT=fixture", "AW_NO_UPDATE_CHECK=1")
		raw, err := cmd.CombinedOutput()
		var answer map[string]any
		_ = json.Unmarshal(raw, &answer)
		return answer, string(raw), err
	}
	first, raw, err := run("org", "prepare", "--root-domain", "acme.example", "--home", home, "--json")
	if err != nil {
		t.Fatalf("offline prepare: %v: %s", err, raw)
	}
	if first["status"] != "pending" || first["code"] != "dns_pending" || first["name"] != nil || first["creation_grade"] != "unproved" {
		t.Fatalf("prepare: %s", raw)
	}
	if !strings.Contains(first["finish_command"].(string), "--root-domain acme.example NAME") {
		t.Fatalf("finish: %s", raw)
	}
	before, e := os.ReadFile(filepath.Join(home, "founder.json"))
	if e != nil {
		t.Fatal(e)
	}
	second, raw, err := run("org", "prepare", "--root-domain", "acme.example", "--home", home, "--json")
	if err != nil || second["founder_id"] != first["founder_id"] {
		t.Fatalf("repeat changed original: %v %s", err, raw)
	}
	after, _ := os.ReadFile(filepath.Join(home, "founder.json"))
	if string(before) != string(after) {
		t.Fatal("repeat preparation replaced the original")
	}
	missing := filepath.Join(dir, "missing-name")
	_, raw, err = run("org", "create", "--root-domain", "acme.example", "--home", missing, "--json")
	if err == nil {
		t.Fatalf("missing NAME accepted: %s", raw)
	}
	if _, e := os.Stat(missing); !os.IsNotExist(e) {
		t.Fatalf("missing NAME had effects: %v", e)
	}
	_, raw, err = run("org", "prepare", "unexpected-name", "--root-domain", "acme.example", "--home", missing)
	if err == nil {
		t.Fatalf("prepare accepted NAME: %s", raw)
	}
}

func TestOrgFounderCustodyIsExcludedFromGit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	dir := canonicalDir(t)
	bin := filepath.Join(canonicalDir(t), "aweb")
	buildFounderNative(t, ctx, bin)
	if raw, err := exec.Command("git", "init", dir).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, raw)
	}
	cmd := exec.CommandContext(ctx, bin, "org", "prepare", "--root-domain", "acme.example", "--home", ".aweb-founder/acme.example", "--json")
	cmd.Dir = dir
	configureHumanInitWithoutTerminal(cmd)
	cmd.Env = append(os.Environ(), "HOME="+canonicalDir(t), "AW_NO_UPDATE_CHECK=1")
	if raw, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("prepare in git: %v %s", err, raw)
	}
	home := filepath.Join(dir, ".aweb-founder", "acme.example")
	for _, key := range []string{"controller.key", "founder.key", "admin.key", "founder.json"} {
		if err := exec.Command("git", "-C", dir, "check-ignore", "--quiet", "--", filepath.Join(home, key)).Run(); err != nil {
			t.Fatalf("custody is not ignored: %s", key)
		}
	}
	status, err := exec.Command("git", "-C", dir, "status", "--porcelain", "--untracked-files=all").Output()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(status), ".aweb-founder") || strings.Contains(string(status), ".key") {
		t.Fatalf("private keys offered to git add: %s", status)
	}
}

func TestOrgFounderGitCaseSpelling(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	parent := canonicalDir(t)
	repo := filepath.Join(parent, "CaseRepo")
	if err := os.Mkdir(repo, 0700); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(parent, "caserepo")
	info, err := os.Stat(other)
	actual, e := os.Stat(repo)
	if err != nil || e != nil || !os.SameFile(info, actual) {
		t.Skip("filesystem distinguishes letter case")
	}
	if raw, err := exec.Command("git", "init", repo).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, raw)
	}
	bin := filepath.Join(canonicalDir(t), "aweb")
	buildFounderNative(t, ctx, bin)
	cmd := exec.CommandContext(ctx, bin, "org", "prepare", "--root-domain", "acme.example", "--home", ".aweb-founder/acme.example", "--json")
	cmd.Dir = other
	configureHumanInitWithoutTerminal(cmd)
	cmd.Env = append(os.Environ(), "HOME="+canonicalDir(t), "PWD="+other, "AW_NO_UPDATE_CHECK=1")
	if raw, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("case-spelled preparation: %v %s", err, raw)
	}
	for _, name := range []string{"controller.key", "founder.key", "admin.key", "founder.json", "founder.lock"} {
		if err := exec.Command("git", "-C", repo, "check-ignore", "--quiet", "--", filepath.Join(".aweb-founder", "acme.example", name)).Run(); err != nil {
			t.Fatalf("case-spelled custody not ignored: %s", name)
		}
	}
	status, _ := exec.Command("git", "-C", repo, "status", "--porcelain", "--untracked-files=all").Output()
	if strings.Contains(string(status), ".aweb-founder") {
		t.Fatalf("custody exposed: %s", status)
	}
}

func TestOrgFounderGitUnavailableIsNotOutsideGit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	bin := filepath.Join(canonicalDir(t), "aweb")
	buildFounderNative(t, ctx, bin)
	repo := canonicalDir(t)
	if raw, err := exec.Command("git", "init", repo).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, raw)
	}
	noGit := canonicalDir(t)
	run := func(dir string) (string, error) {
		cmd := exec.CommandContext(ctx, bin, "org", "prepare", "--root-domain", "acme.example", "--home", ".aweb-founder/acme.example", "--json")
		cmd.Dir = dir
		configureHumanInitWithoutTerminal(cmd)
		cmd.Env = append(os.Environ(), "HOME="+canonicalDir(t), "PATH="+noGit, "AW_NO_UPDATE_CHECK=1", "GIT_DIR=", "GIT_WORK_TREE=", "GIT_COMMON_DIR=")
		raw, err := cmd.CombinedOutput()
		return string(raw), err
	}
	raw, err := run(repo)
	if err == nil || !strings.Contains(raw, "Git exclusion") {
		t.Fatalf("unavailable repository discovery: %v %s", err, raw)
	}
	if _, err := os.Stat(filepath.Join(repo, ".aweb-founder")); !os.IsNotExist(err) {
		t.Fatalf("unavailable Git created custody: %v", err)
	}
	outside := canonicalDir(t)
	raw, err = run(outside)
	if err != nil || !strings.Contains(raw, `"code":"dns_pending"`) {
		t.Fatalf("positive outside-Git neighbour needs Git: %v %s", err, raw)
	}
}

func TestOrgFounderGitLogicalParentDoesNotExposeCustody(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	repo := canonicalDir(t)
	if raw, err := exec.Command("git", "init", repo).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, raw)
	}
	alias := filepath.Join(canonicalDir(t), "logical-repo")
	if err := os.Symlink(repo, alias); err != nil {
		t.Skipf("symlinks unavailable: %v", err)
	}
	bin := filepath.Join(canonicalDir(t), "aweb")
	buildFounderNative(t, ctx, bin)
	cmd := exec.CommandContext(ctx, bin, "org", "prepare", "--root-domain", "acme.example", "--home", ".aweb-founder/acme.example", "--json")
	cmd.Dir = alias
	configureHumanInitWithoutTerminal(cmd)
	cmd.Env = append(os.Environ(), "HOME="+canonicalDir(t), "PWD="+alias, "AW_NO_UPDATE_CHECK=1")
	// The path owner may refuse a symlinked custody parent; either way no
	// custody or lock file may be offered to Git.
	_, _ = cmd.CombinedOutput()
	status, err := exec.Command("git", "-C", repo, "status", "--porcelain", "--untracked-files=all").Output()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(status), ".aweb-founder") {
		t.Fatalf("logical parent exposed custody or lock: %s", status)
	}
	if err := exec.Command("git", "-C", repo, "check-ignore", "--quiet", "--", ".aweb-founder/acme.example/founder.lock").Run(); err != nil {
		t.Fatal("logical home exclusion was not established")
	}
}

func buildFounderNative(t *testing.T, ctx context.Context, bin string) {
	t.Helper()
	raw, err := os.ReadFile(buildAweb(t, ctx))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, raw, 0o755); err != nil {
		t.Fatalf("install the entrypoint: %v", err)
	}
}
