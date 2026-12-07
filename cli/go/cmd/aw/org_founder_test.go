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

// A real subprocess with pipes has no controlling terminal. Preparation must
// stay local even when no account, keychain or network service exists.
func TestOrgFounderOfflineCLI(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	dir := t.TempDir()
	bin := filepath.Join(dir, "aw")
	buildAwBinary(t, ctx, bin)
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
