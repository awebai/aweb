//go:build !windows

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNativeEntrypointPreparesFounderWithoutTerminal(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	bin := filepath.Join(canonicalDir(t), "aweb")
	build := exec.CommandContext(ctx, "go", "build", "-o", bin, ".")
	if raw, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build release entrypoint: %v %s", err, raw)
	}
	repo := canonicalDir(t)
	if raw, err := exec.Command("git", "init", repo).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, raw)
	}
	run := func(args ...string) (map[string]any, string, error) {
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Dir = repo
		configureHumanInitWithoutTerminal(cmd)
		cmd.Env = append(os.Environ(), "HOME="+canonicalDir(t))
		raw, err := cmd.CombinedOutput()
		var answer map[string]any
		_ = json.Unmarshal(raw, &answer)
		return answer, string(raw), err
	}
	first, raw, err := run("org", "prepare", "--root-domain", "acme.example", "--json")
	if err != nil {
		t.Fatalf("native entrypoint prepare: %v %s", err, raw)
	}
	if first["status"] != "pending" || first["code"] != "dns_pending" || first["registry_url"] != "https://api.awdid.org" || !strings.HasPrefix(first["finish_command"].(string), "aweb org create --root-domain acme.example NAME") {
		t.Fatalf("wrong native route: %s", raw)
	}
	for _, key := range []string{"controller.key", "founder.key", "admin.key", "founder.json", "founder.lock"} {
		if err := exec.Command("git", "-C", repo, "check-ignore", "--quiet", "--", filepath.Join(".aweb-founder", "acme.example", key)).Run(); err != nil {
			t.Fatalf("native custody is not excluded: %s", key)
		}
	}
	second, raw, err := run("org", "prepare", "--root-domain", "acme.example", "--json")
	if err != nil || first["founder_id"] != second["founder_id"] {
		t.Fatalf("native retry replaced identity: %v %s", err, raw)
	}

	// The transition keeps one retained original, rather than creating another
	// person when a caller uses the compatible public command spelling.
	legacy := filepath.Join(canonicalDir(t), "aw")
	otherBuild := exec.CommandContext(ctx, "go", "build", "-o", legacy, "github.com/awebai/aw/cmd/aw")
	if raw, err := otherBuild.CombinedOutput(); err != nil {
		t.Fatalf("build compatible entrypoint: %v %s", err, raw)
	}
	home := filepath.Join(repo, ".aweb-founder", "acme.example")
	before, err := os.ReadFile(filepath.Join(home, "founder.json"))
	if err != nil {
		t.Fatal(err)
	}
	other := exec.CommandContext(ctx, legacy, "org", "prepare", "--root-domain", "acme.example", "--home", home, "--json")
	other.Dir = repo
	configureHumanInitWithoutTerminal(other)
	other.Env = append(os.Environ(), "HOME="+canonicalDir(t), "AW_NO_UPDATE_CHECK=1")
	rawOther, err := other.CombinedOutput()
	var cross map[string]any
	_ = json.Unmarshal(rawOther, &cross)
	if err != nil || cross["founder_id"] != first["founder_id"] || !strings.HasPrefix(cross["finish_command"].(string), "aw org create ") {
		t.Fatalf("compatible entrypoint lost original: %v %s", err, rawOther)
	}
	after, err := os.ReadFile(filepath.Join(home, "founder.json"))
	if err != nil || string(before) != string(after) {
		t.Fatal("cross-entrypoint retry replaced original state")
	}
	absent := filepath.Join(repo, "no-name")
	_, raw, err = run("org", "create", "--root-domain", "acme.example", "--home", absent, "--json")
	if err == nil || !strings.Contains(raw, "Usage:") {
		t.Fatalf("missing NAME: %v %s", err, raw)
	}
	if _, err := os.Stat(absent); !os.IsNotExist(err) {
		t.Fatalf("missing NAME created custody: %v", err)
	}
	// Keep the actual policy code across both root error reporters. A generic
	// JSON error is a failure even when the early no-custody guard worked.
	for _, executable := range []string{bin, legacy} {
		for _, action := range []string{"prepare", "create"} {
			t.Run(filepath.Base(executable)+"_frozen_"+action, func(t *testing.T) {
				fresh := filepath.Join(canonicalDir(t), "frozen-refused")
				args := []string{"org", action, "--root-domain", "acme.example", "--registry", "https://api.awid.ai", "--home", fresh, "--json"}
				if action == "create" {
					args = append(args, "acme")
				}
				cmd := exec.CommandContext(ctx, executable, args...)
				cmd.Dir = repo
				configureHumanInitWithoutTerminal(cmd)
				cmd.Env = append(os.Environ(), "HOME="+canonicalDir(t), "AW_NO_UPDATE_CHECK=1")
				var stdout, stderr bytes.Buffer
				cmd.Stdout, cmd.Stderr = &stdout, &stderr
				if err := cmd.Run(); err == nil {
					t.Fatalf("frozen selection succeeded: %s", stdout.String())
				}
				decoder := json.NewDecoder(&stdout)
				var result map[string]any
				if err := decoder.Decode(&result); err != nil {
					t.Fatalf("missing result: %v %s", err, stderr.String())
				}
				if result["status"] != "failed" || result["code"] != "registry_frozen" {
					t.Fatalf("lost founder-policy classification: %+v", result)
				}
				var extra any
				if err := decoder.Decode(&extra); err != io.EOF {
					t.Fatalf("extra stdout document: %+v %v", extra, err)
				}
				if _, err := os.Stat(fresh); !os.IsNotExist(err) {
					t.Fatalf("frozen refusal made custody: %v", err)
				}
			})
		}
	}

}
