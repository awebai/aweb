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
	bin := buildAweb(t, ctx)
	repo := canonicalDir(t)
	if raw, err := exec.Command("git", "init", repo).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, raw)
	}
	home := canonicalDir(t)
	run := func(args ...string) (map[string]any, string, error) {
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Dir = repo
		configureHumanInitWithoutTerminal(cmd)
		cmd.Env = append(os.Environ(), "HOME="+home)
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
	keys := filepath.Join(home, ".config", "aw", "founder", "acme.example")
	if first["keys_directory"] != keys {
		t.Fatalf("the keys are in %v, not %s", first["keys_directory"], keys)
	}
	if entries, err := os.ReadDir(repo); err != nil || len(entries) != 1 {
		t.Fatalf("the founding left %v in the directory that is shared, %v", entries, err)
	}
	if notice, _ := first["key_notice"].(string); !strings.Contains(notice, "Keep a copy where only you can reach it") || !strings.Contains(notice, keys) {
		t.Fatalf("the answer does not say what losing the keys means: %q", notice)
	}
	second, raw, err := run("org", "prepare", "--root-domain", "acme.example", "--json")
	if err != nil || first["founder_id"] != second["founder_id"] || second["key_notice"] != nil {
		t.Fatalf("native retry replaced identity: %v %s", err, raw)
	}

	pending, raw, err := run("org", "create", "--root-domain", "acme.example", "acme", "--service", "https://aweb.acme.example/api/", "--json")
	if err == nil || !strings.Contains(raw, "--service") {
		t.Fatalf("a service's address that is not exact: %v %v %s", pending, err, raw)
	}

	absent := filepath.Join(repo, "no-name")
	_, raw, err = run("org", "create", "--root-domain", "acme.example", "--home", absent, "--json")
	if err == nil || !strings.Contains(raw, "Usage:") {
		t.Fatalf("missing NAME: %v %s", err, raw)
	}
	if _, err := os.Stat(absent); !os.IsNotExist(err) {
		t.Fatalf("missing NAME created custody: %v", err)
	}
	// Keep the actual policy code through the native root reporter. A generic
	// JSON error is a failure even when the early no-custody guard worked.
	for _, executable := range []string{bin} {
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
	// The hosted route reaches account selection, rather than the old
	// candidate-only placeholder or an acting agent's keys.
	_, raw, err = run("org", "create", "acme", "--json")
	if err == nil || !strings.Contains(raw, "aweb auth login EMAIL") || strings.Contains(raw, "not ready in this candidate") {
		t.Fatalf("hosted account selection: %v %s", err, raw)
	}

}
