package main

import (
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// These standing entries have no authority owner. Run the real binary: the
// only answer is the typed refusal, before a selected home or user config is
// created. A TCP tripwire counts attempted connections without standing in
// for a service or returning any protocol answer.
func TestInitUnsupportedFormsRefuseBeforeEffects(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	bin := buildAweb(t, ctx)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var connections atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			_ = connection.Close()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
	})
	url := "http://" + listener.Addr().String()
	for _, form := range []struct {
		name, code, message string
		args                []string
	}{
		{
			name: "global resident",
			code: "standing_owner_unavailable",
			args: []string{"init", "--global", "--name", "resident", "--json"},
			message: "This client cannot create a global resident from a setup key. " +
				"Ask the organisation owner to prepare the resident identity or provide a standing invitation.",
		},
		{
			name: "hosted account",
			code: "standing_owner_unavailable",
			args: []string{"init", "--new-account", "--username", "fixture", "--name", "member", "--json"},
			message: "This client cannot create a hosted account. " +
				"Ask the organisation owner for a standing invitation.",
		},
		{
			name:    "no admission form",
			code:    "error",
			args:    []string{"init", "--json"},
			message: "Choose a standing admission flow; ask the organisation owner for a standing invitation.",
		},
	} {
		for _, explicit := range []bool{false, true} {
			name := form.name + "/default directory"
			if explicit {
				name = form.name + "/explicit fresh home"
			}
			t.Run(name, func(t *testing.T) {
				dir := canonicalDir(t)
				if err := os.WriteFile(filepath.Join(dir, "keep.txt"), []byte("user content\n"), 0o600); err != nil {
					t.Fatal(err)
				}
				before := homeFiles(t, dir)
				args := append([]string(nil), form.args...)
				if explicit {
					args = append([]string{"--identity-home", filepath.Join(dir, "fresh home")}, args...)
				}
				run := runAweb(t, ctx, bin, dir, url, []string{
					"HTTP_PROXY=" + url, "HTTPS_PROXY=" + url, "NO_PROXY=",
				}, args...)
				if run.exit != 2 {
					t.Errorf("exit %d, want 2; stderr=%s", run.exit, run.stderr)
				}
				var answer map[string]any
				if err := json.Unmarshal(run.stdout, &answer); err != nil {
					t.Fatalf("expected one refusal envelope: %v; stdout=%s", err, run.stdout)
				}
				want := map[string]any{"error": map[string]any{
					"code": form.code, "message": form.message,
				}}
				if !reflect.DeepEqual(answer, want) {
					t.Errorf("answer=%v, want %v", answer, want)
				}
				if strings.TrimSpace(string(run.stderr)) != "" {
					t.Errorf("typed refusal also wrote stderr: %s", run.stderr)
				}
				wantUnchanged(t, dir, before)
			})
		}
	}
	if got := connections.Load(); got != 0 {
		t.Fatalf("unsupported init attempted %d connections, want none", got)
	}
}
