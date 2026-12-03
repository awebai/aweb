//go:build unix

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A run stopped from outside signals the whole process group while the test
// process still holds the fixture's input open: SIGTERM from a harness
// stopping a background job, SIGHUP from a closed terminal, SIGINT from
// Ctrl-C. uv forwards the signal, so the fixture receives it twice. It drops
// the database it created and exits, as it does when its input closes.
func TestRealStackDropsItsDatabaseWhenItsGroupIsSignalled(t *testing.T) {
	if os.Getenv("PGHOST") == "" {
		t.Fatal("PGHOST must name the host PostgreSQL for the real AWID stack")
	}
	for _, signal := range []syscall.Signal{syscall.SIGTERM, syscall.SIGHUP, syscall.SIGINT} {
		t.Run(signal.String(), func(t *testing.T) { stopStackBySignal(t, signal) })
	}
}

func stopStackBySignal(t *testing.T, signal syscall.Signal) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	command := fixtureCommand(t)
	command.Env = append(os.Environ(),
		"REDIS_URL="+privateRedis(t, ctx),
		"AW_COMMAND_DOMAIN="+freshDomain(t),
		"AW_COMMAND_CONTROLLER="+didOf(newKey(t)),
		"AW_COMMAND_DNS_REGISTRY=",
		"AW_COMMAND_TLS_DIR="+testRegistryTLSDirectory(t),
	)
	command.Stderr = os.Stderr
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatalf("start the real stack: %v", err)
	}
	group := command.Process.Pid
	exited := make(chan error, 1)
	t.Cleanup(func() {
		_ = input.Close()
		select {
		case <-exited:
		default:
			_ = syscall.Kill(-group, syscall.SIGKILL)
			<-exited
		}
	})
	scanner := bufio.NewScanner(output)
	if !scanner.Scan() {
		t.Fatal("the real stack exited before publishing readiness")
	}
	var stack realStack
	if err := json.Unmarshal(scanner.Bytes(), &stack); err != nil {
		t.Fatalf("real stack readiness %q: %v", scanner.Bytes(), err)
	}
	go func() { exited <- command.Wait() }()
	if !strings.HasPrefix(stack.Database, "aw_command_") || !stackDatabaseExists(t, stack.Database) {
		t.Fatalf("readiness names database %q, which does not exist", stack.Database)
	}

	if err := syscall.Kill(-group, signal); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-exited:
		exited <- err
		if err != nil {
			t.Errorf("the stack stopped by %v: %v", signal, err)
		}
	case <-time.After(30 * time.Second):
		t.Fatalf("the real stack did not exit within 30s of %v", signal)
	}
	if stackDatabaseExists(t, stack.Database) {
		t.Fatalf("the stack stopped by %v left its database %s", signal, stack.Database)
	}
}

// stackDatabaseExists asks the host PostgreSQL, with the fixture's own
// connection settings, whether the named database exists.
func stackDatabaseExists(t *testing.T, name string) bool {
	t.Helper()
	project, err := filepath.Abs("../../../../../server")
	if err != nil {
		t.Fatal(err)
	}
	query := `
import asyncio, os, sys
import asyncpg

async def main():
    connection = await asyncpg.connect(
        host=os.environ["PGHOST"],
        port=int(os.environ.get("PGPORT", "5432")),
        user=os.environ.get("PGUSER", "postgres"),
        password=os.environ.get("PGPASSWORD", "postgres"),
        database=os.environ.get("PGDATABASE", "postgres"),
    )
    try:
        found = await connection.fetchval(
            "SELECT count(*) FROM pg_database WHERE datname = $1", sys.argv[1]
        )
    finally:
        await connection.close()
    print(found)

asyncio.run(main())
`
	answer, err := exec.Command("uv", "run", "--offline", "--frozen", "--project", project, "python", "-c", query, name).Output()
	if err != nil {
		t.Fatalf("read pg_database for %s: %v", name, err)
	}
	switch strings.TrimSpace(string(answer)) {
	case "0":
		return false
	case "1":
		return true
	}
	t.Fatalf("pg_database count for %s: %q", name, answer)
	return false
}
