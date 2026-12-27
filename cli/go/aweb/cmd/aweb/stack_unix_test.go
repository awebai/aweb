//go:build unix

package main

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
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
	for _, signal := range []syscall.Signal{syscall.SIGTERM, syscall.SIGHUP, syscall.SIGINT} {
		t.Run(signal.String(), func(t *testing.T) {
			stack := startStackProcess(t, stackProcessEnv(t, "")...)
			ready := stack.readiness(t)
			if !strings.HasPrefix(ready.Database, "aw_command_") || !stackDatabaseExists(t, ready.Database) {
				t.Fatalf("readiness names database %q, which does not exist", ready.Database)
			}
			stack.signal(t, signal)
			if err := stack.exitWithin(t, 30*time.Second); err != nil {
				t.Errorf("the stack stopped by %v: %v", signal, err)
			}
			if stackDatabaseExists(t, ready.Database) {
				t.Fatalf("the stack stopped by %v left its database %s", signal, ready.Database)
			}
		})
	}
}

// A stop signal can arrive after PostgreSQL commits a CREATE DATABASE and
// before its answer reaches the fixture. The relay holds that answer, for the
// primary database and for the second team registry's, until the group has
// been signalled. The fixture still drops every database it created.
func TestRealStackDropsADatabaseCommittedAsItIsSignalled(t *testing.T) {
	cases := []struct {
		name    string
		creates int
	}{
		{name: "primary", creates: 1},
		{name: "team registry", creates: 2},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			relay := startPGRelay(t)
			relay.holdCreate(c.creates)
			env := stackProcessEnv(t, relay.port)
			if c.creates == 2 {
				env = append(env,
					"AW_COMMAND_STANDING=true",
					"AW_COMMAND_TEAM_REGISTRY_DOMAIN="+freshDomain(t),
					"AW_COMMAND_TEAM_REGISTRY_CONTROLLER="+didOf(newKey(t)),
				)
			}
			stack := startStackProcess(t, env...)
			relay.waitHeld(t, stack, "create")
			created := relay.createdDatabases()
			if len(created) != c.creates {
				t.Fatalf("relay saw CREATE DATABASE for %v, want %d", created, c.creates)
			}
			for _, name := range created {
				if !stackDatabaseExists(t, name) {
					t.Fatalf("held CREATE DATABASE %s is not committed", name)
				}
			}
			stack.signal(t, syscall.SIGTERM)
			stack.stillRunningAfter(t, time.Second, "the held CREATE DATABASE was answered")
			relay.releaseHeld()
			if err := stack.exitWithin(t, time.Minute); err != nil {
				t.Errorf("the signalled stack: %v", err)
			}
			for _, name := range created {
				if stackDatabaseExists(t, name) {
					t.Errorf("the signalled stack left its database %s", name)
				}
			}
		})
	}
}

// Cleanup that has begun, from input EOF or from a first signal, finishes
// when a signal arrives while its DROP DATABASE is in PostgreSQL. A second
// connection holds the database's pg_database row, so the DROP waits on that
// lock until the signal has been sent.
func TestRealStackFinishesItsDropWhenSignalledDuringCleanup(t *testing.T) {
	starts := []struct {
		name  string
		start func(t *testing.T, stack *stackProcess)
	}{
		{name: "input closed", start: func(t *testing.T, stack *stackProcess) { stack.closeInput() }},
		{name: "first signal", start: func(t *testing.T, stack *stackProcess) { stack.signal(t, syscall.SIGTERM) }},
	}
	for _, s := range starts {
		t.Run(s.name, func(t *testing.T) {
			relay := startPGRelay(t)
			relay.watchDrop()
			stack := startStackProcess(t, stackProcessEnv(t, relay.port)...)
			ready := stack.readiness(t)
			lock := lockDatabaseRow(t, ready.Database)
			s.start(t, stack)
			relay.waitHeld(t, stack, "drop")
			stack.signal(t, syscall.SIGTERM)
			stack.stillRunningAfter(t, time.Second, "its DROP DATABASE could take the row lock")
			lock.release(t)
			if err := stack.exitWithin(t, time.Minute); err != nil {
				t.Errorf("the stack: %v", err)
			}
			if stackDatabaseExists(t, ready.Database) {
				t.Fatalf("the stack left its database %s", ready.Database)
			}
		})
	}
}

// A stack outlives PostgreSQL's idle_session_timeout, which closes the
// session it created its databases on. It still drops them.
func TestRealStackDropsItsDatabasesAfterTheirSessionCloses(t *testing.T) {
	relay := startPGRelay(t)
	stack := startStackProcess(t, append(stackProcessEnv(t, relay.port),
		"AW_COMMAND_STANDING=true",
		"AW_COMMAND_TEAM_REGISTRY_DOMAIN="+freshDomain(t),
		"AW_COMMAND_TEAM_REGISTRY_CONTROLLER="+didOf(newKey(t)),
	)...)
	stack.readiness(t)
	created := relay.createdDatabases()
	if len(created) != 2 {
		t.Fatalf("relay saw CREATE DATABASE for %v, want 2", created)
	}
	relay.closeCreators()
	stack.closeInput()
	if err := stack.exitWithin(t, time.Minute); err != nil {
		t.Errorf("the stack: %v", err)
	}
	for _, name := range created {
		if stackDatabaseExists(t, name) {
			t.Errorf("the stack left its database %s", name)
		}
	}
}

// Stop accepting new connections after startup, while preserving every
// established connection. Teardown must not need another connection slot.
func TestRealStackDropsItsDatabaseWithoutOpeningAnotherConnection(t *testing.T) {
	relay := startPGRelay(t)
	stack := startStackProcess(t, stackProcessEnv(t, relay.port)...)
	ready := stack.readiness(t)
	created := relay.createdDatabases()
	if len(created) != 1 || created[0] != ready.Database {
		t.Fatalf("relay saw CREATE DATABASE for %v, want %q", created, ready.Database)
	}
	t.Cleanup(func() {
		if stackDatabaseExists(t, created[0]) {
			stackDatabaseCommand(t, created[0], `await connection.execute(f'DROP DATABASE IF EXISTS "{sys.argv[1]}"')`)
		}
	})
	if err := relay.listener.Close(); err != nil {
		t.Fatal(err)
	}
	stack.closeInput()
	if err := stack.exitWithin(t, time.Minute); err != nil {
		t.Errorf("the stack needed another connection during teardown: %v", err)
	}
	if stackDatabaseExists(t, ready.Database) {
		t.Errorf("the stack left its database %s", ready.Database)
	}
}

// stackProcessEnv is the fixture's environment: its own Redis, a fresh
// domain and, when pgPort is set, PostgreSQL through the relay at that port.
func stackProcessEnv(t *testing.T, pgPort string) []string {
	t.Helper()
	if os.Getenv("PGHOST") == "" {
		t.Fatal("PGHOST must name the host PostgreSQL for the real AWID stack")
	}
	env := []string{
		"REDIS_URL=" + privateRedis(t),
		"AW_COMMAND_DOMAIN=" + freshDomain(t),
		"AW_COMMAND_CONTROLLER=" + didOf(newKey(t)),
		"AW_COMMAND_DNS_REGISTRY=",
		"AW_COMMAND_TLS_DIR=" + testRegistryTLSDirectory(t),
	}
	if pgPort != "" {
		env = append(env, "PGHOST=127.0.0.1", "PGPORT="+pgPort)
	}
	return env
}

// stackProcess is the fixture in its own process group, with one reaper
// started before any check that can fail.
type stackProcess struct {
	group  int
	input  io.WriteCloser
	output *os.File
	done   chan struct{}
	err    error
}

func startStackProcess(t *testing.T, env ...string) *stackProcess {
	t.Helper()
	command := fixtureCommand()
	command.Env = append(os.Environ(), env...)
	command.Stderr = os.Stderr
	command.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	// The test owns the read end, so the reaper's Wait never closes the
	// output it may still be reading.
	output, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	command.Stdout = writer
	err = command.Start()
	_ = writer.Close()
	if err != nil {
		_ = output.Close()
		t.Fatalf("start the real stack: %v", err)
	}
	stack := &stackProcess{group: command.Process.Pid, input: input, output: output, done: make(chan struct{})}
	go func() {
		stack.err = command.Wait()
		close(stack.done)
	}()
	t.Cleanup(func() {
		_ = input.Close()
		select {
		case <-stack.done:
		case <-time.After(30 * time.Second):
			_ = syscall.Kill(-stack.group, syscall.SIGKILL)
			<-stack.done
		}
		_ = output.Close()
	})
	return stack
}

func (s *stackProcess) readiness(t *testing.T) realStack {
	t.Helper()
	type line struct {
		text []byte
		err  error
	}
	lines := make(chan line, 1)
	go func() {
		text, err := bufio.NewReader(s.output).ReadBytes('\n')
		lines <- line{text, err}
	}()
	select {
	case l := <-lines:
		if l.err != nil {
			t.Fatalf("the real stack published no readiness: %v", l.err)
		}
		var stack realStack
		if err := json.Unmarshal(l.text, &stack); err != nil {
			t.Fatalf("real stack readiness %q: %v", l.text, err)
		}
		return stack
	case <-time.After(2 * time.Minute):
		t.Fatal("the real stack published no readiness within 2m")
	}
	return realStack{}
}

func (s *stackProcess) signal(t *testing.T, signal syscall.Signal) {
	t.Helper()
	if err := syscall.Kill(-s.group, signal); err != nil {
		t.Fatal(err)
	}
}

func (s *stackProcess) closeInput() { _ = s.input.Close() }

func (s *stackProcess) exitWithin(t *testing.T, limit time.Duration) error {
	t.Helper()
	select {
	case <-s.done:
		return s.err
	case <-time.After(limit):
		t.Fatalf("the real stack did not exit within %v", limit)
	}
	return nil
}

func (s *stackProcess) stillRunningAfter(t *testing.T, wait time.Duration, while string) {
	t.Helper()
	select {
	case <-s.done:
		t.Fatalf("the real stack exited (%v) before %s", s.err, while)
	case <-time.After(wait):
	}
}

// stackDatabaseExists asks the host PostgreSQL, with the fixture's own
// connection settings, whether the named database exists.
func stackDatabaseExists(t *testing.T, name string) bool {
	t.Helper()
	answer := stackDatabaseCommand(t, name, `print(await connection.fetchval(
            "SELECT count(*) FROM pg_database WHERE datname = $1", sys.argv[1]
        ))`)
	switch answer {
	case "0":
		return false
	case "1":
		return true
	}
	t.Fatalf("pg_database count for %s: %q", name, answer)
	return false
}

func stackDatabaseCommand(t *testing.T, name, statement string) string {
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
        ` + statement + `
    finally:
        await connection.close()

asyncio.run(main())
`
	answer, err := exec.Command("uv", "run", "--offline", "--frozen", "--project", project, "python", "-c", query, name).Output()
	if err != nil {
		t.Fatalf("PostgreSQL command for %s: %v", name, err)
	}
	return strings.TrimSpace(string(answer))
}

// rowLock is a transaction, in its own process, holding one database's
// pg_database row FOR UPDATE.
type rowLock struct {
	input io.WriteCloser
	wait  func() error
}

func lockDatabaseRow(t *testing.T, name string) *rowLock {
	t.Helper()
	project, err := filepath.Abs("../../../../../server")
	if err != nil {
		t.Fatal(err)
	}
	script := `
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
    transaction = connection.transaction()
    await transaction.start()
    locked = await connection.fetch(
        "SELECT oid FROM pg_database WHERE datname = $1 FOR UPDATE", sys.argv[1]
    )
    print(len(locked), flush=True)
    await asyncio.to_thread(sys.stdin.read)
    await transaction.rollback()
    await connection.close()

asyncio.run(main())
`
	command := exec.Command("uv", "run", "--offline", "--frozen", "--project", project, "python", "-c", script, name)
	command.Stderr = os.Stderr
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	lock := &rowLock{input: input, wait: command.Wait}
	t.Cleanup(func() { _ = input.Close(); _ = command.Wait() })
	line, err := bufio.NewReader(output).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "1" {
		t.Fatalf("lock the pg_database row of %s: %q, %v", name, line, err)
	}
	return lock
}

func (l *rowLock) release(t *testing.T) {
	t.Helper()
	_ = l.input.Close()
	if err := l.wait(); err != nil {
		t.Fatalf("release the pg_database row lock: %v", err)
	}
}

// pgRelay forwards the fixture's PostgreSQL connections to the host server
// (protocol version 3). It can hold the answer to the Nth CREATE DATABASE,
// which PostgreSQL has already committed, and it can report the first DROP
// DATABASE query once PostgreSQL has it.
type pgRelay struct {
	port     string
	upstream string
	listener net.Listener
	held     chan string
	release  chan struct{}
	closed   chan struct{}

	mu         sync.Mutex
	creates    []string
	creators   []net.Conn
	answered   int
	createAt   int
	dropSeen   bool
	watchDrops bool
	conns      []net.Conn
}

var createQuery = regexp.MustCompile(`^CREATE DATABASE "(aw_command_[0-9a-f]{32})"\x00$`)

func startPGRelay(t *testing.T) *pgRelay {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := os.Getenv("PGPORT")
	if port == "" {
		port = "5432"
	}
	relay := &pgRelay{
		port:     strings.TrimPrefix(listener.Addr().String(), "127.0.0.1:"),
		upstream: net.JoinHostPort(os.Getenv("PGHOST"), port),
		listener: listener,
		held:     make(chan string, 1),
		release:  make(chan struct{}),
		closed:   make(chan struct{}),
	}
	go relay.accept()
	t.Cleanup(relay.close)
	return relay
}

func (r *pgRelay) holdCreate(n int) { r.mu.Lock(); r.createAt = n; r.mu.Unlock() }
func (r *pgRelay) watchDrop()       { r.mu.Lock(); r.watchDrops = true; r.mu.Unlock() }
func (r *pgRelay) releaseHeld()     { close(r.release) }

func (r *pgRelay) createdDatabases() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.creates...)
}

// closeCreators closes every connection that created a database.
func (r *pgRelay) closeCreators() {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, conn := range r.creators {
		_ = conn.Close()
	}
}

func (r *pgRelay) waitHeld(t *testing.T, stack *stackProcess, point string) {
	t.Helper()
	select {
	case held := <-r.held:
		if held != point {
			t.Fatalf("relay held %s, want %s", held, point)
		}
	case <-stack.done:
		t.Fatalf("the real stack exited (%v) before the relay held its %s", stack.err, point)
	case <-time.After(2 * time.Minute):
		t.Fatalf("the relay held no %s within 2m", point)
	}
}

func (r *pgRelay) close() {
	close(r.closed)
	_ = r.listener.Close()
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, conn := range r.conns {
		_ = conn.Close()
	}
}

func (r *pgRelay) track(conn net.Conn) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	select {
	case <-r.closed:
		_ = conn.Close()
		return false
	default:
	}
	r.conns = append(r.conns, conn)
	return true
}

func (r *pgRelay) accept() {
	for {
		client, err := r.listener.Accept()
		if err != nil {
			return
		}
		if r.track(client) {
			go r.serve(client)
		}
	}
}

// hold blocks a frame at a held point until the test releases it, and
// reports whether to forward it: a frame held when the relay closes is
// never sent.
func (r *pgRelay) hold(point string) bool {
	r.held <- point
	select {
	case <-r.release:
		return true
	case <-r.closed:
		return false
	}
}

func (r *pgRelay) serve(client net.Conn) {
	defer client.Close()
	startup, err := readStartup(client)
	// SSLRequest: answer "no TLS" here, then read the real startup.
	for err == nil && len(startup) >= 8 && binary.BigEndian.Uint32(startup[4:8]) == 80877103 {
		if _, err = client.Write([]byte{'N'}); err == nil {
			startup, err = readStartup(client)
		}
	}
	if err != nil {
		return
	}
	server, err := net.Dial("tcp", r.upstream)
	if err != nil || !r.track(server) {
		return
	}
	defer server.Close()
	if _, err := server.Write(startup); err != nil {
		return
	}
	// A CancelRequest is the whole exchange.
	if binary.BigEndian.Uint32(startup[4:8]) == 80877102 {
		_, _ = io.Copy(client, server)
		return
	}
	finished := make(chan struct{}, 2)
	go func() { r.clientFrames(client, server); finished <- struct{}{} }()
	go func() { r.serverFrames(server, client); finished <- struct{}{} }()
	<-finished
}

func (r *pgRelay) clientFrames(client, server net.Conn) {
	for {
		frame, err := readFrame(client)
		if err != nil {
			return
		}
		if frame[0] == 'Q' {
			query := frame[5:]
			r.mu.Lock()
			if match := createQuery.FindSubmatch(query); match != nil {
				r.creates = append(r.creates, string(match[1]))
				r.creators = append(r.creators, client)
			}
			dropping := r.watchDrops && !r.dropSeen && strings.HasPrefix(string(query), "DROP DATABASE")
			if dropping {
				r.dropSeen = true
			}
			r.mu.Unlock()
			if _, err := server.Write(frame); err != nil {
				return
			}
			if dropping {
				r.held <- "drop"
			}
			continue
		}
		if _, err := server.Write(frame); err != nil {
			return
		}
	}
}

func (r *pgRelay) serverFrames(server, client net.Conn) {
	for {
		frame, err := readFrame(server)
		if err != nil {
			return
		}
		if frame[0] == 'C' && string(frame[5:]) == "CREATE DATABASE\x00" {
			r.mu.Lock()
			r.answered++
			holding := r.answered == r.createAt
			r.mu.Unlock()
			if holding && !r.hold("create") {
				return
			}
		}
		if _, err := client.Write(frame); err != nil {
			return
		}
	}
}

// readStartup reads an untyped message: its length, then the rest.
func readStartup(conn net.Conn) ([]byte, error) {
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(header)
	if length < 8 || length > 1<<20 {
		return nil, errors.New("bad startup length")
	}
	message := make([]byte, length)
	copy(message, header)
	_, err := io.ReadFull(conn, message[4:])
	return message, err
}

// readFrame reads one typed message: its type byte, length and body.
func readFrame(conn net.Conn) ([]byte, error) {
	header := make([]byte, 5)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, err
	}
	length := binary.BigEndian.Uint32(header[1:])
	if length < 4 || length > 1<<30 {
		return nil, errors.New("bad frame length")
	}
	frame := make([]byte, 1+length)
	copy(frame, header)
	_, err := io.ReadFull(conn, frame[5:])
	return frame, err
}
