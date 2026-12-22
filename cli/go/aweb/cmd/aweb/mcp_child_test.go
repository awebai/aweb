package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"
)

// lockedBuffer is a child's stderr that the test may read while os/exec is
// still copying into it.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// mcpChild is an MCP server run as a host runs it: JSON-RPC lines on its
// stdin and stdout, its stderr kept for diagnostics. Its stdout reader stops
// when the test stops reading and is joined, with the child, before the test
// ends; what it could not read is an error that next returns.
type mcpChild struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stderr *lockedBuffer
	lines  chan map[string]any
	stop   chan struct{}
	read   chan struct{}
	// readErr is set before lines is closed: the scanner's error, or a line that is not JSON-RPC.
	readErr  error
	waitOnce sync.Once
	waitErr  error
}

func startMCPChild(t *testing.T, cmd *exec.Cmd) *mcpChild {
	t.Helper()
	c := &mcpChild{cmd: cmd, stderr: &lockedBuffer{}, lines: make(chan map[string]any), stop: make(chan struct{}), read: make(chan struct{})}
	cmd.Stderr = c.stderr
	var err error
	if c.stdin, err = cmd.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		defer close(c.read)
		defer close(c.lines)
		scanner := bufio.NewScanner(stdout)
		scanner.Buffer(make([]byte, 1<<20), 1<<20)
		for scanner.Scan() {
			var message map[string]any
			if err := json.Unmarshal(scanner.Bytes(), &message); err != nil || message["jsonrpc"] != "2.0" {
				c.readErr = fmt.Errorf("stdout carried a line that is not JSON-RPC: %q", scanner.Text())
				return
			}
			select {
			case c.lines <- message:
			case <-c.stop:
				return
			}
		}
		c.readErr = scanner.Err()
	}()
	t.Cleanup(func() {
		close(c.stop)
		c.stdin.Close()
		// Killing a child that has exited only says so (os.ErrProcessDone); wait is
		// the one Wait, which next may already be making.
		cmd.Process.Kill()
		c.wait()
		<-c.read
	})
	return c
}

// wait is the child's end, once: its exit, with all of its stderr copied.
func (c *mcpChild) wait() error {
	c.waitOnce.Do(func() { c.waitErr = c.cmd.Wait() })
	return c.waitErr
}

func (c *mcpChild) send(message map[string]any) error {
	raw, err := json.Marshal(message)
	if err != nil {
		return err
	}
	_, err = c.stdin.Write(append(raw, '\n'))
	return err
}

// next is the first message match takes within timeout, or why there was
// none, always within timeout: its stdout could not be read (with its
// stderr so far), it ended (with the child's exit and all its stderr, or,
// with the child still running, its stderr so far), or the time ran out.
func (c *mcpChild) next(what string, timeout time.Duration, match func(map[string]any) bool) (map[string]any, error) {
	deadline := time.After(timeout)
	for {
		select {
		case message, open := <-c.lines:
			if !open && c.readErr != nil {
				return nil, fmt.Errorf("the MCP child's stdout could not be read before %s: %v\n%s", what, c.readErr, c.stderr.String())
			}
			if !open {
				// Its stdout ended. Its exit, within the same deadline, says how, once all its
				// stderr is in; a child still running is left to the cleanup to end.
				exited := make(chan error, 1)
				go func() { exited <- c.wait() }()
				select {
				case exit := <-exited:
					return nil, fmt.Errorf("the MCP child's stdout ended before %s (exit: %v)\n%s", what, exit, c.stderr.String())
				case <-deadline:
					return nil, fmt.Errorf("the MCP child's stdout ended before %s, and it had not exited within %s\n%s", what, timeout, c.stderr.String())
				}
			}
			if match(message) {
				return message, nil
			}
		case <-deadline:
			return nil, fmt.Errorf("no %s within %s\n%s", what, timeout, c.stderr.String())
		}
	}
}

// A child that ends early is reported with its exit and all it wrote to
// stderr; one that closes its stdout and keeps running, within next's
// deadline; one whose stdout is not JSON-RPC, as that; and the reader is
// joined when the test stops reading.
func TestMCPChildReportsHowItEnded(t *testing.T) {
	t.Run("an early end", func(t *testing.T) {
		c := startMCPChild(t, exec.Command("sh", "-c", `echo "the plugin broke" >&2; exit 3`))
		_, err := c.next("an answer", 10*time.Second, func(map[string]any) bool { return true })
		if err == nil || !strings.Contains(err.Error(), "the plugin broke") || !strings.Contains(err.Error(), "exit status 3") {
			t.Fatalf("an early end: %v", err)
		}
	})
	t.Run("a live child that closes its stdout", func(t *testing.T) {
		c := startMCPChild(t, exec.Command("sh", "-c", `exec 1>&-; echo "stdout closed" >&2; exec sleep 30`))
		began := time.Now()
		_, err := c.next("an answer", 500*time.Millisecond, func(map[string]any) bool { return true })
		if err == nil || !strings.Contains(err.Error(), "had not exited within 500ms") || !strings.Contains(err.Error(), "stdout closed") {
			t.Fatalf("a live child that closed its stdout: %v", err)
		}
		if took := time.Since(began); took > 5*time.Second {
			t.Fatalf("next kept its 500 ms deadline for %s", took)
		}
	})
	t.Run("a line that is not JSON-RPC", func(t *testing.T) {
		c := startMCPChild(t, exec.Command("sh", "-c", `echo "not mcp"; exec sleep 30`))
		_, err := c.next("an answer", 10*time.Second, func(map[string]any) bool { return true })
		if err == nil || !strings.Contains(err.Error(), `not JSON-RPC: "not mcp"`) {
			t.Fatalf("a non-MCP line: %v", err)
		}
	})
	t.Run("a reader left blocked is joined", func(t *testing.T) {
		var c *mcpChild
		t.Run("reads one of many", func(t *testing.T) {
			c = startMCPChild(t, exec.Command("sh", "-c", `while :; do echo '{"jsonrpc":"2.0","method":"tick"}'; done`))
			if _, err := c.next("a tick", 10*time.Second, func(m map[string]any) bool { return m["method"] == "tick" }); err != nil {
				t.Fatal(err)
			}
		})
		select {
		case <-c.read:
		default:
			t.Fatal("the reader was not joined when its test ended")
		}
		var exit *exec.ExitError
		if err := c.wait(); !errors.As(err, &exit) {
			t.Fatalf("the child was not ended with its test: %v", err)
		}
	})
}
