//go:build !windows

package wake

import (
	"io"
	"os"
	"os/exec"
	"testing"
	"time"
)

// A command asked to end as its group takes what it started with it: the
// text both wrote to ends only once neither is left.
func TestTerminateProcessGroupEndsWhatTheCommandStarted(t *testing.T) {
	read, write, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer read.Close()
	cmd := exec.Command("/bin/sh", "-c", "/bin/sleep 30 & echo started; wait")
	cmd.Stdout = write
	OwnProcessGroup(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { KillProcessGroup(cmd); _ = cmd.Wait() }()
	_ = write.Close()
	if err := read.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	started := make([]byte, len("started\n"))
	if _, err := io.ReadFull(read, started); err != nil {
		t.Fatalf("the command did not start what it starts: %v", err)
	}
	if err := TerminateProcessGroup(cmd); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(read); err != nil {
		t.Fatalf("something the command started is still running: %v", err)
	}
}
