//go:build !windows

package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// seatBindingFIFOEnv names the FIFO the child below reads.
const seatBindingFIFOEnv = "AWEB_TEST_SEAT_BINDING_FIFO"

// TestSeatBindingFileReaderFIFOChild is the read the parent below runs in a
// child process, which it can kill if the read blocks: the expected-binding
// file and the membership Ref, both through the one reader, of a FIFO.
func TestSeatBindingFileReaderFIFOChild(t *testing.T) {
	path := os.Getenv(seatBindingFIFOEnv)
	if path == "" {
		t.Skip("run only as the child of TestSeatBindingFileReaderRefusesASpecialFileWithoutBlocking")
	}
	_, err := readSeatBindingInput(path)
	requireSeatBindingRefusal(t, err, codeSeatBindingInput, 2)
	if _, err := readSeatBindingFileBytes(path, membershipHandbackMaxBytes); err == nil {
		t.Fatal("the membership reader accepted a FIFO")
	}
	fmt.Println("refused:", err)
}

// A FIFO with no writer blocks whoever opens it to read, so the reader must
// refuse it before any open (Protocol's G5 e59dc2d5 review detector, kept as a
// control). The read runs in a child bounded at five seconds; the ordinary
// file beside it is still read.
func TestSeatBindingFileReaderRefusesASpecialFileWithoutBlocking(t *testing.T) {
	dir := canonicalDir(t)
	fifo := filepath.Join(dir, "binding.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	child := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestSeatBindingFileReaderFIFOChild$", "-test.v")
	child.Env = append(os.Environ(), seatBindingFIFOEnv+"="+fifo)
	out, err := child.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("the reader blocked opening a FIFO: %s", out)
	}
	if err != nil || !strings.Contains(string(out), "refused:") || !strings.Contains(string(out), "--- PASS: TestSeatBindingFileReaderFIFOChild") {
		t.Fatalf("child: %v\n%s", err, out)
	}

	ordinary := filepath.Join(dir, "ordinary.json")
	if err := os.WriteFile(ordinary, []byte("{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if raw, err := readSeatBindingFileBytes(ordinary, membershipHandbackMaxBytes); err != nil || string(raw) != "{}\n" {
		t.Fatalf("the ordinary file beside it: %q, %v", raw, err)
	}
}
