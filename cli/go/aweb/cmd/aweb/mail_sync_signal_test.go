//go:build !windows

package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"slices"
	"syscall"
	"testing"
	"time"
)

// A sync that gets SIGTERM while a send waits for the service's answer says
// what came of the send before it ends: sent, when the answer comes within
// mailSyncSendWait, and else unknown_outcome. The sync is a process of its
// own here, as a program starts it.
func TestMailSyncAnswersTheSendInFlightAtSIGTERM(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	proxy, thread, _, asFounder, _ := syncBehindIDProxy(t, ctx)
	client, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, kind, code string
		answers          bool
	}{
		{"its answer comes", "sent", "", true},
		{"its answer does not come", "error", "unknown_outcome", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			arrived, answer := make(chan struct{}, 1), make(chan struct{})
			proxy.set(func(p *idProxy) {
				p.hold = func() func() {
					arrived <- struct{}{}
					return func() { <-answer }
				}
			})
			defer proxy.set(func(p *idProxy) { p.hold = nil })
			sync := exec.CommandContext(ctx, client, append([]string{"mail", "sync", "--json"}, asFounder...)...)
			sync.Env = append(callerEnvironment(), proxy.clientEnv...)
			sync.Dir = canonicalDir(t)
			sync.Stderr = os.Stderr
			in, err := sync.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			out, err := sync.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := sync.Start(); err != nil {
				t.Fatal(err)
			}
			lines := bufio.NewScanner(out)
			lines.Buffer(nil, 1<<20)
			var line map[string]any
			next := func() bool {
				line = nil
				return lines.Scan() && json.Unmarshal(lines.Bytes(), &line) == nil
			}
			for next() && line["type"] != "synced" {
			}
			if _, err := io.WriteString(in, `{"op":"send","id":"s-1","conversation_id":"`+thread+`","body":"Before the end"}`+"\n"); err != nil {
				t.Fatal(err)
			}
			select {
			case <-arrived:
			case <-ctx.Done():
				t.Fatal("the send did not reach the service")
			}
			if err := sync.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			signalled := time.Now()
			release := time.AfterFunc(300*time.Millisecond, func() {
				if c.answers {
					close(answer)
				}
			})
			defer release.Stop()
			for next() && line["id"] != "s-1" {
			}
			if line["type"] != c.kind || c.code != "" && line["code"] != c.code {
				t.Errorf("the send was answered %v; want %s %s", line, c.kind, c.code)
			}
			for next() {
			}
			if !c.answers {
				close(answer)
			}
			err = sync.Wait()
			if took := time.Since(signalled); err != nil || took > 10*time.Second {
				t.Errorf("the sync ended %s after the signal with %v", took, err)
			}
		})
	}
}

// Each send that the sync took and did not send before its end has a line that
// says so: those that waited behind the one in flight, and one that it reads
// after the end began.
func TestMailSyncAnswersTheSendsThatWaitAtItsEnd(t *testing.T) {
	var out bytes.Buffer
	s := &mailSync{lines: &eventOutput{out: &out, enc: json.NewEncoder(&out)}}
	ctx, end := context.WithCancel(context.Background())
	end()
	sends := make(chan syncOp, 2)
	sends <- syncOp{Op: "send", ID: "s-1", To: "bob", Subject: "One", Body: "First"}
	sends <- syncOp{Op: "send", ID: "s-2", To: "bob", Subject: "Two", Body: "Second"}
	s.answerSends(ctx, sends)
	s.readLine(ctx, []byte(`{"op":"send","id":"s-3","to":"bob","subject":"Three","body":"Third"}`), make(chan syncOp))
	var got []string
	for line := range bytes.Lines(out.Bytes()) {
		var e syncErrorLine
		if err := json.Unmarshal(line, &e); err != nil {
			t.Fatal(err)
		}
		got = append(got, e.ID+" "+e.Code+": "+e.Message)
	}
	ended := " not_sent: the sync ended before it sent the mail; nothing was sent"
	if want := []string{"s-1" + ended, "s-2" + ended, "s-3" + ended}; !slices.Equal(got, want) {
		t.Errorf("at its end the sync printed %q; want %q", got, want)
	}
}
