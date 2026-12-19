// Package localdrafts is a stopgap. It carries the live drafts of a mail
// (docs/mail-and-chat.md, "Live drafts of a mail") from an agent to the event
// streams of the same user on the same machine, for a service that has no
// live drafts yet. Nothing here reaches the service or another machine.
//
// Each event stream that asks for local drafts listens on a socket of its
// own, in a folder under the user's runtime folder that only the user can
// enter. A sender writes each draft, as one JSON line, to every socket there.
// With no stream, a draft goes nowhere.
//
// The folder is the whole trust: a draft is from some process of this user.
// No check on one machine can say more, as every process of the user can
// read every key the user holds. A reader therefore treats a local draft as
// it treats a draft from the service: unsigned, never a mail.
package localdrafts

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	socketSuffix = ".sock"
	// MaxLineBytes bounds one line: a draft's text at its limit, escaped as
	// JSON, and its other fields.
	MaxLineBytes = 256 * 1024
	// A stream that does not take a line in this time loses it: a draft is
	// worth nothing later.
	writeTimeout = 200 * time.Millisecond
	dialTimeout  = 200 * time.Millisecond
	// How often a sender looks for streams that started since.
	rescanEvery = time.Second
)

// ErrUnsupported says this system has no runtime folder private to the user.
var ErrUnsupported = errors.New("local drafts need a runtime folder private to the user (XDG_RUNTIME_DIR), which this system does not have")

// Listener is one event stream's socket.
type Listener struct {
	ln    net.Listener
	path  string
	mu    sync.Mutex
	conns map[net.Conn]struct{}
	done  bool
	wg    sync.WaitGroup
}

// Listen makes this process a reader of local drafts until Close. handle
// gets each line that a sender writes, without its newline; it runs on the
// sender's connection, so two lines of one sender never overlap.
func Listen(handle func(line []byte)) (*Listener, error) {
	dir, err := Dir()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 4)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, fmt.Sprintf("%d-%s%s", os.Getpid(), hex.EncodeToString(nonce), socketSuffix))
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("listen for local drafts at %s: %w", path, err)
	}
	// The folder already keeps every other user out; the mode says the same.
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	l := &Listener{ln: ln, path: path, conns: map[net.Conn]struct{}{}}
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			l.mu.Lock()
			if l.done {
				l.mu.Unlock()
				_ = conn.Close()
				return
			}
			l.conns[conn] = struct{}{}
			l.wg.Add(1)
			l.mu.Unlock()
			go func() {
				defer l.wg.Done()
				defer func() {
					l.mu.Lock()
					delete(l.conns, conn)
					l.mu.Unlock()
					_ = conn.Close()
				}()
				scanner := bufio.NewScanner(conn)
				scanner.Buffer(make([]byte, 0, 64*1024), MaxLineBytes)
				for scanner.Scan() {
					if line := scanner.Bytes(); len(line) > 0 {
						handle(append([]byte(nil), line...))
					}
				}
			}()
		}
	}()
	return l, nil
}

// Path is the listener's socket.
func (l *Listener) Path() string { return l.path }

// Close stops listening, ends every sender's connection and removes the socket.
func (l *Listener) Close() {
	l.mu.Lock()
	l.done = true
	for conn := range l.conns {
		_ = conn.Close()
	}
	l.mu.Unlock()
	_ = l.ln.Close()
	_ = os.Remove(l.path)
	l.wg.Wait()
}

// Sender writes drafts to the event streams that listen now.
type Sender struct {
	mu      sync.Mutex
	dir     string
	conns   map[string]net.Conn
	scanned time.Time
}

// NewSender is a sender for this user's event streams on this machine.
func NewSender() (*Sender, error) {
	dir, err := Dir()
	if err != nil {
		return nil, err
	}
	return &Sender{dir: dir, conns: map[string]net.Conn{}}, nil
}

// Send writes line to every listening stream and returns how many took it. A
// stream that does not take it in time is dropped until the next look.
func (s *Sender) Send(line []byte) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.conns) == 0 || time.Since(s.scanned) >= rescanEvery {
		s.scan()
	}
	framed := append(append(make([]byte, 0, len(line)+1), line...), '\n')
	took := 0
	for path, conn := range s.conns {
		_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
		if _, err := conn.Write(framed); err != nil {
			_ = conn.Close()
			delete(s.conns, path)
			continue
		}
		took++
	}
	return took
}

// scan connects to the sockets it has no connection to. A socket that refuses
// is what a stream that was killed left: it is removed.
func (s *Sender) scan() {
	s.scanned = time.Now()
	entries, err := os.ReadDir(s.dir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), socketSuffix) {
			continue
		}
		path := filepath.Join(s.dir, entry.Name())
		if _, open := s.conns[path]; open {
			continue
		}
		conn, err := net.DialTimeout("unix", path, dialTimeout)
		if err != nil {
			if errors.Is(err, syscall.ECONNREFUSED) {
				_ = os.Remove(path)
			}
			continue
		}
		s.conns[path] = conn
	}
}

// Close ends the sender's connections.
func (s *Sender) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for path, conn := range s.conns {
		_ = conn.Close()
		delete(s.conns, path)
	}
}
