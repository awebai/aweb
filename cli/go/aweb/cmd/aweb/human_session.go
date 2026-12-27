package main

// The self-held person's signing session is aw's (cmd/aw/human_participation.go
// and id_human.go at 8a93651be7), for the person issuer of the ID-child
// exchange and for the person's own membership export, install, connect and
// mail (person_participation.go): the key stays in the person's keychain,
// encrypted under their passphrase. The command's first signature asks for
// the passphrase at the terminal, checks the unlocked key is the selected
// person's, and keeps it for that command alone; it is wiped on close, error
// or interruption. aw's app participation is not carried.

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/termtext"
)

// agentRuntimeMarkers are environment variables an agent runtime sets for
// the processes it starts (cmd/aw/id_human.go:106-109).
var agentRuntimeMarkers = []string{"OATS_INSTANCE_HOME", "OATS_INSTANCE", "CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CODEX_THREAD_ID"}

func agentRuntimeMarker() string {
	for _, name := range agentRuntimeMarkers {
		if strings.TrimSpace(os.Getenv(name)) != "" {
			return name
		}
	}
	return ""
}

// humanAtTerminal holds only for a person at an interactive terminal, never
// inside an agent runtime (cmd/aw/id_human.go:115-126). The refusal says so
// in a person's words and what to do; --json keeps human_approval_required
// (the first-run analysis, J39).
func humanAtTerminal() error {
	required := &awid.IDCertificateError{Code: "human_approval_required"}
	if name := agentRuntimeMarker(); name != "" {
		return withErrorCode(required.Code, &plainRefusal{text: fmt.Sprintf("This command must be run by you, in a terminal of your own: you are inside an agent session (%s is set). Open a terminal and run the same command there.", name), err: required})
	}
	if !awid.ControllingTerminalAttached() {
		return withErrorCode(required.Code, &plainRefusal{text: "This command must be run by you, at a terminal of your own: it needs your answer at the terminal. Open a terminal and run the same command there.", err: required})
	}
	return nil
}

type humanSigningSession struct {
	operation string
	// name is how the person is named to themselves, and told whether the
	// command has already said what it does and as whom; both are a selected
	// custody's only, which is shown one line where the keychain shows each
	// signature.
	name   string
	told   bool
	record *awconfig.HumanRecord
	sign   func(payload []byte, description string) (string, []byte, error)
	// encryptionKey derives the person's encryption key of a custody and counter from
	// their signing key, which it never yields (awid.DerivePersonEncryptionKey).
	encryptionKey func(custody string, counter uint32) (*ecdh.PrivateKey, error)
	output        io.Writer
	signMu        sync.Mutex
	keyMu         sync.Mutex
	unlockedKey   ed25519.PrivateKey
	unlockErr     error
	closed        bool
	stopSignals   func()
	// release, when set, releases the selected custody the session signs
	// through, on close.
	release func()
	// inFlight is held for reading by each selected signature, from its
	// check that the session is open until its callback returns; close
	// takes it for writing before release, so the custody is never released
	// or wiped under a signature, and an act already made is not undone.
	inFlight sync.RWMutex
}

func (h *humanSigningSession) close() {
	h.keyMu.Lock()
	if h.closed {
		h.keyMu.Unlock()
		return
	}
	h.closed = true
	wipeBytes(h.unlockedKey)
	h.unlockedKey = nil
	release := h.release
	h.release = nil
	if h.stopSignals != nil {
		h.stopSignals()
		h.stopSignals = nil
	}
	h.keyMu.Unlock()
	// A keychain session has no release and never waits here, so an
	// interrupt during its passphrase prompt still closes it at once.
	if release != nil {
		h.inFlight.Lock()
		release()
		h.inFlight.Unlock()
	}
}

func (h *humanSigningSession) watchSignals() {
	interrupts := make(chan os.Signal, 1)
	done := make(chan struct{})
	signal.Notify(interrupts, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	h.keyMu.Lock()
	if h.closed {
		h.keyMu.Unlock()
		signal.Stop(interrupts)
		return
	}
	h.stopSignals = func() { signal.Stop(interrupts); close(done) }
	h.keyMu.Unlock()
	go func() {
		select {
		case caught := <-interrupts:
			h.close()
			code := 130
			if caught == syscall.SIGTERM {
				code = 143
			} else if caught == syscall.SIGHUP {
				code = 129
			}
			os.Exit(code)
		case <-done:
		}
	}()
}

// newHumanSigningSession is aw's one command-owned unlock and wipe boundary.
func newHumanSigningSession(rec *awconfig.HumanRecord, store awid.HumanKeyStore, prompt awid.PassphrasePrompt, output io.Writer) *humanSigningSession {
	id := rec.StableID
	n := 0
	h := &humanSigningSession{record: rec, output: output}
	// unlocked runs use with the person's key, which it unlocks at the
	// terminal the first time; announce, when given, runs before the unlock.
	unlocked := func(announce func() error, use func(ed25519.PrivateKey) error) error {
		h.signMu.Lock()
		defer h.signMu.Unlock()
		h.keyMu.Lock()
		if h.closed {
			h.keyMu.Unlock()
			return fmt.Errorf("human command has ended")
		}
		if h.unlockErr != nil {
			err := h.unlockErr
			h.keyMu.Unlock()
			return err
		}
		needsUnlock := h.unlockedKey == nil
		h.keyMu.Unlock()
		if announce != nil {
			if err := announce(); err != nil {
				return err
			}
		}
		if needsUnlock {
			// Do not hold keyMu while waiting on the terminal: an interrupt
			// must be able to close the command even during its first prompt.
			blob, err := store.LoadHumanKey(id)
			var passphrase []byte
			var key ed25519.PrivateKey
			if err == nil {
				passphrase, err = prompt(fmt.Sprintf("Unlock human %s for %s.\nPassphrase for that human key: ", id, termtext.Line(h.operation)))
			}
			h.keyMu.Lock()
			// Hold the key lock through decryption and ownership transfer, so
			// signal cleanup cannot exit with an unowned decrypted key.
			if err == nil && h.closed {
				err = fmt.Errorf("human command has ended")
			}
			if err == nil && !h.closed {
				key, err = awid.ImportHumanKeyBackup(blob, passphrase)
			}
			wipeBytes(passphrase)
			if err == nil && awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)) != rec.DIDKey {
				err = fmt.Errorf("keychain key does not match the selected human")
			}
			if err != nil || h.closed {
				wipeBytes(key)
				if err == nil {
					err = fmt.Errorf("human command has ended")
				}
				h.unlockErr = err
				h.keyMu.Unlock()
				return err
			}
			h.unlockedKey = key
			h.keyMu.Unlock()
		}
		h.keyMu.Lock()
		defer h.keyMu.Unlock()
		if h.closed {
			return fmt.Errorf("human command has ended")
		}
		return use(h.unlockedKey)
	}
	h.sign = func(payload []byte, description string) (signer string, signature []byte, err error) {
		err = unlocked(func() error {
			n++
			_, err := fmt.Fprintf(h.output, "Sign as %s to signature %d: %s; %s.\n", id, n, termtext.Line(h.operation), termtext.Line(description))
			return err
		}, func(key ed25519.PrivateKey) error {
			signer, signature, err = awid.KeySigner(key)(payload)
			return err
		})
		return signer, signature, err
	}
	h.encryptionKey = func(custody string, counter uint32) (derived *ecdh.PrivateKey, err error) {
		err = unlocked(nil, func(key ed25519.PrivateKey) error {
			derived, err = awid.DerivePersonEncryptionKey(key, custody, counter)
			return err
		})
		return derived, err
	}
	return h
}

// newSelectedSigningSession is the session of a person whose selected
// custody signs for them (personCustody): nothing is asked of them, so one
// line says what the command does and as whom, and each signature is made by
// the custody's callback, which rechecks the current original before signing
// and never yields the key.
func newSelectedSigningSession(rec *awconfig.HumanRecord, signer founderauth.PersonSigner, output io.Writer) *humanSigningSession {
	h := &humanSigningSession{record: rec, output: output, release: signer.Close, name: rec.StableID}
	// whileOpen keeps the custody for one use of it. It is taken under keyMu
	// while the session is open, so close, which marks it closed under keyMu,
	// then waits for this use before release.
	whileOpen := func() (done func(), err error) {
		h.keyMu.Lock()
		defer h.keyMu.Unlock()
		if h.closed {
			return nil, fmt.Errorf("human command has ended")
		}
		h.inFlight.RLock()
		return h.inFlight.RUnlock, nil
	}
	h.sign = func(payload []byte, description string) (string, []byte, error) {
		h.signMu.Lock()
		defer h.signMu.Unlock()
		done, err := whileOpen()
		if err != nil {
			return "", nil, err
		}
		defer done()
		if !h.told {
			if _, err := fmt.Fprintf(h.output, "Signing as %s: %s.\n", h.name, termtext.Line(h.operation)); err != nil {
				return "", nil, err
			}
			h.told = true
		}
		return signer.Sign(payload, description)
	}
	h.encryptionKey = func(custody string, counter uint32) (*ecdh.PrivateKey, error) {
		done, err := whileOpen()
		if err != nil {
			return nil, err
		}
		defer done()
		return signer.EncryptionKey(custody, counter)
	}
	return h
}

func (h *humanSigningSession) certificateSigner(description string) awid.IDCertificateSigner {
	return func(payload []byte) (string, []byte, error) { return h.sign(payload, description) }
}

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
