package main

import (
	"bytes"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/internal/founderauth"
)

// blockingSigner is a selected custody whose signature waits until it is
// let go, and which records whether its release ran while a signature was
// in flight.
type blockingSigner struct {
	started, proceed chan struct{}
	inFlight         atomic.Int32
	released         atomic.Int32
	releasedInFlight atomic.Bool
}

func (b *blockingSigner) signer() founderauth.PersonSigner {
	return founderauth.PersonSigner{
		ID: "did:aw:person", DIDKey: "did:key:z6Mkperson",
		Sign: func(payload []byte, _ string) (string, []byte, error) {
			b.inFlight.Add(1)
			defer b.inFlight.Add(-1)
			b.started <- struct{}{}
			<-b.proceed
			return "did:key:z6Mkperson", append([]byte("signed:"), payload...), nil
		},
		Close: func() {
			if b.inFlight.Load() > 0 {
				b.releasedInFlight.Store(true)
			}
			b.released.Add(1)
		},
	}
}

func newBlockingSigner() *blockingSigner {
	return &blockingSigner{started: make(chan struct{}, 1), proceed: make(chan struct{})}
}

// A selected custody is released only after the signature in flight
// completes, and once; a signature after close is refused without reaching
// the custody, and a live signature is described and signed.
func TestSelectedSessionReleasesOnlyAfterItsSignatureInFlight(t *testing.T) {
	b := newBlockingSigner()
	show := &bytes.Buffer{}
	session := newSelectedSigningSession(&awconfig.HumanRecord{StableID: "did:aw:person"}, b.signer(), show)
	session.operation = "test"

	var signed []byte
	var signErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		_, signed, signErr = session.sign([]byte("payload"), "first")
	}()
	<-b.started

	closed := make(chan struct{})
	go func() {
		session.close()
		close(closed)
	}()
	select {
	case <-closed:
		t.Fatal("close returned while a signature was in flight")
	case <-time.After(100 * time.Millisecond):
	}
	if b.released.Load() != 0 {
		t.Fatal("the custody was released while a signature was in flight")
	}

	close(b.proceed)
	wg.Wait()
	<-closed
	if signErr != nil || string(signed) != "signed:payload" {
		t.Fatalf("the signature in flight: %q, %v", signed, signErr)
	}
	if b.released.Load() != 1 || b.releasedInFlight.Load() {
		t.Fatalf("released %d times, during a signature: %v", b.released.Load(), b.releasedInFlight.Load())
	}
	if !strings.Contains(show.String(), "Sign as did:aw:person to signature 1: test; first.") {
		t.Fatalf("the signature was not described: %q", show.String())
	}

	if _, _, err := session.sign([]byte("again"), "after close"); err == nil {
		t.Fatal("a signature after close was made")
	}
	session.close()
	if b.released.Load() != 1 {
		t.Fatalf("a second close released the custody again: %d", b.released.Load())
	}
}
