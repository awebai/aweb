package wake

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/internal/wake/session"
	"github.com/awebai/aw/aweb/run"
)

func exclusiveBroker(t *testing.T) (*Broker, *Store, Registration) {
	t.Helper()
	store := tempStore(t)
	home := tempHome(t, "seat")
	broker, err := NewBroker(Config{Store: store, Session: session.NewFake(session.Inspection{}), AcceptRegistration: acceptAny})
	if err != nil {
		t.Fatal(err)
	}
	return broker, store, Registration{Home: home, IdentityHome: filepath.Join(home, ".aw"), Delivery: DeliverySession}
}

// acceptAny is a standing acceptance that rejects nothing: the owner's own
// exact-document rule is what these tests read.
func acceptAny([]byte) error { return nil }

// rejectAll is a standing acceptance that rejects every stored document.
func rejectAll([]byte) error { return errors.New("rejected by the standing rules") }

// addUnknownMember rewrites the home's stored registration with one member
// no registration has, and returns the bytes written.
func addUnknownMember(t *testing.T, store *Store, home string) []byte {
	t.Helper()
	var doc map[string]any
	if err := json.Unmarshal(registrationBytes(t, store, home), &doc); err != nil {
		t.Fatal(err)
	}
	doc["unknown_member"] = true
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(store.registryPath(HomeKey(home)), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return raw
}

func registrationBytes(t *testing.T, store *Store, home string) []byte {
	t.Helper()
	data, err := os.ReadFile(store.registryPath(HomeKey(home)))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return data
}

func TestRegisterExclusive(t *testing.T) {
	t.Run("registers a home with no registration", func(t *testing.T) {
		broker, store, reg := exclusiveBroker(t)
		resp := broker.Handle(context.Background(), ControlRequest{Op: OpRegisterExclusive, Registration: &reg})
		if !resp.OK || resp.Existed {
			t.Fatalf("response = %#v, want registered", resp)
		}
		if _, ok, err := store.LoadRegistration(reg.Home); err != nil || !ok {
			t.Fatalf("registration ok=%v err=%v", ok, err)
		}
	})

	t.Run("answers an identical registration without writing or resetting it", func(t *testing.T) {
		broker, store, reg := exclusiveBroker(t)
		if err := broker.Register(reg); err != nil {
			t.Fatal(err)
		}
		state, err := store.LoadInstance(reg.Home)
		if err != nil {
			t.Fatal(err)
		}
		state.LastState = "present"
		if err := store.SaveInstance(state); err != nil {
			t.Fatal(err)
		}
		before := registrationBytes(t, store, reg.Home)
		resp := broker.Handle(context.Background(), ControlRequest{Op: OpRegisterExclusive, Registration: &reg})
		if !resp.OK || !resp.Existed {
			t.Fatalf("response = %#v, want existed", resp)
		}
		if after := registrationBytes(t, store, reg.Home); !bytes.Equal(before, after) {
			t.Fatalf("registration rewritten:\n%s\n%s", before, after)
		}
		if state, err := store.LoadInstance(reg.Home); err != nil || state.LastState != "present" {
			t.Fatalf("lifecycle reset: %#v err=%v", state, err)
		}
	})

	t.Run("refuses another registration of the home and keeps it", func(t *testing.T) {
		broker, store, reg := exclusiveBroker(t)
		other := reg
		other.Backend = "tmux"
		if err := broker.Register(other); err != nil {
			t.Fatal(err)
		}
		before := registrationBytes(t, store, reg.Home)
		resp := broker.Handle(context.Background(), ControlRequest{Op: OpRegisterExclusive, Registration: &reg})
		if resp.OK || !strings.HasPrefix(resp.Error, ErrHomeRegistered) {
			t.Fatalf("response = %#v, want %s", resp, ErrHomeRegistered)
		}
		if after := registrationBytes(t, store, reg.Home); !bytes.Equal(before, after) {
			t.Fatalf("registration replaced:\n%s\n%s", before, after)
		}
	})

	t.Run("refuses the registration with a member it does not know and keeps it", func(t *testing.T) {
		broker, store, reg := exclusiveBroker(t)
		if err := broker.Register(reg); err != nil {
			t.Fatal(err)
		}
		withUnknown := addUnknownMember(t, store, reg.Home)
		resp := broker.Handle(context.Background(), ControlRequest{Op: OpRegisterExclusive, Registration: &reg})
		if resp.OK || !strings.HasPrefix(resp.Error, ErrHomeRegistered) {
			t.Fatalf("response = %#v, want %s", resp, ErrHomeRegistered)
		}
		if after := registrationBytes(t, store, reg.Home); !bytes.Equal(after, withUnknown) {
			t.Fatalf("registration replaced: %s", after)
		}
	})

	t.Run("refuses a registration its standing acceptance rejects and keeps it", func(t *testing.T) {
		broker, store, reg := exclusiveBroker(t)
		if err := broker.Register(reg); err != nil {
			t.Fatal(err)
		}
		broker.cfg.AcceptRegistration = rejectAll
		before := registrationBytes(t, store, reg.Home)
		resp := broker.Handle(context.Background(), ControlRequest{Op: OpRegisterExclusive, Registration: &reg})
		if resp.OK || !strings.HasPrefix(resp.Error, ErrHomeRegistered) {
			t.Fatalf("response = %#v, want %s", resp, ErrHomeRegistered)
		}
		if after := registrationBytes(t, store, reg.Home); !bytes.Equal(after, before) {
			t.Fatalf("registration replaced: %s", after)
		}
	})

	t.Run("refuses when the broker has no standing acceptance", func(t *testing.T) {
		broker, store, reg := exclusiveBroker(t)
		broker.cfg.AcceptRegistration = nil
		resp := broker.Handle(context.Background(), ControlRequest{Op: OpRegisterExclusive, Registration: &reg})
		if resp.OK || resp.Error == "" {
			t.Fatalf("response = %#v, want a refusal", resp)
		}
		if _, ok, err := store.LoadRegistration(reg.Home); ok || err != nil {
			t.Fatalf("registered without a standing acceptance: ok=%v err=%v", ok, err)
		}
	})

	for name, content := range map[string]string{"malformed": "{not json", "empty": "", "whitespace": " \n\t"} {
		t.Run("refuses a home whose registration file is "+name+" and keeps it", func(t *testing.T) {
			broker, store, reg := exclusiveBroker(t)
			path := store.registryPath(HomeKey(reg.Home))
			if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			resp := broker.Handle(context.Background(), ControlRequest{Op: OpRegisterExclusive, Registration: &reg})
			if resp.OK || !strings.HasPrefix(resp.Error, ErrHomeRegistered) {
				t.Fatalf("response = %#v, want %s", resp, ErrHomeRegistered)
			}
			if after := registrationBytes(t, store, reg.Home); string(after) != content {
				t.Fatalf("registration replaced: %q", after)
			}
		})
	}
}

func TestStoreHoldsRegistration(t *testing.T) {
	store := tempStore(t)
	home := tempHome(t, "seat")
	reg, err := Registration{Home: home, IdentityHome: filepath.Join(home, ".aw"), Delivery: DeliverySession}.Normalized()
	if err != nil {
		t.Fatal(err)
	}
	if held, err := store.HoldsRegistration(reg, acceptAny); held || err != nil {
		t.Fatalf("empty store: held=%v err=%v", held, err)
	}
	if err := store.SaveRegistration(reg); err != nil {
		t.Fatal(err)
	}
	if held, err := store.HoldsRegistration(reg, acceptAny); !held || err != nil {
		t.Fatalf("identical: held=%v err=%v", held, err)
	}
	other := reg
	other.Backend = "tmux"
	if held, err := store.HoldsRegistration(other, acceptAny); held || err == nil || !strings.HasPrefix(err.Error(), ErrHomeRegistered) {
		t.Fatalf("different: held=%v err=%v", held, err)
	}
	for _, content := range []string{"", " \n\t"} {
		if err := os.WriteFile(store.registryPath(HomeKey(home)), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if held, err := store.HoldsRegistration(reg, acceptAny); held || err == nil || !strings.HasPrefix(err.Error(), ErrHomeRegistered) {
			t.Fatalf("present %q: held=%v err=%v", content, held, err)
		}
	}
	if err := store.SaveRegistration(reg); err != nil {
		t.Fatal(err)
	}
	addUnknownMember(t, store, home)
	if held, err := store.HoldsRegistration(reg, acceptAny); held || err == nil || !strings.HasPrefix(err.Error(), ErrHomeRegistered) {
		t.Fatalf("unknown member: held=%v err=%v", held, err)
	}
	if err := store.SaveRegistration(reg); err != nil {
		t.Fatal(err)
	}
	if held, err := store.HoldsRegistration(reg, rejectAll); held || err == nil || !strings.HasPrefix(err.Error(), ErrHomeRegistered) {
		t.Fatalf("rejected: held=%v err=%v", held, err)
	}
	path := store.registryPath(HomeKey(home))
	if err := os.Chmod(path, 0o000); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(path, 0o600)
	if held, err := store.HoldsRegistration(reg, acceptAny); held || err == nil || !strings.HasPrefix(err.Error(), ErrHomeRegistered) {
		t.Fatalf("unreadable: held=%v err=%v", held, err)
	}
}

// TestRegisterExclusiveOverTheControlSocket is the running daemon's answer as
// the CLI reads it: existed for an identical registration, and the
// ErrHomeRegistered refusal for another registration of the home.
func TestRegisterExclusiveOverTheControlSocket(t *testing.T) {
	store := shortTempStore(t)
	home := tempHome(t, "seat")
	broker, _ := liveBroker(t, Config{
		Store:              store,
		Session:            session.NewFake(session.Inspection{}),
		AcceptRegistration: acceptAny,
		OpenStream: func(context.Context, string, string) (run.EventStreamOpener, error) {
			return nil, errors.New("no stream in this test")
		},
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = ServeControl(ctx, broker) }()
	waitFor(t, "the control socket to accept", func() bool {
		_, err := Call(store.SocketPath(), ControlRequest{Op: OpStatus})
		return err == nil
	})

	reg := Registration{Home: home, IdentityHome: filepath.Join(home, ".aw"), Delivery: DeliverySession}
	first, err := Call(store.SocketPath(), ControlRequest{Op: OpRegisterExclusive, Registration: &reg})
	if err != nil || first.Existed {
		t.Fatalf("first: %#v err=%v", first, err)
	}
	again, err := Call(store.SocketPath(), ControlRequest{Op: OpRegisterExclusive, Registration: &reg})
	if err != nil || !again.Existed {
		t.Fatalf("again: %#v err=%v", again, err)
	}
	before := registrationBytes(t, store, home)
	other := reg
	other.Backend = "tmux"
	if _, err := Call(store.SocketPath(), ControlRequest{Op: OpRegisterExclusive, Registration: &other}); err == nil || !strings.HasPrefix(err.Error(), ErrHomeRegistered) {
		t.Fatalf("other: err=%v, want %s", err, ErrHomeRegistered)
	}
	if after := registrationBytes(t, store, home); !bytes.Equal(before, after) {
		t.Fatalf("registration replaced:\n%s\n%s", before, after)
	}
}
