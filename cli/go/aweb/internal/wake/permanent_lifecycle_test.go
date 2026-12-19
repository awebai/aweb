//go:build !windows

package wake

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/wake/session"
)

func permanentTestRegistration(home, runID, grantID string) Registration {
	seat := filepath.Join(home, permanentGrantHome)
	return Registration{
		Home: home, PrimaryIdentityHome: seat, Delivery: DeliverySession,
		RuntimeDelivery: RuntimeDeliveryExternalSession,
		Permanent:       &PermanentReceiverKey{RunID: runID, GrantID: grantID},
		ReceiveIdentities: []ReceiveIdentity{{
			IdentityHome: seat, TeamID: "fixture", DeliveryOwner: ReceiveOwnerSessionHints, EventClasses: []string{EventClassMail},
		}},
	}
}

func permanentBrokerFixture(t *testing.T, store *Store) Config {
	t.Helper()
	return Config{
		Store: store, Session: session.NewFake(session.Inspection{}),
		Framework:   writeFakeNode(t, "#!/bin/sh\nprintf '{\"type\":\"status\",\"ready\":true}\\n'\nwhile IFS= read -r line; do :; done\n"),
		ChannelCore: NewChannelCoreRunner(store), PinStorePath: testPinStore(t),
		AcceptRegistration: func([]byte) error { return nil },
		AuthorizePermanentReceive: func(_ context.Context, reg Registration, _ bool) (PermanentReceive, error) {
			raw, err := json.Marshal(permanentTestTarget(reg, store.Dir()))
			return PermanentReceive{
				SubjectID: "fixture-resident", GrantID: reg.Permanent.GrantID, Target: raw,
				Open: func(context.Context, time.Time) (awid.EventSource, error) { return &oneEventSource{}, nil },
			}, err
		},
		AuthorizePermanentOutcome: func(_ context.Context, reg Registration, target json.RawMessage) error {
			if !sameDocument(target, permanentTestTarget(reg, store.Dir())) {
				return errors.New("wrong historical target")
			}
			return nil
		},
	}
}

func permanentTestTarget(reg Registration, stateDir string) storedPermanentTarget {
	target := storedPermanentTarget{
		RunID: reg.Permanent.RunID, GrantID: reg.Permanent.GrantID, RuntimeHome: reg.Home,
		GrantHome: reg.PrimaryIdentityHome, StateDir: stateDir, Kind: "permanent-run", Version: 1,
	}
	target.Binding.Organization = "fixture.test"
	target.Binding.TeamID = reg.ReceiveIdentities[0].TeamID
	target.Binding.Name = "resident"
	target.Binding.Soul = "fixture"
	target.Binding.OwnerDID = "fixture-owner"
	target.Binding.Address = "fixture.test/resident"
	target.Binding.ResidentDID = "fixture-resident"
	target.Binding.DefinitionCommit = "fixture-definition"
	target.Binding.RegistryURL = "https://registry.fixture.test"
	target.Binding.ServiceURL = "https://api.fixture.test/api"
	target.Client.Path = filepath.Join(stateDir, "aweb")
	target.Client.SHA256 = strings.Repeat("a", 64)
	return target
}

func permanentTestStore(t *testing.T) *Store {
	t.Helper()
	path := filepath.Join(tempHome(t, "broker"), "wake")
	if err := InitializePermanentHistory(path); err != nil {
		t.Fatal(err)
	}
	store, err := NewStore(path)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func TestPermanentBrokerFencesOnlyRetirement(t *testing.T) {
	store := permanentTestStore(t)
	b, _ := liveBroker(t, permanentBrokerFixture(t, store))
	reg := permanentTestRegistration(tempHome(t, "permanent"), "00000000-0000-0000-0000-000000000001", "00000000-0000-0000-0000-000000000002")
	if result, err := b.LookupPermanentReceiver(t.Context(), reg, false); err != nil || result.Status != "pending" {
		t.Fatalf("readiness without admission: %+v %v", result, err)
	}
	if record, err := store.loadPermanentStop(reg); err != nil || record != nil {
		t.Fatalf("readiness lookup wrote a fence: %+v %v", record, err)
	}
	if result, err := b.LookupPermanentReceiver(t.Context(), reg, true); err != nil || result.Status != permanentNotAdmitted {
		t.Fatalf("retirement did not positively fence admission: %+v %v", result, err)
	}
	if _, err := b.RegisterExclusive(reg); err == nil {
		t.Fatal("late registration crossed the retirement fence")
	}
	if _, exists, err := store.LoadRegistration(reg.Home); err != nil || exists {
		t.Fatalf("the fenced registration created a receiver: %v %v", exists, err)
	}
}

func TestPermanentBrokerRejectsInvalidOrFullHistoryBeforeAdmission(t *testing.T) {
	store := permanentTestStore(t)
	cfg := permanentBrokerFixture(t, store)
	reg := permanentTestRegistration(tempHome(t, "permanent"), "00000000-0000-0000-0000-000000000041", "00000000-0000-0000-0000-000000000042")
	check := cfg.AuthorizePermanentReceive
	cfg.AuthorizePermanentReceive = func(ctx context.Context, reg Registration, retiring bool) (PermanentReceive, error) {
		proof, err := check(ctx, reg, retiring)
		if err != nil {
			return proof, err
		}
		target := permanentTestTarget(reg, store.Dir())
		target.Binding.Soul = strings.Repeat("x", permanentHistoryMax)
		proof.Target, err = json.Marshal(target)
		return proof, err
	}
	b, err := NewBroker(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.RegisterExclusive(reg); err == nil || !strings.Contains(err.Error(), "history is full") {
		t.Fatalf("oversized admission was not refused: %v", err)
	}
	if history, err := store.readPermanentHistory(); err != nil || len(history.Records) != 0 {
		t.Fatalf("exhausted capacity changed the stored history: %v", err)
	}
	if _, exists, err := store.LoadRegistration(reg.Home); err != nil || exists {
		t.Fatalf("an admission without durable history published a receiver: %v %v", exists, err)
	}
	if err := os.WriteFile(store.permanentHistoryPath(), []byte(`{"version":1,"fences":{},"records":{`), 0o600); err != nil {
		t.Fatal(err)
	}
	if result, err := b.LookupPermanentReceiver(t.Context(), reg, true); err == nil || result.Status != "pending" {
		t.Fatalf("truncated history authorized terminal no-admission: %+v %v", result, err)
	}
}

func TestPermanentBrokerFenceSerializesRegister(t *testing.T) {
	for _, order := range []struct {
		name        string
		lookupFirst bool
	}{{"lookup-first", true}, {"register-first", false}} {
		t.Run(order.name, func(t *testing.T) {
			store := permanentTestStore(t)
			cfg := permanentBrokerFixture(t, store)
			entered, proceed := make(chan struct{}), make(chan struct{})
			check := cfg.AuthorizePermanentReceive
			var once sync.Once
			cfg.AuthorizePermanentReceive = func(ctx context.Context, reg Registration, retiring bool) (PermanentReceive, error) {
				once.Do(func() {
					close(entered)
					<-proceed
				})
				return check(ctx, reg, retiring)
			}
			b, _ := liveBroker(t, cfg)
			reg := permanentTestRegistration(tempHome(t, "permanent"), "00000000-0000-0000-0000-000000000031", "00000000-0000-0000-0000-000000000032")
			registered, lookedUp := make(chan error, 1), make(chan error, 1)
			register := func() {
				_, err := b.RegisterExclusive(reg)
				registered <- err
			}
			lookup := func() {
				result, err := b.LookupPermanentReceiver(t.Context(), reg, true)
				if err == nil && (result.Status == permanentNotAdmitted) != order.lookupFirst {
					err = errors.New("registration order disagreed with the broker's fence")
				}
				lookedUp <- err
			}
			if order.lookupFirst {
				go lookup()
				<-entered
				go register()
			} else {
				go register()
				<-entered
				go lookup()
			}
			close(proceed)
			if err := <-lookedUp; err != nil {
				t.Fatal(err)
			}
			if err := <-registered; (err != nil) != order.lookupFirst {
				t.Fatalf("late registration took effect or first registration refused: %v", err)
			}
		})
	}
}

func TestPermanentBrokerRestoreChecksOriginalAdmission(t *testing.T) {
	store := permanentTestStore(t)
	cfg := permanentBrokerFixture(t, store)
	reg := permanentTestRegistration(tempHome(t, "permanent"), "00000000-0000-0000-0000-000000000021", "00000000-0000-0000-0000-000000000022")
	b, err := NewBroker(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.RegisterExclusive(reg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.stopUnverifiedPermanent(reg.Home) })
	for _, check := range []struct {
		name string
		auth func(context.Context, Registration, bool) (PermanentReceive, error)
		open bool
	}{
		{name: "absent owner"},
		{name: "changed owner target", auth: func(ctx context.Context, reg Registration, retiring bool) (PermanentReceive, error) {
			checked, err := cfg.AuthorizePermanentReceive(ctx, reg, retiring)
			checked.Target = json.RawMessage(`{"wrong":"target"}`)
			return checked, err
		}},
		{name: "matching owner target", auth: cfg.AuthorizePermanentReceive, open: true},
	} {
		t.Run(check.name, func(t *testing.T) {
			options := cfg
			options.AuthorizePermanentReceive = check.auth
			fresh, err := NewBroker(options)
			if err != nil {
				t.Fatal(err)
			}
			fresh.Reconcile()
			defer fresh.stopUnverifiedPermanent(reg.Home)
			if _, found := fresh.instanceRunner(reg.Home); found != check.open {
				t.Fatalf("stored receiver open=%t, want %t", found, check.open)
			}
		})
	}
}

// Timeout starts only after the broker removes the captured worker and row.
type permanentCancelAtJoin struct {
	context.Context
	cancel context.CancelFunc
}

func (c permanentCancelAtJoin) Deadline() (time.Time, bool) {
	c.cancel()
	return c.Context.Deadline()
}

func TestPermanentBrokerStopOutcomeAcrossRestart(t *testing.T) {
	for _, mode := range []string{"joined", "incomplete", "history-lost", "history-directory-lost", "history-ambiguous", "joined-target-ambiguous", "joined-target-unknown", "joined-target-crossed-store"} {
		t.Run(mode, func(t *testing.T) {
			store := permanentTestStore(t)
			cfg := permanentBrokerFixture(t, store)
			b, stop := liveBroker(t, cfg)
			reg := permanentTestRegistration(tempHome(t, "permanent"), "00000000-0000-0000-0000-000000000011", "00000000-0000-0000-0000-000000000012")
			if _, err := b.RegisterExclusive(reg); err != nil {
				t.Fatal(err)
			}
			waitForInstance(t, b, reg.Home, func(s InstanceStatus) bool { return s.ChannelCore.Running })
			var expected *ManagedReceiver
			waitFor(t, "ready permanent receiver", func() bool {
				r, err := b.LookupPermanentReceiver(t.Context(), reg, true)
				if err != nil {
					t.Fatal(err)
				}
				if r.Status == permanentNotAdmitted {
					t.Fatal("registration won but retirement fenced it as absent")
				}
				expected = r.Receiver
				return r.Status == "ready" && expected != nil
			})
			ctx := t.Context()
			join := mode == "joined" || strings.HasPrefix(mode, "joined-target-")
			if !join {
				base, cancel := context.WithCancel(ctx)
				defer cancel()
				ctx = permanentCancelAtJoin{Context: base, cancel: cancel}
			}
			receipt, err := b.DeregisterManaged(ctx, *expected)
			if !join {
				if err == nil || !strings.Contains(err.Error(), "E_WAKE_STOP_INCOMPLETE") || receipt != nil {
					t.Fatalf("interrupted join: %+v %v", receipt, err)
				}
			} else if err != nil || receipt == nil || !receipt.ManagedJoined {
				t.Fatalf("managed join: %+v %v", receipt, err)
			}
			if _, found, err := store.LoadRegistration(reg.Home); err != nil || found {
				t.Fatalf("stop must remove the row before confirming join: %v %v", found, err)
			}
			stop()
			var ambiguous string
			if strings.HasPrefix(mode, "joined-target-") {
				journal, err := store.readPermanentHistory()
				if err != nil {
					t.Fatal(err)
				}
				key := permanentStopKey(reg)
				record := journal.Records[key]
				extra := `{"run_id":"crossed",`
				if mode == "joined-target-unknown" {
					extra = `{"unknown":{},`
				}
				if mode == "joined-target-crossed-store" {
					target := permanentTestTarget(reg, tempHome(t, "another-store"))
					record.Target, err = json.Marshal(target)
					if err != nil {
						t.Fatal(err)
					}
					if err := store.savePermanentStop(record); err == nil {
						t.Fatal("a crossed store target could be saved")
					}
				} else {
					record.Target = json.RawMessage(extra + strings.TrimPrefix(string(record.Target), "{"))
				}
				journal.Records[key] = record
				if err := store.writePermanentHistory(journal); err != nil {
					t.Fatal(err)
				}
				raw, err := os.ReadFile(store.permanentHistoryPath())
				if err != nil {
					t.Fatal(err)
				}
				ambiguous = string(raw)
			}
			if mode == "history-ambiguous" {
				raw, err := os.ReadFile(store.permanentHistoryPath())
				if err != nil {
					t.Fatal(err)
				}
				ambiguous = strings.TrimSuffix(string(raw), "}\n") + `,"records":{},"Records":{}}` + "\n"
				if err := os.WriteFile(store.permanentHistoryPath(), []byte(ambiguous), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			lostHistory := mode == "history-lost" || mode == "history-directory-lost"
			if lostHistory {
				before, err := os.Stat(store.Dir())
				if err != nil {
					t.Fatal(err)
				}
				lost := store.permanentHistoryPath()
				if mode == "history-directory-lost" {
					lost = filepath.Dir(lost)
				}
				if err := os.Rename(lost, filepath.Join(t.TempDir(), "original-history")); err != nil {
					t.Fatal(err)
				}
				after, err := os.Stat(store.Dir())
				if err != nil || !os.SameFile(before, after) || InitializePermanentHistory(store.Dir()) == nil {
					t.Fatal("the same used store accepted initialization after history loss")
				}
			}
			reopened, err := NewStore(store.Dir())
			if err != nil {
				t.Fatal(err)
			}
			cfg.Store = reopened
			b, _ = liveBroker(t, cfg)
			result, err := b.LookupPermanentReceiver(t.Context(), reg, true)
			if ambiguous != "" {
				if err == nil || result.Status != "pending" || result.Joined != nil {
					t.Fatalf("ambiguous history certified no admission after incomplete join: %+v %v", result, err)
				}
				if raw, err := os.ReadFile(reopened.permanentHistoryPath()); err != nil || string(raw) != ambiguous {
					t.Fatalf("reopen changed ambiguous retained history: %v", err)
				}
				successor := permanentTestRegistration(reg.Home, "00000000-0000-0000-0000-000000000031", "00000000-0000-0000-0000-000000000032")
				if _, err := b.RegisterExclusive(successor); err == nil {
					t.Fatal("ambiguous history allowed same-home reuse")
				}
				if err := reopened.CheckStandingMutation(reg.Home); err == nil {
					t.Fatal("ambiguous history allowed ordinary offline reuse")
				}
				return
			}
			if lostHistory {
				if err == nil || result.Status != "pending" || result.Joined != nil {
					t.Fatalf("lost history certified no admission after incomplete join: %+v %v", result, err)
				}
				if _, err := b.RegisterExclusive(reg); err == nil {
					t.Fatal("a missing history allowed same-home reuse")
				}
				ordinary := Registration{Home: reg.Home, IdentityHome: standingIdentityHome(t, reg.Home), Delivery: DeliverySession}
				if err := reopened.CheckStandingMutation(ordinary.Home); err == nil {
					t.Fatal("a missing history allowed an ordinary offline mutation")
				}
				if err := b.Register(ordinary); err == nil {
					t.Fatal("a missing history allowed ordinary online registration")
				}
				if _, err := b.Deregister(ordinary.Home); err == nil {
					t.Fatal("a missing history allowed ordinary online deregistration")
				}
				if _, err := os.Stat(reopened.permanentHistoryPath()); !os.IsNotExist(err) {
					t.Fatalf("reopen recreated the missing history: %v", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			next := permanentTestRegistration(reg.Home, "00000000-0000-0000-0000-000000000013", "00000000-0000-0000-0000-000000000014")
			if mode == "incomplete" {
				if result.Status != "pending" || result.Joined != nil {
					t.Fatalf("missing row was treated as completion: %+v", result)
				}
				if _, err := b.RegisterExclusive(next); err == nil {
					t.Fatal("successor reused a home with unresolved stop")
				}
				if err := reopened.CheckStandingMutation(reg.Home); err == nil {
					t.Fatal("ordinary offline mutation bypasses unresolved stop")
				}
				return
			}
			if result.Status != permanentJoined || result.Joined == nil || !sameManagedReceiver(result.Joined.Receiver, *expected) ||
				!result.Joined.CompletedAt.Equal(receipt.CompletedAt) {
				t.Fatalf("lost reply did not replay the original joined proof: %+v", result)
			}
			if _, err := b.RegisterExclusive(next); err != nil {
				t.Fatalf("exactly joined run blocks its successor: %v", err)
			}
			replayed, err := b.DeregisterManaged(t.Context(), *expected)
			if err != nil || replayed == nil || !replayed.CompletedAt.Equal(receipt.CompletedAt) {
				t.Fatalf("original captured receipt did not replay: %+v %v", replayed, err)
			}
			if saved, found, err := reopened.LoadRegistration(reg.Home); err != nil || !found || *saved.Permanent != *next.Permanent {
				t.Fatalf("replaying the original join changed its successor: %+v %v %v", saved, found, err)
			}
		})
	}
}
