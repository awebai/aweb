package main

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// The machine invites and signs for this binding's created seat alone: the
// local key its guarded create made, with nothing issued to it.
func TestSeatBindingCreatedSeat(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	defer cancel()
	w := newSeatBindingMembershipWorld(t, ctx)
	created := func(t *testing.T) (map[string]any, string) { return w.createdSeat(t) }
	issued := func(t *testing.T, seat string) { w.issueSeat(t, ctx, w.machine, seat) }

	t.Run("a created seat, and one whose request waits for the machine", func(t *testing.T) {
		binding, key := created(t)
		seat := binding["seat_home"].(string)
		before := treeOf(t, seat)
		if err := checkSeatCreated(boundAs(t, binding), seatBindingSeat{DIDKey: key}); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(treeOf(t, seat), before) {
			t.Fatal("the read changed the seat home")
		}
		w.requestSeat(t, ctx, w.machine, seat)
		if err := checkSeatCreated(boundAs(t, binding), seatBindingSeat{DIDKey: key}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("refuses a seat home that is not this binding's created seat", func(t *testing.T) {
		for name, prepare := range map[string]func(t *testing.T) (map[string]any, string){
			"another seat key": func(t *testing.T) (map[string]any, string) {
				binding, _ := created(t)
				return binding, w.binding.Issuer.DIDKey
			},
			"another binding's create": func(t *testing.T) (map[string]any, string) {
				binding, key := created(t)
				binding["binding_id"] = "1c7f1f6e-7b1e-4d5c-8b63-3d4b5f2c8e21"
				return binding, key
			},
			"a local identity no guarded create made": func(t *testing.T) (map[string]any, string) {
				binding := w.bindingJSON(t)
				seat := filepath.Join(canonicalDir(t), "seat")
				binding["seat_home"] = seat
				binding["team"].(map[string]any)["delivery"].(map[string]any)["primary_identity_home"] = seat
				out, err := executeUnaddressedCreate(ctx, freshHomeAt(t, seat), unaddressedCreate{})
				if err != nil {
					t.Fatal(err)
				}
				return binding, out["did_key"].(string)
			},
			"a seat holding a chain while its identity is still unpinned": func(t *testing.T) (map[string]any, string) {
				other, _ := created(t)
				issued(t, other["seat_home"].(string))
				chain, err := os.ReadFile(filepath.Join(other["seat_home"].(string), standinghome.InstalledChainFile))
				if err != nil {
					t.Fatal(err)
				}
				binding, key := created(t)
				if err := os.WriteFile(filepath.Join(binding["seat_home"].(string), standinghome.InstalledChainFile), chain, 0o600); err != nil {
					t.Fatal(err)
				}
				return binding, key
			},
			"a seat whose identity was pinned without a chain": func(t *testing.T) (map[string]any, string) {
				binding, key := created(t)
				path := filepath.Join(binding["seat_home"].(string), standinghome.IdentityFile)
				identity, err := awconfig.LoadWorktreeIdentityFrom(path)
				if err != nil {
					t.Fatal(err)
				}
				identity.RegistryURL = w.op.stack.RegistryURL
				if err := awconfig.SaveWorktreeIdentityTo(path, identity); err != nil {
					t.Fatal(err)
				}
				return binding, key
			},
			"a seat the machine has issued": func(t *testing.T) (map[string]any, string) {
				binding, key := created(t)
				issued(t, binding["seat_home"].(string))
				return binding, key
			},
			"a seat whose key was replaced after its create": func(t *testing.T) (map[string]any, string) {
				binding, key := created(t)
				_, other, err := awid.GenerateKeypair()
				if err != nil {
					t.Fatal(err)
				}
				if err := awid.SaveSigningKey(filepath.Join(binding["seat_home"].(string), "signing.key"), other); err != nil {
					t.Fatal(err)
				}
				return binding, key
			},
			"no seat home": func(t *testing.T) (map[string]any, string) {
				binding := w.bindingJSON(t)
				return binding, w.binding.Issuer.DIDKey
			},
		} {
			t.Run(name, func(t *testing.T) {
				binding, key := prepare(t)
				before := len(w.invitations(t))
				effect := w.exchangeEffect(t, binding, key, "invite", inviteAttempt, inviteArguments(), nil, true)
				requireGuardRefusal(t, w.guardedInvite(t, w.machine.Root, writeSeatBindingJSON(t, effect)), codeSeatBindingMismatch, 2)
				if len(w.invitations(t)) != before {
					t.Fatal("the refusal fixed an invitation")
				}
			})
		}
	})
}

// createdSeat is a binding whose seat home a guarded create made, and the
// seat's key.
func (w seatBindingMembershipWorld) createdSeat(t *testing.T) (map[string]any, string) {
	t.Helper()
	return w.createdSeatFor(t, w.bindingJSON(t)["binding_id"].(string))
}

// createdSeatFor is createdSeat for the binding bindingID names.
func (w seatBindingMembershipWorld) createdSeatFor(t *testing.T, bindingID string) (map[string]any, string) {
	t.Helper()
	binding := w.bindingJSON(t)
	binding["binding_id"] = bindingID
	seat := filepath.Join(canonicalDir(t), "seat")
	binding["seat_home"] = seat
	binding["team"].(map[string]any)["delivery"].(map[string]any)["primary_identity_home"] = seat
	file := writeSeatBindingJSON(t, w.createEffect(t, binding, guardedAttempt))
	out := w.guardedCreate(t, seat, file).answer(t, guardedCreateKeys...)
	key := seatKeyOf(t, seat)
	if out["status"] != "created" || out["binding_id"] != bindingID || out["attempt_key"] != guardedAttempt ||
		out["intent_sha256"] != fileSHA256(t, file) || !reflect.DeepEqual(out["seat"], map[string]any{"did_key": key}) {
		t.Fatalf("create answer %v", out)
	}
	return binding, key
}

// requestSeat runs the exchange up to the machine's signature: machine's
// invitation, the seat's request and the machine's receipt.
func (w seatBindingMembershipWorld) requestSeat(t *testing.T, ctx context.Context, machine standinghome.Home, seat string) string {
	t.Helper()
	resolver := w.op.stack.TXTResolver()
	machineHome := resolvedHome(t, machine.Root)
	self, err := loadStandingIdentity(machineHome, resolver)
	if err != nil {
		t.Fatal(err)
	}
	invitation, err := executeIDChildInvite(ctx, issuerSelection{Home: machineHome}, idChildInviteRequest{Kind: "agent", Recipient: "seat", Expires: time.Hour, Resolver: resolver})
	if err != nil {
		t.Fatalf("invite: %v", err)
	}
	_, request, err := executeIDParentRequest(resolvedHome(t, seat), idParentRequestInput{InvitationID: invitation.InvitationID, Parent: self.id, Domain: invitation.Domain})
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	received, err := executeIDChildReceive(ctx, issuerSelection{Home: machineHome}, request, resolver)
	if err != nil {
		t.Fatalf("receive: %v", err)
	}
	return received.RequestID
}

// issueSeat has machine sign the seat's request and the seat import it.
func (w seatBindingMembershipWorld) issueSeat(t *testing.T, ctx context.Context, machine standinghome.Home, seat string) {
	t.Helper()
	resolver := w.op.stack.TXTResolver()
	requestID := w.requestSeat(t, ctx, machine, seat)
	response, err := executeIDChildApprove(ctx, issuerSelection{Home: resolvedHome(t, machine.Root)}, requestID, resolver)
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if _, err := executeIDParentImport(ctx, resolvedHome(t, seat), response, idParentImportInput{Domain: w.binding.Issuer.Domain, Registry: w.op.stack.RegistryURL, Resolver: resolver}); err != nil {
		t.Fatalf("import: %v", err)
	}
}
