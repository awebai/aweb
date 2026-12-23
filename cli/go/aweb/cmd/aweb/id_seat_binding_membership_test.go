package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// seatBindingMembershipWorld is one real stack holding a team with its
// signed server record, a registered person in the team's namespace, a
// machine directly under the person, and the person's global membership of
// the team, handed back as the person's own member read returned it.
type seatBindingMembershipWorld struct {
	op       serviceOperator
	person   personWorld
	machine  standinghome.Home
	binding  seatBinding
	handback awid.MembershipHandback
}

func newSeatBindingMembershipWorld(t *testing.T, ctx context.Context) seatBindingMembershipWorld {
	t.Helper()
	return newSeatBindingMembershipWorldWith(t, ctx)
}

// newSeatBindingMembershipWorldWith is newSeatBindingMembershipWorld with the
<<<<<<< HEAD
// stack's further settings env (AW_COMMAND_STANDING=true: the registry's
// standing feed, which a member's mail needs).
=======
// stack's further settings env.
>>>>>>> origin/one-organisation
func newSeatBindingMembershipWorldWith(t *testing.T, ctx context.Context, env ...string) seatBindingMembershipWorld {
	t.Helper()
	t.Setenv("HOME", canonicalDir(t))
	op := newServiceOperatorWith(t, ctx, "/api", env...)
	op.setServer(t, op.base).answer(t, serverKeys...)
	person := registeredPerson(t, ctx, op.stack, op.stack.RegistryURL, op.domain, op.controller)
	machine, machineID, _ := person.machineUnderPerson(t, ctx)
	added, err := executeTeamAddMember(ctx, resolvedHome(t, op.home), teamAddMemberRequest{
		Team: "crew", Namespace: op.domain, DID: person.Person.DIDKey, DIDAW: person.Person.StableID, Name: "person", Global: true, Registry: op.pin(t),
	}, op.stack.TXTResolver())
	if err != nil {
		t.Fatalf("add the person to the team: %v", err)
	}
	return seatBindingMembershipWorld{
		op: op, person: person, machine: machine,
		binding: seatBinding{
			SeatHome: filepath.Join(canonicalDir(t), "seat"),
			Issuer:   machineIssuer(t, machine, machineID, person),
			Person:   person.Person.StableID,
			Team: seatBindingTeam{
				ID: op.teamID, Namespace: op.domain, Name: "crew", RegistryURL: op.pin(t),
				ReaderHome: op.member(t, ctx), ServiceOrigin: op.origin, APIBase: op.base,
			},
		},
		handback: person.memberHandback(t, ctx, op.pin(t), op.domain, "crew", added.CertificateID),
	}
}

// memberHandback is the person's certificate of team in domain as their own
// member read of it returns it, through the person's signing session.
func (w personWorld) memberHandback(t *testing.T, ctx context.Context, pin, domain, team, certificateID string) awid.MembershipHandback {
	t.Helper()
	registry, err := registrysel.Client(w.Resolver, pin)
	if err != nil {
		t.Fatal(err)
	}
	session := newHumanSigningSession(w.Person, w.Keychain, func(string) ([]byte, error) { return []byte(personPassphrase), nil }, &bytes.Buffer{})
	defer session.close()
	cert, header, err := registry.FetchTeamCertificateHeaderWithSigner(ctx, pin, domain, team, certificateID, w.Person.DIDKey, session.sign)
	if err != nil {
		t.Fatalf("the person's member read: %v", err)
	}
	sum := sha256.Sum256([]byte(header))
	return awid.MembershipHandback{RegistryURL: pin, TeamID: cert.Team, CertificateID: certificateID, CertificateSHA256: hex.EncodeToString(sum[:]), Certificate: header}
}

// handbackRef writes raw where the operator keeps it and refers to it.
func handbackRef(t *testing.T, raw []byte) seatBindingRef {
	t.Helper()
	path := filepath.Join(canonicalDir(t), "membership.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return seatBindingRef{Path: path, SHA256: hex.EncodeToString(sum[:])}
}

func TestSeatBindingMembership(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newSeatBindingMembershipWorld(t, ctx)
	resolver := w.op.stack.TXTResolver()
	encoded := encodeMembershipHandback(w.handback)

	t.Run("the person's current membership of the bound team", func(t *testing.T) {
		membership, person, err := membershipFactsNow(ctx, handbackRef(t, encoded), w.binding, resolver)
		if err != nil {
			t.Fatal(err)
		}
		want := seatBindingMembershipFacts{TeamID: w.op.teamID, CertificateID: w.handback.CertificateID, CertificateSHA256: w.handback.CertificateSHA256, Verified: true, TeamDIDKey: didOf(w.op.teamKey(t))}
		if membership != want {
			t.Fatalf("membership %+v, want %+v", membership, want)
		}
		dir, err := awconfig.HumanRecordDir(w.op.domain, w.person.Person.StableID)
		if err != nil {
			t.Fatal(err)
		}
		installed, err := awconfig.LoadInstalledIDChain(dir)
		if err != nil || installed == nil {
			t.Fatalf("the person's chain: %v", err)
		}
		wantPerson := seatBindingPersonFacts{ID: w.person.Person.StableID, DIDKey: w.person.Person.DIDKey, Kind: "human", CertificateID: leafIDOfChain(t, installed.Bundle), Verified: true}
		if person != wantPerson {
			t.Fatalf("person %+v, want %+v", person, wantPerson)
		}
	})

	t.Run("the artifact is exactly its five members and one LF", func(t *testing.T) {
		if !bytes.HasSuffix(encoded, []byte("}\n")) || bytes.Count(encoded, []byte("\n")) != 1 {
			t.Fatalf("encoded %q", encoded)
		}
		for i, member := range []string{`{"registry_url":`, `,"team_id":`, `,"certificate_id":`, `,"certificate_sha256":`, `,"certificate":`} {
			if at := bytes.Index(encoded, []byte(member)); at < 0 || (i == 0 && at != 0) {
				t.Fatalf("member %d (%s) is not in place in %q", i, member, encoded)
			}
		}
		parsed, err := parseMembershipHandback(encoded)
		if err != nil || parsed != w.handback {
			t.Fatalf("parsed %+v (%v), want %+v", parsed, err, w.handback)
		}
	})

	refused := map[string]struct {
		ref  func(*testing.T) seatBindingRef
		code string
		exit int
	}{
		"a Ref whose digest is not its file's": {func(t *testing.T) seatBindingRef {
			ref := handbackRef(t, encoded)
			ref.SHA256 = strings.Repeat("0", 64)
			return ref
		}, codeSeatBindingInput, 2},
		"a group-writable artifact": {func(t *testing.T) seatBindingRef {
			ref := handbackRef(t, encoded)
			if err := os.Chmod(ref.Path, 0o620); err != nil {
				t.Fatal(err)
			}
			return ref
		}, codeSeatBindingInput, 2},
		"an artifact not in its exact form": {func(t *testing.T) seatBindingRef {
			return handbackRef(t, bytes.Replace(encoded, []byte(`,"team_id":`), []byte(`, "team_id":`), 1))
		}, codeSeatBindingInput, 2},
		"an artifact with no final LF": {func(t *testing.T) seatBindingRef {
			return handbackRef(t, bytes.TrimSuffix(encoded, []byte("\n")))
		}, codeSeatBindingInput, 2},
		"an artifact with a sixth member": {func(t *testing.T) seatBindingRef {
			return handbackRef(t, bytes.Replace(encoded, []byte(`{"registry_url":`), []byte(`{"note":"x","registry_url":`), 1))
		}, codeSeatBindingInput, 2},
		"certificate bytes that are not their digest": {func(t *testing.T) seatBindingRef {
			h := w.handback
			h.CertificateSHA256 = strings.Repeat("1", 64)
			return handbackRef(t, encodeMembershipHandback(h))
		}, codeSeatBindingInput, 2},
		"an artifact whose registry is not a canonical origin": {func(t *testing.T) seatBindingRef {
			h := w.handback
			h.RegistryURL += "/"
			return handbackRef(t, encodeMembershipHandback(h))
		}, codeSeatBindingInput, 2},
		"a handback naming another team": {func(t *testing.T) seatBindingRef {
			h := w.handback
			h.TeamID = awid.BuildTeamID(w.op.domain, "other")
			return handbackRef(t, encodeMembershipHandback(h))
		}, codeSeatBindingMismatch, 2},
	}
	for name, c := range refused {
		t.Run(name, func(t *testing.T) {
			_, _, err := membershipFactsNow(ctx, c.ref(t), w.binding, resolver)
			requireSeatBindingRefusal(t, err, c.code, c.exit)
		})
	}

	t.Run("another bound person", func(t *testing.T) {
		other := w.binding
		other.Person = other.Issuer.ID
		_, _, err := membershipFactsNow(ctx, handbackRef(t, encoded), other, resolver)
		requireSeatBindingRefusal(t, err, codeSeatBindingMismatch, 2)
	})

	t.Run("a revoked membership", func(t *testing.T) {
		if err := w.op.registry(t).RevokeCertificate(ctx, w.op.stack.RegistryURL, w.op.domain, "crew", w.handback.CertificateID, w.op.teamKey(t)); err != nil {
			t.Fatal(err)
		}
		_, _, err := membershipFactsNow(ctx, handbackRef(t, encoded), w.binding, resolver)
		requireSeatBindingRefusal(t, err, codeSeatBindingMismatch, 2)
	})
}

func TestSeatBindingPerson(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newPersonWorld(t, ctx)
	machine, machineID, _ := w.machineUnderPerson(t, ctx)
	issuer := machineIssuer(t, machine, machineID, w)

	t.Run("the person at their current key", func(t *testing.T) {
		facts, err := personFactsNow(ctx, issuer, w.Person.StableID, w.Person.DIDKey, w.Resolver)
		if err != nil {
			t.Fatal(err)
		}
		if facts.ID != w.Person.StableID || facts.DIDKey != w.Person.DIDKey || facts.Kind != "human" || facts.CertificateID == "" || !facts.Verified {
			t.Fatalf("facts %+v", facts)
		}
	})

	t.Run("the person at a key that is not theirs", func(t *testing.T) {
		other, _ := seatBindingTestDIDKey(t)
		_, err := personFactsNow(ctx, issuer, w.Person.StableID, other, w.Resolver)
		requireSeatBindingRefusal(t, err, codeSeatBindingMismatch, 2)
	})

	t.Run("an agent bound as the person", func(t *testing.T) {
		_, err := personFactsNow(ctx, issuer, machineID, issuer.DIDKey, w.Resolver)
		requireSeatBindingRefusal(t, err, codeSeatBindingMismatch, 2)
	})
}

func TestSeatBindingSeatHomeMustBeFresh(t *testing.T) {
	if err := checkSeatHomeFresh(filepath.Join(canonicalDir(t), "seat")); err != nil {
		t.Fatalf("an absent seat home: %v", err)
	}
	standing := filepath.Join(canonicalDir(t), "standing")
	if err := standinghome.WriteMarker(standing); err != nil {
		t.Fatal(err)
	}
	requireSeatBindingRefusal(t, checkSeatHomeFresh(standing), codeSeatBindingMismatch, 2)
}
