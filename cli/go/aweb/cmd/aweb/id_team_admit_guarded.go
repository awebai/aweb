package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// The guarded O4 admission (seat-binding r4 §4, the admit row, and §6.1):
// the bound team-key home T signs this binding's seat's team certificate
// once and registers it once. The whole signed certificate is kept, in
// T/admissions/<binding_id>.json, before its only POST; a team+member scan
// under T's home lock makes signing one decision, so one certificate is ever
// made for a binding, and another binding for the same team and key refuses.
// Recovery with the same F loads that record without the team's signing key
// and reads the team's record of that exact certificate through the typed
// current-certificate owner; it never signs or posts again. Every retained
// commitment is answered by one closed result: admitted, recovered and
// already_admitted with registration current, or pending (registration
// unknown) and not_current (revoked, stale_key or invalid), which keep the
// original attempt and stop.

const (
	admissionRecordVersion   = 1
	maxAdmissionRecordBytes  = 16384
	admissionSigned          = "signed"
	admissionRegistered      = "registered"
	registrationCurrent      = "current"
	registrationUnknown      = "unknown"
	registrationRevoked      = "revoked"
	registrationStaleKey     = "stale_key"
	registrationInvalid      = "invalid"
	admissionStatusAdmitted  = "admitted"
	admissionStatusRecovered = "recovered"
	admissionStatusAlready   = "already_admitted"
	admissionStatusPending   = "pending"
	admissionStatusNotCurent = "not_current"
)

// Interruption points of a guarded admission, set by tests.
var (
	afterGuardedAdmitChecks   func()
	afterGuardedAdmitRetained func() error
	afterGuardedAdmitPosted   func() error
)

// admissionRecord is T's retained admission of one seat binding. Every
// member but State is fixed from its first write.
type admissionRecord struct {
	Version           int    `json:"version"`
	BindingID         string `json:"binding_id"`
	AttemptKey        string `json:"attempt_key"`
	IntentSHA256      string `json:"intent_sha256"`
	TeamID            string `json:"team_id"`
	RegistryURL       string `json:"registry_url"`
	MemberDIDKey      string `json:"member_did_key"`
	Alias             string `json:"alias"`
	TeamDIDKey        string `json:"team_did_key"`
	CertificateID     string `json:"certificate_id"`
	Certificate       string `json:"certificate"`
	CertificateSHA256 string `json:"certificate_sha256"`
	State             string `json:"state"`
}

// admissionCommitment is the answer's public admission: what the original
// commitment fixed.
type admissionCommitment struct {
	TeamID            string `json:"team_id"`
	RegistryURL       string `json:"registry_url"`
	MemberDIDKey      string `json:"member_did_key"`
	CertificateID     string `json:"certificate_id"`
	CertificateSHA256 string `json:"certificate_sha256"`
}

type guardedAdmitOutput struct {
	Surface      seatBindingSurface  `json:"surface"`
	Mode         string              `json:"mode"`
	Operation    string              `json:"operation"`
	BindingID    string              `json:"binding_id"`
	AttemptKey   string              `json:"attempt_key"`
	IntentSHA256 string              `json:"intent_sha256"`
	Status       string              `json:"status"`
	Admission    admissionCommitment `json:"admission"`
	Registration string              `json:"registration"`
}

func admitEffectArguments(value any) (map[string]any, error) {
	f := newSeatBindingFields(value, "input.call.arguments", "team", "namespace", "did", "name", "registry_url")
	team := f.text("team", seatBindingMaxNameBytes)
	namespace := f.domain("namespace")
	did := f.didKey("did", false)
	name := f.text("name", seatBindingMaxNameBytes)
	registry := f.registryURL("registry_url")
	if f.err != nil {
		return nil, f.err
	}
	return map[string]any{"team": team, "namespace": namespace, "did": did, "name": name, "registry_url": registry}, nil
}

// runGuardedAdmit is `id team add-member --did K --local --expected-binding-file F`,
// in the binding's bound team-key home, or, with --founder-home H, in the
// own-domain founding's home that answers the binding's hand-off, or, with
// --key-holder, asking that home's holder to.
func runGuardedAdmit(cmd *cobra.Command, file, founderHome string, keyHolder bool, request teamAddMemberRequest) error {
	if flag := cmd.Flag("json"); flag == nil || flag.Value.String() != "true" {
		return usage("--expected-binding-file answers only as JSON: pass --json")
	}
	for _, name := range []string{"member", "global", "did-aw", "address"} {
		if flag := cmd.Flag(name); flag != nil && flag.Changed {
			return usage("--%s does not take --expected-binding-file: the guarded admission is a local seat's, by --did", name)
		}
	}
	if !request.Local {
		return usage("the guarded admission is a local seat's: pass --local")
	}
	effect, err := readSeatBindingEffect(file, "admit")
	if err != nil {
		return err
	}
	a := effect.arguments
	if request.Team != a["team"] || request.Namespace != a["namespace"] || request.DID != a["did"] || request.Name != a["name"] ||
		(request.Registry != "" && request.Registry != a["registry_url"]) {
		return seatBindingMismatch("--team, --namespace, --did, --name and --registry are not the effect's arguments")
	}
	var out guardedAdmitOutput
	if keyHolder {
		for _, name := range []string{"founder-home", "identity-home"} {
			if flag := cmd.Flag(name); flag != nil && flag.Changed {
				return usage("--%s does not take --key-holder, which asks another computer to admit the agent", name)
			}
		}
		out, err = askKeyHolder(cmd.Context(), file, effect, teamServiceResolver)
	} else {
		var keeper admissionKeeper
		if keeper, err = guardedAdmissionKeeper(cmd, founderHome, effect.binding); err == nil {
			out, err = executeGuardedAdmit(cmd.Context(), keeper, effect, teamServiceResolver)
		}
	}
	if err != nil {
		return err
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return err
	}
	_, err = cmd.OutOrStdout().Write(append(raw, '\n'))
	return err
}

// guardedAdmissionKeeper is the keeper of b's admission the command selects:
// with --founder-home, the founding's home, which answers only a hand-off;
// otherwise the selected standing home, which must be b's bound team-key
// home.
func guardedAdmissionKeeper(cmd *cobra.Command, founderHome string, b seatBinding) (admissionKeeper, error) {
	if b.Team.Admission == "hosted" {
		return admissionKeeper{}, seatBindingMismatch("this binding uses its hosted invitation; a local team key cannot admit it")
	}
	if cmd.Flags().Changed("founder-home") {
		if err := founderHomeSelection(cmd); err != nil {
			return admissionKeeper{}, err
		}
		if b.Team.Admission != "handoff" {
			return admissionKeeper{}, seatBindingMismatch("--founder-home answers only a hand-off; this binding's admission is its bound team-key home's, %s: run add-member there without --founder-home", b.Team.AdmissionHome)
		}
		return founderAdmissionKeeper(founderHome), nil
	}
	if b.Team.Admission == "handoff" {
		return admissionKeeper{}, seatBindingMismatch("this binding hands its admission off to the holder of team %s's key: run add-member with --founder-home and the founding's home that holds it", b.Team.ID)
	}
	home, err := selectedHome(cmd)
	if err != nil {
		return admissionKeeper{}, err
	}
	bound, err := standinghome.Resolve("", &b.Team.AdmissionHome)
	if err != nil || bound.Root != home.Root {
		return admissionKeeper{}, seatBindingMismatch("the admission is the bound team-key home's, in %s, not %s's", b.Team.AdmissionHome, home.Root)
	}
	return homeAdmissionKeeper(home), nil
}

// admissionKeeper keeps a binding's guarded admission in root and holds the
// team key that signs it: a standing home bound as the binding's team-key
// home, or an own-domain founding's home answering the binding's hand-off.
type admissionKeeper struct {
	root string
	// admissible makes the admission's checks of the effect's seat and
	// the person's membership, and answers the membership's facts and when
	// the evidence they were checked on was read.
	admissible func(ctx context.Context, effect seatBindingEffect, resolver awid.TXTResolver) (seatBindingMembershipFacts, time.Time, error)
	// issuer opens the team key, checked as the key the registry pins for
	// the bound team at the bound registry and as teamDIDKey; release
	// closes it.
	issuer func(ctx context.Context, b seatBinding, teamDIDKey string, resolver awid.TXTResolver) (teamMembershipIssuer, func(), error)
	// signing runs keep under the keeper's lock, the issuer still its own.
	signing func(b seatBinding, issuer teamMembershipIssuer, keep func() error) error
	// registered marks the kept record registered after the admission's
	// POST, while the issuer is open.
	registered func(record *admissionRecord) error
	// recovered marks the kept record registered in a recovery, which
	// opens no key. ctx is the run's: a wait for the home ends with it.
	recovered func(ctx context.Context, record *admissionRecord) error
	// checkRecovery revalidates a remote request before using a kept record.
	checkRecovery func(ctx context.Context, effect seatBindingEffect, record *admissionRecord, resolver awid.TXTResolver) error
}

// homeAdmissionKeeper is the bound team-key home T: its records and its
// team key under T's home lock.
func homeAdmissionKeeper(home standinghome.Home) admissionKeeper {
	mark := func(record *admissionRecord) error { return markAdmissionRegistered(home, record) }
	return admissionKeeper{
		root:       home.Root,
		admissible: readSeatAdmissible,
		issuer: func(ctx context.Context, b seatBinding, teamDIDKey string, resolver awid.TXTResolver) (teamMembershipIssuer, func(), error) {
			controller, err := selectTeamController(ctx, home, b.Team.Namespace, b.Team.Name, b.Team.RegistryURL, "add-member", resolver)
			if err != nil {
				return teamMembershipIssuer{}, nil, seatBindingMismatch("team %s's controller in %s: %v", b.Team.ID, home.Root, err)
			}
			if !awid.SameRegistryOrigin(controller.pin, b.Team.RegistryURL) {
				return teamMembershipIssuer{}, nil, seatBindingMismatch("%s selects team %s at %s, not the bound %s", home.Root, b.Team.ID, controller.pin, b.Team.RegistryURL)
			}
			heldKey := awid.ComputeDIDKey(controller.key.Public().(ed25519.PublicKey))
			if heldKey != teamDIDKey {
				return teamMembershipIssuer{}, nil, seatBindingMismatch("%s holds team key %s, not team %s's current key %s", home.Root, heldKey, b.Team.ID, teamDIDKey)
			}
			return teamMembershipIssuer{TeamID: b.Team.ID, Key: controller.key, Registry: controller.registry, RegistryURL: controller.pin}, func() {}, nil
		},
		signing: func(b seatBinding, issuer teamMembershipIssuer, keep func() error) error {
			err := withHomeLock(home, func() error {
				current, err := standinghome.LoadTeamKey(home.Root, b.Team.Namespace, b.Team.Name)
				if err != nil || !current.Equal(issuer.Key) {
					return seatBindingMismatch("%s's team key for %s changed while this admission was checked", home.Root, b.Team.ID)
				}
				state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
				if err != nil && !errors.Is(err, os.ErrNotExist) {
					return seatBindingMismatch("%s's team records cannot be read: %v", home.Root, err)
				}
				pin, err := teamRegistry(home, state, b.Team.ID, b.Team.Namespace, b.Team.RegistryURL)
				if err != nil || !awid.SameRegistryOrigin(pin, issuer.RegistryURL) {
					return seatBindingMismatch("%s's registry for %s changed while this admission was checked", home.Root, b.Team.ID)
				}
				return keep()
			})
			if errors.Is(err, awconfig.ErrLockUnavailable) {
				return seatBindingUnavailable("%s is held by another run; retry the same F once it ends", home.Root)
			}
			return err
		},
		registered: mark,
		recovered:  func(_ context.Context, record *admissionRecord) error { return mark(record) },
	}
}

// founderAdmissionKeeper is an own-domain founding's home H answering a
// hand-off: its records in H, and its admin team's key, which only
// founderTeamAuthority opens. The founder lock is held from the key's
// opening to its release, so the pin and key checks, the signature, the
// kept record and its POST are all under it. A recovery holds the same lock
// without the key. Both wait for a home another run holds
// (aloneInFounderHome).
func founderAdmissionKeeper(home string) admissionKeeper {
	return admissionKeeper{
		root:       home,
		admissible: handedOffAdmissible,
		issuer: func(ctx context.Context, b seatBinding, teamDIDKey string, resolver awid.TXTResolver) (teamMembershipIssuer, func(), error) {
			authority, err := founderTeamAuthority(home, resolver)(ctx, b.Team.Namespace, b.Team.Name)
			if err != nil {
				return teamMembershipIssuer{}, nil, founderAdmissionRefusal(home, err)
			}
			if !awid.SameRegistryOrigin(authority.team.pin, b.Team.RegistryURL) {
				authority.close()
				return teamMembershipIssuer{}, nil, seatBindingMismatch("founder home %s's team %s is at %s, not the bound %s", home, b.Team.ID, authority.team.pin, b.Team.RegistryURL)
			}
			heldKey := awid.ComputeDIDKey(authority.key.Public().(ed25519.PublicKey))
			if heldKey != teamDIDKey {
				authority.close()
				return teamMembershipIssuer{}, nil, seatBindingMismatch("founder home %s holds team key %s, not team %s's current key %s", home, heldKey, b.Team.ID, teamDIDKey)
			}
			// The team as the binding names it, read at H's own pin with the
			// key H holds: never through the seat's reader.
			verified, err := readTeamServerWith(ctx, resolver, authority.team.pin, b.Team.Namespace, b.Team.Name, b.Team.ID,
				func(ctx context.Context, client *awid.RegistryClient, pin string) (*awid.RegistryTeam, error) {
					return client.GetTeam(ctx, pin, b.Team.Namespace, b.Team.Name, authority.key)
				})
			var shown teamServerOutput
			if err == nil {
				shown = teamServerResult("verified", b.Team.ID, authority.team.pin, verified)
			}
			if _, err := checkedTeamFacts(b.Team, "founder home "+home, shown, err); err != nil {
				authority.close()
				return teamMembershipIssuer{}, nil, err
			}
			return teamMembershipIssuer{TeamID: b.Team.ID, Key: authority.key, Registry: authority.team.registry, RegistryURL: authority.team.pin}, authority.close, nil
		},
		signing:    func(_ seatBinding, _ teamMembershipIssuer, keep func() error) error { return keep() },
		registered: func(record *admissionRecord) error { return markKeptRegistered(home, record) },
		recovered: func(ctx context.Context, record *admissionRecord) error {
			team, err := aloneInFounderHome(ctx, func() (orgcreate.FounderTeam, error) {
				return orgcreate.LockFounderTeam(home, record.TeamID)
			})
			if err != nil {
				return founderAdmissionRefusal(home, err)
			}
			defer team.Close()
			return markKeptRegistered(home, record)
		},
	}
}

// readSeatAdmissible is the admission's checks where the seat is: its home's
// installed chain, its machine's home and the membership artifact at its Ref,
// on one live read.
func readSeatAdmissible(ctx context.Context, effect seatBindingEffect, resolver awid.TXTResolver) (seatBindingMembershipFacts, time.Time, error) {
	b := effect.binding
	issued, err := readIssuedSeat(b, effect.seat)
	if err != nil {
		return seatBindingMembershipFacts{}, time.Time{}, err
	}
	machine, member, err := readSeatCreatable(b, *effect.membership)
	if err != nil {
		return seatBindingMembershipFacts{}, time.Time{}, err
	}
	read, err := readSeatEvidence(ctx, b, issued.bundle, effect.seat.subject(), member, resolver)
	if err != nil {
		return seatBindingMembershipFacts{}, time.Time{}, err
	}
	if _, err := machine.check(b.Issuer, b.Person, read.status); err != nil {
		return seatBindingMembershipFacts{}, time.Time{}, err
	}
	return checkSeatAdmissible(b, effect.seat, issued.seatChain, member, read)
}

// handedOffAdmissible is the admission's checks where the team key is held
// and the seat is not (docs/awid-sot.md, Issuance flow): on the public
// evidence the seat handed off, which the effect's reader requires of a
// hand-off, on one live read, reading no path the binding names. The seat's
// chain is verified as an installed chain is, which also proves its parent
// the bound machine at the registry's current certificate.
func handedOffAdmissible(ctx context.Context, effect seatBindingEffect, resolver awid.TXTResolver) (seatBindingMembershipFacts, time.Time, error) {
	b := effect.binding
	chain, err := readSeatChain(b, effect.seat, effect.evidence.seatChain)
	if err != nil {
		return seatBindingMembershipFacts{}, time.Time{}, err
	}
	if err := chain.checkMachine(b, effect.seat); err != nil {
		return seatBindingMembershipFacts{}, time.Time{}, err
	}
	if err := firstAdmissionRegistry(b, b.Issuer.RegistryURL, b.Team.RegistryURL); err != nil {
		return seatBindingMembershipFacts{}, time.Time{}, err
	}
	member, err := readMembershipBytes(effect.evidence.membership, "the handed-off membership artifact", effect.membership.SHA256, b)
	if err != nil {
		return seatBindingMembershipFacts{}, time.Time{}, err
	}
	read, err := readSeatEvidence(ctx, b, chain.bundle, effect.seat.subject(), member, resolver)
	if err != nil {
		return seatBindingMembershipFacts{}, time.Time{}, err
	}
	return checkSeatAdmissible(b, effect.seat, chain, member, read)
}

// checkSeatAdmissible holds a seat's chain and its person's membership to
// what the registry says.
func checkSeatAdmissible(b seatBinding, seat seatBindingSeat, chain seatChain, member boundMembership, read seatEvidence) (seatBindingMembershipFacts, time.Time, error) {
	membership, _, err := member.check(b, read)
	if err != nil {
		return seatBindingMembershipFacts{}, time.Time{}, err
	}
	if _, err := chain.check(b, seat, read.status); err != nil {
		return seatBindingMembershipFacts{}, time.Time{}, err
	}
	return membership, read.readAt, nil
}

// founderAdmissionRefusal is the guarded refusal of a founder home that
// cannot answer: one that other runs still hold after the wait for them
// (aloneInFounderHome) is retried; anything else is not this binding's
// admitter.
func founderAdmissionRefusal(home string, err error) error {
	var refused *orgcreate.Error
	if errors.As(err, &refused) && refused.Code == "founding_in_progress" {
		return seatBindingUnavailable("founder home %s stayed held by other runs for the %s this command waits for them; retry the same F once they end", home, founderHomeWait)
	}
	return seatBindingMismatch("founder home %s cannot admit this seat: %v", home, err)
}

func executeGuardedAdmit(ctx context.Context, keeper admissionKeeper, effect seatBindingEffect, resolver awid.TXTResolver) (guardedAdmitOutput, error) {
	b, a := effect.binding, effect.arguments
	if a["team"] != b.Team.Name || a["namespace"] != b.Team.Namespace || a["did"] != effect.seat.DIDKey || a["registry_url"] != b.Team.RegistryURL {
		return guardedAdmitOutput{}, seatBindingMismatch("the admission is of the seat %s to the bound team %s at %s", effect.seat.DIDKey, b.Team.ID, b.Team.RegistryURL)
	}
	// One run of this binding's admission at a time, for its whole run, the
	// POST included.
	lock, err := awconfig.TryLockExclusive(admissionLockPath(keeper.root, b.BindingID))
	if errors.Is(err, awconfig.ErrLockUnavailable) {
		return guardedAdmitOutput{}, seatBindingUnavailable("another run of binding %s's admission holds %s; retry the same F once it ends", b.BindingID, keeper.root)
	}
	if err != nil {
		return guardedAdmitOutput{}, seatBindingUnavailable("lock binding %s's admission: %v", b.BindingID, err)
	}
	defer lock.Close()

	record, err := readAdmissionRecord(keeper.root, b.BindingID)
	if err != nil {
		return guardedAdmitOutput{}, err
	}
	if record != nil {
		if record.AttemptKey != effect.attemptKey || record.IntentSHA256 != effect.intent {
			return guardedAdmitOutput{}, seatBindingMismatch("binding %s's admission is kept under attempt %s; only that attempt continues it", b.BindingID, record.AttemptKey)
		}
		if err := record.boundTo(effect); err != nil {
			return guardedAdmitOutput{}, err
		}
		if keeper.checkRecovery != nil {
			if err := keeper.checkRecovery(ctx, effect, record, resolver); err != nil {
				return guardedAdmitOutput{}, err
			}
		}
		return recoverAdmission(ctx, keeper, effect, record, resolver)
	}
	return admitSeat(ctx, keeper, effect, resolver)
}

// admitSeat makes the binding's one admission: its checks,
// the held team key checked current, then, under the keeper's lock, the
// certificate signed once and kept before its only POST.
func admitSeat(ctx context.Context, keeper admissionKeeper, effect seatBindingEffect, resolver awid.TXTResolver) (guardedAdmitOutput, error) {
	b, a := effect.binding, effect.arguments
	membership, readAt, err := keeper.admissible(ctx, effect, resolver)
	if err != nil {
		return guardedAdmitOutput{}, err
	}
	issuer, release, err := keeper.issuer(ctx, b, membership.TeamDIDKey, resolver)
	if err != nil {
		return guardedAdmitOutput{}, err
	}
	defer release()
	if afterGuardedAdmitChecks != nil {
		afterGuardedAdmitChecks()
	}

	var record *admissionRecord
	if err := keeper.signing(b, issuer, func() error {
		kept, err := readAdmissionRecord(keeper.root, b.BindingID)
		if err != nil {
			return err
		}
		if kept != nil {
			return seatBindingMismatch("binding %s's admission was kept by attempt %s while this one was checked", b.BindingID, kept.AttemptKey)
		}
		if err := refuseOtherAdmission(keeper.root, b.BindingID, b.Team.ID, effect.seat.DIDKey); err != nil {
			return err
		}
		if err := requireLiveEvidence(readAt); err != nil {
			return err
		}
		cert, err := issuer.sign(awid.TeamCertificateFields{MemberDIDKey: effect.seat.DIDKey, Alias: a["name"].(string), IdentityScope: awid.IdentityModeLocal})
		if err != nil {
			return err
		}
		encoded, err := awid.EncodeTeamCertificateFile(cert)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(encoded)
		record = &admissionRecord{
			Version: admissionRecordVersion, BindingID: b.BindingID, AttemptKey: effect.attemptKey, IntentSHA256: effect.intent,
			TeamID: b.Team.ID, RegistryURL: issuer.RegistryURL, MemberDIDKey: effect.seat.DIDKey, Alias: a["name"].(string),
			TeamDIDKey: cert.TeamDIDKey, CertificateID: cert.CertificateID,
			Certificate: base64.RawURLEncoding.EncodeToString(encoded), CertificateSHA256: hex.EncodeToString(sum[:]),
			State: admissionSigned,
		}
		return writeAdmissionRecord(keeper.root, record)
	}); err != nil {
		return guardedAdmitOutput{}, err
	}
	if err := stopAt(afterGuardedAdmitRetained); err != nil {
		return guardedAdmitOutput{}, err
	}
	cert, err := record.certificate()
	if err != nil {
		return guardedAdmitOutput{}, err
	}
	if err := issuer.register(ctx, cert); err != nil {
		// The POST's fate is not known: the kept commitment is answered,
		// and only a read of the team's record settles it.
		return admissionAnswer(effect, record, admissionStatusPending, registrationUnknown), nil
	}
	if err := stopAt(afterGuardedAdmitPosted); err != nil {
		return guardedAdmitOutput{}, err
	}
	if err := keeper.registered(record); err != nil {
		return guardedAdmitOutput{}, err
	}
	// The registered certificate is answered as current only once the
	// team's record of it says so.
	switch registration := classifyRegistration(issuer.Registry.CheckCurrentTeamCertificate(ctx, awid.CurrentTeamCertificateCheck{RegistryURL: record.RegistryURL, Certificate: cert})); registration {
	case registrationCurrent:
		return admissionAnswer(effect, record, admissionStatusAdmitted, registrationCurrent), nil
	case registrationUnknown:
		return admissionAnswer(effect, record, admissionStatusPending, registrationUnknown), nil
	default:
		return admissionAnswer(effect, record, admissionStatusNotCurent, registration), nil
	}
}

// recoverAdmission answers a kept admission from the team's record of that
// exact certificate, without the team's signing key: it never signs or
// posts again.
func recoverAdmission(ctx context.Context, keeper admissionKeeper, effect seatBindingEffect, record *admissionRecord, resolver awid.TXTResolver) (guardedAdmitOutput, error) {
	cert, err := record.certificate()
	if err != nil {
		return guardedAdmitOutput{}, err
	}
	registry, err := currentCertificateRegistry(ctx, resolver, effect.binding.Team.Namespace, record.RegistryURL)
	if err != nil {
		return admissionAnswer(effect, record, admissionStatusPending, registrationUnknown), nil
	}
	registration := classifyRegistration(registry.CheckCurrentTeamCertificate(ctx, awid.CurrentTeamCertificateCheck{RegistryURL: record.RegistryURL, Certificate: cert}))
	switch registration {
	case registrationCurrent:
		if record.State == admissionRegistered {
			return admissionAnswer(effect, record, admissionStatusAlready, registrationCurrent), nil
		}
		if err := keeper.recovered(ctx, record); err != nil {
			return guardedAdmitOutput{}, err
		}
		return admissionAnswer(effect, record, admissionStatusRecovered, registrationCurrent), nil
	case registrationUnknown:
		return admissionAnswer(effect, record, admissionStatusPending, registrationUnknown), nil
	default:
		return admissionAnswer(effect, record, admissionStatusNotCurent, registration), nil
	}
}

// classifyRegistration reads the typed current-certificate refusal: an
// exact 404 or an unavailable registry leaves the registration unknown;
// every positive answer that is not current says why.
func classifyRegistration(err error) string {
	if err == nil {
		return registrationCurrent
	}
	var refusal *awid.CurrentTeamCertificateError
	if !errors.As(err, &refusal) {
		return registrationUnknown
	}
	switch refusal.Code {
	case awid.CurrentCertificateUnavailable:
		return registrationUnknown
	case awid.CurrentCertificateUnregistered:
		var registryErr *awid.RegistryError
		if errors.As(err, &registryErr) && registryErr.StatusCode == http.StatusNotFound {
			return registrationUnknown
		}
		return registrationInvalid
	case awid.CurrentCertificateRevoked:
		return registrationRevoked
	case awid.CurrentCertificateKeyChanged:
		return registrationStaleKey
	default:
		return registrationInvalid
	}
}

// currentCertificateRegistry is the client that reads the team's record at
// the kept registry, checked against the team namespace's _awid record.
func currentCertificateRegistry(ctx context.Context, resolver awid.TXTResolver, namespace, registryURL string) (*awid.RegistryClient, error) {
	if _, err := registrysel.CheckPin(ctx, resolver, namespace, registryURL); err != nil {
		return nil, err
	}
	registry := awid.NewAWIDRegistryClient(nil, resolver)
	if err := registry.Resolver.TrustRegistryOrigin(registryURL); err != nil {
		return nil, err
	}
	return registry, nil
}

func admissionAnswer(effect seatBindingEffect, record *admissionRecord, status, registration string) guardedAdmitOutput {
	return guardedAdmitOutput{
		Surface: seatBindingSurface{Name: seatBindingSurfaceName, Version: seatBindingSurfaceVersion}, Mode: "effect", Operation: "admit",
		BindingID: record.BindingID, AttemptKey: record.AttemptKey, IntentSHA256: record.IntentSHA256, Status: status,
		Admission: admissionCommitment{
			TeamID: record.TeamID, RegistryURL: record.RegistryURL, MemberDIDKey: record.MemberDIDKey,
			CertificateID: record.CertificateID, CertificateSHA256: record.CertificateSHA256,
		},
		Registration: registration,
	}
}

func admissionRecordFile(root, bindingID string) awconfig.RecoveryFile {
	return awconfig.RecoveryFile{Home: awconfig.IdentityHome{Root: root}, Name: filepath.Join(standinghome.AdmissionsDir, bindingID+".json")}
}

func admissionLockPath(root, bindingID string) string {
	return filepath.Join(root, standinghome.AdmissionsDir, bindingID+".lock")
}

// readAdmissionRecord is root's kept admission of bindingID, or nil when it
// holds none. A record that cannot be read, or does not hold together, is
// never an absent one.
func readAdmissionRecord(root, bindingID string) (*admissionRecord, error) {
	if !seatBindingUUIDPattern.MatchString(bindingID) {
		return nil, seatBindingInputRefusal("binding ID %q is not a canonical UUID", bindingID)
	}
	path := filepath.Join(root, standinghome.AdmissionsDir, bindingID+".json")
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, seatBindingUnavailable("read %s: %v", path, err)
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return nil, seatBindingMismatch("%s is not an owner-only regular file; it is kept as it is", path)
	}
	raw, err := admissionRecordFile(root, bindingID).ReadBounded(maxAdmissionRecordBytes)
	if err != nil {
		return nil, seatBindingUnavailable("read %s: %v", path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var r admissionRecord
	if err := dec.Decode(&r); err != nil {
		return nil, seatBindingMismatch("%s is not a valid admission record; it is kept as it is", path)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, seatBindingMismatch("%s must contain one JSON document; it is kept as it is", path)
	}
	if err := r.check(bindingID); err != nil {
		return nil, seatBindingMismatch("%s does not hold together (%v); it is kept as it is", path, err)
	}
	return &r, nil
}

// check requires the record's members and its kept certificate to agree:
// the exact bytes at their digest, signed, naming the record's team, team
// key, member, alias, ID and local scope, with no address or did:aw.
func (r admissionRecord) check(bindingID string) error {
	if r.Version != admissionRecordVersion || r.BindingID != bindingID || (r.State != admissionSigned && r.State != admissionRegistered) {
		return errors.New("version, binding or state")
	}
	cert, err := r.certificate()
	if err != nil {
		return err
	}
	if cert.Team != r.TeamID || cert.TeamDIDKey != r.TeamDIDKey || cert.MemberDIDKey != r.MemberDIDKey || cert.Alias != r.Alias ||
		cert.CertificateID != r.CertificateID || cert.IdentityScope != awid.IdentityModeLocal || cert.MemberAddress != "" || cert.MemberDIDAW != "" {
		return errors.New("the certificate's claims are not the record's")
	}
	return nil
}

// boundTo requires the kept commitment to be the one effect intends: its
// bound team at its bound registry, admitting the seat's key under the
// effect's alias. A record that holds together but names another commitment
// is not this binding's admission.
func (r admissionRecord) boundTo(effect seatBindingEffect) error {
	b := effect.binding
	if r.TeamID != b.Team.ID || !awid.SameRegistryOrigin(r.RegistryURL, b.Team.RegistryURL) ||
		r.MemberDIDKey != effect.seat.DIDKey || r.Alias != effect.arguments["name"] {
		return seatBindingMismatch("binding %s's kept admission is not the one this file intends; it is kept as it is", b.BindingID)
	}
	return nil
}

// sameCommitment reports whether two records keep the same commitment,
// whatever their state.
func sameCommitment(a, b *admissionRecord) bool {
	x, y := *a, *b
	x.State, y.State = "", ""
	return x == y
}

// certificate is the kept certificate, decoded from its exact bytes, which
// must be at the kept digest, canonical, and signed by its team key.
func (r admissionRecord) certificate() (*awid.TeamCertificate, error) {
	encoded, err := base64.RawURLEncoding.DecodeString(r.Certificate)
	if err != nil {
		return nil, errors.New("certificate encoding")
	}
	sum := sha256.Sum256(encoded)
	if hex.EncodeToString(sum[:]) != r.CertificateSHA256 {
		return nil, errors.New("certificate digest")
	}
	var cert awid.TeamCertificate
	if err := json.Unmarshal(encoded, &cert); err != nil {
		return nil, errors.New("certificate form")
	}
	again, err := awid.EncodeTeamCertificateFile(&cert)
	if err != nil || !bytes.Equal(again, encoded) {
		return nil, errors.New("certificate bytes are not canonical")
	}
	teamPub, err := awid.ExtractPublicKey(cert.TeamDIDKey)
	if err != nil || awid.VerifyTeamCertificate(&cert, teamPub) != nil {
		return nil, errors.New("certificate signature")
	}
	return &cert, nil
}

func writeAdmissionRecord(root string, r *admissionRecord) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return admissionRecordFile(root, r.BindingID).Write(append(raw, '\n'))
}

// markAdmissionRegistered records, under T's home lock, that the kept
// certificate is registered; nothing else in the record changes.
func markAdmissionRegistered(home standinghome.Home, record *admissionRecord) error {
	err := withHomeLock(home, func() error { return markKeptRegistered(home.Root, record) })
	if errors.Is(err, awconfig.ErrLockUnavailable) {
		return seatBindingUnavailable("%s is held by another run; retry the same F once it ends", home.Root)
	}
	return err
}

// markKeptRegistered records, under the keeper's lock its caller holds, that
// root's kept certificate is registered; nothing else in the record changes.
func markKeptRegistered(root string, record *admissionRecord) error {
	kept, err := readAdmissionRecord(root, record.BindingID)
	if err != nil {
		return err
	}
	if kept == nil || !sameCommitment(kept, record) {
		return seatBindingMismatch("binding %s's kept admission changed", record.BindingID)
	}
	kept.State = admissionRegistered
	if err := writeAdmissionRecord(root, kept); err != nil {
		return err
	}
	record.State = admissionRegistered
	return nil
}

// refuseOtherAdmission refuses when root keeps another binding's admission
// of the same team and member. Every record is read: one that cannot be is
// a refusal, never an absent admission.
func refuseOtherAdmission(root, bindingID, teamID, member string) error {
	dir := filepath.Join(root, standinghome.AdmissionsDir)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return seatBindingUnavailable("read %s: %v", dir, err)
	}
	for _, entry := range entries {
		other, ok := strings.CutSuffix(entry.Name(), ".json")
		if !ok || other == bindingID {
			continue
		}
		record, err := readAdmissionRecord(root, other)
		if err != nil {
			return err
		}
		if record != nil && record.TeamID == teamID && record.MemberDIDKey == member {
			return seatBindingMismatch("%s keeps binding %s's admission of %s to %s; another binding does not admit it again", root, other, member, teamID)
		}
	}
	return nil
}
