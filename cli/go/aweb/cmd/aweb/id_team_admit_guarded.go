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

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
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

// runGuardedAdmit is `id team add-member --did K --local --expected-binding-file F`.
func runGuardedAdmit(cmd *cobra.Command, file string, request teamAddMemberRequest) error {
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
	home, err := selectedHome(cmd)
	if err != nil {
		return err
	}
	out, err := executeGuardedAdmit(cmd.Context(), home, effect, teamServiceResolver)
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

func executeGuardedAdmit(ctx context.Context, home standinghome.Home, effect seatBindingEffect, resolver awid.TXTResolver) (guardedAdmitOutput, error) {
	b, a := effect.binding, effect.arguments
	if b.Team.Admission == "hosted" {
		return guardedAdmitOutput{}, seatBindingMismatch("this binding uses its hosted invitation; a local team key cannot admit it")
	}
	bound, err := standinghome.Resolve("", &b.Team.AdmissionHome)
	if err != nil || bound.Root != home.Root {
		return guardedAdmitOutput{}, seatBindingMismatch("the admission is the bound team-key home's, in %s, not %s's", b.Team.AdmissionHome, home.Root)
	}
	if a["team"] != b.Team.Name || a["namespace"] != b.Team.Namespace || a["did"] != effect.seat.DIDKey || a["registry_url"] != b.Team.RegistryURL {
		return guardedAdmitOutput{}, seatBindingMismatch("the admission is of the seat %s to the bound team %s at %s", effect.seat.DIDKey, b.Team.ID, b.Team.RegistryURL)
	}
	// One run of this binding's admission at a time, for its whole run, the
	// POST included.
	lock, err := awconfig.TryLockExclusive(admissionLockPath(home.Root, b.BindingID))
	if errors.Is(err, awconfig.ErrLockUnavailable) {
		return guardedAdmitOutput{}, seatBindingUnavailable("another run of binding %s's admission holds %s; retry the same F once it ends", b.BindingID, home.Root)
	}
	if err != nil {
		return guardedAdmitOutput{}, seatBindingUnavailable("lock binding %s's admission: %v", b.BindingID, err)
	}
	defer lock.Close()

	record, err := readAdmissionRecord(home.Root, b.BindingID)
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
		return recoverAdmission(ctx, home, effect, record, resolver)
	}
	return admitSeat(ctx, home, effect, resolver)
}

// admitSeat makes the binding's one admission: before_admission's checks,
// the held team key checked current, then, under T's home lock, the
// certificate signed once and kept before its only POST.
func admitSeat(ctx context.Context, home standinghome.Home, effect seatBindingEffect, resolver awid.TXTResolver) (guardedAdmitOutput, error) {
	b, a := effect.binding, effect.arguments
	issued, err := readIssuedSeat(b, effect.seat)
	if err != nil {
		return guardedAdmitOutput{}, err
	}
	machine, err := checkSeatBindingMachine(ctx, b.Issuer, b.Person, resolver)
	if err != nil {
		return guardedAdmitOutput{}, err
	}
	team, err := checkSeatBindingTeam(ctx, b.Team, resolver)
	if err != nil {
		return guardedAdmitOutput{}, err
	}
	membership, err := checkSeatBindingCreatable(ctx, b, machine, team, *effect.membership, resolver)
	if err != nil {
		return guardedAdmitOutput{}, err
	}
	if _, err := checkIssuedSeat(ctx, b, issued, resolver); err != nil {
		return guardedAdmitOutput{}, err
	}
	controller, err := selectTeamController(ctx, home, b.Team.Namespace, b.Team.Name, b.Team.RegistryURL, "add-member", resolver)
	if err != nil {
		return guardedAdmitOutput{}, seatBindingMismatch("team %s's controller in %s: %v", b.Team.ID, home.Root, err)
	}
	if !awid.SameRegistryOrigin(controller.pin, b.Team.RegistryURL) {
		return guardedAdmitOutput{}, seatBindingMismatch("%s selects team %s at %s, not the bound %s", home.Root, b.Team.ID, controller.pin, b.Team.RegistryURL)
	}
	heldKey := awid.ComputeDIDKey(controller.key.Public().(ed25519.PublicKey))
	if heldKey != membership.TeamDIDKey {
		return guardedAdmitOutput{}, seatBindingMismatch("%s holds team key %s, not team %s's current key %s", home.Root, heldKey, b.Team.ID, membership.TeamDIDKey)
	}
	if afterGuardedAdmitChecks != nil {
		afterGuardedAdmitChecks()
	}

	issuer := teamMembershipIssuer{TeamID: b.Team.ID, Key: controller.key, Registry: controller.registry, RegistryURL: controller.pin}
	var record *admissionRecord
	if err := withHomeLock(home, func() error {
		kept, err := readAdmissionRecord(home.Root, b.BindingID)
		if err != nil {
			return err
		}
		if kept != nil {
			return seatBindingMismatch("binding %s's admission was kept by attempt %s while this one was checked", b.BindingID, kept.AttemptKey)
		}
		if err := refuseOtherAdmission(home.Root, b.BindingID, b.Team.ID, effect.seat.DIDKey); err != nil {
			return err
		}
		current, err := standinghome.LoadTeamKey(home.Root, b.Team.Namespace, b.Team.Name)
		if err != nil || !current.Equal(controller.key) {
			return seatBindingMismatch("%s's team key for %s changed while this admission was checked", home.Root, b.Team.ID)
		}
		state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return seatBindingMismatch("%s's team records cannot be read: %v", home.Root, err)
		}
		pin, err := teamRegistry(home, state, b.Team.ID, b.Team.Namespace, b.Team.RegistryURL)
		if err != nil || !awid.SameRegistryOrigin(pin, controller.pin) {
			return seatBindingMismatch("%s's registry for %s changed while this admission was checked", home.Root, b.Team.ID)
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
			TeamID: b.Team.ID, RegistryURL: controller.pin, MemberDIDKey: effect.seat.DIDKey, Alias: a["name"].(string),
			TeamDIDKey: cert.TeamDIDKey, CertificateID: cert.CertificateID,
			Certificate: base64.RawURLEncoding.EncodeToString(encoded), CertificateSHA256: hex.EncodeToString(sum[:]),
			State: admissionSigned,
		}
		return writeAdmissionRecord(home.Root, record)
	}); err != nil {
		if errors.Is(err, awconfig.ErrLockUnavailable) {
			return guardedAdmitOutput{}, seatBindingUnavailable("%s is held by another run; retry the same F once it ends", home.Root)
		}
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
	if err := markAdmissionRegistered(home, record); err != nil {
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
func recoverAdmission(ctx context.Context, home standinghome.Home, effect seatBindingEffect, record *admissionRecord, resolver awid.TXTResolver) (guardedAdmitOutput, error) {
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
		if err := markAdmissionRegistered(home, record); err != nil {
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
	err := withHomeLock(home, func() error {
		kept, err := readAdmissionRecord(home.Root, record.BindingID)
		if err != nil {
			return err
		}
		if kept == nil || !sameCommitment(kept, record) {
			return seatBindingMismatch("binding %s's kept admission changed", record.BindingID)
		}
		kept.State = admissionRegistered
		return writeAdmissionRecord(home.Root, kept)
	})
	if errors.Is(err, awconfig.ErrLockUnavailable) {
		return seatBindingUnavailable("%s is held by another run; retry the same F once it ends", home.Root)
	}
	if err == nil {
		record.State = admissionRegistered
	}
	return err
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
