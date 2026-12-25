package standinghome

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"gopkg.in/yaml.v3"
)

const maxWorkspaceBytes = 64 * 1024

// Service is where a standing home's signed requests go: the exact API base
// its workspace binding names, mount included, that base's origin as the v2
// audience, and the registry the home is pinned to for Team.
//
// IdentityRegistry is the identity's own pin, where its ID statement is read
// (docs/team-auth-envelope-v2.md, "Ordinary member standing"). It is Registry
// unless the home is its own nearest registered identity and its team is
// served by another registry (TeamRegistry).
type Service struct {
	Base             string
	Audience         string
	Registry         string
	IdentityRegistry string
	// Team is the team the binding was checked for. RecordedIdentityRegistry
	// and RecordedTeamRegistry are identity.yaml's and that team membership's
	// registry_url as recorded ("" when none is): spellings that passed
	// canonicalization, so they carry no credentials, but they may differ
	// from Registry by case or a trailing dot. Equivalence is
	// awid.SameRegistryOrigin; a caller that hands the binding on passes
	// these exact values, so a change to the files can be detected, rather
	// than reading the files again. The stored aweb_url and the membership's
	// service are Base exactly.
	Team                     string
	RecordedIdentityRegistry string
	RecordedTeamRegistry     string
	// Alias is the home's alias in Team, as its membership records it.
	Alias string
}

// LoadService reads, for a request of team (the active team when empty), a
// standing home's service binding from aw's own files, as aw writes them on
// connect: workspace.yaml's aweb_url, identity.yaml's registry_url, and the
// service and registry the team's teams.yaml membership records. Every request
// a standing identity signs goes to this binding, and nothing else selects it:
// an inherited AWEB_URL or AWID_REGISTRY_URL, a response or an address domain
// never replaces it (docs/design/aweb-cli.md section 1.2 and section 3.1's
// workspace.yaml row). It refuses, before any request:
//   - a home that is not a resolved standing home;
//   - a stored aweb_url that is not exactly a canonical base;
//   - a team the home is not in, or whose membership records no service or
//     another one;
//   - a registry value that is not a canonical registry origin;
//   - registries that disagree, unless the home is its own nearest
//     registered identity (TeamRegistry), no registry, or the frozen
//     registry.
func LoadService(home Home, team string) (Service, error) {
	read, err := readService(home, team, false, false)
	return read.Service, err
}

// SignedService is a service binding together with what a request to it is
// signed with: the checked team's certificate, from the path its teams.yaml
// membership names, and the home's signing key, which the certificate and
// the identity record are both for, with the identity record, that
// membership (its team key evidence included), the installed chain (nil when
// the home has none) and the workspace record. All of it is read in the
// binding's one locked reading, so a client built from it reads no
// credential record after the lock.
type SignedService struct {
	Service
	Certificate *awid.TeamCertificate
	SigningKey  ed25519.PrivateKey
	Identity    *awconfig.WorktreeIdentity
	Membership  awconfig.TeamMembership
	Chain       map[string]any
	Workspace   *awconfig.WorktreeWorkspace
	// Credentials is the projection of the credential inputs this reading
	// used: the resident's identity, key, memberships, certificates and
	// binding (awconfig.CaptureCredentials).
	Credentials string
}

// ErrCredentialsChanged is a home whose credential inputs are no longer
// those a signed reading used.
var ErrCredentialsChanged = errors.New("the home's identity, key or binding changed")

// RecheckCredentials refuses with ErrCredentialsChanged unless home still
// holds the credential inputs this reading used. A command calls it under the
// home's exclusive lock after its network work, before writing anything that
// relies on the reading (docs/design/aweb-cli.md section 3.1).
func (s SignedService) RecheckCredentials(home Home) error {
	now, err := publishedCredentials(home)
	if err != nil {
		return err
	}
	if now.Projection != s.Credentials {
		return ErrCredentialsChanged
	}
	return nil
}

// LoadSignedService is LoadService for a request signed under the checked
// team's certificate. Besides what LoadService refuses, it refuses a
// certificate for another team, or issued to another key than the home's, as
// team connect's selection does, an identity record for another key, and
// an installed chain the record reader refuses. A certificate issued to
// another key is refused as a CertificateKeyMismatchError, returned with the
// complete reading, for aw's continuation by a rotated global identity. A home
// whose signing key is gone is refused as a SigningKeyGoneError, returned with
// the reading but for the key, for the retirement of an agent that can no
// longer sign (workspace delete --retire-member).
func LoadSignedService(home Home, team string) (SignedService, error) {
	return readService(home, team, true, false)
}

// SignedIdentity is a home's own signing identity, for a request that
// carries no team.
type SignedIdentity struct {
	SigningKey ed25519.PrivateKey
	Identity   *awconfig.WorktreeIdentity
}

// LoadSignedIdentity reads the home's key and identity record for an
// identity-only request (team-auth-envelope-v2.md, Identity-only requests),
// in one locked reading as readService takes its own: no membership,
// certificate, chain or service is read. An identity record for another key
// than the home's is refused, as LoadSignedService refuses it.
func LoadSignedIdentity(home Home) (SignedIdentity, error) {
	if home.State != StateStanding {
		return SignedIdentity{}, fmt.Errorf("no standing identity at %s", filepath.ToSlash(home.Root))
	}
	lock, err := lockHomeShared(home)
	if err != nil {
		return SignedIdentity{}, err
	}
	defer lock.Close()
	before, err := publishedCredentials(home)
	if err != nil {
		return SignedIdentity{}, err
	}
	key, err := awid.LoadSigningKey(filepath.Join(home.Root, "signing.key"))
	if err != nil {
		return SignedIdentity{}, fmt.Errorf("load signing key: %w", err)
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, "identity.yaml"))
	if err != nil {
		return SignedIdentity{}, fmt.Errorf("read the identity of %s: %w", filepath.ToSlash(home.Root), err)
	}
	if strings.TrimSpace(identity.DID) != awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)) {
		return SignedIdentity{}, fmt.Errorf("the identity recorded in %s is for another key than this home's signing key", filepath.ToSlash(home.Root))
	}
	after, err := publishedCredentials(home)
	if err != nil {
		return SignedIdentity{}, err
	}
	if after.State.Current != before.State.Current {
		return SignedIdentity{}, fmt.Errorf("the identity of %s changed while it was read; run the command again", filepath.ToSlash(home.Root))
	}
	return SignedIdentity{SigningKey: key, Identity: identity}, nil
}

// LoadSignedMember is LoadSignedService for a request to an installed app.
// A team with no coordination server records no service in its membership
// (id team fetch-cert records none, and only team connect binds one), and
// such a membership is read without one: its reading has no Base, Audience
// or Workspace, and workspace.yaml, which binds another team if any, is not
// required. A membership that records a service is read exactly as
// LoadSignedService reads it. Juan, 23 Dec 2026: a team with no coordination
// server may sign app calls (aweb-aeiz item 7).
func LoadSignedMember(home Home, team string) (SignedService, error) {
	return readService(home, team, true, true)
}

// readService is LoadService's, LoadSignedService's and LoadSignedMember's
// one locked reading; withoutService reads a membership that records no
// service without the home's binding.
func readService(home Home, team string, signed, withoutService bool) (SignedService, error) {
	if home.State != StateStanding {
		return SignedService{}, fmt.Errorf("no standing identity at %s", filepath.ToSlash(home.Root))
	}
	// The binding is read as aw's credential reader reads a home
	// (cli/go/cmd/aw/custody.go:413-433 at 8a93651be7): under the shared side
	// of a lock that every writer of the binding holds exclusively, here the
	// standing home's own lock on standing-home.json (docs/design/aweb-cli.md
	// §3.1), which a reader takes without creating any file. One capture of
	// the credential inputs is taken before the files are loaded and one
	// after, and they must agree: an update that has not completed is never
	// read as a binding, the command that began it completes it, and a home
	// changed while it was read is refused.
	lock, err := lockHomeShared(home)
	if err != nil {
		return SignedService{}, err
	}
	defer lock.Close()
	return readServiceLocked(home, team, signed, withoutService)
}

// readServiceLocked is the coherent reader shared by ordinary readers and
// writers rechecking their selection under the home's exclusive lock.
func readServiceLocked(home Home, team string, signed, withoutService bool) (SignedService, error) {
	before, err := publishedCredentials(home)
	if err != nil {
		return SignedService{}, err
	}
	workspace, base, audience, bindingErr := readBinding(home)
	if bindingErr != nil && !withoutService {
		return SignedService{}, bindingErr
	}

	teams, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
	if err != nil {
		return SignedService{}, fmt.Errorf("read the teams of %s: %w", filepath.ToSlash(home.Root), err)
	}
	if team = strings.TrimSpace(team); team == "" {
		team = strings.TrimSpace(teams.ActiveTeam)
	}
	selected := selectedMembership(teams, team)
	if team == "" || selected == nil {
		return SignedService{}, fmt.Errorf("%s is not a member of team %q", filepath.ToSlash(home.Root), team)
	}
	if withoutService && selected.AwebURL == "" {
		workspace, base, audience = nil, "", ""
	} else if bindingErr != nil {
		return SignedService{}, bindingErr
	} else if selected.AwebURL != base {
		return SignedService{}, fmt.Errorf("the service binding of %s: team %s records another service than workspace.yaml, or none", filepath.ToSlash(home.Root), team)
	}

	registry, identityRegistry, err := Registries(home, team)
	if err != nil {
		return SignedService{}, err
	}
	// The registry spellings as recorded, read in this same locked reading.
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, "identity.yaml"))
	if err != nil {
		return SignedService{}, fmt.Errorf("read the identity of %s: %w", filepath.ToSlash(home.Root), err)
	}
	var read SignedService
	// A certificate issued to another key than the home's is reported with
	// what was read, once the reading is complete: a continuation by a
	// rotated global identity uses it (CertificateKeyMismatchError).
	var mismatch *CertificateKeyMismatchError
	var gone *SigningKeyGoneError
	if signed {
		if read.Certificate, read.SigningKey, err = memberCredentials(home, team, selected); err != nil && !errors.As(err, &mismatch) && !errors.As(err, &gone) {
			return SignedService{}, err
		}
		// With no key to compare, the records must name one member.
		key := read.Certificate.MemberDIDKey
		if gone == nil {
			key = awid.ComputeDIDKey(read.SigningKey.Public().(ed25519.PublicKey))
		}
		if strings.TrimSpace(identity.DID) != key {
			return SignedService{}, fmt.Errorf("the identity recorded in %s is for another key than this home's signing key", filepath.ToSlash(home.Root))
		}
		if read.Chain, err = LoadInstalledChain(home.Root); err != nil {
			return SignedService{}, fmt.Errorf("load the ID chain of %s: %w", filepath.ToSlash(home.Root), err)
		}
		read.Identity = identity
		read.Membership = *selected
		read.Workspace = workspace
	}
	if afterServiceRead != nil {
		afterServiceRead()
	}
	after, err := publishedCredentials(home)
	if err != nil {
		return SignedService{}, err
	}
	if after.State.Current != before.State.Current {
		return SignedService{}, fmt.Errorf("the service binding of %s changed while it was read; run the command again", filepath.ToSlash(home.Root))
	}
	read.Credentials = before.Projection
	read.Service = Service{Base: base, Audience: audience, Registry: registry, IdentityRegistry: identityRegistry,
		Team: team, RecordedIdentityRegistry: identity.RegistryURL, RecordedTeamRegistry: selected.RegistryURL,
		Alias: strings.TrimSpace(selected.Alias)}
	if mismatch != nil {
		return read, mismatch
	}
	if gone != nil {
		return read, gone
	}
	return read, nil
}

// readBinding reads the home's service binding, workspace.yaml's aweb_url,
// and its canonical base and audience.
func readBinding(home Home) (*awconfig.WorktreeWorkspace, string, string, error) {
	workspacePath := filepath.Join(home.Root, "workspace.yaml")
	workspace, err := awconfig.LoadWorktreeWorkspaceFrom(workspacePath)
	if err != nil {
		return nil, "", "", fmt.Errorf("read the service binding of %s: %w", filepath.ToSlash(home.Root), err)
	}
	stored, err := storedAwebURL(workspacePath)
	if err != nil {
		return nil, "", "", err
	}
	// Refusals name the field, never the refused value, which may carry
	// credentials.
	base, audience, err := awid.CanonicalTeamServerURL(stored)
	if err != nil {
		return nil, "", "", fmt.Errorf("the service binding of %s: workspace.yaml aweb_url is not a canonical base: %w", filepath.ToSlash(home.Root), err)
	}
	if stored != workspace.AwebURL {
		return nil, "", "", fmt.Errorf("the service binding of %s: workspace.yaml aweb_url is not stored exactly as its canonical base", filepath.ToSlash(home.Root))
	}
	return workspace, base, audience, nil
}

// memberCredentials reads the certificate membership names, as aw's
// stored-path loader reads it (cli/go/cmd/aw/helpers.go:712-733 at
// 8a93651be7), and the home's signing key, refusing a certificate that is not
// for team or not issued to that key.
func memberCredentials(home Home, team string, membership *awconfig.TeamMembership) (*awid.TeamCertificate, ed25519.PrivateKey, error) {
	certFile, err := awconfig.IdentityHomeStoredPath(awconfig.IdentityHome{Root: home.Root}, membership.CertPath)
	if err != nil {
		return nil, nil, err
	}
	cert, err := awid.LoadTeamCertificate(certFile)
	if err != nil {
		return nil, nil, fmt.Errorf("load team certificate for %s: %w", team, err)
	}
	if strings.TrimSpace(cert.Team) != team {
		return nil, nil, fmt.Errorf("the certificate recorded for team %s is for team %s", team, cert.Team)
	}
	keyFile := filepath.Join(home.Root, "signing.key")
	signingKey, err := awid.LoadSigningKey(keyFile)
	if err != nil {
		err = fmt.Errorf("load signing key: %w", err)
		if keyGoneAt(keyFile) {
			return cert, nil, &SigningKeyGoneError{Cause: err}
		}
		return nil, nil, err
	}
	if didKey := awid.ComputeDIDKey(signingKey.Public().(ed25519.PublicKey)); didKey != cert.MemberDIDKey {
		return cert, signingKey, &CertificateKeyMismatchError{Team: team, Mismatch: awid.TeamCertificateKeyMismatchError{
			SigningDIDKey: didKey, MemberDIDKey: cert.MemberDIDKey, MemberDIDAW: cert.MemberDIDAW,
		}}
	}
	return cert, signingKey, nil
}

// SigningKeyGone reports whether home's signing key is lost (keyGoneAt).
func SigningKeyGone(home Home) bool { return keyGoneAt(filepath.Join(home.Root, "signing.key")) }

// keyGoneAt reports whether there is no signing key at path: no file, or one
// that is read and holds no key. A file that cannot be read says nothing of
// the key: it may be there.
func keyGoneAt(path string) bool {
	data, err := awid.ReadPrivateKeyFile(path)
	if err != nil {
		return errors.Is(err, os.ErrNotExist)
	}
	_, err = awid.ParseSigningKey(data)
	return err != nil
}

// SigningKeyGoneError is a home whose signing key is lost: nothing here can
// sign as its member any more. LoadSignedService returns it with the reading
// but for the key.
type SigningKeyGoneError struct{ Cause error }

func (e *SigningKeyGoneError) Error() string { return e.Cause.Error() }
func (e *SigningKeyGoneError) Unwrap() error { return e.Cause }

// CertificateKeyMismatchError is a team certificate issued to another key than
// the home's signing key, as after a global identity's key rotation. It wraps
// aw's awid.TeamCertificateKeyMismatchError, which aw's continuation reads
// (cli/go/cmd/aw/mail_sender_selection.go:60-87). LoadSignedService returns it
// with the complete reading.
type CertificateKeyMismatchError struct {
	Team     string
	Mismatch awid.TeamCertificateKeyMismatchError
}

func (e *CertificateKeyMismatchError) Error() string {
	return fmt.Sprintf("the certificate recorded for team %s is for another key than this home's (member_did_key %s, signing key %s)", e.Team, e.Mismatch.MemberDIDKey, e.Mismatch.SigningDIDKey)
}

func (e *CertificateKeyMismatchError) Unwrap() error { return &e.Mismatch }

// credentialCaptureWait is aw's custodyCaptureWait: how long a reader waits
// for an update to release the credential lock.
const credentialCaptureWait = 2 * time.Second

// lockHomeShared takes the shared side of the standing home's lock on its
// marker, waiting at most credentialCaptureWait for a writer to finish, as
// aw's reader waits for its credential lock. It opens the existing marker
// only, so a read never creates a file, and a home moved or removed after it
// was resolved is refused, not recreated.
func lockHomeShared(home Home) (io.Closer, error) {
	deadline := time.Now().Add(credentialCaptureWait)
	for {
		lock, err := tryLockExistingShared(filepath.Join(home.Root, MarkerFile))
		if err == nil {
			return lock, nil
		}
		if !errors.Is(err, awconfig.ErrLockUnavailable) || time.Now().After(deadline) {
			return nil, fmt.Errorf("the credentials of %s are being updated: %w", filepath.ToSlash(home.Root), err)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// publishedCredentials captures the home's credential inputs and refuses an
// update that has not completed.
func publishedCredentials(home Home) (*awconfig.CredentialCapture, error) {
	capture, err := awconfig.CaptureCredentials(home.Root)
	if err != nil {
		return nil, fmt.Errorf("read the credentials of %s: %w", filepath.ToSlash(home.Root), err)
	}
	if capture.State.Marker != nil && !capture.State.Committed() {
		return nil, fmt.Errorf("the service binding of %s is mid-update: an interrupted update has not completed; run the same command again to complete it", filepath.ToSlash(home.Root))
	}
	return capture, nil
}

// selectedMembership is the membership in team, or nil.
func selectedMembership(teams *awconfig.TeamState, team string) *awconfig.TeamMembership {
	var selected *awconfig.TeamMembership
	for i := range teams.Memberships {
		if teams.Memberships[i].TeamID == team {
			selected = &teams.Memberships[i]
		}
	}
	return selected
}

// afterServiceRead runs between LoadService's reads and its final check; a
// test sets it to change the home there.
var afterServiceRead func()

// TeamRegistry is the registry a standing home's requests for team (the
// active team when empty) are checked against: identity.yaml's registry_url
// when set, else the team's teams.yaml membership's. Each value must be a
// canonical registry origin, the two must agree when both are set, and the
// result is neither the frozen registry nor none. Refusals name the field,
// never a value that may carry credentials. The service binding's reader
// (LoadService) and the command that writes it (team connect) both use
// this one rule.
//
// The two pins may differ only for a home whose own installed chain (its
// leaf is this home) names a registered identity: the home itself, or a local
// seat's machine above it. The identity's pin then selects where that
// identity's chain and ID statement are read, and the membership's pin, which
// the team's own certificate checks recorded, is the team's registry. A domain string or
// a second URL alone never makes the pins two authorities.
func TeamRegistry(home Home, team string) (string, error) {
	registry, _, err := Registries(home, team)
	return registry, err
}

// Registries is TeamRegistry's team pin and the identity's own pin, which
// are the same pin unless TeamRegistry allows them to differ.
func Registries(home Home, team string) (string, string, error) {
	teams, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
	if err != nil {
		return "", "", fmt.Errorf("read the teams of %s: %w", filepath.ToSlash(home.Root), err)
	}
	if team = strings.TrimSpace(team); team == "" {
		team = strings.TrimSpace(teams.ActiveTeam)
	}
	selected := selectedMembership(teams, team)
	if team == "" || selected == nil {
		return "", "", fmt.Errorf("%s is not a member of team %q", filepath.ToSlash(home.Root), team)
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, "identity.yaml"))
	if err != nil {
		return "", "", fmt.Errorf("read the identity of %s: %w", filepath.ToSlash(home.Root), err)
	}
	registry, err := pinnedRegistry(home, team, identity.RegistryURL, selected.RegistryURL)
	var crossed *crossedRegistryError
	if !errors.As(err, &crossed) {
		return registry, registry, err
	}
	if !chainNamesARegisteredIdentity(home, identity) {
		return "", "", err
	}
	identityRegistry, err := pinnedRegistry(home, team, identity.RegistryURL)
	if err != nil {
		return "", "", err
	}
	if registry, err = pinnedRegistry(home, team, selected.RegistryURL); err != nil {
		return "", "", err
	}
	return registry, identityRegistry, nil
}

// chainNamesARegisteredIdentity reports whether the home's installed chain is
// the home's own and names a registered identity: its leaf is this home (its
// stable ID, or for a local seat its did:key), and its nearest registered
// certificate is that leaf or, for a local seat, its machine above it. Only
// then may a team's registry differ from the identity pin: the team's facts
// are read at the team's registry and the chain at the identity's
// (docs/aweb-sot.md, "Local membership evidence for standing": a local seat
// whose nearest registered identity is its machine at the other registry;
// aweb-adyx.43.3). A chain that is not this home's makes no two authorities.
func chainNamesARegisteredIdentity(home Home, identity *awconfig.WorktreeIdentity) bool {
	bundle, err := LoadInstalledChain(home.Root)
	if err != nil || bundle == nil {
		return false
	}
	chain, err := awid.IDChainFromBundle(bundle)
	if err != nil || !chainIsHome(identity, chain) {
		return false
	}
	_, ok := chain.NearestRegistered()
	return ok
}

// chainIsHome reports whether chain's leaf is identity: its stable ID when it
// has one, otherwise its did:key.
func chainIsHome(identity *awconfig.WorktreeIdentity, chain awid.IDChain) bool {
	if identity == nil {
		return false
	}
	leaf := chain.Leaf().ID()
	if self := strings.TrimSpace(identity.StableID); self != "" {
		return leaf == self
	}
	return leaf != "" && leaf == strings.TrimSpace(identity.DID)
}

// ErrRegisteredByAnother is RegisteredCertificate's refusal of a home's own
// chain whose nearest registered identity is an ancestor of its leaf, as a
// local seat's machine is.
var ErrRegisteredByAnother = errors.New("the nearest registered identity is another identity's")

// RegisteredCertificate is the installed chain's nearest registered
// certificate when it is identity's own. It reports false, with no error,
// when the chain names no registered identity. It refuses a chain whose leaf
// is not this identity, and, with ErrRegisteredByAnother, this identity's own
// chain whose nearest registered identity is an ancestor, such as a local
// seat's machine, whose key alone can read that identity's ID statement.
func RegisteredCertificate(identity *awconfig.WorktreeIdentity, bundle map[string]any) (awid.IDCertificateView, bool, error) {
	if identity == nil || bundle == nil {
		return awid.IDCertificateView{}, false, nil
	}
	chain, err := awid.IDChainFromBundle(bundle)
	if err != nil {
		return awid.IDCertificateView{}, false, err
	}
	nearest, ok := chain.NearestRegistered()
	if !ok {
		return awid.IDCertificateView{}, false, nil
	}
	if !chainIsHome(identity, chain) {
		return awid.IDCertificateView{}, true, fmt.Errorf("the installed chain's leaf %s is not this identity", chain.Leaf().ID())
	}
	if nearest.ID() != strings.TrimSpace(identity.StableID) {
		return awid.IDCertificateView{}, true, fmt.Errorf("this identity's nearest registered identity %s is held by another identity, whose key must read its ID statement: %w", nearest.ID(), ErrRegisteredByAnother)
	}
	return nearest, true, nil
}

// AdmissionRegistry is the registry a certificate for team is admitted from
// into home: TeamRegistry's when home is already a member of team, and
// otherwise, for a seat's first admission, its identity's recorded pin, under
// the same origin checks. No other source (a flag, an inherited
// AWID_REGISTRY_URL, discovery) selects it.
func AdmissionRegistry(home Home, team string) (string, error) {
	teams, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read the teams of %s: %w", filepath.ToSlash(home.Root), err)
	}
	if teams != nil && selectedMembership(teams, team) != nil {
		return TeamRegistry(home, team)
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, "identity.yaml"))
	if err != nil {
		return "", fmt.Errorf("read the identity of %s: %w", filepath.ToSlash(home.Root), err)
	}
	return pinnedRegistry(home, team, identity.RegistryURL)
}

// AdmissionRegistryFor is AdmissionRegistry for a seat whose first admission
// to team is at bound, the registry of a team its caller has verified (a seat
// binding's, checked against its admission receipt): bound while home holds
// no membership of team, under the same origin checks, and otherwise the
// registry home records for team, which must be bound. The seat's chain stays
// pinned at its issuer's registry, which may be another (aweb-adyx.43.3).
func AdmissionRegistryFor(home Home, team, bound string) (string, error) {
	teams, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("read the teams of %s: %w", filepath.ToSlash(home.Root), err)
	}
	if teams != nil && selectedMembership(teams, team) != nil {
		recorded, err := TeamRegistry(home, team)
		if err != nil {
			return "", err
		}
		if bound, err = pinnedRegistry(home, team, bound); err != nil {
			return "", err
		}
		if recorded != bound {
			return "", &crossedRegistryError{root: home.Root, team: team, named: bound, pinned: recorded}
		}
		return recorded, nil
	}
	return pinnedRegistry(home, team, bound)
}

// IdentityRegistry is the home's identity pin, identity.yaml's registry_url,
// under TeamRegistry's origin checks: canonical, set, and not the frozen
// registry. No flag, environment or discovery supplies it.
func IdentityRegistry(home Home) (string, error) {
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, "identity.yaml"))
	if err != nil {
		return "", fmt.Errorf("read the identity of %s: %w", filepath.ToSlash(home.Root), err)
	}
	return pinnedRegistry(home, "", identity.RegistryURL)
}

// pinnedRegistry is the one registry origin the recorded values name for
// team: each canonical, all agreeing, at least one, and not the frozen
// registry. Refusals name the field, never a value that may carry
// credentials.
func pinnedRegistry(home Home, team string, recorded ...string) (string, error) {
	registry := ""
	for _, raw := range recorded {
		if strings.TrimSpace(raw) == "" {
			continue
		}
		origin, err := awid.CanonicalRegistryServerOrigin(raw)
		if err != nil {
			// The registry parser's own error names no credentials, path or
			// query.
			return "", fmt.Errorf("the registry of %s is not a registry origin: %w", filepath.ToSlash(home.Root), err)
		}
		if registry == "" {
			registry = origin
		} else if !awid.SameRegistryOrigin(registry, origin) {
			return "", &crossedRegistryError{root: home.Root, team: team, named: origin, pinned: registry}
		}
	}
	if registry == "" {
		return "", fmt.Errorf("%s records no registry for its identity or team %s", filepath.ToSlash(home.Root), team)
	}
	if registrysel.Frozen(registry) {
		return "", fmt.Errorf("%s is pinned to the frozen registry %s, which a standing identity never uses", filepath.ToSlash(home.Root), registry)
	}
	return registry, nil
}

// CrossedRegistry reports whether err is a home's own records naming two
// registries that disagree: a known conflict, not a read that failed.
func CrossedRegistry(err error) bool {
	var crossed *crossedRegistryError
	return errors.As(err, &crossed)
}

// crossedRegistryError is two recorded registries that disagree.
type crossedRegistryError struct{ root, team, named, pinned string }

func (e *crossedRegistryError) Error() string {
	return fmt.Sprintf("the registry of %s is crossed: team %s names %s, not %s", filepath.ToSlash(e.root), e.team, e.named, e.pinned)
}

// storedAwebURL reads workspace.yaml's aweb_url scalar as stored, through the
// record reader, before any normalization could change it.
func storedAwebURL(path string) (string, error) {
	data, err := readRecord(path, maxWorkspaceBytes)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", filepath.ToSlash(path), err)
	}
	var raw struct {
		AwebURL string `yaml:"aweb_url"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return "", fmt.Errorf("read %s: %w", filepath.ToSlash(path), err)
	}
	return raw.AwebURL, nil
}
