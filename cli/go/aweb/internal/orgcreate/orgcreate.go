// Package orgcreate owns only fresh own-domain founding. The namespace
// controller, founder subject and admin-team key remain distinct authorities.
// Hosted account creation and invitations to another person use other owners.
package orgcreate

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/localcustody"
	"github.com/awebai/aw/aweb/internal/pathpreflight"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/registryoperations"
	"github.com/awebai/aw/aweb/registryselection"
)

// DefaultFounderRegistry is the hosted registry selected for own-domain
// founding by the approved aweb-adyx.11.1.3 three-journey contract (d092ec9a).
// It is separate from awid.DefaultAWIDRegistryURL, the frozen legacy registry.
const DefaultFounderRegistry = "https://api.awdid.org"

// Key inputs are paths to protected signer files, never private bytes in argv.
type Options struct {
	Domain, Name, Home, Directory, Registry        string
	ControllerKey, FounderKey, AdminKey, FounderID string
	ProveHuman                                     bool
	Resolver                                       awid.TXTResolver
	Client                                         *awid.RegistryClient
	registryDerived                                bool
}

type DNS struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
type Result struct {
	Status         string `json:"status"`
	Code           string `json:"code"`
	Message        string `json:"message"`
	Domain         string `json:"domain"`
	Name           string `json:"name,omitempty"`
	FounderID      string `json:"founder_id,omitempty"`
	FounderKey     string `json:"founder_key,omitempty"`
	AdminTeamID    string `json:"admin_team_id,omitempty"`
	Registry       string `json:"registry_url,omitempty"`
	DNS            DNS    `json:"dns"`
	FinishCommand  string `json:"finish_command"`
	ProofRequested bool   `json:"proof_requested"`
	CreationGrade  string `json:"creation_grade"`
	// Public signed artifacts for independent current readback. They carry no
	// signing key or transport credential and do not themselves prove currentness.
	FounderChain     map[string]any                 `json:"founder_chain,omitempty"`
	AdminCertificate *awid.TeamCertificate          `json:"admin_certificate,omitempty"`
	Organisation     map[string]any                 `json:"organisation,omitempty"`
	Selection        *personlocal.SelectionAdvisory `json:"selection,omitempty"`
}

type Error struct {
	Code, Message string
	Cause         error
}

func (e *Error) Unwrap() error          { return e.Cause }
func (e *Error) Error() string          { return e.Code + ": " + e.Message }
func refuse(code, message string) error { return &Error{Code: code, Message: message} }

type state struct {
	Version          int                   `json:"v"`
	Domain           string                `json:"domain"`
	Name             string                `json:"name"`
	Registry         string                `json:"registry_url"`
	RegistryTrusted  bool                  `json:"registry_trusted"`
	ControllerKey    string                `json:"controller_key_path"`
	FounderKey       string                `json:"founder_key_path"`
	AdminKey         string                `json:"admin_key_path"`
	ControllerDID    string                `json:"controller_did"`
	FounderDID       string                `json:"founder_did"`
	AdminDID         string                `json:"admin_did"`
	FounderID        string                `json:"founder_id"`
	ProofRequested   bool                  `json:"proof_requested"`
	AdminCertificate *awid.TeamCertificate `json:"admin_certificate"`
	Chain            map[string]any        `json:"chain"`
	Organisation     map[string]any        `json:"organisation"`
	WritesStarted    bool                  `json:"writes_started"`
	Completed        bool                  `json:"completed"`
}

type operation struct {
	options Options
	state   *state
	home    string
	store   awconfig.RecoveryFile
}

// ResolveOptions validates and resolves local targets without creating state.
func ResolveOptions(o Options) (Options, error) {
	o.Domain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(o.Domain), "."))
	label := regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	if len(o.Domain) > 253 || !strings.Contains(o.Domain, ".") {
		return o, refuse("root_domain_invalid", "Supply the exact DNS domain with --root-domain.")
	}
	for _, part := range strings.Split(o.Domain, ".") {
		if !label.MatchString(part) {
			return o, refuse("root_domain_invalid", "Supply a canonical DNS domain with --root-domain.")
		}
	}
	if o.Name != "" && !regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,127}$`).MatchString(o.Name) {
		return o, refuse("organisation_name_invalid", "NAME must be a lowercase organisation name, using letters, digits and hyphens.")
	}
	if o.Directory == "" {
		var err error
		o.Directory, err = os.Getwd()
		if err != nil {
			return o, err
		}
	}
	var err error
	o.Directory, err = filepath.Abs(o.Directory)
	if err != nil {
		return o, err
	}
	if o.Home == "" {
		o.Home = filepath.Join(o.Directory, ".aweb-founder", o.Domain)
	}
	o.Home, err = filepath.Abs(o.Home)
	if err != nil {
		return o, err
	}
	if o.Registry != "" {
		o.Registry, err = awid.CanonicalRegistryServerOrigin(o.Registry)
		if err != nil {
			return o, err
		}
		if err := requireModernRegistry(o.Registry); err != nil {
			return o, err
		}
	}
	return o, nil
}

func protected(path string, directory bool) error {
	err := localcustody.Check(path, directory)
	var custody *localcustody.Error
	if errors.As(err, &custody) {
		return &Error{Code: custody.Code, Message: custody.Message, Cause: err}
	}
	return err
}

func begin(o Options, prepare bool) (*operation, func(), error) {
	return beginUnder(o, prepare, false)
}

// beginUnder is begin, or with signing the opening of a completed founding
// by a command that only signs with it: it changes nothing retained, so it
// runs beside others that only sign.
func beginUnder(o Options, prepare, signing bool) (*operation, func(), error) {
	var err error
	o, err = ResolveOptions(o)
	if err != nil {
		return nil, nil, err
	}
	if err := protectGitCustody(o.Home); err != nil {
		return nil, nil, err
	}
	if err := pathpreflight.PreflightDir(o.Home, "founder home", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return nil, nil, err
	}
	if err := os.MkdirAll(o.Home, 0700); err != nil {
		return nil, nil, err
	}
	if err := protected(o.Home, true); err != nil {
		return nil, nil, err
	}
	lockPath := filepath.Join(o.Home, "founder.lock")
	if err := pathpreflight.PreflightFile(lockPath, "founder lock", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return nil, nil, err
	}
	take := awconfig.TryLockExclusive
	if signing {
		take = awconfig.TryLockShared
	}
	lock, err := take(lockPath)
	if err != nil {
		return nil, nil, refuse("founding_in_progress", "Another call owns this founder setup; retry the same command when it finishes.")
	}
	finish := func() { _ = lock.Close() }
	op := &operation{options: o, home: o.Home, store: awconfig.RecoveryFile{Home: awconfig.IdentityHome{Root: o.Home, Source: awconfig.IdentityHomeFlag}, Name: "founder.json"}}
	raw, err := op.store.ReadBounded(131072)
	if errors.Is(err, os.ErrNotExist) && !signing {
		op.state, err = op.initial(prepare)
		if err == nil {
			err = op.save()
		}
	} else if err == nil {
		if err = protected(filepath.Join(o.Home, "founder.json"), false); err == nil {
			_, err = awid.DecodeJSONObject(raw) // duplicate-member rejection, before struct decoding
		}
		if err == nil {
			d := json.NewDecoder(strings.NewReader(string(raw)))
			d.UseNumber()
			d.DisallowUnknownFields()
			op.state = &state{}
			err = d.Decode(op.state)
		}
	}
	if err != nil {
		finish()
		return nil, nil, err
	}
	s := op.state
	if err := requireModernRegistry(s.Registry); err != nil {
		finish()
		return nil, nil, err
	}
	if s.Version != 1 || s.Domain != o.Domain || (o.Registry != "" && o.Registry != s.Registry) {
		finish()
		return nil, nil, refuse("founder_setup_conflict", "This home retains another domain or registry; use its original command and home.")
	}
	for _, pair := range [][2]string{{o.ControllerKey, s.ControllerKey}, {o.FounderKey, s.FounderKey}, {o.AdminKey, s.AdminKey}} {
		if pair[0] != "" {
			p, _ := filepath.Abs(pair[0])
			if p != pair[1] {
				finish()
				return nil, nil, refuse("founder_setup_conflict", "A supplied signer differs from the retained original; restore the original signer reference.")
			}
		}
	}
	if o.FounderID != "" && o.FounderID != s.FounderID {
		finish()
		return nil, nil, refuse("founder_setup_conflict", "The founder ID differs from the retained original.")
	}
	if o.Name != "" && s.Name != "" && s.Name != o.Name {
		finish()
		return nil, nil, refuse("organisation_name_conflict", "This home already retains a different organisation name; resume that name.")
	}
	if o.ProveHuman && !s.ProofRequested {
		if s.WritesStarted || s.Completed {
			finish()
			return nil, nil, refuse("creation_proof_too_late", "This founding already started without creation proof; later enrollment cannot be backdated.")
		}
		s.ProofRequested = true
		err = op.save()
	}
	if err != nil {
		finish()
		return nil, nil, err
	}
	return op, finish, nil
}

func (op *operation) initial(prepare bool) (*state, error) {
	o := op.options
	s := &state{Version: 1, Domain: o.Domain, Registry: o.Registry, RegistryTrusted: !o.registryDerived, ProofRequested: o.ProveHuman}
	if s.Registry == "" {
		s.Registry = DefaultFounderRegistry
	}
	paths := []*string{&s.ControllerKey, &s.FounderKey, &s.AdminKey}
	inputs := []string{o.ControllerKey, o.FounderKey, o.AdminKey}
	names := []string{"controller", "founder", "admin"}
	for i, target := range paths {
		if inputs[i] == "" && !prepare {
			return nil, refuse("founder_signer_missing", "Supply --controller-key, --founder-key and --admin-key protected file references, or first run aweb org prepare --root-domain "+o.Domain+".")
		}
		if inputs[i] != "" {
			p, err := filepath.Abs(inputs[i])
			if err != nil {
				return nil, err
			}
			*target = p
		} else {
			*target = filepath.Join(op.home, names[i]+".key")
		}
		if _, err := os.Lstat(*target); errors.Is(err, os.ErrNotExist) && prepare && inputs[i] == "" {
			_, key, e := awid.GenerateKeypair()
			if e != nil {
				return nil, e
			}
			err = awid.SaveSigningKeyExclusive(*target, key)
			clear(key)
			if err != nil {
				return nil, err
			}
		}
	}
	keys := make([]ed25519.PrivateKey, 3)
	defer func() {
		for _, k := range keys {
			clear(k)
		}
	}()
	for i, p := range []*string{&s.ControllerKey, &s.FounderKey, &s.AdminKey} {
		k, err := loadKey(*p)
		if err != nil {
			return nil, err
		}
		keys[i] = k
	}
	s.ControllerDID = did(keys[0])
	s.FounderDID = did(keys[1])
	s.AdminDID = did(keys[2])
	s.FounderID = awid.ComputeStableID(keys[1].Public().(ed25519.PublicKey))
	if o.FounderID != "" && o.FounderID != s.FounderID {
		return nil, refuse("founder_id_conflict", "The supplied fresh founder ID does not match its initial key.")
	}
	if s.ControllerDID == s.FounderDID || s.ControllerDID == s.AdminDID || s.FounderDID == s.AdminDID {
		return nil, refuse("signer_roles_conflict", "Namespace, founder and admin team must use three distinct keys.")
	}
	var err error
	s.AdminCertificate, err = awid.SignTeamCertificate(keys[2], awid.TeamCertificateFields{Team: "admin:" + s.Domain, MemberDIDKey: s.FounderDID, MemberDIDAW: s.FounderID, Alias: "founder", IdentityScope: "global"})
	if err != nil {
		return nil, err
	}
	record := InitialOrganisationRecord(s.Domain, s.Registry)
	s.Organisation, err = awid.SignOrganisationRecord(record, s.Domain, s.Registry, keys[0])
	if err != nil {
		return nil, err
	}
	return s, nil
}

// InitialOrganisationRecord is the public admin-only founding definition,
// shared by local-controller issuance and the hosted child's public readback.
func InitialOrganisationRecord(domain, registry string) map[string]any {
	return map[string]any{"v": 1, "domain": domain, "issuer": registry, "definition_commit": nil, "every_agent_answers_to_a_person": true, "admin_team_id": "admin:" + domain, "teams": []any{map[string]any{"team_id": "admin:" + domain, "machine_ids": []any{}, "permanent_agents": []any{}, "operations": []any{}}}}
}

func Definition(name, domain string) []byte {
	return []byte("# " + name + "\norganization: " + domain + "\nrepositories: []\npackages: {}\ndefaults:\n  capabilities: []\nrules:\n  every-agent-answers-to-a-person: true\nteams:\n  admin: {}\n")
}

func loadKey(path string) (ed25519.PrivateKey, error) {
	if err := protected(path, false); err != nil {
		return nil, err
	}
	return awid.LoadSigningKey(path)
}
func did(key ed25519.PrivateKey) string { return awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)) }
func (op *operation) save() error {
	raw, err := json.Marshal(op.state)
	if err != nil {
		return err
	}
	return op.store.Write(raw)
}
func (op *operation) keys() ([]ed25519.PrivateKey, error) {
	s := op.state
	keys := []ed25519.PrivateKey{}
	for _, p := range []string{s.ControllerKey, s.FounderKey, s.AdminKey} {
		key, err := loadKey(p)
		if err != nil {
			for _, k := range keys {
				clear(k)
			}
			return nil, err
		}
		keys = append(keys, key)
	}
	for i, want := range []string{s.ControllerDID, s.FounderDID, s.AdminDID} {
		if did(keys[i]) != want {
			for _, k := range keys {
				clear(k)
			}
			return nil, refuse("founder_key_changed", "A retained signer changed; restore the original protected key.")
		}
	}
	return keys, nil
}

func (op *operation) result(code, message string) Result {
	s := op.state
	name := s.Name
	if name == "" {
		name = "NAME"
	}
	finish := "aweb org create --root-domain " + s.Domain + " " + name + " --home " + shellQuote(op.home)
	if s.ProofRequested {
		finish += " --prove-human"
	}
	return Result{Status: "pending", Code: code, Message: message, Domain: s.Domain, Name: s.Name, FounderID: s.FounderID, FounderKey: s.FounderDID, AdminTeamID: "admin:" + s.Domain, Registry: s.Registry, DNS: DNS{Name: awid.AWIDTXTName(s.Domain), Value: fmt.Sprintf("awid=v1; controller=%s; registry=%s;", s.ControllerDID, s.Registry)}, FinishCommand: finish, ProofRequested: s.ProofRequested, CreationGrade: "unproved", FounderChain: s.Chain, AdminCertificate: s.AdminCertificate, Organisation: s.Organisation}
}
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'" }

// Prepare is strictly local, even when DNS and registry happen to be available.
// No organisation name is inferred or retained by preparation.
func Prepare(o Options) (Result, error) {
	o.Name = ""
	op, done, err := begin(o, true)
	if err != nil {
		return Result{}, err
	}
	defer done()
	keys, err := op.keys()
	if err != nil {
		return Result{}, err
	}
	for _, k := range keys {
		clear(k)
	}
	return op.result("dns_pending", "Publish this exact TXT record, then supply NAME (the organisation name) in the finish command."), nil
}

func Create(ctx context.Context, o Options) (Result, error) {
	if strings.TrimSpace(o.Name) == "" {
		return Result{}, refuse("organisation_name_required", "Supply NAME, the organisation name: aweb org create --root-domain DOMAIN NAME.")
	}
	if o.Registry == "" && o.ControllerKey != "" && o.FounderKey != "" && o.AdminKey != "" {
		checked, err := ResolveOptions(o)
		if err != nil {
			return Result{}, err
		}
		if _, err := os.Lstat(filepath.Join(checked.Home, "founder.json")); errors.Is(err, os.ErrNotExist) {
			authority, e := awid.DiscoverAuthoritativeRegistry(ctx, o.Resolver, checked.Domain)
			if e != nil {
				return Result{}, fmt.Errorf("discover the direct creation registry: %w", e)
			}
			if authority.ControllerDID != "" {
				if err := requireModernRegistry(authority.RegistryURL); err != nil {
					return Result{}, err
				}
				o.Registry = authority.RegistryURL
				o.registryDerived = true
			}
		}
	}
	op, done, err := begin(o, false)
	if err != nil {
		return Result{}, err
	}
	defer done()
	keys, err := op.keys()
	if err != nil {
		return Result{}, err
	}
	defer func() {
		for _, k := range keys {
			clear(k)
		}
	}()
	s := op.state
	if s.Name == "" {
		s.Name = o.Name
		if err := op.save(); err != nil {
			return Result{}, err
		}
	}
	result := op.result("dns_pending", "DNS is not ready; publish the retained TXT record and run the finish command again.")
	resolver := o.Resolver
	if resolver == nil {
		resolver = &awid.NetTXTResolver{}
	}
	authority, err := awid.DiscoverAuthoritativeRegistry(ctx, resolver, s.Domain)
	if err != nil {
		return result, fmt.Errorf("check DNS (original setup retained): %w", err)
	}
	if authority.ControllerDID == "" {
		return result, nil
	}
	authority, err = op.checkedAuthority(ctx)
	if err != nil {
		return result, err
	}
	if s.ProofRequested {
		result.Code = "proof_unavailable"
		result.Message = "No supported founder creation-proof producer is configured; this exact request remains proof-requested and nothing is registered."
		return result, refuse(result.Code, result.Message)
	}
	client := o.Client
	if client == nil {
		client = awid.NewAWIDRegistryClient(nil, resolver)
	}
	if s.RegistryTrusted || (o.Registry != "" && !o.registryDerived) {
		if err := client.TrustRegistryOrigin(s.Registry); err != nil {
			return result, err
		}
	}
	answer, err := op.finish(ctx, client, authority, keys, result)
	// Even a lost-answer result carries the original public leaf already
	// retained during this invocation, so recovery can compare exact bytes.
	answer.FounderChain = s.Chain
	if err != nil {
		var conflict *awid.RegistryError
		if errors.As(err, &conflict) && conflict.StatusCode == 409 {
			code := "founding_conflict"
			if conflict.Code == "organisation_already_founded" {
				code = conflict.Code
			}
			return answer, &Error{Code: code, Message: "The registry refused a conflicting founding write; retry this same retained original to reconcile it. Registry code: " + conflict.Code, Cause: err}
		}
	}
	return answer, err
}

// The local intent owns every future wire operand before its first send.
func (op *operation) finish(ctx context.Context, c *awid.RegistryClient, authority awid.DomainAuthority, keys []ed25519.PrivateKey, result Result) (Result, error) {
	s := op.state
	if err := op.checkArtifacts(keys); err != nil {
		return result, err
	}
	definition := Definition(s.Name, s.Domain)
	definitionPath := filepath.Join(op.options.Directory, "aweb-org.yaml")
	if err := pathpreflight.PreflightFile(definitionPath, "organisation definition", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return result, err
	}
	if raw, err := os.ReadFile(definitionPath); err == nil && !bytesEqual(raw, definition) {
		return result, refuse("definition_conflict", "aweb-org.yaml already holds another definition; keep it unchanged and choose a fresh target directory.")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return result, err
	}
	ns, _, err := c.GetNamespaceAt(ctx, s.Registry, s.Domain)
	if err != nil && !absent(err) {
		return result, err
	}
	if ns != nil && err == nil {
		if err := op.namespace(ns); err != nil {
			return result, err
		}
		if len(ns.OrganisationRecord) > 0 && !s.WritesStarted {
			return result, refuse("organisation_already_founded", "This domain already has an organisation; use its existing membership. No new founder was admitted.")
		}
		if len(ns.OrganisationRecord) > 0 {
			if err := op.record(ns); err != nil {
				return result, err
			}
		}
	}
	// Keep this before any public write. A response lost after a send cannot
	// turn a later invocation into a fresh first-founder attempt.
	if !s.WritesStarted {
		s.WritesStarted = true
		if err := op.save(); err != nil {
			return result, err
		}
	}
	if absent(err) {
		if _, err := c.RegisterNamespaceAt(ctx, s.Registry, s.Domain, s.ControllerDID, keys[0]); err != nil {
			return result, err
		}
	}
	ns, _, err = c.GetNamespaceAt(ctx, s.Registry, s.Domain)
	if err != nil {
		return result, err
	}
	if err := op.namespace(ns); err != nil {
		return result, err
	}
	if len(ns.OrganisationRecord) > 0 {
		if err := op.record(ns); err != nil {
			return result, err
		}
	}
	status := op.status(c)
	if s.Chain == nil {
		store := awconfig.IDIssuanceFileStore{Dir: filepath.Join(op.home, "id-issuance")}
		issued, err := store.EntryForSubject(s.FounderID)
		if err != nil {
			return result, err
		}
		if issued != nil {
			s.Chain = map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": []any{issued.Signed}}
		} else {
			s.Chain, err = awid.IssueIDChild(store, awid.IDChild{ID: s.FounderID, Domain: s.Domain, Parent: map[string]any{"kind": "namespace", "id": s.Domain}, Kind: "human"}, nil, status.NamespaceEvidence(ctx, s.Domain), awid.KeySigner(keys[0]), time.Now())
			if err != nil {
				return result, err
			}
		}
		if err := op.save(); err != nil {
			return result, err
		}
	}
	if err := op.checkChain(); err != nil {
		return result, err
	}
	resolved, err := c.ResolveKeyAt(ctx, s.Registry, s.FounderID)
	if absent(err) {
		if err := c.RegisterIdentitySigned(ctx, s.Registry, s.FounderDID, s.FounderID, awid.KeySigner(keys[1])); err != nil {
			return result, err
		}
	} else if err != nil {
		return result, err
	} else if resolved.CurrentDIDKey != s.FounderDID {
		return result, refuse("founder_key_conflict", "The registered founder key differs; no replacement was attempted.")
	}
	// An absent head is a supported first registration. A different existing
	// head is a contradiction, never permission to re-parent or replace it.
	if err := op.currentFounder(ctx, c); err != nil {
		var missing *unregisteredFounder
		if !errors.As(err, &missing) {
			return result, err
		}
		if _, err := c.RegisterIDCertificateAt(ctx, s.Registry, s.Chain, awid.KeySigner(keys[1]), nil, nil); err != nil {
			return result, err
		}
		if err := op.currentFounder(ctx, c); err != nil {
			return result, err
		}
	}
	keyAct, err := c.GetTeamKeyAct(ctx, s.Registry, s.Domain, "admin")
	if absent(err) {
		if _, err := registryoperations.CreateTeam(ctx, op.options.Resolver, s.Registry, s.Domain, "admin", s.Name+" administrators", s.AdminDID, keys[0]); err != nil {
			return result, fmt.Errorf("create initial admin team: %w", err)
		}
		keyAct, err = c.GetTeamKeyAct(ctx, s.Registry, s.Domain, "admin")
	}
	if err != nil {
		return result, err
	}
	if err := op.adminAct(c, ctx, authority, keyAct); err != nil {
		return result, err
	}
	roster, err := c.ListCertificates(ctx, s.Registry, s.Domain, "admin", true, keys[2])
	if err != nil {
		return result, err
	}
	registered, err := c.GetTeamCertificateStatus(ctx, s.Registry, s.Domain, "admin", s.AdminCertificate.CertificateID)
	if err != nil && !absent(err) {
		return result, err
	}
	if absent(err) {
		registered = nil
	}
	if err := op.checkAdminAdmission(registered, roster); err != nil {
		return result, err
	}
	if registered == nil {
		// Only an absent original needs the competing-first-founder ceiling.
		// A live original is reverified below; ordinary later admins are allowed.
		if err := c.RegisterCertificate(ctx, s.Registry, s.Domain, "admin", s.AdminCertificate, keys[2]); err != nil {
			return result, err
		}
	}
	if err := op.currentMembership(ctx, c, keys[1]); err != nil {
		return result, err
	}
	ns, _, err = c.GetNamespaceAt(ctx, s.Registry, s.Domain)
	if err != nil {
		return result, err
	}
	if err := op.namespace(ns); err != nil {
		return result, err
	}
	if len(ns.OrganisationRecord) == 0 {
		if _, err := c.CreateOrganisationRecordAt(ctx, s.Registry, s.Domain, s.Organisation, keys[0]); err != nil {
			return result, err
		}
	} else if err := op.record(ns); err != nil {
		return result, err
	}
	// Success uses fresh independently pinned evidence, not a stored receipt.
	current, err := op.checkedAuthority(ctx)
	if err != nil {
		return result, err
	}
	ns, _, err = c.GetNamespaceAt(ctx, s.Registry, s.Domain)
	if err != nil {
		return result, err
	}
	if err := op.namespace(ns); err != nil {
		return result, err
	}
	if err := op.record(ns); err != nil {
		return result, err
	}
	if err := op.currentFounder(ctx, c); err != nil {
		return result, err
	}
	keyAct, err = c.GetTeamKeyAct(ctx, s.Registry, s.Domain, "admin")
	if err != nil {
		return result, err
	}
	if err := op.adminAct(c, ctx, current, keyAct); err != nil {
		return result, err
	}
	if err := op.currentMembership(ctx, c, keys[1]); err != nil {
		return result, err
	}
	if raw, err := os.ReadFile(definitionPath); errors.Is(err, os.ErrNotExist) {
		if err := atomicfile.WriteExclusive(definitionPath, definition, 0644); err != nil {
			return result, err
		}
	} else if err != nil {
		return result, err
	} else if !bytesEqual(raw, definition) {
		return result, refuse("definition_conflict", "The target definition changed during founding; it was not overwritten.")
	}
	s.Completed = true
	if err := op.save(); err != nil {
		return result, err
	}
	if _, err := personlocal.Publish(s.FounderID, s.Domain, s.FounderDID, s.Registry, awconfig.HumanPathRoot, s.Chain, nil); err != nil {
		return result, err
	}
	if err := personlocal.InstallMembership(s.FounderID, s.Domain, s.FounderDID, s.Registry, s.Registry, "admin:"+s.Domain, s.Chain, s.AdminCertificate); err != nil {
		return result, err
	}
	if err := op.currentFounder(ctx, c); err != nil {
		return result, err
	}
	if err := op.currentMembership(ctx, c, keys[1]); err != nil {
		return result, err
	}
	if err := personlocal.CheckInstalledMembership(s.FounderID, s.Domain, s.FounderDID, s.Registry, s.Registry, "admin:"+s.Domain, s.Chain, s.AdminCertificate); err != nil {
		return result, err
	}
	selection, err := personlocal.SelectForCompletion(personlocal.Selection{Version: 1, Kind: "founder", ID: s.FounderID, Home: op.home, Domain: s.Domain, Registry: s.Registry})
	if err != nil {
		return result, err
	}
	result.Selection = selection
	result.FounderChain = s.Chain
	result.Status = "created"
	result.Code = "organisation_ready"
	result.Message = "Organisation, current founder and initial admin membership verified. The founder is domain-vouched; no independent human-presence evidence was obtained."
	if selection != nil {
		result.Message += " " + selection.Message
	}
	return result, nil
}

func bytesEqual(a, b []byte) bool { return string(a) == string(b) }
func absent(err error) bool {
	var e *awid.RegistryError
	return errors.As(err, &e) && e.StatusCode == 404
}
func equal(a, b any) bool {
	x, e := awid.CanonicalJSONValue(a)
	y, f := awid.CanonicalJSONValue(b)
	return e == nil && f == nil && x == y
}
func (op *operation) namespace(ns *awid.RegistryNamespace) error {
	if ns == nil || ns.Domain != op.state.Domain || ns.ControllerDID != op.state.ControllerDID {
		return refuse("namespace_controller_conflict", "The namespace is owned by another controller; no takeover or replacement was attempted.")
	}
	return nil
}
func (op *operation) record(ns *awid.RegistryNamespace) error {
	signed, err := awid.DecodeOrganisationRecord(ns.OrganisationRecord)
	if err != nil {
		return refuse("organisation_record_conflict", "The public organisation record is absent or malformed; no replacement was attempted.")
	}
	if err := awid.VerifyOrganisationRecord(signed, op.state.Domain, op.state.Registry, op.state.ControllerDID); err != nil {
		return err
	}
	if !equal(signed, op.state.Organisation) {
		return refuse("organisation_already_founded", "The current organisation differs from this founding original; no replacement was attempted.")
	}
	return nil
}
func (op *operation) checkArtifacts(keys []ed25519.PrivateKey) error {
	s := op.state
	cert := s.AdminCertificate
	if cert == nil || cert.Team != "admin:"+s.Domain || cert.TeamDIDKey != s.AdminDID || cert.MemberDIDKey != s.FounderDID || cert.MemberDIDAW != s.FounderID || cert.Alias != "founder" || cert.IdentityScope != "global" {
		return refuse("founder_setup_invalid", "The retained initial admin certificate changed; restore the original setup.")
	}
	if err := awid.VerifyTeamCertificate(cert, keys[2].Public().(ed25519.PublicKey)); err != nil {
		return err
	}
	return awid.VerifyOrganisationRecord(s.Organisation, s.Domain, s.Registry, s.ControllerDID)
}
func (op *operation) checkChain() error {
	s := op.state
	chain, err := awid.IDChainFromBundle(s.Chain)
	if err != nil {
		return err
	}
	certs, _ := s.Chain["certificates"].([]any)
	if len(certs) != 1 {
		return refuse("founder_setup_invalid", "The retained founder chain is not the original namespace-issued leaf.")
	}
	leaf := chain.Leaf()
	fields, _ := certs[0].(map[string]any)
	if leaf.ID() != s.FounderID || leaf.Domain() != s.Domain || leaf.Kind() != "human" || !equal(leaf.Parent().Fields(), map[string]any{"kind": "namespace", "id": s.Domain}) {
		return refuse("founder_setup_invalid", "The retained founder leaf differs from this original.")
	}
	return awid.VerifyIDCertificate(fields, s.ControllerDID)
}
func (op *operation) status(c *awid.RegistryClient) *awid.IDStatusClient {
	status := awid.NewIDStatusClient(c, op.options.Resolver)
	status.Route = func(ctx context.Context, domain string) (string, error) {
		_, err := op.checkedAuthority(ctx)
		if err != nil {
			return "", err
		}
		return op.state.Registry, nil
	}
	return status
}

type unregisteredFounder struct{}

func (*unregisteredFounder) Error() string { return "the founder certificate is not registered" }
func (op *operation) currentFounder(ctx context.Context, c *awid.RegistryClient) error {
	s := op.state
	subject := awid.IDChainSubject{ID: s.FounderID, DIDKey: s.FounderDID}
	evidence := op.status(c).IDChainEvidence(ctx, s.Chain, subject, s.Domain)
	head, err := awid.RegisteredIDHead(evidence, s.Domain, s.FounderID)
	if err != nil {
		verdict := awid.CheckIDChain(s.Chain, subject, evidence, s.Domain)
		if verdict.Refusal == awid.IDRefusalUnregisteredIdentity {
			return &unregisteredFounder{}
		}
		return fmt.Errorf("verify founder registration: %w", err)
	}
	chain, err := awid.IDChainFromBundle(s.Chain)
	if err != nil {
		return err
	}
	want, err := chain.Leaf().CertificateID()
	if err != nil {
		return err
	}
	if head != want {
		return refuse("founder_certificate_conflict", "The founder has another current certificate; it was not replaced.")
	}
	verdict := awid.VerifyIDChain(s.Chain, subject, evidence, s.Domain)
	if verdict.IdentityValid == nil || !*verdict.IdentityValid || verdict.Kind == nil || *verdict.Kind != "human" {
		return refuse("founder_not_current", "The exact original founder is not currently valid; restore current authority before retrying.")
	}
	resolution, err := c.ResolveKeyAt(ctx, s.Registry, s.FounderID)
	if err != nil {
		return err
	}
	if resolution.CurrentDIDKey != s.FounderDID {
		return refuse("founder_key_conflict", "The founder's current registered key changed; it was not replaced.")
	}
	return nil
}
func (op *operation) adminAct(c *awid.RegistryClient, ctx context.Context, authority awid.DomainAuthority, record *awid.TeamKeyActRecord) error {
	s := op.state
	controller, err := c.IDNamespaceController(ctx, s.Domain, s.Registry, authority)
	if err != nil {
		return err
	}
	if controller != s.ControllerDID || record == nil || record.TeamID != "admin:"+s.Domain || record.TeamDIDKey != s.AdminDID || record.SignerDIDKey != controller {
		return refuse("admin_team_conflict", "The existing admin team/key belongs to another founding original; it was not replaced.")
	}
	act, err := awid.VerifyTeamKeyAct(*record, s.Domain, "admin", s.AdminDID)
	if err != nil {
		return err
	}
	if act.Operation != "create_team" || act.SignerDIDKey != controller {
		return refuse("admin_team_conflict", "The admin team no longer has this original creation authority; it was not recreated.")
	}
	return nil
}
func (op *operation) currentMembership(ctx context.Context, c *awid.RegistryClient, key ed25519.PrivateKey) error {
	s := op.state
	cert, err := c.FetchTeamCertificate(ctx, s.Registry, s.Domain, "admin", s.AdminCertificate.CertificateID, key)
	if err != nil {
		return err
	}
	if !equal(cert, s.AdminCertificate) {
		return refuse("admin_certificate_conflict", "The registered admin certificate differs from the retained original; it was not replaced.")
	}
	return c.CheckCurrentTeamCertificate(ctx, awid.CurrentTeamCertificateCheck{RegistryURL: s.Registry, Certificate: cert})
}

// checkAdminAdmission protects initial admission, without freezing the team's
// future roster. A current original is still freshly verified with its exact
// signature/subject and status by currentMembership before any success.
func (op *operation) checkAdminAdmission(original *awid.TeamCertificateStatus, roster []awid.RegistryCertificate) error {
	s := op.state
	if original != nil {
		if original.TeamID != "admin:"+s.Domain || original.TeamDIDKey != s.AdminDID || original.Status != "active" {
			return refuse("admin_membership_not_current", "The original admin membership is no longer current; it was not recreated.")
		}
		return nil
	}
	for _, member := range roster {
		if member.CertificateID != s.AdminCertificate.CertificateID || member.MemberDIDKey != s.FounderDID || member.MemberDIDAW != s.FounderID {
			return refuse("admin_team_already_in_use", "The initial admin team already admits another member; no additional first admin was created.")
		}
	}
	return nil
}

// The actual policy owner is aweb/internal/registrysel. The public bridge keeps
// both frontends on its omitted-field/pin rule; discovery never selects frozen.
func requireModernRegistry(origin string) error {
	if registryselection.Frozen(origin) {
		return &Error{Code: "registry_frozen", Message: "The frozen registry cannot found a new-line organisation. Publish an explicit registry= origin or supply --registry for the modern selected pin; keep DNS consistent with it.", Cause: &registryselection.FrozenRegistryError{Origin: origin}}
	}
	return nil
}
func (op *operation) checkedAuthority(ctx context.Context) (awid.DomainAuthority, error) {
	s := op.state
	if err := requireModernRegistry(s.Registry); err != nil {
		return awid.DomainAuthority{}, err
	}
	authority, err := registryselection.CheckPin(ctx, op.options.Resolver, s.Domain, s.Registry)
	if err != nil {
		var frozen *registryselection.FrozenRegistryError
		var mismatch *registryselection.RegistryMismatchError
		if errors.As(err, &frozen) {
			return awid.DomainAuthority{}, &Error{Code: "registry_frozen", Message: "DNS names the frozen registry; publish registry= with the selected modern registry before retrying.", Cause: err}
		}
		if errors.As(err, &mismatch) {
			return awid.DomainAuthority{}, &Error{Code: "dns_authority_conflict", Message: "DNS names another registry; restore the retained record. No fallback was attempted.", Cause: err}
		}
		return awid.DomainAuthority{}, err
	}
	if authority.Inherited || authority.ControllerDID != s.ControllerDID {
		return awid.DomainAuthority{}, refuse("dns_authority_conflict", "DNS names another controller; restore the retained record. No takeover was attempted.")
	}
	return authority, nil
}
