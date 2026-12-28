// Package orgcreate owns only fresh own-domain founding. The namespace
// controller, founder subject and admin-team key remain distinct authorities.
// Hosted account creation and invitations to another person use other owners.
package orgcreate

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/agentinvitation"
	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/localcustody"
	"github.com/awebai/aw/aweb/internal/pathpreflight"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/registryselection"
)

// DefaultFounderRegistry is the hosted registry selected for own-domain
// founding by the approved aweb-adyx.11.1.3 three-journey contract (d092ec9a).
// It is separate from registrysel.FrozenOrigin, the frozen legacy registry.
const DefaultFounderRegistry = "https://api.awdid.org"

// Key inputs are paths to protected signer files, never private bytes in argv.
type Options struct {
	Domain, Name, Home, Directory, Registry        string
	ControllerKey, FounderKey, AdminKey, FounderID string
	// MemberName is the founder's name in the organisation's teams.
	MemberName string
	ProveHuman bool
	// Service is the service named to serve the organisation's teams; the
	// founding only repeats it in the command that finishes it.
	Service string
	// Holder is the origin of the key holder that keeps the organisation's
	// namespace key: the founding then keeps no such key and asks the holder
	// for its acts.
	Holder   string
	Resolver awid.TXTResolver
	Client   *awid.RegistryClient
	// Serve configures the verified founding's teams before selecting the
	// founder. PriorLogin is the hosted selection when the CLI began.
	Serve      func(context.Context, *Result) error
	PriorLogin *personlocal.Selection
	// OwnKey is called before a founding makes its founder's key, with the
	// directory that will hold the keys; an error of it stops there.
	OwnKey          func(directory string) error
	registryDerived bool
	// holder is what Holder said of itself when this call began a founding.
	holder *HolderDescription
}

type DNS struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
type Result struct {
	Status      string `json:"status"`
	Code        string `json:"code"`
	Message     string `json:"message"`
	Domain      string `json:"domain"`
	Name        string `json:"name,omitempty"`
	FounderID   string `json:"founder_id,omitempty"`
	FounderKey  string `json:"founder_key,omitempty"`
	AdminTeamID string `json:"admin_team_id,omitempty"`
	MainTeamID  string `json:"main_team_id,omitempty"`
	// Connected is whether the organisation's creator is connected to its
	// first team's service.
	Connected bool `json:"connected,omitempty"`
	// Service serves an own-domain organisation's teams.
	Service string `json:"service_url,omitempty"`
	// DeliveryOriginCommand sets the namespace's delivery origin to the
	// service's, given when the service serves it and the namespace names none.
	DeliveryOriginCommand string `json:"delivery_origin_command,omitempty"`
	// DeliveryOriginUnchecked is whether the namespace could not be read, so
	// the command is given for the case that it names no origin.
	DeliveryOriginUnchecked bool   `json:"delivery_origin_unchecked,omitempty"`
	Registry                string `json:"registry_url,omitempty"`
	DNS                     DNS    `json:"dns"`
	FinishCommand           string `json:"finish_command"`
	// DefinitionMissing is whether the directory has no aweb-org.yaml, and the
	// organisation has changed since its founding, whose file would undo that.
	DefinitionMissing bool `json:"definition_missing,omitempty"`
	// Directory is the one given to an organisation the person had already,
	// which nothing was made of.
	Directory string `json:"directory,omitempty"`
	// TeamsNotTakenUp is each team made after the founding that the founder is
	// in and whose membership could not be put on this computer, with why.
	TeamsNotTakenUp []TeamNotTakenUp `json:"teams_not_taken_up,omitempty"`
	// KeysDirectory holds an own-domain organisation's keys.
	KeysDirectory string `json:"keys_directory,omitempty"`
	// KeyNotice is what losing the key of the person's ID means, when this
	// call made it theirs.
	KeyNotice string `json:"key_notice,omitempty"`
	// Holder is the key holder that keeps the organisation's namespace key,
	// when one does.
	Holder         string `json:"holder_url,omitempty"`
	ProofRequested bool   `json:"proof_requested"`
	CreationGrade  string `json:"creation_grade"`
	// Public signed artifacts for independent current readback. They carry no
	// signing key or transport credential and do not themselves prove currentness.
	FounderChain     map[string]any                 `json:"founder_chain,omitempty"`
	AdminCertificate *awid.TeamCertificate          `json:"admin_certificate,omitempty"`
	MainCertificate  *awid.TeamCertificate          `json:"main_certificate,omitempty"`
	Organisation     map[string]any                 `json:"organisation,omitempty"`
	Selection        *personlocal.SelectionAdvisory `json:"selection,omitempty"`
	startedHere      bool
}

// TeamNotTakenUp is one team whose membership is not on this computer.
type TeamNotTakenUp struct {
	TeamID string `json:"team_id"`
	Reason string `json:"reason"`
}

type Error struct {
	Code, Message string
	Cause         error
}

// MemberNameInvalid is what an organization create says to a --member-name
// that ValidMemberName refuses, here and at a hosted service (founderauth).
const MemberNameInvalid = "--member-name must start with a lowercase letter or a digit, and hold only lowercase letters, digits, underscores and hyphens."

// ValidMemberName reports whether name can be a founder's name as given. A
// name is lower case as given: the registry refuses another, and the
// founder's address is this name, never a changed one.
func ValidMemberName(name string) bool {
	lower, ok := agentinvitation.GlobalName(name)
	return ok && lower == name
}

// DefinitionConflict is what an organization create says in a directory
// whose aweb-org.yaml is not the one it writes, here and at a hosted service
// (founderauth): the file is kept (the first-run analysis, J14). The bytes
// differ; that does not show the organization is another, as a comment
// added to the same one would differ too (aweb-expert-reviewer's return of
// PR 594, item 1).
const DefinitionConflict = "This directory already holds an aweb-org.yaml that is not the one this command writes, and it is kept as it is. Make an empty directory, go to it, and run the same command there."

func (e *Error) Unwrap() error          { return e.Cause }
func (e *Error) Error() string          { return e.Code + ": " + e.Message }
func refuse(code, message string) error { return &Error{Code: code, Message: message} }

type state struct {
	Version         int    `json:"v"`
	Domain          string `json:"domain"`
	Name            string `json:"name"`
	Registry        string `json:"registry_url"`
	RegistryTrusted bool   `json:"registry_trusted"`
	ControllerKey   string `json:"controller_key_path"`
	// Holder is the key holder that keeps the namespace key; ControllerKey
	// is then empty and ControllerDID is the holder's.
	Holder           string                `json:"holder_url,omitempty"`
	FounderKey       string                `json:"founder_key_path"`
	AdminKey         string                `json:"admin_key_path"`
	ControllerDID    string                `json:"controller_did"`
	FounderDID       string                `json:"founder_did"`
	AdminDID         string                `json:"admin_did"`
	FounderID        string                `json:"founder_id"`
	ProofRequested   bool                  `json:"proof_requested"`
	AdminCertificate *awid.TeamCertificate `json:"admin_certificate"`
	MemberName       string                `json:"member_name"`
	MainDID          string                `json:"main_did"`
	MainCertificate  *awid.TeamCertificate `json:"main_certificate"`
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

// FounderHome is the home of domain's founding by a person in directory: with
// the person's other keys, outside the directory of the organisation's files,
// which are shared. A founding whose home is in directory keeps it.
func FounderHome(directory, domain string) (string, error) {
	inside := filepath.Join(directory, ".aweb-founder", domain)
	if _, err := os.Lstat(inside); err == nil {
		return inside, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return personFounderHome(domain)
}

func personFounderHome(domain string) (string, error) {
	return awconfig.PathInUserState("founder", domain)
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
		if o.Home, err = FounderHome(o.Directory, o.Domain); err != nil {
			return o, err
		}
	}
	o.Home, err = filepath.Abs(o.Home)
	if err != nil {
		return o, err
	}
	if o.MemberName != "" && !ValidMemberName(o.MemberName) {
		return o, refuse("member_name_invalid", MemberNameInvalid)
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
	// Only a lock that another call holds is founding_in_progress, which a
	// caller may wait for and retry. A lock file that cannot be opened or
	// locked for another reason is that error, with its path.
	lock, err := take(lockPath)
	if errors.Is(err, awconfig.ErrLockUnavailable) {
		return nil, nil, refuse("founding_in_progress", "Another call owns this founder setup; retry the same command when it finishes.")
	}
	if err != nil {
		// An open's error already names the file: the message names it once.
		var pathErr *os.PathError
		if errors.As(err, &pathErr) && pathErr.Path == lockPath {
			err = fmt.Errorf("%s: %w", pathErr.Op, pathErr.Err)
		}
		return nil, nil, fmt.Errorf("founder lock %s: %w", lockPath, err)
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
	op.keysHere()
	if err := requireModernRegistry(s.Registry); err != nil {
		finish()
		return nil, nil, err
	}
	if s.Version != 1 || s.Domain != o.Domain || (o.Registry != "" && o.Registry != s.Registry) {
		finish()
		return nil, nil, refuse("founder_setup_conflict", "This home retains another domain or registry; use its original command and home.")
	}
	if o.Holder != "" && (o.Holder != s.Holder || o.holder == nil || o.holder.Controller != s.ControllerDID || o.holder.Registry != s.Registry) {
		finish()
		return nil, nil, refuse("founder_setup_conflict", "This home retains a founding with another key holder or key, or with its own namespace key; use its original command and home.")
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
	if o.MemberName != "" && o.MemberName != s.MemberName {
		finish()
		return nil, nil, refuse("founder_setup_conflict", "This founding is already set up with another --member-name; run it again without one.")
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

// keysHere has a founding whose home is not where it was made, such as one
// restored from a backup, use the keys in it. What uses a key checks that it
// is the founding's.
func (op *operation) keysHere() {
	for name, kept := range map[string]*string{"controller": &op.state.ControllerKey, "founder": &op.state.FounderKey, "admin": &op.state.AdminKey} {
		here := filepath.Join(op.home, name+".key")
		if _, err := os.Lstat(here); err == nil && filepath.Base(*kept) == name+".key" {
			*kept = here
		}
	}
}

func (op *operation) initial(prepare bool) (*state, error) {
	o := op.options
	s := &state{Version: 1, Domain: o.Domain, Registry: o.Registry, RegistryTrusted: !o.registryDerived, ProofRequested: o.ProveHuman}
	if s.Registry == "" {
		s.Registry = DefaultFounderRegistry
	}
	if o.Holder != "" {
		// The key holder keeps the namespace key and names the registry it
		// uses; DNS is checked to name both before anything is asked of it.
		if o.holder == nil || o.ControllerKey != "" {
			return nil, refuse("founder_signer_conflict", "With --holder the organisation's key is the key holder's: supply no --controller-key.")
		}
		if o.holder.Domain != o.Domain {
			return nil, refuse("holder_domain_conflict", "The key holder at "+o.Holder+" keeps the key of "+o.holder.Domain+", not of "+o.Domain+".")
		}
		if o.Registry != "" && o.Registry != o.holder.Registry {
			return nil, refuse("holder_registry_conflict", "The key holder at "+o.Holder+" uses the registry "+o.holder.Registry+", not "+o.Registry+".")
		}
		s.Holder, s.ControllerDID, s.Registry = o.Holder, o.holder.Controller, o.holder.Registry
		s.RegistryTrusted = o.Registry != ""
	}
	paths := []*string{&s.ControllerKey, &s.FounderKey, &s.AdminKey}
	inputs := []string{o.ControllerKey, o.FounderKey, o.AdminKey}
	names := []string{"controller", "founder", "admin"}
	if prepare && o.FounderKey == "" && o.OwnKey != nil {
		if _, err := os.Lstat(filepath.Join(op.home, "founder.key")); errors.Is(err, os.ErrNotExist) {
			if err := o.OwnKey(op.home); err != nil {
				return nil, err
			}
		}
	}
	for i, target := range paths {
		if i == 0 && s.Holder != "" {
			continue
		}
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
		if i == 0 && s.Holder != "" {
			continue
		}
		k, err := loadKey(*p)
		if err != nil {
			return nil, err
		}
		keys[i] = k
	}
	if s.Holder == "" {
		s.ControllerDID = did(keys[0])
	}
	s.FounderDID = did(keys[1])
	s.AdminDID = did(keys[2])
	s.FounderID = awid.ComputeStableID(keys[1].Public().(ed25519.PublicKey))
	if o.FounderID != "" && o.FounderID != s.FounderID {
		return nil, refuse("founder_id_conflict", "The supplied fresh founder ID does not match its initial key.")
	}
	main, err := op.mainKey()
	if err != nil {
		return nil, err
	}
	defer clear(main)
	s.MainDID = did(main)
	roles := map[string]bool{s.ControllerDID: true, s.FounderDID: true, s.AdminDID: true, s.MainDID: true}
	if len(roles) != 4 {
		return nil, refuse("signer_roles_conflict", "The namespace, the founder and each team must use distinct keys.")
	}
	s.MemberName = o.MemberName
	if s.MemberName == "" {
		s.MemberName = accountMemberName()
	}
	// The founder's name is their address in the organisation and their name
	// in each of its teams (docs/id-certificates.md: a person's address is
	// registered when their ID is issued, and admission carries it).
	member := awid.TeamCertificateFields{MemberDIDKey: s.FounderDID, MemberDIDAW: s.FounderID, MemberAddress: s.Domain + "/" + s.MemberName, Alias: s.MemberName, IdentityScope: "global"}
	member.Team = "admin:" + s.Domain
	if s.AdminCertificate, err = awid.SignTeamCertificate(keys[2], member); err != nil {
		return nil, err
	}
	member.Team = awid.BuildTeamID(s.Domain, MainTeam)
	if s.MainCertificate, err = awid.SignTeamCertificate(main, member); err != nil {
		return nil, err
	}
	if s.Holder != "" {
		// The holder signs the record when it publishes it.
		return s, nil
	}
	record := InitialOrganisationRecord(s.Domain, s.Registry, true)
	s.Organisation, err = awid.SignOrganisationRecord(record, s.Domain, s.Registry, keys[0])
	if err != nil {
		return nil, err
	}
	return s, nil
}

// InitialOrganisationRecord is the definition an organisation starts with,
// shared by local-controller issuance and the hosted child's public readback:
// its admin team and its first one, or, when main is false, as one founded
// before there was a first team, its admin team alone.
func InitialOrganisationRecord(domain, registry string, main bool) map[string]any {
	teams := []any{}
	for _, name := range firstTeams(main) {
		teams = append(teams, map[string]any{"team_id": awid.BuildTeamID(domain, name), "machine_ids": []any{}, "permanent_agents": []any{}, "operations": []any{}})
	}
	return map[string]any{"v": 1, "domain": domain, "issuer": registry, "definition_commit": nil, "every_agent_answers_to_a_person": true, "admin_team_id": "admin:" + domain, "teams": teams}
}

// Definition is the aweb-org.yaml of InitialOrganisationRecord's
// organisation. Its first team offers the soul that ships with aweb.
// Unlike the file of somebody who joins, it says that the organisation's
// computers report their agents.
func Definition(name, domain string, main bool) []byte {
	file := definition(name, domain, "")
	if main {
		file = TeamDefinition(name, domain, MainTeam)
	}
	return WithReports(file)
}

// WithReports is file, a definition that this package wrote without it, with
// report-agents and report-automations.
func WithReports(file []byte) []byte {
	return bytes.Replace(file, []byte("\nteams:\n"), []byte("\n"+reportAgentsLine+reportAutomationsLine+"teams:\n"), 1)
}

// reportAgentsLine is the switch that docs/agent-state.md describes.
const reportAgentsLine = `  # Each computer of the organization tells the service of an agent's team, and so
  # the team's members, which agents run on it, whether they work, and when. It
  # sends nothing that they write and no names of files. false, or no line: nothing
  # is sent. It holds once this file is applied.
  report-agents: true
`

// reportAutomationsLine is the switch that docs/automation-runs.md describes,
// off until an administrator takes the sign away: an aweb before 0.1.12 refuses
// a file that has the line, whatever it says. The comment names all that is
// sent: what goes beyond it needs a line of its own again.
const reportAutomationsLine = `  # Turn this on to share each team's automation details with its members.
  # Computers report to the team's service. Members can see automation names,
  # schedules, run times, triggers and results. They can also see the owner,
  # the soul's name and description, the tool used and the commit.
  # This includes the full names of watched repositories and links to pull requests.
  # To turn it on, remove the # in front of the line. While it is off, no new
  # automation details are sent; runs that were reported stay visible for up to
  # 90 days. It needs report-agents: true. An aweb before 0.1.12 cannot read a
  # file in which this line is turned on: update every computer first.
  # report-automations: true
`

// Generations is definition, a file as Definition or WithReports writes it, and
// what older awebs wrote in its place: 0.1.11 without report-automations, and
// those before it without report-agents too.
func Generations(definition []byte) [][]byte {
	of0111 := bytes.Replace(definition, []byte(reportAutomationsLine), nil, 1)
	return [][]byte{definition, of0111, bytes.Replace(of0111, []byte(reportAgentsLine), nil, 1)}
}

// IsDefinition is whether held is definition as any aweb wrote it.
func IsDefinition(held, definition []byte) bool {
	return slices.ContainsFunc(Generations(definition), func(one []byte) bool { return bytes.Equal(held, one) })
}

// TeamDefinition is the aweb-org.yaml of somebody in an organisation's team:
// it names the admin team, and theirs, which offers the soul that ships
// with aweb.
func TeamDefinition(name, domain, team string) []byte {
	return TeamsDefinition(name, domain, team)
}

// TeamsDefinition is TeamDefinition for each of teams, in their order.
func TeamsDefinition(name, domain string, teams ...string) []byte {
	lines := ""
	for _, team := range teams {
		lines += "  " + team + ": {souls: [" + FirstSoul + "]}\n"
	}
	return definition(name, domain, lines)
}

func definition(name, domain, teams string) []byte {
	teams = "  admin: {}\n" + teams
	return []byte("# " + name + "\norganization: " + domain + "\nrepositories: []\npackages: {}\ndefaults:\n  capabilities: []\nrules:\n  every-agent-answers-to-a-person: true\nteams:\n" + teams)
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
	for i, p := range []string{s.ControllerKey, s.FounderKey, s.AdminKey} {
		if i == 0 && s.Holder != "" {
			// The namespace key is the holder's: nothing here signs with it.
			keys = append(keys, nil)
			continue
		}
		key, err := loadKey(p)
		if err != nil {
			for _, k := range keys {
				clear(k)
			}
			return nil, err
		}
		keys = append(keys, key)
	}
	wants := []string{s.ControllerDID, s.FounderDID, s.AdminDID}
	main, err := standinghome.LoadTeamKey(op.home, s.Domain, MainTeam)
	if err == nil {
		err = protected(standinghome.TeamKeyPath(op.home, s.Domain, MainTeam), false)
	}
	if err != nil {
		for _, k := range append(keys, main) {
			clear(k)
		}
		return nil, err
	}
	keys, wants = append(keys, main), append(wants, s.MainDID)
	for i, want := range wants {
		if keys[i] != nil && did(keys[i]) != want {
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
	finish := "aweb org create --root-domain " + s.Domain + " " + name
	if usual, err := personFounderHome(s.Domain); err != nil || op.home != usual {
		finish += " --home " + shellQuote(op.home)
	}
	if s.ProofRequested {
		finish += " --prove-human"
	}
	if op.options.Service != "" {
		finish += " --service " + shellQuote(op.options.Service)
	}
	return Result{Status: "pending", Code: code, Message: message, Domain: s.Domain, Name: s.Name, FounderID: s.FounderID, FounderKey: s.FounderDID, AdminTeamID: "admin:" + s.Domain, Registry: s.Registry, DNS: DNS{Name: awid.AWIDTXTName(s.Domain), Value: fmt.Sprintf("awid=v1; controller=%s; registry=%s;", s.ControllerDID, s.Registry)}, FinishCommand: finish, KeysDirectory: op.home, Holder: s.Holder, ProofRequested: s.ProofRequested, CreationGrade: "unproved", FounderChain: s.Chain, AdminCertificate: s.AdminCertificate, MainTeamID: op.mainTeamID(), MainCertificate: s.MainCertificate, Organisation: s.Organisation}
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
	answer, err := create(ctx, o)
	if err != nil || answer.Status != "created" {
		return answer, err
	}
	if o.Serve != nil {
		if err := o.Serve(ctx, &answer); err != nil {
			return answer, err
		}
	}
	if err := ctx.Err(); err != nil {
		return answer, err
	}
	p, err := OpenFounderPerson(ctx, answer.KeysDirectory, answer.Domain)
	if err != nil {
		return answer, err
	}
	defer p.Close()
	if p.ID != answer.FounderID || p.DIDKey != answer.FounderKey || p.Registry != answer.Registry {
		return answer, refuse("founder_setup_invalid", "The verified founder changed before selection. Select the original founder explicitly.")
	}
	var priorLogin *personlocal.Selection
	if answer.startedHere {
		priorLogin = o.PriorLogin
	}
	selection := personlocal.Selection{Version: 1, Kind: "founder", ID: p.ID, Home: answer.KeysDirectory, Domain: p.Domain, Registry: p.Registry}
	answer.Selection, err = personlocal.SelectFounderForCompletion(ctx, selection, priorLogin)
	if answer.Selection != nil {
		answer.Message += " " + answer.Selection.Message
	}
	return answer, err
}

func create(ctx context.Context, o Options) (Result, error) {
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
				// A direct create takes its registry from DNS or --registry
				// (aweb-cli.md §3): a record that names none selects nothing.
				if authority.RegistryURL == "" {
					return Result{}, refuse("registry_required", "The _awid record for "+checked.Domain+" names no registry. Publish an explicit registry= origin, or supply --registry; keep DNS consistent with it.")
				}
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
	startedHere := !s.WritesStarted
	answer, err := op.finish(ctx, client, authority, keys, result)
	answer.startedHere = startedHere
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
	definition := Definition(s.Name, s.Domain, true)
	definitionPath := filepath.Join(op.options.Directory, "aweb-org.yaml")
	if err := pathpreflight.PreflightFile(definitionPath, "organisation definition", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return result, err
	}
	if raw, err := os.ReadFile(definitionPath); err == nil && !s.Completed && !IsDefinition(raw, definition) {
		return result, refuse("definition_conflict", DefinitionConflict)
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
	holder := op.asker(keys[1], false)
	if absent(err) {
		if holder != nil {
			if _, err = holder.act(ctx, map[string]any{"operation": "namespace_register"}); err == nil {
				ns, _, err = c.GetNamespaceAt(ctx, s.Registry, s.Domain)
			}
		} else {
			ns, err = c.RegisterNamespaceAt(ctx, s.Registry, s.Domain, s.ControllerDID, keys[0])
		}
		if err != nil {
			return result, err
		}
		if err := op.namespace(ns); err != nil {
			return result, err
		}
	}
	if s.Chain == nil {
		store := awconfig.IDIssuanceFileStore{Dir: filepath.Join(op.home, "id-issuance")}
		issued, err := store.EntryForSubject(s.FounderID)
		if err != nil {
			return result, err
		}
		if holder != nil {
			// The holder signs the founder's certificate once and answers
			// the same bytes again.
			answer, err := holder.act(ctx, map[string]any{"operation": "founder_certificate"})
			if err != nil {
				return result, err
			}
			s.Chain = map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": []any{answer["certificate"]}}
		} else if issued != nil {
			s.Chain = map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": []any{issued.Signed}}
		} else {
			s.Chain, err = awid.IssueIDChild(store, awid.IDChild{ID: s.FounderID, Domain: s.Domain, Parent: map[string]any{"kind": "namespace", "id": s.Domain}, Kind: "human"}, nil, op.status(c).NamespaceEvidence(ctx, s.Domain), awid.KeySigner(keys[0]), time.Now())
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
	// An absent head is a supported first registration. A different existing
	// head is a contradiction, never permission to re-parent or replace it.
	if err := op.currentFounder(ctx, c); err != nil {
		var missing *unregisteredFounder
		if !errors.As(err, &missing) {
			return result, err
		}
		err := c.RegisterIdentitySigned(ctx, s.Registry, s.FounderDID, s.FounderID, awid.KeySigner(keys[1]))
		var already *awid.AlreadyRegisteredError
		if errors.As(err, &already) {
			if already.ExistingDIDKey != s.FounderDID {
				return result, refuse("founder_key_conflict", "The registered founder key differs; no replacement was attempted.")
			}
		} else if err != nil {
			return result, err
		}
		if _, err := c.RegisterIDCertificateAt(ctx, s.Registry, s.Chain, awid.KeySigner(keys[1]), nil, nil); err != nil {
			return result, err
		}
	}
	// The order is the ID, its address read back, then admission with the
	// address: no membership of a person exists without it.
	if err := op.founderAddress(ctx, c); err != nil {
		if !absent(err) {
			return result, err
		}
		if holder != nil {
			_, err = holder.act(ctx, map[string]any{"operation": "founder_address", "name": op.memberName()})
		} else {
			_, err = c.RegisterAddressAt(ctx, s.Registry, s.Domain, op.memberName(), s.FounderID, s.FounderDID, keys[0])
		}
		if err != nil {
			return result, err
		}
		if err := op.founderAddress(ctx, c); err != nil {
			return result, err
		}
	}
	for _, team := range op.teams() {
		if err := op.establish(ctx, c, authority, team, keys); err != nil {
			return result, err
		}
	}
	if len(ns.OrganisationRecord) == 0 && holder != nil {
		record := InitialOrganisationRecord(s.Domain, s.Registry, true)
		if err := holder.PublishRecord(ctx, record); err != nil {
			return result, err
		}
	} else if len(ns.OrganisationRecord) == 0 {
		if _, err := c.CreateOrganisationRecordAt(ctx, s.Registry, s.Domain, s.Organisation, keys[0]); err != nil {
			return result, err
		}
	}
	if holder != nil && s.Organisation == nil {
		// Retain the record as the holder signed it: the founding's original
		// from now on, as a local founding's is from the start.
		if s.Organisation, err = op.publishedByHolder(ctx, c, InitialOrganisationRecord(s.Domain, s.Registry, true)); err != nil {
			return result, err
		}
		if err := op.save(); err != nil {
			return result, err
		}
	}
	// Success is decided by one read of it all, now that all is written, and
	// not by what the writes answered.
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
	if err := op.founderAddress(ctx, c); err != nil {
		return result, err
	}
	for _, team := range op.teams() {
		keyAct, err := c.GetTeamKeyAct(ctx, s.Registry, s.Domain, team.name)
		if err != nil {
			return result, err
		}
		if err := op.teamAct(current, team, keyAct); err != nil {
			return result, err
		}
		if err := op.currentMembership(ctx, c, team, keys[1]); err != nil {
			return result, err
		}
	}
	raw, err := os.ReadFile(definitionPath)
	switch {
	case errors.Is(err, os.ErrNotExist) && s.Completed && !op.recordIsFirst(ns):
		result.DefinitionMissing = true
	case errors.Is(err, os.ErrNotExist):
		if err := atomicfile.WriteExclusive(definitionPath, definition, 0644); err != nil {
			return result, err
		}
	case err != nil:
		return result, err
	case !s.Completed && !IsDefinition(raw, definition):
		return result, refuse("definition_conflict", "The target definition changed during founding; it was not overwritten.")
	}
	takenUp := s.Completed
	s.Completed = true
	if err := op.save(); err != nil {
		return result, err
	}
	if _, err := personlocal.Publish(s.FounderID, s.Domain, s.FounderDID, s.Registry, awconfig.HumanPathRoot, s.Chain, nil); err != nil {
		return result, err
	}
	// The first team is the one the founder acts in from now on.
	for _, team := range op.teams() {
		if err := personlocal.InstallMembership(s.FounderID, s.Domain, s.FounderDID, s.Registry, s.Registry, team.id, s.Chain, team.certificate, team.name == MainTeam); err != nil {
			return result, err
		}
	}
	if takenUp {
		if result.TeamsNotTakenUp, err = op.takeUpOtherTeams(ctx, c, keys[1]); err != nil {
			return result, err
		}
	}
	result.FounderChain = s.Chain
	result.Status = "created"
	result.Code = "organisation_ready"
	result.Message = "Organisation, current founder and initial memberships verified. The founder is domain-vouched; no independent human-presence evidence was obtained."
	return result, nil
}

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

// signedRecord is the organisation's public record, signed by its namespace
// key.
func (op *operation) signedRecord(ns *awid.RegistryNamespace) (map[string]any, error) {
	signed, err := awid.DecodeOrganisationRecord(ns.OrganisationRecord)
	if err != nil {
		return nil, refuse("organisation_record_conflict", "The public organisation record is absent or malformed; no replacement was attempted.")
	}
	if err := awid.VerifyOrganisationRecord(signed, op.state.Domain, op.state.Registry, op.state.ControllerDID); err != nil {
		return nil, err
	}
	return signed, nil
}

// record checks the organisation's public record: the one this founding made
// until it is complete, and then whichever its controller has signed since.
func (op *operation) record(ns *awid.RegistryNamespace) error {
	if _, err := op.signedRecord(ns); err != nil {
		return err
	}
	if !op.state.Completed && !op.recordIsFirst(ns) {
		return refuse("organisation_already_founded", "The current organisation differs from this founding original; no replacement was attempted.")
	}
	return nil
}

// recordIsFirst is whether the organisation's record is the one its founding
// made.
func (op *operation) recordIsFirst(ns *awid.RegistryNamespace) bool {
	signed, err := awid.DecodeOrganisationRecord(ns.OrganisationRecord)
	if err != nil {
		return false
	}
	if s := op.state; s.Holder != "" && s.Organisation == nil {
		// The holder signs the first record, whose signature record checked.
		return equal(signed["record"], InitialOrganisationRecord(s.Domain, s.Registry, true))
	}
	return equal(signed, op.state.Organisation)
}
func (op *operation) checkArtifacts(keys []ed25519.PrivateKey) error {
	s := op.state
	for _, team := range op.teams() {
		cert := team.certificate
		if cert == nil || cert.Team != team.id || cert.TeamDIDKey != team.did || cert.MemberDIDKey != s.FounderDID || cert.MemberDIDAW != s.FounderID || cert.MemberAddress != s.Domain+"/"+op.memberName() || cert.Alias != op.memberName() || cert.IdentityScope != "global" {
			return refuse("founder_setup_invalid", "The retained initial "+team.name+" certificate changed; restore the original setup.")
		}
		if err := awid.VerifyTeamCertificate(cert, keys[team.key].Public().(ed25519.PublicKey)); err != nil {
			return err
		}
	}
	if s.Holder != "" && s.Organisation == nil {
		// The holder has not published the record yet.
		return nil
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

// founderAddress reads the founder's address at the registry: the
// organisation's domain and the founder's name, bound to the founder's ID and
// current key. An address that is not registered is the registry's 404; one
// bound to another identity is a conflict, never replaced.
func (op *operation) founderAddress(ctx context.Context, c *awid.RegistryClient) error {
	s := op.state
	address, _, err := c.GetNamespaceAddressAt(ctx, s.Registry, s.Domain, op.memberName())
	if err != nil {
		return err
	}
	if address.DIDAW != s.FounderID || address.CurrentDIDKey != s.FounderDID {
		return refuse("founder_address_conflict", "The address "+s.Domain+"/"+op.memberName()+" is registered to another identity; the founder was not admitted. Choose another name with --member-name in a fresh founding.")
	}
	return nil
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
	return nil
}
func (op *operation) teamAct(authority awid.DomainAuthority, team foundedTeam, record *awid.TeamKeyActRecord) error {
	s := op.state
	controller, err := awid.IDNamespaceControllerOf(s.Domain, authority, nil)
	if err != nil {
		return err
	}
	if controller != s.ControllerDID || record == nil || record.TeamID != team.id || record.TeamDIDKey != team.did || record.SignerDIDKey != controller {
		return refuse(team.name+"_team_conflict", "The existing "+team.name+" team or its key belongs to another founding original; it was not replaced.")
	}
	act, err := awid.VerifyTeamKeyAct(*record, s.Domain, team.name, team.did)
	if err != nil {
		return err
	}
	if act.Operation != "create_team" || act.SignerDIDKey != controller {
		return refuse(team.name+"_team_conflict", "The "+team.name+" team no longer has this original creation authority; it was not recreated.")
	}
	return nil
}
func (op *operation) currentMembership(ctx context.Context, c *awid.RegistryClient, team foundedTeam, key ed25519.PrivateKey) error {
	s := op.state
	// The fetch checks the certificate's current status itself.
	cert, err := c.FetchTeamCertificate(ctx, s.Registry, s.Domain, team.name, team.certificate.CertificateID, key)
	if err != nil {
		return err
	}
	if !equal(cert, team.certificate) {
		return refuse(team.name+"_certificate_conflict", "The registered "+team.name+" certificate differs from the retained original; it was not replaced.")
	}
	return nil
}

// checkAdmission protects initial admission, without freezing the team's
// future roster. A current original is still freshly verified with its exact
// signature/subject and status by currentMembership before any success.
func (op *operation) checkAdmission(team foundedTeam, original *awid.TeamCertificateStatus, roster []awid.RegistryCertificate) error {
	s := op.state
	if original != nil {
		if original.TeamID != team.id || original.TeamDIDKey != team.did || original.Status != "active" {
			return refuse(team.name+"_membership_not_current", "The original "+team.name+" membership is no longer current; it was not recreated.")
		}
		return nil
	}
	for _, member := range roster {
		if member.CertificateID != team.certificate.CertificateID || member.MemberDIDKey != s.FounderDID || member.MemberDIDAW != s.FounderID {
			return refuse(team.name+"_team_already_in_use", "The initial "+team.name+" team already admits another member; the founder was not added to it.")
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
