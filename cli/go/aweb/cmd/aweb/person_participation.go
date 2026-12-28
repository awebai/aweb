package main

// A self-held person on this machine connects to their team's service and
// mails as themselves: aw's human participation (cmd/aw/human_participation.go
// at 8a93651be7) for its certificate installation, connect and the four mail
// commands, approved by Juan for the native client on 5 December 2026
// (aweb-adyx.11.2.4). The person's key stays in their keychain, encrypted under
// their passphrase; each command unlocks it once at a terminal, describes
// every signature, and wipes it on any exit (humanSigningSession). The person
// is not a standing home: their membership is kept in their own record
// (awconfig.HumanRecordDir), and no standing home is selected or written.
// aw's app, manifest and team-auth participation is not carried. The
// person's encryption keys are derived from their signing key in the same
// unlock (person_keys.go), so their mail is encrypted and nothing more is
// kept.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/personmembership"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

const (
	personSelectorsRequired = "--human and --human-domain are both required"
	personHomeConflict      = "--human conflicts with --identity-home, AWEB_STANDING_IDENTITY_HOME or AWEB_IDENTITY_HOME; select one principal"
)

// personRequested reports whether cmd's --human or --human-domain was given,
// even empty.
func personRequested(cmd *cobra.Command) bool {
	return cmd.Flags().Changed("human") || cmd.Flags().Changed("human-domain")
}

// addPersonFlags gives cmd the person selectors.
func addPersonFlags(cmd *cobra.Command, human, humanDomain *string, use string) {
	cmd.Flags().StringVar(human, "human", "", use+" as this person (did:aw), signed in on this machine")
	cmd.Flags().StringVar(humanDomain, "human-domain", "", "The person's domain, with --human")
}

// selectPerson is the person --human and --human-domain name, at this
// terminal. Both selectors are required, and no home may be selected beside
// them: neither an explicit --identity-home nor an ambient home variable, the
// standing client's or aw's. It reads nothing.
func selectPerson(cmd *cobra.Command, human, humanDomain string) (*personSelection, error) {
	if strings.TrimSpace(human) == "" || strings.TrimSpace(humanDomain) == "" {
		return nil, usage(personSelectorsRequired)
	}
	if flag := cmd.Flag("identity-home"); flag != nil && flag.Changed {
		return nil, usage(personHomeConflict)
	}
	for _, name := range []string{standinghome.EnvVar, "AWEB_IDENTITY_HOME"} {
		if strings.TrimSpace(os.Getenv(name)) != "" {
			return nil, usage(personHomeConflict)
		}
	}
	p := &personSelection{ID: human, Domain: humanDomain, Show: cmd.ErrOrStderr()}
	personAt(p)
	return p, nil
}

// selectedOrNamedPerson is selectPerson for a command only a person runs:
// with neither selector given it is signedInPerson.
func selectedOrNamedPerson(cmd *cobra.Command, human, humanDomain string) (*personSelection, error) {
	if personRequested(cmd) {
		return selectPerson(cmd, human, humanDomain)
	}
	selection, err := personlocal.Selected()
	if err != nil {
		return nil, err
	}
	return signedInPerson(cmd, selection)
}

// signedInPerson is the person selection names, when nobody named them. No
// home may be selected, by flag, by environment or by the working directory:
// a home signs as itself. They must be at the terminal, whatever their
// custody, and not in a recognised agent runtime (humanAtTerminal).
func signedInPerson(cmd *cobra.Command, selection personlocal.Selection) (*personSelection, error) {
	home, err := resolveHome(cmd)
	if err != nil {
		return nil, err
	}
	if !noHome(home) {
		return nil, agentSelectedHere(cmd, home)
	}
	p, err := selectPerson(cmd, selection.ID, selection.Domain)
	if err != nil {
		return nil, err
	}
	if err := p.Terminal(); err != nil {
		return nil, err
	}
	return p, nil
}

// actingPerson is the person who acts in a command that a home runs too: the
// one --human and --human-domain name, or, with nothing selected, the one
// signed in on this machine. It is nil where a home acts: the command takes
// no person, a home is or may be selected, nobody is signed in, or no person
// is at a terminal, as in an agent runtime. What refuses a home is left to
// the home's own selection to say.
func actingPerson(cmd *cobra.Command) (*personSelection, error) {
	if personRequested(cmd) {
		return selectPerson(cmd, cmd.Flag("human").Value.String(), cmd.Flag("human-domain").Value.String())
	}
	if cmd.Flag("human") == nil {
		return nil, nil
	}
	if home, err := resolveHome(cmd); err != nil || !noHome(home) {
		return nil, nil
	}
	selection, err := personlocal.Selected()
	if errors.Is(err, personlocal.ErrNoSelection) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	p, err := selectPerson(cmd, selection.ID, selection.Domain)
	if err != nil {
		return nil, err
	}
	if p.Terminal() != nil {
		return nil, nil
	}
	return p, nil
}

// agentSelectedHere refuses what a person does, where a home is selected, with
// the way out.
func agentSelectedHere(cmd *cobra.Command, home standinghome.Home) error {
	named := ""
	if cmd.Flag("human") != nil {
		named = ", or name the person with --human and --human-domain"
	}
	return usage("an agent's identity is selected here (%s); run this in another directory%s", home.Root, named)
}

// noHome reports whether nothing selected home: it is the working
// directory's default, absent or empty.
func noHome(home standinghome.Home) bool {
	return home.Source == standinghome.SourceDefault && home.State == standinghome.StateFresh
}

// personAt gives a selected person this machine's keychain, the controlling
// terminal's passphrase prompt and the check that a person is at that
// terminal (humanAtTerminal); a test gives its own.
var personAt = func(p *personSelection) {
	p.Keychain, p.Prompt, p.Terminal = awconfig.HumanKeychain{}, awid.TerminalPassphrasePrompt(), humanAtTerminal
}

// actingVerb is what cmd does as the one it says it acts as.
func actingVerb(cmd *cobra.Command) string {
	switch cmd.Name() {
	case "send", "send-and-wait", "send-and-leave", "extend-wait", "reply", "ask", "answer", "answered", "withdraw", "resolve", "reopen", "state":
		return "Sending"
	}
	return "Reading"
}

// newPersonMessaging is the mail client of the person p, for cmd's team (the record's active team when
// --team is not given), as aw's humanParticipation.client builds it
// (cmd/aw/human_participation.go:261-284): their installed and connected
// membership, signed through the command's one signing session with their
// chain, at the service recorded for the membership, with the standing
// client's trust pins and resolvers at the membership's team registry and the
// person's own registry. It has no home, and
// reads encrypted mail with the person's derived keys. It says on stderr who the mail is sent or read as.
// The caller closes it.
func newPersonMessaging(ctx context.Context, cmd *cobra.Command, p *personSelection) (messaging, error) {
	m, err := personMessaging(ctx, p, selectedTeam(cmd), cmd.CommandPath())
	if err != nil {
		return messaging{}, err
	}
	if err := writeActingAs(cmd.ErrOrStderr(), actingVerb(cmd), m.Service); err != nil {
		m.Close()
		return messaging{}, err
	}
	m.person.told = true
	return m, nil
}

// writeActingAs says in one line as whom, in which team and where the command
// acts.
func writeActingAs(w io.Writer, verb string, s standinghome.Service) error {
	_, err := fmt.Fprintf(w, "%s as %s in %s, at %s.\n", verb, termtext.Line(s.Alias), s.Team, s.Base)
	return err
}

// personMessaging is newPersonMessaging's client for the selected person p,
// for team (the record's active team when empty), its signatures described
// as operation until the command describes them otherwise.
func personMessaging(ctx context.Context, p *personSelection, team, operation string) (messaging, error) {
	id := strings.TrimSpace(p.ID)
	personDomain := awconfig.NormalizeDomain(p.Domain)
	custody, err := openPersonCustody(ctx, p)
	if err != nil {
		return messaging{}, err
	}
	// The session owns the custody once it exists; until then a failure
	// releases it here.
	owned := false
	defer func() {
		if !owned {
			custody.close()
		}
	}()
	selected, err := loadHumanParent(personDomain, id)
	if err != nil {
		return messaging{}, err
	}
	record := selected.record
	membership, err := readPersonMembership(selected, team)
	if err != nil {
		return messaging{}, err
	}
	if membership.awebURL == "" {
		return messaging{}, usage("human %s's membership of %s is not connected; run `aweb team connect --team %s --human %s --human-domain %s` first (you may leave out the last two if you are signed in as them here)", record.StableID, membership.teamID, membership.teamID, record.StableID, record.Domain)
	}
	session, err := custody.session(p, selected)
	if err != nil {
		return messaging{}, err
	}
	owned = true
	session.operation = operation
	if !p.endsItself {
		session.watchSignals()
	}
	sign := personSigner(session, personDomain, selected)
	m, err := personMailClient(selected, membership, sign)
	if err != nil {
		session.close()
		return messaging{}, err
	}
	m.person = session
	m.readWithPersonKeys(record.StableID, record.DIDKey)
	return m, nil
}

// personMailClient wires the existing person/team proofs to the supplied
// signer. A foreground command owns a session; an application watch can
// supply a signer that opens retained custody only for the signature.
func personMailClient(selected *humanParent, membership personMembership, sign awid.InteractiveSigner) (messaging, error) {
	record := selected.record
	pins, pinPath, err := loadTrustPins()
	if err != nil {
		return messaging{}, err
	}
	raw, err := awid.NewWithInteractiveSigner(membership.awebURL, record.DIDKey, membership.cert, sign)
	if err != nil {
		return messaging{}, err
	}
	c := &aweb.Client{Client: raw}
	signed := standinghome.SignedService{
		Service: standinghome.Service{
			Base: membership.awebURL, Registry: membership.pin, IdentityRegistry: membership.identityRegistry,
			Team: membership.teamID, Alias: membership.cert.Alias,
		},
		Certificate: membership.cert,
		Identity: &awconfig.WorktreeIdentity{
			DID: record.DIDKey, StableID: record.StableID, Address: strings.TrimSpace(membership.cert.MemberAddress),
			IdentityScope: awid.IdentityModeGlobal, Custody: awid.CustodySelf,
		},
		Chain: selected.chain,
	}
	if err := configureStandingClient(c, signed, pins, pinPath); err != nil {
		return messaging{}, err
	}
	// The team statement carries standing, and, when the person's own
	// registry is not the team's, their ID statement second, read through the
	// same session (docs/team-auth-envelope-v2.md, "Ordinary member standing").
	identity := newPersonIDStatementSource(signed.Identity, selected.chain, record.DIDKey, sign, membership.identityRegistry, identityPinResolver)
	standing := &teamStandingSource{signed: signed, sign: sign, identity: identity, cached: membership.standing,
		keep: func(evidence *awid.CachedMemberStanding) error {
			return personmembership.KeepStanding(selected.dir, membership.teamID, membership.pin, membership.cert, evidence)
		}}
	c.SetMemberStandingSource(standing)
	return messaging{Client: c, Service: signed.Service, standing: standing, parentStatus: &parentStatus{}}, nil
}

// executePersonInstallCert is fetch-cert's person form: the person's member
// read of their own certificate (fetchPersonCertificate), installed into
// their record on this machine with the team's registry it was read at as
// the membership's registry, as aw's runHumanFetchCert installs it
// (cmd/aw/human_participation.go:338-405).
//
// The install is written under the person's lock, after their record and
// chain are read again unchanged: the certificate file, then teams.yaml, each
// replaced atomically. The certificate already installed for the team is
// already_installed and nothing is written. Another certificate for the team
// is certificate_conflict unless force is given; force replaces only that
// certificate, never the person, key or team, which the read already bound.
func executePersonInstallCert(ctx context.Context, p *personSelection, domain, team, certificateID, registry string, force bool, resolver awid.TXTResolver) (teamFetchCertOutput, error) {
	request, err := checkMembershipRequest(domain, team, certificateID, registry)
	if err != nil {
		return teamFetchCertOutput{}, err
	}
	if strings.TrimSpace(p.ID) == "" || awconfig.NormalizeDomain(p.Domain) == "" {
		return teamFetchCertOutput{}, usage(personSelectorsRequired)
	}
	fetched, err := fetchPersonCertificate(ctx, p, request, "install membership certificate "+request.certificateID+" of "+request.teamID, resolver)
	if err != nil {
		return teamFetchCertOutput{}, err
	}
	personDomain := awconfig.NormalizeDomain(p.Domain)
	cert := fetched.cert
	status, certPath, err := personmembership.Install(personmembership.Request{
		RecordDir: fetched.selected.dir, PersonID: fetched.selected.record.StableID, PersonDIDKey: fetched.selected.record.DIDKey,
		TeamID: request.teamID, RegistryURL: fetched.registry, Certificate: cert, Force: force,
		Unchanged: func() error { return personUnchanged(personDomain, fetched.selected) },
	})
	if err != nil {
		return teamFetchCertOutput{}, personMembershipRefusal(err)
	}
	out := teamFetchCertOutput{Status: string(status), TeamID: request.teamID, Alias: strings.TrimSpace(cert.Alias), CertificateID: request.certificateID, CertPath: certPath}
	return out, nil
}

// personMembershipCertificate is the certificate membership names, read from
// the person's record.
func personMembershipCertificate(dir string, membership *awconfig.TeamMembership) (*awid.TeamCertificate, error) {
	return personmembership.Certificate(dir, membership)
}

// personMembershipRefusal is err with a personmembership refusal's code kept
// as the command's refusal code.
func personMembershipRefusal(err error) error {
	var refused *personmembership.Refusal
	if errors.As(err, &refused) {
		return refuse(refused.Code, "%s", refused.Message)
	}
	return err
}

// personMembership is the person's installed membership in one team, as
// their record holds it: the certificate read once, bound to the person at
// their record's key, globally, in the team, and installed from the team's
// registry, which may be another than the person's own.
type personMembership struct {
	teamID, domain, team string
	certPath             string
	certBytes            []byte
	cert                 *awid.TeamCertificate
	// pin is the team's registry, where the certificate was installed from;
	// identityRegistry is the person's own, their record's pin.
	pin              string
	identityRegistry string
	awebURL          string
	// standing is the registry's statement kept with the membership by an
	// earlier command, or nil. It is used only while it verifies and lasts.
	standing *awid.CachedMemberStanding
}

func (m personMembership) same(other personMembership) bool {
	return m.teamID == other.teamID && m.certPath == other.certPath && bytes.Equal(m.certBytes, other.certBytes) &&
		m.pin == other.pin && m.identityRegistry == other.identityRegistry && m.awebURL == other.awebURL
}

// noTeamMembership is the refusal of a person who holds no membership of the
// team; the framework chooses a start's team by it (seat-settings.mjs).
const noTeamMembership = "team_membership_missing"

// readPersonMembership reads selected's membership in teamID, the record's
// active team when empty.
func readPersonMembership(selected *humanParent, teamID string) (personMembership, error) {
	record := selected.record
	install := fmt.Sprintf("install it first with `aweb id team fetch-cert --human %s --human-domain %s --namespace <domain> --team <name> --cert-id <id>`", record.StableID, record.Domain)
	state, err := awconfig.LoadTeamStateFromIdentityHome(selected.dir)
	if errors.Is(err, os.ErrNotExist) {
		return personMembership{}, refuse(noTeamMembership, "human %s has no team certificate on this machine; %s", record.StableID, install)
	}
	if err != nil {
		return personMembership{}, err
	}
	if teamID = strings.TrimSpace(teamID); teamID == "" {
		teamID = strings.TrimSpace(state.ActiveTeam)
	}
	domain, team, err := awid.ParseTeamID(teamID)
	if err != nil {
		return personMembership{}, err
	}
	teamID = awid.BuildTeamID(domain, team)
	membership := state.Membership(teamID)
	if membership == nil {
		return personMembership{}, refuse(noTeamMembership, "human %s holds no certificate for %s; %s", record.StableID, teamID, install)
	}
	certFile, err := awconfig.IdentityHomeStoredPath(awconfig.IdentityHome{Root: selected.dir}, membership.CertPath)
	if err != nil {
		return personMembership{}, err
	}
	certBytes, err := os.ReadFile(certFile)
	if err != nil {
		return personMembership{}, fmt.Errorf("load team certificate for %s: %w", teamID, err)
	}
	// Decoded as awid.LoadTeamCertificate decodes the file.
	var cert awid.TeamCertificate
	if err := json.Unmarshal(certBytes, &cert); err != nil {
		return personMembership{}, fmt.Errorf("parse certificate %s: %w", membership.CertPath, err)
	}
	if err := checkPersonCertificate(&cert, teamID, record); err != nil {
		return personMembership{}, err
	}
	pin, identityRegistry := strings.TrimSpace(membership.RegistryURL), strings.TrimSpace(record.RegistryURL)
	if pin == "" {
		return personMembership{}, fmt.Errorf("human %s's membership of %s records no registry; %s", record.StableID, teamID, install)
	}
	if identityRegistry == "" {
		return personMembership{}, usage("human %s records no registry, so its membership cannot be used", record.StableID)
	}
	return personMembership{
		teamID: teamID, domain: domain, team: team,
		certPath: membership.CertPath, certBytes: certBytes, cert: &cert,
		pin: pin, identityRegistry: identityRegistry, awebURL: strings.TrimSpace(membership.AwebURL),
		standing: membership.Standing,
	}, nil
}

// checkGivenService refuses a --service that is not an exact canonical base,
// or that is not the one membership records, before anything is signed. None
// given is none refused.
func checkGivenService(given, personID string, membership personMembership) error {
	if strings.TrimSpace(given) == "" {
		return nil
	}
	base, err := checkServiceBase(given)
	if err != nil {
		return err
	}
	if membership.awebURL != "" && !namesService(base, membership.awebURL) {
		return fmt.Errorf("human %s's membership of %s already records another service; a membership is bound to one service", personID, membership.teamID)
	}
	return nil
}

// namesService reports whether given is service, or the origin of which
// service is the /api mount: the address a person knows it by.
func namesService(given, service string) bool {
	return given == service || given+"/api" == service
}

// personTeamService is the service of membership's team: the one its server
// record names, verified under the team's current key read by readTeam. A
// person need not know it; a --service they give must name it.
func personTeamService(ctx context.Context, resolver awid.TXTResolver, given, personID string, membership personMembership, readTeam teamRead) (string, error) {
	verified, err := readTeamServerWith(ctx, resolver, membership.pin, membership.domain, membership.team, membership.teamID, readTeam)
	if err != nil {
		return "", err
	}
	base, err := checkServiceBase(verified.ServerURL)
	if err != nil {
		return "", err
	}
	if given = strings.TrimSpace(given); given != "" && !namesService(given, base) {
		return "", usage("--service %s is not the server that %s's verified team server record names, %s; leave --service out", given, membership.teamID, base)
	}
	if membership.awebURL != "" && membership.awebURL != base {
		return "", fmt.Errorf("human %s's membership of %s already records another service; a membership is bound to one service", personID, membership.teamID)
	}
	return base, nil
}

// executePersonConnect is team connect's person form, aw's runHumanConnect
// (cmd/aw/human_participation.go:296-337) with the standing connect's checks.
// Before any request to the service: serviceURL is an exact canonical base;
// the person is at a terminal, their record and chain are current as a
// human's at the record's pin, and their installed membership (the record's
// active team when teamID is empty) binds them and records no other service;
// the team namespace's _awid record allows the membership's team registry;
// and the team's server record there, read as the team's member through the
// person's session, verifies under the team's current key and names exactly
// the base. The connect request is signed through the same session, with
// their chain. When the person's own registry is not the team's, it carries
// their ID statement alone, read at their own registry through the same
// session (attachConnectIDStanding). The service must answer that it
// verified a human, in the team, under the certificate's name. Under the person's lock, the record,
// chain and membership must still be the ones selected before the service is
// recorded for the membership.
// The team becomes the one the person acts in.
func executePersonConnect(ctx context.Context, p *personSelection, serviceURL, teamID string, resolver awid.TXTResolver) (connectOutput, error) {
	return connectPerson(ctx, p, serviceURL, teamID, true, resolver)
}

// connectPerson is executePersonConnect, making the team the one the person
// acts in only if active is set or they act in none.
func connectPerson(ctx context.Context, p *personSelection, serviceURL, teamID string, active bool, resolver awid.TXTResolver) (connectOutput, error) {
	id := strings.TrimSpace(p.ID)
	personDomain := awconfig.NormalizeDomain(p.Domain)
	if id == "" || personDomain == "" {
		return connectOutput{}, usage(personSelectorsRequired)
	}
	custody, err := openPersonCustody(ctx, p)
	if err != nil {
		return connectOutput{}, err
	}
	defer custody.close()
	selected, err := loadHumanParent(personDomain, id)
	if err != nil {
		return connectOutput{}, err
	}
	record := selected.record
	membership, err := readPersonMembership(selected, teamID)
	if err != nil {
		return connectOutput{}, err
	}
	if err := checkGivenService(serviceURL, record.StableID, membership); err != nil {
		return connectOutput{}, err
	}
	if _, err := registrysel.CheckPin(ctx, resolver, membership.domain, membership.pin); err != nil {
		return connectOutput{}, err
	}
	session, err := custody.session(p, selected)
	if err != nil {
		return connectOutput{}, err
	}
	session.operation = "connect as " + membership.cert.Alias + " of " + membership.teamID
	session.watchSignals()
	defer session.close()
	sign := personSigner(session, personDomain, selected)
	// The person reads their private team as its member, through the same
	// session.
	base, err := personTeamService(ctx, resolver, serviceURL, record.StableID, membership, personTeamRead(membership, record.DIDKey, sign))
	if err != nil {
		return connectOutput{}, err
	}
	session.operation = "connect to " + base + " as " + membership.cert.Alias + " of " + membership.teamID
	client, err := awid.NewWithInteractiveSigner(base, record.DIDKey, membership.cert, sign)
	if err != nil {
		return connectOutput{}, err
	}
	if err := client.SetIDChain(selected.chain); err != nil {
		return connectOutput{}, err
	}
	client.SetHTTPClient(&http.Client{Timeout: 30 * time.Second, Transport: awid.NewAPITransport()})
	identity := newPersonIDStatementSource(&awconfig.WorktreeIdentity{DID: record.DIDKey, StableID: record.StableID, IdentityScope: awid.IdentityModeGlobal, Custody: awid.CustodySelf},
		selected.chain, record.DIDKey, sign, membership.identityRegistry, resolver)
	if err := attachConnectIDStanding(ctx, client, identity, membership.pin); err != nil {
		return connectOutput{}, err
	}
	hostname, _ := os.Hostname()
	resp, err := sendConnect(ctx, client, connectRequest{Hostname: hostname, WorkspacePath: selected.dir})
	if err != nil {
		return connectOutput{}, err
	}
	switch {
	case resp.AgentType != "human":
		return connectOutput{}, fmt.Errorf("the service did not verify %s as a human at connect (it answered %q); check the person's ID enrollment", record.StableID, resp.AgentType)
	case resp.TeamID != membership.teamID:
		return connectOutput{}, fmt.Errorf("the service connected team %q, not %s", resp.TeamID, membership.teamID)
	case resp.Alias != membership.cert.Alias:
		return connectOutput{}, fmt.Errorf("the service connected %s as %q, not the certificate's name %q", membership.teamID, resp.Alias, membership.cert.Alias)
	case strings.TrimSpace(resp.WorkspaceID) == "":
		return connectOutput{}, fmt.Errorf("the service's connect answer has no workspace for %s", membership.teamID)
	}
	err = humanRecordLock(selected.dir)(func() error {
		if err := personUnchanged(personDomain, selected); err != nil {
			return err
		}
		current, err := readPersonMembership(selected, membership.teamID)
		if err != nil {
			return err
		}
		if !current.same(membership) {
			return fmt.Errorf("human %s's membership of %s changed while connecting; connect again", record.StableID, membership.teamID)
		}
		state, err := awconfig.LoadTeamStateFromIdentityHome(selected.dir)
		if err != nil {
			return err
		}
		recorded := state.Membership(membership.teamID)
		recorded.Alias = resp.Alias
		recorded.AwebURL = base
		if active || state.ActiveTeam == "" {
			state.ActiveTeam = membership.teamID
		}
		return awconfig.SaveTeamStateToIdentityHome(selected.dir, state)
	})
	if err != nil {
		return connectOutput{}, err
	}
	// A person has an encryption key from the moment a team can reach them
	// (docs/e2e-messaging-contract.md, "Mail with a person"): their current
	// key is published here, the first one when none is. Without it they are
	// connected all the same: their mail is plaintext unless somebody asks, and
	// the next send with an explicit --encrypt or --e2ee prepares the key again.
	keys := messaging{Client: &aweb.Client{Client: client}, Service: standinghome.Service{IdentityRegistry: membership.identityRegistry}, person: session}
	keys.readWithPersonKeys(record.StableID, record.DIDKey)
	if err := keys.preparePersonKey(ctx, true); err != nil {
		fmt.Fprintf(personOutput(p), "You are connected to %s, but you can't be sent encrypted mail yet.\nDetail: %s\n", termtext.Line(membership.teamID), termtext.Line(err.Error()))
	}
	return connectOutput{
		Status:        "connected",
		TeamID:        resp.TeamID,
		Alias:         resp.Alias,
		AwebURL:       base,
		WorkspaceID:   resp.WorkspaceID,
		StableID:      strings.TrimSpace(membership.cert.MemberDIDAW),
		Address:       strings.TrimSpace(membership.cert.MemberAddress),
		IdentityScope: awid.NormalizeIdentityScope(membership.cert.IdentityScope),
	}, nil
}
