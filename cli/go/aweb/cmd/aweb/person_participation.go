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
// aw's app, manifest and team-auth participation is not carried, and the
// person has no encryption keys here, so they send plaintext only.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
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
	cmd.Flags().StringVar(human, "human", "", use+" as this self-held person (did:aw) on this machine")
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

// personAt gives a selected person this machine's keychain, the controlling
// terminal's passphrase prompt and the check that a person is at that
// terminal (humanAtTerminal); a test gives its own.
var personAt = func(p *personSelection) {
	p.Keychain, p.Prompt, p.Terminal = awconfig.HumanKeychain{}, awid.TerminalPassphrasePrompt(), humanAtTerminal
}

// personPlaintextOnly refuses an encrypted send for a person: their
// encryption keys are not held on this machine, and nothing falls back to
// plaintext.
func personPlaintextOnly() error {
	return refuse("e2ee_unavailable", "--human sends plaintext only: no encryption key of the person's is on this machine. Nothing was sent; without --e2ee the mail is server-readable")
}

// newPersonMessaging is the mail client of the person --human and
// --human-domain select, for cmd's team (the record's active team when
// --team is not given), as aw's humanParticipation.client builds it
// (cmd/aw/human_participation.go:261-284): their installed and connected
// membership, signed through the command's one signing session with their
// chain, at the service recorded for the membership, with the standing
// client's trust pins and resolvers at the membership's team registry and the
// person's own registry. It has no home and
// no encryption keys: an encrypted send (use keysForSending) is refused
// before anything is read. The caller closes it.
func newPersonMessaging(ctx context.Context, cmd *cobra.Command, use keyUse) (messaging, error) {
	if use == keysForSending {
		return messaging{}, personPlaintextOnly()
	}
	p, err := selectPerson(cmd, cmd.Flag("human").Value.String(), cmd.Flag("human-domain").Value.String())
	if err != nil {
		return messaging{}, err
	}
	return personMessaging(ctx, p, selectedTeam(cmd), cmd.CommandPath())
}

// personMessaging is newPersonMessaging's client for the selected person p,
// for team (the record's active team when empty), its signatures described
// as operation until the command describes them otherwise.
func personMessaging(ctx context.Context, p *personSelection, team, operation string) (messaging, error) {
	id := strings.TrimSpace(p.ID)
	personDomain := awconfig.NormalizeDomain(p.Domain)
	if err := p.Terminal(); err != nil {
		return messaging{}, fmt.Errorf("--human signs as %s: %w", id, err)
	}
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
		return messaging{}, usage("human %s's membership of %s is not connected; run `aweb workspace connect --human %s --human-domain %s --service <url>` first", record.StableID, membership.teamID, record.StableID, record.Domain)
	}
	pins, pinPath, err := loadTrustPins()
	if err != nil {
		return messaging{}, err
	}
	session := newHumanSigningSession(record, p.Keychain, p.Prompt, personOutput(p))
	session.operation = operation
	session.watchSignals()
	sign := personSigner(session, personDomain, selected)
	raw, err := awid.NewWithInteractiveSigner(membership.awebURL, record.DIDKey, membership.cert, sign)
	if err != nil {
		session.close()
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
		session.close()
		return messaging{}, err
	}
	// The team statement carries standing, and, when the person's own
	// registry is not the team's, their ID statement second, read through the
	// same session (docs/team-auth-envelope-v2.md, "Ordinary member standing").
	identity := newPersonIDStatementSource(signed.Identity, selected.chain, record.DIDKey, sign, membership.identityRegistry, identityPinResolver)
	standing := &teamStandingSource{signed: signed, sign: sign, identity: identity}
	c.SetMemberStandingSource(standing)
	return messaging{Client: c, Service: signed.Service, person: session, standing: standing}, nil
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
	dir := fetched.selected.dir
	cert := fetched.cert
	out := teamFetchCertOutput{Status: string(certificateInstalled), TeamID: request.teamID, Alias: strings.TrimSpace(cert.Alias), CertificateID: request.certificateID}
	err = humanRecordLock(dir)(func() error {
		if err := personUnchanged(personDomain, fetched.selected); err != nil {
			return err
		}
		state, err := awconfig.LoadTeamStateFromIdentityHome(dir)
		if errors.Is(err, os.ErrNotExist) {
			state, err = &awconfig.TeamState{}, nil
		}
		if err != nil {
			return err
		}
		membership := state.Membership(request.teamID)
		if membership != nil {
			same := false
			if installed, err := personMembershipCertificate(dir, membership); err == nil && strings.TrimSpace(membership.RegistryURL) == fetched.registry {
				if same, err = sameTeamCertificate(installed, cert); err != nil {
					return err
				}
			}
			if same {
				out.Status, out.CertPath = string(certificateAlreadyInstalled), membership.CertPath
				return nil
			}
			if !force {
				return refuse("certificate_conflict", "human %s already holds a different certificate for %s; --force replaces it", fetched.selected.record.StableID, request.teamID)
			}
		}
		rel, err := awconfig.SaveTeamCertificateForTeamToIdentityHome(dir, request.teamID, cert)
		if err != nil {
			return err
		}
		if membership == nil {
			state.Memberships = append(state.Memberships, awconfig.TeamMembership{TeamID: request.teamID})
			membership = &state.Memberships[len(state.Memberships)-1]
		}
		membership.Alias = strings.TrimSpace(cert.Alias)
		membership.CertPath = filepath.ToSlash(rel)
		membership.JoinedAt = cert.IssuedAt
		membership.RegistryURL = fetched.registry
		if state.ActiveTeam == "" {
			state.ActiveTeam = request.teamID
		}
		out.CertPath = membership.CertPath
		return awconfig.SaveTeamStateToIdentityHome(dir, state)
	})
	if err != nil {
		return teamFetchCertOutput{}, err
	}
	return out, nil
}

// personMembershipCertificate is the certificate membership names, read from
// the person's record.
func personMembershipCertificate(dir string, membership *awconfig.TeamMembership) (*awid.TeamCertificate, error) {
	path, err := awconfig.IdentityHomeStoredPath(awconfig.IdentityHome{Root: dir}, membership.CertPath)
	if err != nil {
		return nil, err
	}
	cert, err := awid.LoadTeamCertificate(path)
	if err != nil {
		return nil, fmt.Errorf("load team certificate for %s: %w", membership.TeamID, err)
	}
	return cert, nil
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
}

func (m personMembership) same(other personMembership) bool {
	return m.teamID == other.teamID && m.certPath == other.certPath && bytes.Equal(m.certBytes, other.certBytes) &&
		m.pin == other.pin && m.identityRegistry == other.identityRegistry && m.awebURL == other.awebURL
}

// readPersonMembership reads selected's membership in teamID, the record's
// active team when empty.
func readPersonMembership(selected *humanParent, teamID string) (personMembership, error) {
	record := selected.record
	install := fmt.Sprintf("install it first with `aweb id team fetch-cert --human %s --human-domain %s --namespace <domain> --team <name> --cert-id <id>`", record.StableID, record.Domain)
	state, err := awconfig.LoadTeamStateFromIdentityHome(selected.dir)
	if errors.Is(err, os.ErrNotExist) {
		return personMembership{}, usage("human %s has no team certificate on this machine; %s", record.StableID, install)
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
		return personMembership{}, usage("human %s holds no certificate for %s; %s", record.StableID, teamID, install)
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
	}, nil
}

// executePersonConnect is workspace connect's person form, aw's runHumanConnect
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
func executePersonConnect(ctx context.Context, p *personSelection, serviceURL, teamID string, resolver awid.TXTResolver) (connectOutput, error) {
	base, err := checkServiceBase(serviceURL)
	if err != nil {
		return connectOutput{}, err
	}
	id := strings.TrimSpace(p.ID)
	personDomain := awconfig.NormalizeDomain(p.Domain)
	if id == "" || personDomain == "" {
		return connectOutput{}, usage(personSelectorsRequired)
	}
	if err := p.Terminal(); err != nil {
		return connectOutput{}, fmt.Errorf("--human signs as %s: %w", id, err)
	}
	selected, err := loadHumanParent(personDomain, id)
	if err != nil {
		return connectOutput{}, err
	}
	record := selected.record
	membership, err := readPersonMembership(selected, teamID)
	if err != nil {
		return connectOutput{}, err
	}
	if membership.awebURL != "" && membership.awebURL != base {
		return connectOutput{}, fmt.Errorf("human %s's membership of %s already records another service; a membership is bound to one service", record.StableID, membership.teamID)
	}
	if _, err := registrysel.CheckPin(ctx, resolver, membership.domain, membership.pin); err != nil {
		return connectOutput{}, err
	}
	if err := checkPersonCurrent(ctx, resolver, personDomain, membership.identityRegistry, selected); err != nil {
		return connectOutput{}, err
	}
	session := newHumanSigningSession(record, p.Keychain, p.Prompt, personOutput(p))
	session.operation = "connect to " + base + " as " + membership.cert.Alias + " of " + membership.teamID
	session.watchSignals()
	defer session.close()
	sign := personSigner(session, personDomain, selected)
	// The person reads their private team as its member, through the same
	// session.
	if _, err := verifyTeamServerRead(ctx, resolver, membership.pin, membership.domain, membership.team, membership.teamID, base, personTeamRead(membership, record.DIDKey, sign)); err != nil {
		return connectOutput{}, err
	}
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
		state.ActiveTeam = membership.teamID
		return awconfig.SaveTeamStateToIdentityHome(selected.dir, state)
	})
	if err != nil {
		return connectOutput{}, err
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
