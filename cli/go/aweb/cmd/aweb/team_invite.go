package main

// aweb team invite and aweb team join are the person-facing invitation into
// one team, for a person who already holds an ID (aweb-adyx.11.6.2; product
// spec, "What a new person does", rows 6 and 7): the team key's holder names
// the person and the team, which signs a team certificate for that person's
// ID at the team's registry, and the person accepts it with the ID they have.
//
// The invitation is fixed to the person's ID. Their current key and chain
// are read at their own issuer's registry and verified there as a current
// human's, never taken from the operands, and the certificate names exactly
// that ID and key, globally, in the one team. Signing and registration are
// add-member's (executeTeamAddMember), from the home that holds the team key.
// The person joins as the self-held person they are (personSelection): the
// certificate is read at the team's registry, checked to name them, installed
// into their record (executePersonInstallCert) and read back active. Joining
// issues no ID, signs no certificate and grants no other team or role.
//
// An email-addressed invitation, which a person without an ID returns to
// once they hold one, needs the verified-email binding of aweb-adyx.11.1.4
// and is refused here, with nothing signed.

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// teamInvitationPrefix marks a team invitation this client prints.
const teamInvitationPrefix = "aweb_team_invitation_v1_"

// teamInvitationMaxBytes bounds the invitation a join reads.
const teamInvitationMaxBytes = 4096

// afterTeamJoinInstall runs between a join's install and its final read of
// the installed certificate; a test sets it to change the team there.
var afterTeamJoinInstall func()

type teamInviteRequest struct {
	// Recipient is the person's did:aw, with HumanDomain, or their address.
	Recipient   string
	HumanDomain string
	// Team is the canonical team ID, name:domain.
	Team string
	// Name is the person's alias in the team; an address's name by default.
	Name string
	// Registry is the team's registry, when the home records none for it.
	Registry string
}

type teamInviteOutput struct {
	Status        string `json:"status"`
	TeamID        string `json:"team_id"`
	Alias         string `json:"alias"`
	MemberDIDAW   string `json:"member_did_aw"`
	MemberDIDKey  string `json:"member_did_key"`
	MemberDomain  string `json:"member_domain"`
	CertificateID string `json:"certificate_id"`
	Invitation    string `json:"invitation"`
}

type teamJoinOutput struct {
	Status        string `json:"status"`
	TeamID        string `json:"team_id"`
	Alias         string `json:"alias"`
	CertificateID string `json:"certificate_id"`
	MemberDIDAW   string `json:"member_did_aw"`
	MemberDIDKey  string `json:"member_did_key"`
	MemberDomain  string `json:"member_domain"`
	Membership    string `json:"membership"`
}

// teamInvitation is what the invited person is given: where their
// certificate is registered, and whose it is. It carries no authority; the
// registered certificate is the membership.
type teamInvitation struct {
	V             int    `json:"v"`
	TeamID        string `json:"team_id"`
	RegistryURL   string `json:"registry_url"`
	CertificateID string `json:"certificate_id"`
	MemberDIDAW   string `json:"member_did_aw"`
	MemberDomain  string `json:"member_domain"`
}

func newTeamCommand() *cobra.Command {
	team := &cobra.Command{Use: "team", Short: "Invite a person into a team, and join one"}
	team.AddCommand(newTeamInviteCmd(), newTeamInviteAgentCmd(), newTeamJoinCmd())
	return team
}

func newTeamInviteCmd() *cobra.Command {
	var request teamInviteRequest
	var founderHome, human, service, admissionTeam string
	var hosted bool
	cmd := &cobra.Command{
		Use:   "invite <did:aw | domain/name | email>",
		Short: "Invite a person, by the ID they hold, into one team",
		Long: "Invite a person, by the ID they hold, into one team.\n\n" +
			"Run in the home that holds the team's key. The person is named by their did:aw\n" +
			"with --human-domain, the domain that issued it, or by their address. Their\n" +
			"current key is read at their own issuer, and the team's certificate for that ID\n" +
			"is registered at the team's registry. Give the printed invitation to the person;\n" +
			"they accept it with `aweb team join`.\n\n" +
			"With --hosted, the recipient is an email address and the team is one a hosted\n" +
			"service (--service, its API base) holds. You invite as the person --human and\n" +
			"--human-domain select, signing with your membership of --admission-team (the\n" +
			"organisation's admin team by default). The service mints the invitation; give\n" +
			"it to the person privately; they accept it with `aweb team join --hosted`.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			request.Recipient = args[0]
			if hosted {
				if founderHome != "" || request.Registry != "" {
					return usage("--hosted invites through the team's service; give no --founder-home or --registry")
				}
				if strings.TrimSpace(human) == "" {
					return usage("--hosted invites as a person: give --human and --human-domain")
				}
				p, err := selectPerson(cmd, human, request.HumanDomain)
				if err != nil {
					return err
				}
				if err := personAtTerminal(p); err != nil {
					return err
				}
				out, err := executeHostedInvite(cmd.Context(), p, hostedInviteRequest{Address: request.Recipient, Team: request.Team, Name: request.Name, Service: service, AdmissionTeam: admissionTeam}, teamServiceResolver)
				if err != nil {
					return err
				}
				return printOutput(cmd, out, formatHostedInvite)
			}
			if human != "" || service != "" || admissionTeam != "" {
				return usage("--human, --service and --admission-team apply only with --hosted")
			}
			// An email recipient is refused before any home is selected.
			if err := checkInviteRecipient(request.Recipient); err != nil {
				return err
			}
			if cmd.Flags().Changed("founder-home") {
				if err := founderHomeSelection(cmd); err != nil {
					return err
				}
				out, err := inviteToTeam(cmd.Context(), request, teamServiceResolver, founderTeamController(founderHome, teamServiceResolver))
				if err != nil {
					return err
				}
				return printOutput(cmd, out, formatTeamInvite)
			}
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			out, err := executeTeamInvite(cmd.Context(), home, request, teamServiceResolver)
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatTeamInvite)
		},
	}
	cmd.Flags().StringVar(&request.Team, "team", "", "The team, as name:domain")
	cmd.Flags().StringVar(&request.HumanDomain, "human-domain", "", "The domain that issued the person's did:aw")
	cmd.Flags().StringVar(&request.Name, "name", "", "The person's name in the team (an address's name by default)")
	cmd.Flags().StringVar(&request.Registry, "registry", "", "The team's registry, when this home records none for it")
	cmd.Flags().StringVar(&founderHome, "founder-home", "", "Invite into an own-domain founding's admin team with the key its founder home retained")
	cmd.Flags().BoolVar(&hosted, "hosted", false, "Invite an email address into a team a hosted service holds")
	cmd.Flags().StringVar(&human, "human", "", "With --hosted: your did:aw, the inviting person (with --human-domain, your domain)")
	cmd.Flags().StringVar(&service, "service", "", "With --hosted: the team's service API base")
	cmd.Flags().StringVar(&admissionTeam, "admission-team", "", "With --hosted: your team holding the organisation's admission authority (its admin team by default)")
	return cmd
}

// founderHomeSelection refuses, as usage and before anything is read, a
// --founder-home beside another source of the team's authority or registry:
// an explicit or ambient standing home, or --registry, since the founding's
// pinned registry is the team's.
func founderHomeSelection(cmd *cobra.Command) error {
	const conflict = "--founder-home is the team's authority and its registry; give no --identity-home, --registry or standing home beside it"
	for _, flag := range []string{"identity-home", "registry"} {
		if f := cmd.Flag(flag); f != nil && f.Changed {
			return usage(conflict)
		}
	}
	for _, name := range []string{standinghome.EnvVar, "AWEB_IDENTITY_HOME"} {
		if strings.TrimSpace(os.Getenv(name)) != "" {
			return usage(conflict)
		}
	}
	return nil
}

func newTeamJoinCmd() *cobra.Command {
	var human, humanDomain, address, name string
	var hostedFlags hostedJoinFlags
	var hosted bool
	var timeout time.Duration
	cmd := &cobra.Command{
		Use:   "join",
		Short: "Join a team you were invited to, with the ID you hold",
		Long: "Join a team you were invited to, with the ID you hold.\n\n" +
			"Reads the invitation from stdin. As the self-held person --human and\n" +
			"--human-domain select, reads your certificate at the team's registry, installs\n" +
			"it into your record on this machine, and shows your membership.\n\n" +
			"With --hosted, the invitation is a hosted team's invitation sent to your\n" +
			"email address (--address). You sign in with the emailed code, read on stdin\n" +
			"after the invitation. With --human and --human-domain you join with that\n" +
			"existing ID, signing through its own custody; without them the service\n" +
			"issues you a new ID first. --name is your name in the team when the\n" +
			"invitation leaves it to you." + humanSigningHelp,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if hosted {
				var person *personSelection
				if (strings.TrimSpace(human) != "" || strings.TrimSpace(humanDomain) != "") && (hostedFlags.Registry != "" || hostedFlags.AuthHome != "") {
					return usage("--registry and --auth-home choose a new ID's sign-in; give them without --human")
				}
				if strings.TrimSpace(human) != "" || strings.TrimSpace(humanDomain) != "" {
					selected, err := selectPerson(cmd, human, humanDomain)
					if err != nil {
						return err
					}
					if err := personAtTerminal(selected); err != nil {
						return err
					}
					person = selected
				}
				return runHostedJoin(cmd, person, address, name, hostedFlags, timeout)
			}
			if address != "" || name != "" || hostedFlags != (hostedJoinFlags{}) {
				return usage("--address, --name, --service, --registry and --auth-home apply only with --hosted")
			}
			person, err := selectPerson(cmd, human, humanDomain)
			if err != nil {
				return err
			}
			// A keychain person joins only at a terminal, checked before
			// stdin is read; a selected custody needs none (personCustody).
			if err := personAtTerminal(person); err != nil {
				return err
			}
			invitation, err := readTeamInvitation(cmd.InOrStdin())
			if err != nil {
				return err
			}
			out, err := executeTeamJoin(cmd.Context(), person, invitation, teamServiceResolver)
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatTeamJoin)
		},
	}
	addPersonFlags(cmd, &human, &humanDomain, "Join")
	cmd.Flags().BoolVar(&hosted, "hosted", false, "Join a hosted team's invitation sent to your email address")
	cmd.Flags().StringVar(&address, "address", "", "With --hosted: the email address the invitation was sent to")
	cmd.Flags().StringVar(&name, "name", "", "With --hosted: your name in the team, when the invitation leaves it to you")
	cmd.Flags().DurationVar(&timeout, "timeout", 10*time.Minute, "With --hosted: how long to wait for sign-in and admission")
	cmd.Flags().StringVar(&hostedFlags.Service, "service", "", "With --hosted: the hosted service, which must be the invitation's")
	cmd.Flags().StringVar(&hostedFlags.Registry, "registry", "", "With --hosted and no --human: the registry a new ID is enrolled at")
	cmd.Flags().StringVar(&hostedFlags.AuthHome, "auth-home", "", "With --hosted and no --human: the protected sign-in home of the new ID")
	return cmd
}

func formatTeamInvite(v any) string {
	out := v.(teamInviteOutput)
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Invited %s (%s, issued by %s) into %s as %s.\n", out.MemberDIDAW, out.MemberDIDKey, out.MemberDomain, out.TeamID, out.Alias))
	sb.WriteString(fmt.Sprintf("Certificate: %s\n", out.CertificateID))
	sb.WriteString("Give this invitation to the person; they join with `aweb team join`:\n")
	sb.WriteString(out.Invitation + "\n")
	return sb.String()
}

func formatTeamJoin(v any) string {
	out := v.(teamJoinOutput)
	verb := "Joined"
	if out.Status == "already_joined" {
		verb = "Already joined"
	}
	return fmt.Sprintf("%s %s as %s, with %s (%s, issued by %s). Membership: %s.\n",
		verb, out.TeamID, out.Alias, out.MemberDIDAW, out.MemberDIDKey, out.MemberDomain, out.Membership)
}

// executeTeamInvite is the invitation from the standing home that holds the
// team key (homeTeamController).
func executeTeamInvite(ctx context.Context, home standinghome.Home, request teamInviteRequest, resolver awid.TXTResolver) (teamInviteOutput, error) {
	return inviteToTeam(ctx, request, resolver, homeTeamController(home, request.Registry, "team invite", resolver))
}

// founderTeamController is the invite's controller from an own-domain
// founding's retained admin team key, for exactly that team
// (founderTeamAuthority): the founding's pinned registry, allowed by the team
// namespace's _awid record and pinning that key, checked before the member
// certificate is issued.
// It opens no standing home and no address-read key; close wipes the key and
// releases the founder lock.
func founderTeamController(home string, resolver awid.TXTResolver) teamControllerSource {
	authority := founderTeamAuthority(home, resolver)
	return func(ctx context.Context, domain, team string) (teamController, ed25519.PrivateKey, func(), error) {
		opened, err := authority(ctx, domain, team)
		if err != nil {
			return teamController{}, nil, nil, err
		}
		return teamController{key: opened.key, pin: opened.team.pin, registry: opened.team.registry}, nil, opened.close, nil
	}
}

// inviteToTeam resolves the person the request names at their own issuer,
// then signs and registers their certificate as add-member does, with the
// controller source selects for the team.
func inviteToTeam(ctx context.Context, request teamInviteRequest, resolver awid.TXTResolver, source teamControllerSource) (teamInviteOutput, error) {
	recipient := strings.TrimSpace(request.Recipient)
	if err := checkInviteRecipient(recipient); err != nil {
		return teamInviteOutput{}, err
	}
	domain, team, err := awid.ParseTeamID(request.Team)
	if err != nil {
		return teamInviteOutput{}, usage("--team: %v", err)
	}
	teamID := awid.BuildTeamID(domain, team)
	// The team key and the team's registry are checked first: a home that
	// cannot sign reads nothing about the person.
	controller, lookupKey, closeController, err := source(ctx, domain, team)
	if err != nil {
		return teamInviteOutput{}, err
	}
	defer closeController()

	var person invitedPerson
	alias, address := strings.TrimSpace(request.Name), ""
	switch {
	case strings.HasPrefix(recipient, "did:aw:"):
		if alias == "" {
			return teamInviteOutput{}, usage("--name is required when the person is named by their did:aw")
		}
		personDomain := awconfig.NormalizeDomain(request.HumanDomain)
		if personDomain == "" {
			return teamInviteOutput{}, usage("--human-domain is required with a did:aw: the domain that issued it")
		}
		person, err = resolveInvitedPerson(ctx, resolver, recipient, personDomain)
	case strings.Contains(recipient, "/"):
		if strings.TrimSpace(request.HumanDomain) != "" {
			return teamInviteOutput{}, usage("--human-domain is for a did:aw; an address names its domain")
		}
		var name string
		person, name, err = resolveInvitedAddress(ctx, resolver, controller, recipient)
		if alias == "" {
			alias = name
		}
		address = recipient
	default:
		return teamInviteOutput{}, usage("name the person by their did:aw, with --human-domain, or by their address domain/name")
	}
	if err != nil {
		return teamInviteOutput{}, err
	}

	selected := func(context.Context, string, string) (teamController, ed25519.PrivateKey, func(), error) {
		return controller, lookupKey, func() {}, nil
	}
	added, err := addTeamMember(ctx, teamAddMemberRequest{
		Team: team, Namespace: domain, DID: person.didKey, DIDAW: person.id, Name: alias, Address: address, Global: true,
	}, resolver, selected)
	if err != nil {
		return teamInviteOutput{}, err
	}
	invitation, err := encodeTeamInvitation(teamInvitation{
		V: 1, TeamID: teamID, RegistryURL: controller.pin, CertificateID: added.CertificateID, MemberDIDAW: person.id, MemberDomain: person.domain,
	})
	if err != nil {
		return teamInviteOutput{}, err
	}
	return teamInviteOutput{
		Status: "invited", TeamID: teamID, Alias: alias, MemberDIDAW: person.id, MemberDIDKey: person.didKey,
		MemberDomain: person.domain, CertificateID: added.CertificateID, Invitation: invitation,
	}, nil
}

// checkInviteRecipient refuses an email-addressed recipient: an
// invitation a person without an ID returns to needs the verified-email
// binding of aweb-adyx.11.1.4, so nothing is read or signed for it.
func checkInviteRecipient(recipient string) error {
	recipient = strings.TrimSpace(recipient)
	if strings.Contains(recipient, "@") && !strings.HasPrefix(recipient, "did:") {
		return refuse("email_invitation_unavailable", "inviting %s by email needs the verified-email binding that is not available yet (aweb-adyx.11.1.4); invite the person by their did:aw with --human-domain, or by their address", recipient)
	}
	return nil
}

// invitedPerson is a registered person as their own issuer's registry
// records them now.
type invitedPerson struct {
	id, didKey, domain string
}

// resolveInvitedPerson reads id at the registry domain's _awid record names,
// and verifies its registered chain there as a current human's of domain.
func resolveInvitedPerson(ctx context.Context, resolver awid.TXTResolver, id, domain string) (invitedPerson, error) {
	registry, err := registrysel.DomainRegistry(ctx, resolver, domain, "")
	if err != nil {
		return invitedPerson{}, fmt.Errorf("the person's issuer %s names no usable registry: %w", domain, err)
	}
	status, err := pinnedStatus(ctx, resolver, domain, registry)
	if err != nil {
		return invitedPerson{}, err
	}
	didKey, err := currentSubjectKey(ctx, resolver, registry, id)
	if err != nil {
		return invitedPerson{}, err
	}
	subject := awid.IDChainSubject{ID: id, DIDKey: didKey}
	chain, err := awid.RegisteredIDChain(status.IDChainEvidence(ctx, nil, subject, domain).Status, id)
	if err != nil {
		return invitedPerson{}, fmt.Errorf("%s is not a registered ID of %s at %s: %w", id, domain, registry, err)
	}
	verdict := awid.VerifyIDChain(chain, subject, status.IDChainEvidence(ctx, chain, subject, domain), domain)
	if verdict.IdentityValid == nil || !*verdict.IdentityValid {
		return invitedPerson{}, fmt.Errorf("%s is not a current ID of %s at %s: %s", id, domain, registry, verdict.Reason)
	}
	if verdict.Kind == nil || *verdict.Kind != "human" {
		return invitedPerson{}, refuse("not_a_person", "%s is not a person's ID: a team invitation is for a person", id)
	}
	return invitedPerson{id: id, didKey: didKey, domain: domain}, nil
}

// resolveInvitedAddress reads the address at its namespace's registry, as
// add-member reads a member address, and resolves the ID it names as the
// person it must be. It returns the address's name.
func resolveInvitedAddress(ctx context.Context, resolver awid.TXTResolver, controller teamController, address string) (invitedPerson, string, error) {
	domain, name, err := parseAddress(address)
	if err != nil {
		return invitedPerson{}, "", usage("%v", err)
	}
	registryURL, err := addressRegistry(ctx, controller.registry, resolver, domain, controller.pin)
	if err != nil {
		return invitedPerson{}, "", err
	}
	read, err := namespaceAddress(ctx, controller.registry, registryURL, domain, name, nil)
	if err != nil {
		return invitedPerson{}, "", fmt.Errorf("resolve %s: %w", address, err)
	}
	person, err := resolveInvitedPerson(ctx, resolver, strings.TrimSpace(read.DIDAW), domain)
	if err != nil {
		return invitedPerson{}, "", err
	}
	if strings.TrimSpace(read.CurrentDIDKey) != person.didKey {
		return invitedPerson{}, "", fmt.Errorf("%s names key %s, not %s's current key %s", address, read.CurrentDIDKey, person.id, person.didKey)
	}
	return person, name, nil
}

// executeTeamJoin installs the certificate the invitation names into the
// selected person's record, after checking that it is for them, and reads
// its membership back active at the team's registry.
func executeTeamJoin(ctx context.Context, p *personSelection, encoded string, resolver awid.TXTResolver) (teamJoinOutput, error) {
	invitation, err := decodeTeamInvitation(encoded)
	if err != nil {
		return teamJoinOutput{}, err
	}
	personDomain := awconfig.NormalizeDomain(p.Domain)
	if strings.TrimSpace(p.ID) != invitation.MemberDIDAW || personDomain != invitation.MemberDomain {
		return teamJoinOutput{}, refuse("member_mismatch", "this invitation is for %s of %s, not %s of %s", invitation.MemberDIDAW, invitation.MemberDomain, strings.TrimSpace(p.ID), personDomain)
	}
	domain, team, err := awid.ParseTeamID(invitation.TeamID)
	if err != nil {
		return teamJoinOutput{}, err
	}
	if err := checkMembershipActive(ctx, resolver, invitation, domain, team); err != nil {
		return teamJoinOutput{}, err
	}
	// The person as join selects them; its success names this selection only.
	selected, err := loadHumanParent(personDomain, invitation.MemberDIDAW)
	if err != nil {
		return teamJoinOutput{}, err
	}
	installed, err := executePersonInstallCert(ctx, p, domain, team, invitation.CertificateID, invitation.RegistryURL, false, resolver)
	if err != nil {
		return teamJoinOutput{}, err
	}
	if afterTeamJoinInstall != nil {
		afterTeamJoinInstall()
	}
	if err := checkJoinedCertificateCurrent(ctx, resolver, invitation, domain, personDomain, selected); err != nil {
		return teamJoinOutput{}, err
	}
	record := selected.record
	status := "joined"
	if installed.Status == string(certificateAlreadyInstalled) {
		status = "already_joined"
	}
	return teamJoinOutput{
		Status: status, TeamID: installed.TeamID, Alias: installed.Alias, CertificateID: installed.CertificateID,
		MemberDIDAW: record.StableID, MemberDIDKey: record.DIDKey, MemberDomain: personDomain, Membership: "active",
	}, nil
}

// checkJoinedCertificateCurrent is join's final success decision, for the
// person join selected. Under the person's lock, the person must still be
// that selection (personUnchanged), and the certificate installed in their
// record must be the invited one, naming that person at their key, globally,
// in the team (checkPersonCertificate). That exact certificate must then be
// current at the team's registry, which the team namespace's record must
// allow, under the team's current key and unrevoked
// (RegistryClient.CheckCurrentTeamCertificate, as install-cert decides). A
// status of active alone means only not revoked: a certificate under a
// rotated-out team key still answers it.
func checkJoinedCertificateCurrent(ctx context.Context, resolver awid.TXTResolver, invitation teamInvitation, domain, personDomain string, selected *humanParent) error {
	var cert *awid.TeamCertificate
	err := humanRecordLock(selected.dir)(func() error {
		if err := personUnchanged(personDomain, selected); err != nil {
			return err
		}
		installed, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(selected.dir, invitation.TeamID)
		if err != nil {
			return fmt.Errorf("read the installed certificate of %s: %w", invitation.TeamID, err)
		}
		if installed.CertificateID != invitation.CertificateID {
			return refuse("certificate_conflict", "the person's record holds certificate %s of %s, not the invited %s", installed.CertificateID, invitation.TeamID, invitation.CertificateID)
		}
		if err := checkPersonCertificate(installed, invitation.TeamID, selected.record); err != nil {
			return err
		}
		cert = installed
		return nil
	})
	if err != nil {
		return err
	}
	if _, err := registrysel.CheckPin(ctx, resolver, domain, invitation.RegistryURL); err != nil {
		return err
	}
	registry, err := registrysel.Client(resolver, invitation.RegistryURL)
	if err != nil {
		return err
	}
	if err := registry.CheckCurrentTeamCertificate(ctx, awid.CurrentTeamCertificateCheck{RegistryURL: invitation.RegistryURL, Certificate: cert}); err != nil {
		return currentCertificateRefusal(err)
	}
	return nil
}

// checkMembershipActive reads the certificate's status at the team's
// registry, which the team namespace's record must allow, and requires it
// active. It is join's check before install, so a revoked certificate is
// never installed; the final decision is checkJoinedCertificateCurrent.
func checkMembershipActive(ctx context.Context, resolver awid.TXTResolver, invitation teamInvitation, domain, team string) error {
	if _, err := registrysel.CheckPin(ctx, resolver, domain, invitation.RegistryURL); err != nil {
		return err
	}
	registry, err := registrysel.Client(resolver, invitation.RegistryURL)
	if err != nil {
		return err
	}
	status, err := registry.GetTeamCertificateStatus(ctx, invitation.RegistryURL, domain, team, invitation.CertificateID)
	if err != nil {
		return fmt.Errorf("read the membership of %s at %s: %w", invitation.TeamID, invitation.RegistryURL, err)
	}
	if status.Status != "active" {
		return refuse("membership_not_active", "certificate %s of %s is %s at %s, not active", invitation.CertificateID, invitation.TeamID, status.Status, invitation.RegistryURL)
	}
	return nil
}

func encodeTeamInvitation(invitation teamInvitation) (string, error) {
	raw, err := json.Marshal(invitation)
	if err != nil {
		return "", err
	}
	return teamInvitationPrefix + base64.RawURLEncoding.EncodeToString(raw), nil
}

// decodeTeamInvitation reads an invitation this client printed: version 1,
// every field present, a canonical team ID, registry and did:aw.
func decodeTeamInvitation(encoded string) (teamInvitation, error) {
	encoded = strings.TrimSpace(encoded)
	invalid := func(why string) error {
		return refuse("invitation_invalid", "this is not a team invitation `aweb team invite` printed: %s", why)
	}
	if strings.HasPrefix(encoded, "aw_inv_") {
		return teamInvitation{}, refuse("invitation_unsupported", "this is a hosted invitation; joining a hosted team is not available in this client yet")
	}
	body, ok := strings.CutPrefix(encoded, teamInvitationPrefix)
	if !ok {
		return teamInvitation{}, invalid("it does not start with " + teamInvitationPrefix)
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return teamInvitation{}, invalid("its body is not base64url")
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	var invitation teamInvitation
	if err := decoder.Decode(&invitation); err != nil || decoder.More() {
		return teamInvitation{}, invalid("its body is not one invitation object")
	}
	if invitation.V != 1 {
		return teamInvitation{}, invalid(fmt.Sprintf("version %d", invitation.V))
	}
	domain, team, err := awid.ParseTeamID(invitation.TeamID)
	if err != nil || awid.BuildTeamID(domain, team) != invitation.TeamID {
		return teamInvitation{}, invalid("its team ID is not canonical")
	}
	registry, err := awid.CanonicalRegistryServerOrigin(invitation.RegistryURL)
	if err != nil || registry != invitation.RegistryURL {
		return teamInvitation{}, invalid("its registry is not a canonical origin")
	}
	if !strings.HasPrefix(invitation.MemberDIDAW, "did:aw:") || strings.TrimSpace(invitation.CertificateID) == "" ||
		awconfig.NormalizeDomain(invitation.MemberDomain) != invitation.MemberDomain || invitation.MemberDomain == "" {
		return teamInvitation{}, invalid("its member or certificate is missing")
	}
	return invitation, nil
}

// readTeamInvitation reads one invitation line from in, bounded.
func readTeamInvitation(in io.Reader) (string, error) {
	line, err := bufio.NewReaderSize(io.LimitReader(in, teamInvitationMaxBytes+1), teamInvitationMaxBytes+1).ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	if len(line) > teamInvitationMaxBytes {
		return "", usage("the invitation on stdin is longer than %d bytes", teamInvitationMaxBytes)
	}
	if strings.TrimSpace(line) == "" {
		return "", usage("give the invitation on stdin, one line, as `aweb team invite` printed it")
	}
	return strings.TrimSpace(line), nil
}
