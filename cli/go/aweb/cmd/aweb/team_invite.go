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
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

// teamInvitationPrefix marks a team invitation this client prints.
const teamInvitationPrefix = "aweb_team_invitation_v1_"

// teamInvitationMaxBytes bounds the invitation a join reads.
const teamInvitationMaxBytes = 4096

// afterTeamJoinInstall runs between a join's install and its last check of
// the installed certificate; a test sets it to change the record there.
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
	// Connected is whether the person is connected to the team's service.
	Connected bool `json:"connected"`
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
	team := &cobra.Command{Use: "team", Short: "Invite a person into a team, join one, connect to it, and remove a person"}
	team.AddCommand(newTeamInviteCmd(), newTeamInviteAgentCmd(), newTeamJoinCmd(), newTeamConnectCmd(), newTeamRemoveCmd())
	return team
}

func newTeamInviteCmd() *cobra.Command {
	var request teamInviteRequest
	var founderHome, human, service, admissionTeam string
	var hosted bool
	cmd := &cobra.Command{
		Use:   "invite <email | did:aw | domain/name>",
		Short: "Invite a person into a team",
		Long: "Invite a person into one team, by their email address:\n\n" +
			"  aweb team invite bob@example.com\n\n" +
			"They are invited into the team you are in; --team says which when you are in\n" +
			"several. The organisation's admin team is invited into only by --team. If they\n" +
			"have no ID yet, your organisation gives them one when they accept, and it stays\n" +
			"theirs. --name proposes their name in the team; they may choose another.\n\n" +
			"You invite as the person signed in on this machine (--human and --human-domain\n" +
			"name another), as a member of the organisation's admin team (--admission-team\n" +
			"names another). Give the printed invitation to them privately; they accept it\n" +
			"with `aweb team join`.\n\n" +
			"On your own domain, on the machine you made your organisation on, invite a\n" +
			"person by the ID that `aweb who` shows them:\n\n" +
			"  aweb team invite did:aw:... --human-domain pilot.aweb.ai --name bob\n\n" +
			"In the home that holds the team's key, invite a person by the ID they hold: their\n" +
			"did:aw with --human-domain, the domain that issued it, or their address. Their\n" +
			"current key is read at their own issuer, and the team's certificate for that ID\n" +
			"is registered at the team's registry.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			request.Recipient = args[0]
			emailed, err := emailedInvite(cmd, request.Recipient)
			if err != nil && !hosted {
				return err
			}
			if hosted || emailed {
				if founderHome != "" || request.Registry != "" {
					return usage("--hosted invites through the team's service; give no --founder-home or --registry")
				}
				p, err := selectedOrNamedPerson(cmd, human, request.HumanDomain)
				if err != nil {
					return err
				}
				if err := personAtTerminal(p); err != nil {
					return err
				}
				out, err := executeHostedInvite(cmd.Context(), p, hostedInviteRequest{Address: request.Recipient, Team: request.Team, Name: request.Name, Service: service, AdmissionTeam: admissionTeam}, teamServiceResolver, cmd.ErrOrStderr())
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
			if !cmd.Flags().Changed("founder-home") && request.Registry == "" {
				if founderHome, err = founderInvites(cmd, &request); err != nil {
					return err
				}
			}
			if founderHome != "" || cmd.Flags().Changed("founder-home") {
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
	cmd.Flags().StringVar(&request.Team, "team", "", "The team, as name:domain (by email: its name is enough, and the one you are in is meant without it)")
	cmd.Flags().StringVar(&request.HumanDomain, "human-domain", "", "The domain that issued the person's did:aw")
	cmd.Flags().StringVar(&request.Name, "name", "", "The person's name in the team, which by email they may change when they accept (an address's name by default)")
	cmd.Flags().StringVar(&request.Registry, "registry", "", "The team's registry, when this home records none for it")
	cmd.Flags().StringVar(&founderHome, "founder-home", "", "Invite into an own-domain founding's team with the key its founder home keeps")
	cmd.Flags().BoolVar(&hosted, "hosted", false, "Invite an email address; invite knows one without being told")
	cmd.Flags().StringVar(&human, "human", "", "By email: your did:aw, to invite as another person on this machine (with --human-domain, your domain)")
	cmd.Flags().StringVar(&service, "service", "", "By email: the team's service, when you want to name it")
	cmd.Flags().StringVar(&admissionTeam, "admission-team", "", "By email: your team holding the organisation's admission authority (its admin team by default)")
	return cmd
}

// foundedHere reports whether the person signed in here founded domain.
func foundedHere(domain string) bool {
	selection, err := personlocal.Selected()
	return err == nil && selection.Kind == "founder" && selection.Domain == domain
}

// founderInvites is the founding's home of the person signed in here, for an
// invitation into a team of their domain from no other home, and completes
// request's team: main without one. It is empty where that is not who
// invites. The founder must be at the terminal.
func founderInvites(cmd *cobra.Command, request *teamInviteRequest) (string, error) {
	home, err := resolveHome(cmd)
	if err == nil && home.Source == standinghome.SourceAgentDirectory {
		return "", agentSelectedHere(cmd, home)
	}
	if err != nil || !noHome(home) {
		return "", err
	}
	selection, err := personlocal.Selected()
	if err != nil || selection.Kind != "founder" {
		return "", nil
	}
	team := strings.TrimSpace(request.Team)
	if team == "" {
		team = orgcreate.MainTeam
	}
	if !strings.Contains(team, ":") {
		team = awid.BuildTeamID(selection.Domain, team)
	}
	if domain, _, err := awid.ParseTeamID(team); err != nil || domain != selection.Domain {
		return "", nil
	}
	if _, err := signedInPerson(cmd, selection); err != nil {
		return "", err
	}
	request.Team = team
	return selection.Home, nil
}

// emailedInvite reports whether recipient is an email address invited by a
// person: the one named, or, with no home selected to invite from, the one
// signed in here.
func emailedInvite(cmd *cobra.Command, recipient string) (bool, error) {
	if checkInviteRecipient(recipient) == nil || cmd.Flags().Changed("founder-home") {
		return false, nil
	}
	if personRequested(cmd) {
		return true, nil
	}
	home, err := resolveHome(cmd)
	return err == nil && noHome(home), err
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
	var human, humanDomain, name string
	var signIn hostedSignIn
	var service string
	var hosted bool
	var timeout time.Duration
	cmd := &cobra.Command{
		Use:   "join",
		Short: "Join a team you were invited to",
		Long: "Join a team you were invited to.\n\n" +
			"Paste the invitation when asked. You join as the person signed in on this\n" +
			"machine. For an invitation sent to your email address (--address), you\n" +
			"enter the code we email you; if you have no ID yet, the organization that\n" +
			"invited you gives you one, for a key made on this machine.\n\n" +
			"--human and --human-domain join as another person on this machine. --name is\n" +
			"your name in the team, when the invitation leaves it to you and the part of\n" +
			"your address before the @ is not it. Joining connects\n" +
			"you to the team's service, so your teammates can write to you." + humanSigningHelp,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			var person *personSelection
			if personRequested(cmd) {
				var err error
				if signIn.Home != "" || signIn.Registry != "" {
					return usage("--auth-home and --registry choose the sign-in of somebody with no ID yet; give them without --human")
				}
				if person, err = selectPerson(cmd, human, humanDomain); err != nil {
					return err
				}
				// A keychain person joins only at a terminal, checked before
				// stdin is read; a selected custody needs none (personCustody).
				if err := personAtTerminal(person); err != nil {
					return err
				}
			}
			if person != nil {
				defer askPassphraseOnce(person)()
			}
			input := newHostedJoinInput(cmd.InOrStdin(), cmd.ErrOrStderr())
			raw, err := input.line("Paste the team invitation you were sent: ")
			if err != nil {
				return usage("%s", noInvitation)
			}
			if hosted || strings.HasPrefix(raw, hostedInvitationPrefix) {
				return runHostedJoin(cmd, input, raw, person, signIn, name, service, timeout)
			}
			if signIn != (hostedSignIn{}) || name != "" || service != "" {
				return usage("--address, --name, --service, --auth-home and --registry apply only with --hosted")
			}
			invitation, err := readTeamInvitation(strings.NewReader(raw))
			if err != nil {
				return err
			}
			if person == nil {
				if person, err = selectedOrNamedPerson(cmd, human, humanDomain); err != nil {
					return err
				}
				defer askPassphraseOnce(person)()
			}
			out, err := executeTeamJoin(cmd.Context(), person, invitation, teamServiceResolver)
			if err != nil {
				return err
			}
			out.Connected = connectJoined(cmd.Context(), person, "", out.TeamID, teamServiceResolver, cmd.ErrOrStderr())
			if err := printOutput(cmd, out, formatTeamJoin); err != nil {
				return err
			}
			startJoined(cmd.Context(), person, out.TeamID, teamServiceResolver, cmd.ErrOrStderr())
			return nil
		},
	}
	addPersonFlags(cmd, &human, &humanDomain, "Join")
	cmd.Flags().BoolVar(&hosted, "hosted", false, "The invitation is a hosted team's; join knows one without being told")
	cmd.Flags().StringVar(&signIn.Address, "address", "", "With --hosted: the email address the invitation was sent to")
	cmd.Flags().StringVar(&signIn.Home, "auth-home", "", "With --hosted, for somebody with no ID yet: the protected home of their sign-in")
	cmd.Flags().StringVar(&signIn.Registry, "registry", "", "With --hosted, for somebody with no ID yet: the registry their ID is registered at")
	cmd.Flags().StringVar(&name, "name", "", "With --hosted: your name in the team, when the invitation leaves it to you (the part of your address before the @)")
	cmd.Flags().DurationVar(&timeout, "timeout", 10*time.Minute, "With --hosted: how long to wait for sign-in and admission")
	cmd.Flags().StringVar(&service, "service", "", "With --hosted: the hosted service, which must be the invitation's")
	return cmd
}

func formatTeamInvite(v any) string {
	out := v.(teamInviteOutput)
	var sb strings.Builder
	termtext.Fprintln(&sb, "Invited %s (%s, issued by %s) into %s as %s.", out.MemberDIDAW, out.MemberDIDKey, out.MemberDomain, out.TeamID, out.Alias)
	sb.WriteString(fmt.Sprintf("Certificate: %s\n", out.CertificateID))
	sb.WriteString("Give this invitation to the person; they join with `aweb team join`:\n")
	sb.WriteString(out.Invitation + "\n")
	return sb.String()
}

func formatTeamJoin(v any) string {
	out := v.(teamJoinOutput)
	return fmt.Sprintf("You are in %s as %s.\n", out.TeamID, termtext.Line(out.Alias))
}

// executeTeamInvite is the invitation from the standing home that holds the
// team key (homeTeamController).
func executeTeamInvite(ctx context.Context, home standinghome.Home, request teamInviteRequest, resolver awid.TXTResolver) (teamInviteOutput, error) {
	return inviteToTeam(ctx, request, resolver, homeTeamController(home, request.Registry, "team invite", resolver))
}

// founderTeamController is the invite's controller from a team key an
// own-domain founding's home keeps, for exactly that team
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
		personDomain := awconfig.NormalizeDomain(request.HumanDomain)
		if personDomain == "" {
			return teamInviteOutput{}, usage("--human-domain is required with a did:aw: the domain that issued it")
		}
		pin := ""
		if personDomain == domain {
			pin = controller.pin
		}
		if person, err = resolveInvitedPerson(ctx, resolver, recipient, personDomain, pin); err == nil {
			address, alias, err = organisationAddress(ctx, controller, domain, person, alias)
		}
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

// organisationAddress is the address the team's organisation gave person,
// and their name there: a person has one name in an organisation, their
// address's, in every one of its teams, and their membership carries the
// address (docs/id-certificates.md: the order is the ID, its address, then
// admission with member_address). It is read at the team's registry, among
// the addresses of the person's ID. A person the organisation issued always
// has one, registered when their ID was; without it nothing is signed. A
// person another domain issued is admitted with the ID they have, under the
// name given.
func organisationAddress(ctx context.Context, controller teamController, domain string, person invitedPerson, name string) (string, string, error) {
	listed, err := controller.registry.ListDIDAddressesAt(ctx, controller.pin, person.id)
	if err != nil {
		return "", "", fmt.Errorf("read the addresses of %s at %s: %w", person.id, controller.pin, err)
	}
	for _, address := range listed {
		if address.DIDAW != person.id || address.Domain != domain {
			continue
		}
		if name != "" && name != address.Name {
			return "", "", refuse("member_name_mismatch", "in %s this person is %s, in every team: leave out --name, or give that name. Nothing was signed", domain, address.Name)
		}
		return domain + "/" + address.Name, address.Name, nil
	}
	if person.domain == domain {
		return "", "", refuse("person_address_required", "%s has no address in %s yet: their enrolment registers it, and finishes when they run `aweb id enroll` again. Nothing was signed", person.id, domain)
	}
	if name == "" {
		return "", "", usage("--name is required for a person another domain issued: %s gave them no address", domain)
	}
	return "", name, nil
}

// checkInviteRecipient refuses an email address where a home's team key
// invites: a person is invited by email through their team's service.
func checkInviteRecipient(recipient string) error {
	recipient = strings.TrimSpace(recipient)
	if strings.Contains(recipient, "@") && !strings.HasPrefix(recipient, "did:") {
		return refuse("email_invitation_unavailable", "%s cannot be invited by email from a home; run this as the person signed in on this machine, or invite them by their did:aw with --human-domain, or by their address", recipient)
	}
	return nil
}

// invitedPerson is a registered person as their own issuer's registry
// records them now.
type invitedPerson struct {
	id, didKey, domain string
}

// resolveInvitedPerson reads id at the registry domain's _awid record names,
// or at pin where that record names none, and verifies its registered chain
// there as a current human's of domain. pin is the domain's registry as the
// asker already knows it, "" for none.
func resolveInvitedPerson(ctx context.Context, resolver awid.TXTResolver, id, domain, pin string) (invitedPerson, error) {
	return resolveRegisteredPerson(ctx, resolver, id, domain, pin, false)
}

func resolveRegisteredPerson(ctx context.Context, resolver awid.TXTResolver, id, domain, pin string, reportOwnerStatus bool) (invitedPerson, error) {
	registry, err := registrysel.DomainRegistry(ctx, resolver, domain, pin)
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
	readEvidence := func(chain map[string]any) (*awid.IDChainEvidence, error) {
		if !reportOwnerStatus {
			return status.IDChainEvidence(ctx, chain, subject, domain), nil
		}
		evidence, err := status.ReadIDChainEvidence(ctx, chain, subject, domain)
		if err != nil {
			return nil, permanentOwnerStatusFailure(err)
		}
		return evidence, nil
	}
	evidence, err := readEvidence(nil)
	if err != nil {
		return invitedPerson{}, err
	}
	chain, err := awid.RegisteredIDChain(evidence.Status, id)
	if err != nil {
		if reportOwnerStatus {
			if errors.Is(err, awid.ErrMalformedIDStatus) {
				return invitedPerson{}, permanentOwnerStatusFailure(err)
			}
			// An absent row in the raw status can mean omission or an explicit
			// missing assertion. Only the checked snapshot distinguishes them.
			return invitedPerson{}, permanentOwnerChainRefusal(awid.CheckIDChain(nil, subject, evidence, domain), evidence, domain, id)
		}
		return invitedPerson{}, fmt.Errorf("%s is not a registered ID of %s at %s: %w", id, domain, registry, err)
	}
	evidence, err = readEvidence(chain)
	if err != nil {
		return invitedPerson{}, err
	}
	verdict := awid.CheckIDChain(chain, subject, evidence, domain)
	if verdict.IdentityValid == nil || !*verdict.IdentityValid {
		if reportOwnerStatus {
			return invitedPerson{}, permanentOwnerChainRefusal(verdict, evidence, domain, id)
		}
		return invitedPerson{}, fmt.Errorf("%s is not a current ID of %s at %s: %s", id, domain, registry, verdict.Refusal)
	}
	if verdict.Kind == nil || *verdict.Kind != awid.IDCertificateKindHuman {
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
	person, err := resolveInvitedPerson(ctx, resolver, strings.TrimSpace(read.DIDAW), domain, "")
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
	if _, err := registrysel.CheckPin(ctx, resolver, domain, invitation.RegistryURL); err != nil {
		return teamJoinOutput{}, err
	}
	// The person as join selects them; its success names this selection only.
	selected, err := loadHumanParent(personDomain, invitation.MemberDIDAW)
	if err != nil {
		return teamJoinOutput{}, err
	}
	installed, err := executePersonInstallCert(ctx, p, domain, team, invitation.CertificateID, invitation.RegistryURL, false, resolver)
	var refused *awid.RegistryError
	if errors.As(err, &refused) && refused.StatusCode == http.StatusConflict {
		// The registry serves no revoked certificate: say that it is one.
		if inactive := checkMembershipActive(ctx, resolver, invitation, domain, team); inactive != nil {
			err = inactive
		}
	}
	if err != nil {
		return teamJoinOutput{}, err
	}
	if afterTeamJoinInstall != nil {
		afterTeamJoinInstall()
	}
	if err := checkJoinedCertificate(invitation, personDomain, selected); err != nil {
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

// checkJoinedCertificate is join's last check, for the person join selected.
// Under the person's lock, the person must still be that selection
// (personUnchanged), and the certificate installed in their record must be
// the invited one, naming that person at their key, globally, in the team
// (checkPersonCertificate). The fetch it was installed from already required
// it current at the team's registry, under the team's current key.
func checkJoinedCertificate(invitation teamInvitation, personDomain string, selected *humanParent) error {
	return humanRecordLock(selected.dir)(func() error {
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
		return checkPersonCertificate(installed, invitation.TeamID, selected.record)
	})
}

// checkMembershipActive reads the certificate's status at the team's
// registry, which the team namespace's record must allow, and requires it
// active.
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
	// The first-run analysis, J26: why, in words, and what to do.
	invalid := func(why string) error {
		return refuse("invitation_invalid", "That is not an aweb invitation: %s. Run the same command again and paste the whole line you were sent; if it was cut, ask the person who invited you to send it again.", why)
	}
	if strings.HasPrefix(encoded, "aw_inv_") {
		// Every hosted invitation this aweb reads is joined as one before it
		// gets here (hostedInvitationPrefix): this one is of a newer kind
		// (the first-run analysis, J27).
		return teamInvitation{}, refuse("invitation_unsupported", "This invitation is of a newer kind than this aweb reads. Update aweb, then run the same command again.")
	}
	body, ok := strings.CutPrefix(encoded, teamInvitationPrefix)
	if !ok {
		return teamInvitation{}, invalid("it does not start with " + hostedInvitationPrefix + " or " + teamInvitationPrefix)
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return teamInvitation{}, invalid("it was cut short or changed")
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()
	var invitation teamInvitation
	if err := decoder.Decode(&invitation); err != nil || decoder.More() {
		return teamInvitation{}, invalid("it was cut short or changed")
	}
	if invitation.V != 1 {
		return teamInvitation{}, invalid(fmt.Sprintf("it is of version %d, which this aweb does not read", invitation.V))
	}
	domain, team, err := awid.ParseTeamID(invitation.TeamID)
	if err != nil || awid.BuildTeamID(domain, team) != invitation.TeamID {
		return teamInvitation{}, invalid("its team is not written as aweb writes it")
	}
	registry, err := awid.CanonicalRegistryServerOrigin(invitation.RegistryURL)
	if err != nil || registry != invitation.RegistryURL {
		return teamInvitation{}, invalid("its registry is not written as aweb writes it")
	}
	if !strings.HasPrefix(invitation.MemberDIDAW, "did:aw:") || strings.TrimSpace(invitation.CertificateID) == "" ||
		awconfig.NormalizeDomain(invitation.MemberDomain) != invitation.MemberDomain || invitation.MemberDomain == "" {
		return teamInvitation{}, invalid("it names no member or no membership")
	}
	return invitation, nil
}

// noInvitation is what a join says when no invitation was given (the
// first-run analysis, J25).
const noInvitation = "No invitation was given. Run the same command again, and paste the invitation you were sent when it asks: the whole line that starts with " + hostedInvitationPrefix + " or " + teamInvitationPrefix + "."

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
		return "", usage("%s", noInvitation)
	}
	return strings.TrimSpace(line), nil
}
