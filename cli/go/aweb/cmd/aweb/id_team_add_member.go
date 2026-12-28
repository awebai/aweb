package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

// id team add-member is aw's (cli/go/cmd/aw/id_team.go:2328-2470,
// team_membership_issuer.go and validateMemberAddressForCertificate,
// id_team.go:4037-4085, at 8a93651be7) on the standing home: the home holding
// the team key signs a member's team certificate and registers it at the
// team's pinned registry. It writes nothing to the home. The team key is the
// home's own (team-keys/, docs/design/aweb-cli.md §3.1); the team's registry is
// chosen by the home's records or --registry and checked against the team
// namespace's _awid record, and a member address is read from the registry
// its own namespace's record names, never from an inherited locator (§1.2).
// The certificate is issued once: a lost response is not retried. aw's
// deprecated --lifetime selector is not carried.

type teamAddMemberRequest struct {
	Team, Namespace string
	// Member is an address whose registered key and stable identity the
	// certificate names; DID with Name names the member directly.
	Member, DID, Name string
	DIDAW, Address    string
	Global, Local     bool
	Registry          string
}

type teamAddMemberOutput struct {
	Status        string `json:"status"`
	Member        string `json:"member"`
	TeamID        string `json:"team_id"`
	MemberAddress string `json:"member_address,omitempty"`
	CertificateID string `json:"certificate_id"`
	FetchCommand  string `json:"fetch_command,omitempty"`
}

func newTeamAddMemberCmd() *cobra.Command {
	var request teamAddMemberRequest
	var admitBinding, founderHome string
	var keyHolder bool
	cmd := &cobra.Command{
		Use:   "add-member",
		Short: "Add a member by signing and registering its team certificate",
		Long: "Add a member by signing and registering its team certificate.\n\n" +
			"For an addressed member of an own domain, --founder-home selects the completed\n" +
			"founding's protected home that holds the team key. Use --member DOMAIN/NAME\n" +
			"and select that domain with --namespace and the team with --team.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Flags().Changed("expected-binding-file") {
				return runGuardedAdmit(cmd, admitBinding, founderHome, keyHolder, request)
			}
			if keyHolder {
				return usage("--key-holder asks for a seat binding's hand-off: pass the admit effect with --expected-binding-file")
			}
			if cmd.Flags().Changed("founder-home") {
				if err := checkFounderAddressedAdmission(cmd, founderHome, request); err != nil {
					return err
				}
				resolver := teamServiceResolver
				out, err := addTeamMember(cmd.Context(), request, resolver, founderTeamController(founderHome, resolver))
				if err != nil {
					return err
				}
				return printOutput(cmd, out, formatTeamAddMember)
			}
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			out, err := executeTeamAddMember(cmd.Context(), home, request, &awid.NetTXTResolver{})
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatTeamAddMember)
		},
	}
	cmd.Flags().StringVar(&request.Team, "team", "", "Team name")
	cmd.Flags().StringVar(&request.Namespace, "namespace", "", "Namespace domain")
	cmd.Flags().StringVar(&request.Member, "member", "", "Member address (e.g. acme.com/alice)")
	cmd.Flags().StringVar(&request.DID, "did", "", "Member did:key for direct certificate issuance")
	cmd.Flags().StringVar(&request.Name, "name", "", "Member name to use with --did")
	cmd.Flags().BoolVar(&request.Local, "local", false, "Issue a local workspace member certificate for --did (default)")
	cmd.Flags().BoolVar(&request.Global, "global", false, "Issue a global member certificate for --did")
	cmd.Flags().StringVar(&request.DIDAW, "did-aw", "", "Optional stable did:aw when using --did")
	cmd.Flags().StringVar(&request.Address, "address", "", "Optional member address when using --did --global")
	cmd.Flags().StringVar(&request.Registry, "registry", "", "The team's registry, when this home records none for it")
	cmd.Flags().StringVar(&admitBinding, "expected-binding-file", "", "A seat binding's admit effect: admit the seat once, keeping its certificate before the only POST")
	cmd.Flags().StringVar(&founderHome, "founder-home", "", "Use the founding's retained team key for an addressed member or the guarded admin-team hand-off")
	cmd.Flags().BoolVar(&keyHolder, "key-holder", false, "With --expected-binding-file, ask the holder of the team's key to answer the binding's hand-off, as the machine that issued the seat")
	return cmd
}

func checkFounderAddressedAdmission(cmd *cobra.Command, home string, request teamAddMemberRequest) error {
	if marker := agentRuntimeMarker(); marker != "" {
		return usage("an agent runtime cannot use the founder's team key to add a member (%s is set)", marker)
	}
	if err := founderHomeSelection(cmd); err != nil {
		return err
	}
	if strings.TrimSpace(home) == "" {
		return usage("--founder-home must name the completed founding's protected home")
	}
	for _, flag := range []string{"did", "did-aw", "name", "address", "local", "global", "key-holder"} {
		if cmd.Flags().Changed(flag) {
			return usage("addressed admission with --founder-home does not take --%s", flag)
		}
	}
	domain, name, err := parseAddress(request.Member)
	if err != nil || domain == "" || name == "" || strings.Contains(name, "/") ||
		domain != awconfig.NormalizeDomain(request.Namespace) || request.Member != domain+"/"+name {
		return usage("--founder-home requires a canonical --member DOMAIN/NAME in --namespace")
	}
	return nil
}

// executeTeamAddMember signs and registers the certificate request names,
// with the team key home holds (homeTeamController).
func executeTeamAddMember(ctx context.Context, home standinghome.Home, request teamAddMemberRequest, resolver awid.TXTResolver) (teamAddMemberOutput, error) {
	return addTeamMember(ctx, request, resolver, homeTeamController(home, request.Registry, "add-member", resolver))
}

// teamControllerSource selects the controller for domain/team, and the key
// that signs member address reads, none when there is none; close releases
// what it opened.
type teamControllerSource func(ctx context.Context, domain, team string) (controller teamController, lookupKey ed25519.PrivateKey, close func(), err error)

// homeTeamController is the standing home's source: the team key the home
// holds and the team's registry it records or explicit names
// (selectTeamController), and the home's own key for address reads, as aw
// signs them.
func homeTeamController(home standinghome.Home, explicit, operation string, resolver awid.TXTResolver) teamControllerSource {
	return func(ctx context.Context, domain, team string) (teamController, ed25519.PrivateKey, func(), error) {
		controller, err := selectTeamController(ctx, home, domain, team, explicit, operation, resolver)
		if err != nil {
			return teamController{}, nil, nil, err
		}
		var lookupKey ed25519.PrivateKey
		if key, err := awid.LoadSigningKey(filepath.Join(home.Root, "signing.key")); err == nil {
			lookupKey = key
		} else if !errors.Is(err, os.ErrNotExist) {
			return teamController{}, nil, nil, fmt.Errorf("load signing key: %w", err)
		}
		return controller, lookupKey, func() {}, nil
	}
}

// addTeamMember signs and registers the certificate request names, with the
// controller source selects for the team.
func addTeamMember(ctx context.Context, request teamAddMemberRequest, resolver awid.TXTResolver, source teamControllerSource) (teamAddMemberOutput, error) {
	team := strings.ToLower(strings.TrimSpace(request.Team))
	domain := awconfig.NormalizeDomain(request.Namespace)
	member := strings.TrimSpace(request.Member)
	memberDID := strings.TrimSpace(request.DID)
	memberAlias := strings.TrimSpace(request.Name)
	memberDIDAW := strings.TrimSpace(request.DIDAW)
	memberAddress := strings.TrimSpace(request.Address)
	if request.Global && request.Local {
		return teamAddMemberOutput{}, fmt.Errorf("--global and --local cannot be used together")
	}
	identityScope := awid.IdentityModeLocal
	if request.Global {
		identityScope = awid.IdentityModeGlobal
	}
	if team == "" {
		return teamAddMemberOutput{}, fmt.Errorf("--team is required")
	}
	if domain == "" {
		return teamAddMemberOutput{}, fmt.Errorf("--namespace is required")
	}
	if member == "" && memberDID == "" {
		return teamAddMemberOutput{}, fmt.Errorf("one of --member or --did is required")
	}
	if member != "" && memberDID != "" {
		return teamAddMemberOutput{}, fmt.Errorf("--member and --did are mutually exclusive")
	}
	if memberDID != "" {
		if memberAlias == "" {
			return teamAddMemberOutput{}, fmt.Errorf("--name is required when using --did")
		}
		if memberAddress != "" {
			if identityScope != awid.IdentityModeGlobal {
				return teamAddMemberOutput{}, fmt.Errorf("--address requires --global when using --did")
			}
			if memberDIDAW == "" {
				return teamAddMemberOutput{}, fmt.Errorf("--did-aw is required when --address is set")
			}
		}
	}
	teamID := awid.BuildTeamID(domain, team)

	controller, lookupKey, closeController, err := source(ctx, domain, team)
	if err != nil {
		return teamAddMemberOutput{}, err
	}
	defer closeController()
	teamKey, pin, registry := controller.key, controller.pin, controller.registry

	if member != "" {
		memberDomain, memberName, err := parseAddress(member)
		if err != nil {
			return teamAddMemberOutput{}, err
		}
		memberRegistry, err := addressRegistry(ctx, registry, resolver, memberDomain, pin)
		if err != nil {
			return teamAddMemberOutput{}, err
		}
		address, err := namespaceAddress(ctx, registry, memberRegistry, memberDomain, memberName, lookupKey)
		if err != nil {
			return teamAddMemberOutput{}, fmt.Errorf("resolve member address %s: %w", member, err)
		}
		if err := checkSignedFor(ctx, resolver, registry, memberRegistry, domain, address); err != nil {
			return teamAddMemberOutput{}, err
		}
		memberDID = address.CurrentDIDKey
		memberDIDAW = address.DIDAW
		memberAddress = member
		memberAlias = memberName
		// Local/global flags only apply to the direct --did path; address-backed members are always global.
		identityScope = awid.IdentityModeGlobal
	}

	if member == "" && memberDID != "" && memberAddress != "" {
		addressDomain, _, err := parseAddress(memberAddress)
		if err != nil {
			return teamAddMemberOutput{}, err
		}
		addressRegistryURL, err := addressRegistry(ctx, registry, resolver, addressDomain, pin)
		if err != nil {
			return teamAddMemberOutput{}, err
		}
		address, err := validateMemberAddressForCertificate(ctx, registry, addressRegistryURL, memberAddress, memberDIDAW, memberDID, lookupKey)
		if err != nil {
			return teamAddMemberOutput{}, err
		}
		if err := checkSignedFor(ctx, resolver, registry, addressRegistryURL, domain, address); err != nil {
			return teamAddMemberOutput{}, err
		}
	}

	issuer := teamMembershipIssuer{TeamID: teamID, Key: teamKey, Registry: registry, RegistryURL: pin}
	cert, err := issuer.issue(ctx, awid.TeamCertificateFields{
		MemberDIDKey:  memberDID,
		MemberDIDAW:   memberDIDAW,
		MemberAddress: memberAddress,
		Alias:         memberAlias,
		IdentityScope: identityScope,
	})
	if err != nil {
		return teamAddMemberOutput{}, err
	}
	return teamAddMemberOutput{
		Status:        "added",
		Member:        firstNonEmpty(memberAddress, memberDID),
		TeamID:        teamID,
		MemberAddress: memberAddress,
		CertificateID: cert.CertificateID,
		FetchCommand:  teamFetchCertificateCommand(domain, team, cert.CertificateID),
	}, nil
}

// checkSignedFor is what a team asks of an addressed member, named by --member
// or by --did with --address, before it signs its certificate (product spec v1 section 13: "Every agent has a place in
// the identity tree. Whoever creates it signs for it. A team asks for that
// when it admits the agent."). An agent is admitted when its current ID chain
// verifies and ends in a person, or ends in no person where the organisation
// of teamDomain has turned off the rule that every agent answers to one. A
// person is admitted as before.
func checkSignedFor(ctx context.Context, resolver awid.TXTResolver, registry *awid.RegistryClient, registryURL, teamDomain string, address *awid.RegistryAddress) error {
	who := termtext.Line(address.Domain + "/" + address.Name)
	missing := func(why string) error {
		return refuse("agent_owner_missing", "%s %s, so it is not admitted and nothing was signed. The person who answers for it starts with %s.",
			who, why, ownerInvite("", termtext.Line(address.DIDAW), termtext.Line(address.Name)))
	}
	checked, inTree, err := registeredIDChain(ctx, resolver, registry, registryURL, address)
	if err != nil {
		return err
	}
	if !inTree {
		return missing("has nobody who signed for it")
	}
	verdict := checked.verdict
	switch {
	case verdict.IdentityValid == nil:
		return refuse("agent_identity_unverified", "Could not verify the current identity of %s (%s). Nothing was signed.", who, verdict.Refusal)
	case !*verdict.IdentityValid:
		return missing(fmt.Sprintf("has no valid signature for its identity (%s)", verdict.Refusal))
	case verdict.Kind == nil || *verdict.Kind != awid.IDCertificateKindAgent || verdict.Outcome == awid.IDChainOutcomeNearestHuman:
		return nil
	}
	required, err := everyAgentAnswersToAPerson(ctx, resolver, teamDomain)
	if err != nil {
		return err
	}
	if !required {
		return nil
	}
	return refuse("agent_owner_missing", "%s answers to no person, and %s requires every agent to answer to a person, so it is not admitted and nothing was signed.", who, teamDomain)
}

// everyAgentAnswersToAPerson is the rule as domain's applied organisation
// record states it. A domain with no organisation has not turned it off.
func everyAgentAnswersToAPerson(ctx context.Context, resolver awid.TXTResolver, domain string) (bool, error) {
	record, err := readOrgRecord(ctx, resolver, domain)
	if refusalCode(err) == "organization_not_found" {
		return true, nil
	}
	if err != nil {
		return false, fmt.Errorf("read the rules of %s: %w", domain, err)
	}
	return record.current["every_agent_answers_to_a_person"] != false, nil
}

// teamController is what a controller operation on a team signs with and
// sends to: the team key this home holds, and the team's registry, chosen by
// the home's records or the operator's --registry and checked against the
// team namespace's _awid record. A crossed or unreadable record refuses; it
// never selects another registry.
type teamController struct {
	key      ed25519.PrivateKey
	pin      string
	registry *awid.RegistryClient
}

// selectTeamController reads the team key and selects the pin for operation
// on domain/team.
func selectTeamController(ctx context.Context, home standinghome.Home, domain, team, explicit, operation string, resolver awid.TXTResolver) (teamController, error) {
	teamID := awid.BuildTeamID(domain, team)
	key, err := standinghome.LoadTeamKey(home.Root, domain, team)
	if err != nil {
		return teamController{}, fmt.Errorf("the team controller key for %s was not found: %w (%s is for teams whose controller key this home holds at team-keys/<namespace>/<team>.key)", teamID, err, operation)
	}
	state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return teamController{}, fmt.Errorf("load team state: %w", err)
	}
	pin, err := teamRegistry(home, state, teamID, domain, explicit)
	if err != nil {
		return teamController{}, err
	}
	if _, err := registrysel.CheckPin(ctx, resolver, domain, pin); err != nil {
		return teamController{}, err
	}
	registry := awid.NewAWIDRegistryClient(nil, resolver)
	if err := registry.Resolver.TrustRegistryOrigin(pin); err != nil {
		return teamController{}, err
	}
	return teamController{key: key, pin: pin, registry: registry}, nil
}

// addressRegistry is the registry an address in domain is read from: the one
// domain's own _awid record names, chosen apart from the team's pin, as aw's
// domain route chooses it (id_team.go:2397-2440), and trusted for this read.
func addressRegistry(ctx context.Context, registry *awid.RegistryClient, resolver awid.TXTResolver, domain, pin string) (string, error) {
	registryURL, err := registrysel.DomainRegistry(ctx, resolver, domain, pin)
	if err != nil {
		return "", fmt.Errorf("resolve the registry for member namespace %s: %w", domain, err)
	}
	if err := registry.Resolver.TrustRegistryOrigin(registryURL); err != nil {
		return "", err
	}
	return registryURL, nil
}

// namespaceAddress is the record of domain/name at registryURL. What a registry
// answers for it is copied into commands that a person runs, so an answer that
// names another address, or no registered ID, is refused.
func namespaceAddress(ctx context.Context, registry *awid.RegistryClient, registryURL, domain, name string, key ed25519.PrivateKey) (*awid.RegistryAddress, error) {
	read := registry.GetNamespaceAddressAt
	if key != nil {
		read = func(ctx context.Context, registryURL, domain, name string) (*awid.RegistryAddress, string, error) {
			return registry.GetNamespaceAddressAtSigned(ctx, registryURL, domain, name, key)
		}
	}
	address, _, err := read(ctx, registryURL, domain, name)
	if err != nil {
		return nil, err
	}
	if address.Domain != awconfig.NormalizeDomain(domain) || address.Name != strings.ToLower(strings.TrimSpace(name)) || !awid.RegisteredIDValid(address.DIDAW) {
		return nil, refuse("agent_identity_conflict", "The registry returned a different address or invalid identity for %s/%s.", domain, name)
	}
	return address, nil
}

// validateMemberAddressForCertificate is aw's: an address a certificate names
// must be registered to the member's stable identity and current key. It
// returns the address it read.
func validateMemberAddressForCertificate(ctx context.Context, registry *awid.RegistryClient, registryURL, memberAddress, memberDIDAW, memberDIDKey string, signingKey ed25519.PrivateKey) (*awid.RegistryAddress, error) {
	memberAddress = strings.TrimSpace(memberAddress)
	if memberAddress == "" {
		return nil, nil
	}
	memberDIDAW = strings.TrimSpace(memberDIDAW)
	memberDIDKey = strings.TrimSpace(memberDIDKey)
	if memberDIDAW == "" {
		return nil, fmt.Errorf("member address %q requires member_did_aw", memberAddress)
	}
	if memberDIDKey == "" {
		return nil, fmt.Errorf("member address %q requires member_did_key", memberAddress)
	}
	domain, name, err := parseAddress(memberAddress)
	if err != nil {
		return nil, err
	}
	address, err := namespaceAddress(ctx, registry, registryURL, domain, name, signingKey)
	if err != nil {
		return nil, fmt.Errorf("validate member address %s: %w", memberAddress, err)
	}
	resolvedDIDAW := strings.TrimSpace(address.DIDAW)
	if resolvedDIDAW != memberDIDAW {
		return nil, fmt.Errorf("member address %s belongs to %s, not %s", termtext.Line(memberAddress), termtext.Line(resolvedDIDAW), termtext.Line(memberDIDAW))
	}
	resolvedDIDKey := strings.TrimSpace(address.CurrentDIDKey)
	if resolvedDIDKey == "" {
		return nil, fmt.Errorf("member address %s registry record is missing current_did_key", memberAddress)
	}
	if resolvedDIDKey != memberDIDKey {
		return nil, fmt.Errorf("member address %s resolves to did:key %s, not %s", termtext.Line(memberAddress), termtext.Line(resolvedDIDKey), termtext.Line(memberDIDKey))
	}
	return address, nil
}

// teamMembershipIssuer is aw's (team_membership_issuer.go): signing and
// registration bound to the same controller key and team.
type teamMembershipIssuer struct {
	TeamID         string
	Key            ed25519.PrivateKey
	Registry       *awid.RegistryClient
	RegistryURL    string
	signMember     func(awid.TeamCertificateFields) (*awid.TeamCertificate, error)
	registerMember func(context.Context, *awid.TeamCertificate) error
	listMembers    func(context.Context) ([]awid.RegistryCertificate, error)
}

func (issuer teamMembershipIssuer) sign(member awid.TeamCertificateFields) (*awid.TeamCertificate, error) {
	if issuer.signMember != nil {
		return issuer.signMember(member)
	}
	if len(issuer.Key) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("team signing key is required and must be valid")
	}
	member.Team = issuer.TeamID
	return awid.SignTeamCertificate(issuer.Key, member)
}

func (issuer teamMembershipIssuer) register(ctx context.Context, cert *awid.TeamCertificate) error {
	if issuer.registerMember != nil {
		return issuer.registerMember(ctx, cert)
	}
	domain, team, err := awid.ParseTeamID(issuer.TeamID)
	if err != nil {
		return err
	}
	if len(issuer.Key) != ed25519.PrivateKeySize || cert == nil || cert.Team != issuer.TeamID ||
		cert.TeamDIDKey != awid.ComputeDIDKey(issuer.Key.Public().(ed25519.PublicKey)) {
		return fmt.Errorf("certificate does not match the signing authority for %s", issuer.TeamID)
	}
	return issuer.Registry.RegisterCertificate(ctx, issuer.RegistryURL, domain, team, cert, issuer.Key)
}

func (issuer teamMembershipIssuer) issue(ctx context.Context, member awid.TeamCertificateFields) (*awid.TeamCertificate, error) {
	cert, err := issuer.sign(member)
	if err != nil {
		return nil, err
	}
	if err := issuer.register(ctx, cert); err != nil {
		return nil, fmt.Errorf("register certificate: %w", err)
	}
	return cert, nil
}

// parseAddress is aw's: domain/name, with the domain normalized and the name
// lowercased.
func parseAddress(address string) (domain, name string, err error) {
	parts := strings.SplitN(strings.TrimSpace(address), "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("invalid address %q (expected domain/name)", address)
	}
	return awconfig.NormalizeDomain(parts[0]), strings.ToLower(strings.TrimSpace(parts[1])), nil
}

// teamFetchCertificateCommand is aw's, naming aweb's fetch-cert.
func teamFetchCertificateCommand(domain, team, certificateID string) string {
	return strings.Join([]string{
		"aweb", "id", "team", "fetch-cert",
		"--namespace", awconfig.NormalizeDomain(domain),
		"--team", strings.ToLower(strings.TrimSpace(team)),
		"--cert-id", strings.TrimSpace(certificateID),
	}, " ")
}

// formatTeamAddMember is aw's (id_team_format.go:65-76).
func formatTeamAddMember(v any) string {
	out := v.(teamAddMemberOutput)
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Status:      %s\n", out.Status))
	sb.WriteString(fmt.Sprintf("Team:        %s\n", out.TeamID))
	sb.WriteString(fmt.Sprintf("Member:      %s\n", firstNonEmpty(out.Member, out.MemberAddress)))
	sb.WriteString(fmt.Sprintf("Certificate: %s\n", out.CertificateID))
	if strings.TrimSpace(out.FetchCommand) != "" {
		sb.WriteString(fmt.Sprintf("Fetch:       %s\n", out.FetchCommand))
	}
	return sb.String()
}
