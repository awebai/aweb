package main

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"text/tabwriter"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

// The team reads are aw's (cli/go/cmd/aw/id_team.go at 8a93651be7:
// runTeamList, runTeamMembers), on the standing home: the home's own files in
// aw's formats, and its pinned registry (docs/design/aweb-cli.md §1.2, §3.1).

type teamListItem struct {
	TeamID        string `json:"team_id"`
	Alias         string `json:"alias"`
	IdentityScope string `json:"identity_scope,omitempty"`
	IssuedAt      string `json:"issued_at,omitempty"`
	Active        bool   `json:"active"`
	RegistryURL   string `json:"registry_url"`
	AwebURL       string `json:"aweb_url"`
	CertificateID string `json:"certificate_id"`
	WorkspaceID   string `json:"workspace_id"`
}

type teamListOutput struct {
	ActiveTeam  string         `json:"active_team"`
	Memberships []teamListItem `json:"memberships"`
}

type teamMemberItem struct {
	CertificateID string `json:"certificate_id"`
	TeamID        string `json:"team_id"`
	Alias         string `json:"alias"`
	MemberAddress string `json:"member_address,omitempty"`
	MemberDIDKey  string `json:"member_did_key"`
	MemberDIDAW   string `json:"member_did_aw,omitempty"`
	IdentityScope string `json:"identity_scope"`
	IssuedAt      string `json:"issued_at"`
	RevokedAt     string `json:"revoked_at,omitempty"`
	// Kind is "human" or "agent", in a person's list alone: absent where it
	// could not be established.
	Kind string `json:"kind,omitempty"`
}

type teamMembersOutput struct {
	TeamID  string           `json:"team_id"`
	Members []teamMemberItem `json:"members"`
}

// newIDTeamCommand is the `id team` group, attached under the `aweb id` root.
func newIDTeamCommand() *cobra.Command {
	team := &cobra.Command{Use: "team", Short: "Team membership"}
	team.AddCommand(newTeamCreateCmd(), newTeamListCmd(), newTeamMembersCmd(), newTeamAddMemberCmd(), newTeamRemoveMemberCmd(), newTeamLeaveCmd(), newTeamInstallCertCmd(), newTeamFetchCertCmd(), newTeamRegisterCmd(), newTeamSetServerCmd(), newTeamShowServerCmd(), newTeamAcceptInvitationCmd())
	return team
}

func newTeamListCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List this home's recorded team memberships",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			out, err := executeTeamList(home)
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatTeamList)
		},
	}
}

func newTeamMembersCmd() *cobra.Command {
	var teamID, registry, human, humanDomain string
	var includeRevoked bool
	cmd := &cobra.Command{
		Use:   "members",
		Short: "List a team's members from AWID certificates",
		Long: "List a team's members from AWID certificates.\n\n" +
			"With --human DID --human-domain D, or signed in on this machine with no home\n" +
			"selected, the person reads it as a member of the team, at the registry their\n" +
			"membership pins, and each member's kind, human or agent, is given where their ID\n" +
			"establishes it.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			person, err := actingPerson(cmd)
			if err != nil {
				return err
			}
			if person != nil {
				out, err := executePersonTeamMembers(cmd.Context(), person, teamID, registry, includeRevoked, &awid.NetTXTResolver{})
				if err != nil {
					return err
				}
				return printOutput(cmd, out, formatTeamMembers)
			}
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			out, err := executeTeamMembers(cmd.Context(), home, teamID, registry, includeRevoked, &awid.NetTXTResolver{})
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatTeamMembers)
		},
	}
	cmd.Flags().StringVar(&teamID, "team-id", "", "Team ID (team:domain); defaults to the home's or person's active team")
	cmd.Flags().StringVar(&registry, "registry", "", "Registry origin; it must equal the home's or person's pinned registry")
	cmd.Flags().BoolVar(&includeRevoked, "include-revoked", false, "Include revoked certificates")
	addPersonFlags(cmd, &human, &humanDomain, "Read")
	return cmd
}

// executeTeamList answers from the home's teams.yaml, team-certs/ and
// workspace.yaml, with no request.
func executeTeamList(home standinghome.Home) (teamListOutput, error) {
	state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return teamListOutput{}, fmt.Errorf("this home has no teams.yaml; join a team first")
		}
		return teamListOutput{}, err
	}
	// The binding only supplies optional coordinates. Team state owns the list.
	workspace, _ := awconfig.LoadWorktreeWorkspaceFrom(filepath.Join(home.Root, "workspace.yaml"))

	items := make([]teamListItem, 0, len(state.Memberships))
	for _, membership := range state.Memberships {
		item := teamListItem{
			TeamID:      strings.TrimSpace(membership.TeamID),
			Alias:       strings.TrimSpace(membership.Alias),
			Active:      strings.EqualFold(strings.TrimSpace(membership.TeamID), strings.TrimSpace(state.ActiveTeam)),
			RegistryURL: strings.TrimSpace(membership.RegistryURL),
			AwebURL:     strings.TrimSpace(membership.AwebURL),
		}
		cert, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(home.Root, membership.TeamID)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return teamListOutput{}, fmt.Errorf("read certificate for %s: %w; restore that team's certificate before listing its membership", membership.TeamID, err)
		}
		if cert != nil {
			item.IdentityScope = awid.NormalizeIdentityScope(cert.IdentityScope)
			item.IssuedAt = strings.TrimSpace(cert.IssuedAt)
			item.CertificateID = strings.TrimSpace(cert.CertificateID)
		}
		if workspace != nil {
			if bound := workspace.Membership(membership.TeamID); bound != nil {
				item.WorkspaceID = strings.TrimSpace(bound.WorkspaceID)
				if item.AwebURL == "" {
					item.AwebURL = strings.TrimSpace(workspace.AwebURL)
				}
			}
		}
		items = append(items, item)
	}
	return teamListOutput{ActiveTeam: strings.TrimSpace(state.ActiveTeam), Memberships: items}, nil
}

// executeTeamMembers reads the team's certificate roster from the team's
// registry. A private team's read is signed by the home's own key, then by the
// team key the home holds; only the registry's visibility refusal moves to the
// next key, as in aw (cli/go/cmd/aw/team_read_auth.go).
func executeTeamMembers(ctx context.Context, home standinghome.Home, teamID, registry string, includeRevoked bool, resolver awid.TXTResolver) (teamMembersOutput, error) {
	state, err := awconfig.LoadTeamStateFromIdentityHome(home.Root)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return teamMembersOutput{}, fmt.Errorf("load team state: %w", err)
	}
	if strings.TrimSpace(teamID) == "" {
		if state == nil || strings.TrimSpace(state.ActiveTeam) == "" {
			return teamMembersOutput{}, fmt.Errorf("--team-id is required when this home has no active team")
		}
		teamID = state.ActiveTeam
	}
	domain, team, err := awid.ParseTeamID(strings.TrimSpace(teamID))
	if err != nil {
		return teamMembersOutput{}, err
	}
	teamID = awid.BuildTeamID(domain, team)
	pin, err := teamRegistry(home, state, teamID, domain, registry)
	if err != nil {
		return teamMembersOutput{}, err
	}
	// The pin is checked against the domain's _awid record before any
	// registry request; the frozen registry is refused there too.
	if _, err := registrysel.CheckPin(ctx, resolver, domain, pin); err != nil {
		return teamMembersOutput{}, err
	}
	client := awid.NewAWIDRegistryClient(nil, resolver)
	if err := client.Resolver.TrustRegistryOrigin(pin); err != nil {
		return teamMembersOutput{}, err
	}
	signers, err := teamReadSigners(home.Root, domain, team)
	if err != nil {
		return teamMembersOutput{}, err
	}
	var certs []awid.RegistryCertificate
	if err := readSignedTeamState(signers, func(key ed25519.PrivateKey) error {
		var listErr error
		certs, listErr = client.ListCertificates(ctx, pin, domain, team, !includeRevoked, key)
		return listErr
	}); err != nil {
		if friendly := friendlyTeamReadError(err, teamID, len(signers) > 0); friendly != err {
			return teamMembersOutput{}, friendly
		}
		return teamMembersOutput{}, fmt.Errorf("list team members for %s: %w", teamID, err)
	}
	return teamMembers(teamID, certs), nil
}

// executePersonTeamMembers is executeTeamMembers for a person, signed through
// their custody as executePersonTeamShowServer signs its read; a person whose
// key their service holds is read for there (heldTeamMembers).
func executePersonTeamMembers(ctx context.Context, p *personSelection, teamID, registry string, includeRevoked bool, resolver awid.TXTResolver) (teamMembersOutput, error) {
	return byCustody(ctx, p, resolver, func(held servedPerson) (teamMembersOutput, error) {
		return heldTeamMembers(ctx, held.signIn, held.selection, teamID, registry, includeRevoked, resolver)
	}, func() (teamMembersOutput, error) {
		return ownTeamMembers(ctx, p, teamID, registry, includeRevoked, resolver)
	})
}

// ownTeamMembers is executePersonTeamMembers with the key on this computer.
func ownTeamMembers(ctx context.Context, p *personSelection, teamID, registry string, includeRevoked bool, resolver awid.TXTResolver) (teamMembersOutput, error) {
	personDomain := awconfig.NormalizeDomain(p.Domain)
	custody, err := openPersonCustody(ctx, p)
	if err != nil {
		return teamMembersOutput{}, err
	}
	defer custody.close()
	selected, err := loadHumanParent(personDomain, strings.TrimSpace(p.ID))
	if err != nil {
		return teamMembersOutput{}, err
	}
	membership, err := readPersonMembership(selected, teamID)
	if err != nil {
		return teamMembersOutput{}, err
	}
	if registry = strings.TrimSpace(registry); registry != "" && registry != membership.pin {
		return teamMembersOutput{}, usage("--registry %s is not %s, where %s is", registry, membership.pin, membership.teamID)
	}
	if _, err := registrysel.CheckPin(ctx, resolver, membership.domain, membership.pin); err != nil {
		return teamMembersOutput{}, err
	}
	client := awid.NewAWIDRegistryClient(nil, resolver)
	if err := client.Resolver.TrustRegistryOrigin(membership.pin); err != nil {
		return teamMembersOutput{}, err
	}
	session, err := custody.session(p, selected)
	if err != nil {
		return teamMembersOutput{}, err
	}
	session.operation = "list the members of " + membership.teamID + " as " + membership.cert.Alias
	session.watchSignals()
	defer session.close()
	certs, err := client.ListCertificatesWithSigner(ctx, membership.pin, membership.domain, membership.team, !includeRevoked, selected.record.DIDKey, personSigner(session, personDomain, selected))
	if err != nil {
		if awid.IsTeamPrivateError(err) {
			return teamMembersOutput{}, refuse("team_private", "%s is private, and %s is not one of its members now", membership.teamID, selected.record.StableID)
		}
		return teamMembersOutput{}, fmt.Errorf("list team members for %s: %w", membership.teamID, err)
	}
	out := teamMembers(membership.teamID, certs)
	nameKinds(ctx, out.Members, membership.pin, resolver)
	return out, nil
}

// nameKinds gives each member its kind: a local member is an agent, and
// what a member with an ID of its own is, its current ID certificate says,
// read and verified at pin. A revoked membership's is not asked.
func nameKinds(ctx context.Context, members []teamMemberItem, pin string, resolver awid.TXTResolver) {
	var wait sync.WaitGroup
	slots := make(chan struct{}, 8)
	for i := range members {
		member := &members[i]
		if member.IdentityScope == awid.IdentityModeLocal {
			member.Kind = string(awid.IDCertificateKindAgent)
			continue
		}
		if member.MemberDIDAW == "" || member.RevokedAt != "" {
			continue
		}
		wait.Add(1)
		go func() {
			defer wait.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			verdict, err := verifyOwnIdentity(ctx, &awconfig.WorktreeIdentity{DID: member.MemberDIDKey, StableID: member.MemberDIDAW, RegistryURL: pin}, nil, resolver)
			if err == nil && verdict.IdentityValid != nil && *verdict.IdentityValid && verdict.Kind != nil {
				member.Kind = *verdict.Kind
			}
		}()
	}
	wait.Wait()
}

// teamMembers is the answer for teamID's certificates.
func teamMembers(teamID string, certs []awid.RegistryCertificate) teamMembersOutput {
	items := make([]teamMemberItem, 0, len(certs))
	for _, cert := range certs {
		items = append(items, teamMemberItem{
			CertificateID: strings.TrimSpace(cert.CertificateID),
			TeamID:        strings.TrimSpace(cert.TeamID),
			Alias:         strings.TrimSpace(cert.Alias),
			MemberAddress: strings.TrimSpace(cert.MemberAddress),
			MemberDIDKey:  strings.TrimSpace(cert.MemberDIDKey),
			MemberDIDAW:   strings.TrimSpace(cert.MemberDIDAW),
			IdentityScope: awid.NormalizeIdentityScope(cert.IdentityScope),
			IssuedAt:      strings.TrimSpace(cert.IssuedAt),
			RevokedAt:     strings.TrimSpace(cert.RevokedAt),
		})
	}
	sort.SliceStable(items, func(i, j int) bool {
		left := strings.ToLower(firstNonEmpty(items[i].Alias, items[i].MemberAddress, items[i].MemberDIDAW, items[i].MemberDIDKey, items[i].CertificateID))
		right := strings.ToLower(firstNonEmpty(items[j].Alias, items[j].MemberAddress, items[j].MemberDIDAW, items[j].MemberDIDKey, items[j].CertificateID))
		return left < right
	})
	return teamMembersOutput{TeamID: teamID, Members: items}
}

// teamRegistry is the registry of teamID, chosen as aw chooses it
// (cli/go/cmd/aw/registry_authority.go:114-131, 169-178 at 8a93651be7),
// from the home's own records only:
//  1. the registry of the home's exact membership in the team;
//  2. the identity's registry, when the identity's address is in the team's
//     domain, or when the home is a member and its identity has no address
//     (aw's team route: an addressless member uses the identity's pin);
//  3. otherwise --registry, which is how a team's controller that is not a
//     member names it.
//
// A --registry that differs from a recorded pin is refused. aw's further
// sources (service discovery, configured defaults) are not carried: an
// inherited or discovered locator never selects a standing registry
// (docs/design/aweb-cli.md §1.2).
func teamRegistry(home standinghome.Home, state *awconfig.TeamState, teamID, domain, explicit string) (string, error) {
	explicit = strings.TrimSpace(explicit)
	recorded := ""
	membership := state.Membership(teamID)
	if membership != nil {
		recorded = strings.TrimSpace(membership.RegistryURL)
	}
	if recorded == "" {
		identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, "identity.yaml"))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		if identity != nil {
			identityDomain, _, addressed := awconfig.CutIdentityAddress(identity.Address)
			if (addressed && strings.EqualFold(identityDomain, domain)) || (membership != nil && !addressed) {
				recorded = strings.TrimSpace(identity.RegistryURL)
			}
		}
	}
	switch {
	case recorded != "" && explicit != "" && !awid.SameRegistryOrigin(explicit, recorded):
		return "", fmt.Errorf("--registry %s is not the pinned registry %q this home records for %s", explicit, recorded, teamID)
	case recorded != "":
		return awid.CanonicalRegistryServerOrigin(recorded)
	case explicit != "":
		return awid.CanonicalRegistryServerOrigin(explicit)
	}
	if membership != nil {
		return "", fmt.Errorf("this home records no registry for %s: neither its membership nor its identity names one. Name the team's registry with --registry", teamID)
	}
	return "", fmt.Errorf("this home records no registry for %s: it is not a member, and its identity is not in %s. A team controller names the team's registry with --registry", teamID, domain)
}

// teamReadSigners returns the home's keys that may authorize a signed read of
// domain/team: its own signing key, then the team key it holds at
// team-keys/<domain>/<team>.key in aw's format.
func teamReadSigners(homeRoot, domain, team string) ([]ed25519.PrivateKey, error) {
	var signers []ed25519.PrivateKey
	if key, err := awid.LoadSigningKey(filepath.Join(homeRoot, "signing.key")); err == nil {
		signers = append(signers, key)
	}
	key, err := standinghome.LoadTeamKey(homeRoot, domain, team)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if key != nil && !containsSigningKey(signers, key) {
		signers = append(signers, key)
	}
	return signers, nil
}

func containsSigningKey(keys []ed25519.PrivateKey, candidate ed25519.PrivateKey) bool {
	for _, key := range keys {
		if key.Equal(candidate) {
			return true
		}
	}
	return false
}

// readSignedTeamState runs read once per candidate key, in order. Only the
// registry's visibility refusal advances to the next key; any other error is
// returned as it arrives.
func readSignedTeamState(signers []ed25519.PrivateKey, read func(ed25519.PrivateKey) error) error {
	if len(signers) == 0 {
		return read(nil)
	}
	var lastErr error
	for _, key := range signers {
		err := read(key)
		if err == nil {
			return nil
		}
		if !awid.IsTeamPrivateError(err) {
			return err
		}
		lastErr = err
	}
	return lastErr
}

// friendlyTeamReadError converts the registry's team_private refusal into a
// message the operator can act on; every other error passes through unchanged.
func friendlyTeamReadError(err error, teamID string, signed bool) error {
	if err == nil || !awid.IsTeamPrivateError(err) {
		return err
	}
	teamID = strings.TrimSpace(teamID)
	if signed {
		return &plainRefusal{text: fmt.Sprintf("team %s is private, and no signing key in this home is authorized to read it: none is the team controller key and none holds an unrevoked membership certificate in the team", teamID), err: err}
	}
	return &plainRefusal{text: fmt.Sprintf("team %s is private, and this home has no signing credentials for it, so the registry refused the unsigned read", teamID), err: err}
}

func printOutput(cmd *cobra.Command, v any, format func(any) string) error {
	if flag := cmd.Flag("json"); flag != nil && flag.Value.String() == "true" {
		return json.NewEncoder(cmd.OutOrStdout()).Encode(v)
	}
	// Text goes through aw's terminal filter, as aw writes it
	// (cli/go/cmd/aw/helpers.go:1498-1517 at 8a93651be7).
	_, err := io.WriteString(cmd.OutOrStdout(), termtext.Body(format(v)))
	return err
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return value
		}
	}
	return ""
}

func formatTeamList(v any) string {
	out := v.(teamListOutput)
	if len(out.Memberships) == 0 {
		return "No team memberships.\n"
	}
	var sb strings.Builder
	tw := tabwriter.NewWriter(&sb, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ACTIVE\tTEAM\tNAME\tIDENTITY\tISSUED")
	for _, item := range out.Memberships {
		active := ""
		if item.Active {
			active = "*"
		}
		identityClass := "-"
		if strings.TrimSpace(item.IdentityScope) != "" {
			identityClass = awid.NormalizeIdentityScope(item.IdentityScope)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", active, item.TeamID, item.Alias, identityClass, firstNonEmpty(item.IssuedAt, "-"))
	}
	_ = tw.Flush()
	return sb.String()
}

func formatTeamMembers(v any) string {
	out := v.(teamMembersOutput)
	var sb strings.Builder
	if len(out.Members) == 0 {
		fmt.Fprintf(&sb, "No members found for %s.\n", strings.TrimSpace(out.TeamID))
		return sb.String()
	}
	sb.WriteString(fmt.Sprintf("Team: %s\n", strings.TrimSpace(out.TeamID)))
	tw := tabwriter.NewWriter(&sb, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "NAME\tMEMBER\tDID\tIDENTITY\tISSUED\tREVOKED\tCERTIFICATE")
	for _, item := range out.Members {
		member := firstNonEmpty(item.MemberAddress, item.MemberDIDAW, item.MemberDIDKey, "-")
		did := firstNonEmpty(item.MemberDIDAW, item.MemberDIDKey, "-")
		identity := "-"
		if strings.TrimSpace(item.IdentityScope) != "" {
			identity = awid.NormalizeIdentityScope(item.IdentityScope)
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			firstNonEmpty(item.Alias, "-"), member, did, identity,
			firstNonEmpty(item.IssuedAt, "-"), firstNonEmpty(item.RevokedAt, "-"), firstNonEmpty(item.CertificateID, "-"))
	}
	_ = tw.Flush()
	return sb.String()
}
