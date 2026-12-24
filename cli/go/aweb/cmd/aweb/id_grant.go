package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/custodypath"
	"github.com/awebai/aw/aweb/internal/grantapps"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

// The resident's scoped grants, minted, read and revoked under its team
// certificate (docs/aweb-sot.md:393-409): aw's id grant mint, list, show and
// revoke (cli/go/cmd/aw/id_grant.go:241-622), with the typed release receipt
// of d89f2c5e0e (cli/go/cmd/aw/release_receipt.go). What differs from aw is
// the client: the standing team client of the selected home and team, so the
// request goes to the home's checked binding. Mint binds the apps the
// resident approved for the team's installation (app_grant.go), as aw does;
// --app-tool and --bundle have no caller and are not carried.

const (
	codeGrantNotFound   = "grant_not_found"
	codeSubjectMismatch = "subject_mismatch"
	codeOutcomeUnknown  = "outcome_unknown"

	releaseRevokeGrant = "revoke_grant"
	releaseConfirmed   = "confirmed"
	releaseUnknown     = "unknown"
	releaseRefused     = "refused"
)

// grantTarget is the one grant a revoke names.
type grantTarget struct {
	GrantID string `json:"grant_id"`
}

// grantRelease is the release a grant revoke reports: its one effect, on
// which exact team, resident and grant, and what is known of it.
type grantRelease struct {
	Effect   string         `json:"effect"`
	TeamID   string         `json:"team_id"`
	Subject  releaseSubject `json:"subject"`
	Target   grantTarget    `json:"target"`
	Outcome  string         `json:"outcome"`
	Code     string         `json:"code"`
	NextStep string         `json:"next_step"`
}

// grantRevokeOutput is a confirmed revoke: aw's status and grant_id, the
// revocation time and the release.
type grantRevokeOutput struct {
	Status    string       `json:"status"`
	GrantID   string       `json:"grant_id"`
	RevokedAt string       `json:"revoked_at"`
	Release   grantRelease `json:"release"`
}

// grantRevocation is the revoke route's reply. A repeat on an already
// revoked grant returns the same reply with its original revoked_at.
type grantRevocation struct {
	GrantID   string `json:"grant_id"`
	Status    string `json:"status"`
	RevokedAt string `json:"revoked_at"`
}

func newIDGrantCommand() *cobra.Command {
	grant := &cobra.Command{
		Use:   "grant",
		Short: "Scoped, revocable session grants derived from this identity",
	}
	list := &cobra.Command{
		Use:   "list",
		Short: "List this identity's session grants",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			holder, err := grantHolderOf(cmd, nil)
			if err != nil {
				return err
			}
			defer holder.close()
			resp, err := holder.client.ListIdentityGrants(cmd.Context())
			if err != nil {
				return err
			}
			return printOutput(cmd, resp, formatIdentityGrants)
		},
	}
	show := &cobra.Command{
		Use:   "show <grant-id>",
		Short: "Show one session grant",
		Args:  cobra.ExactArgs(1),
		RunE:  runGrantShow,
	}
	var expectSubject string
	revoke := &cobra.Command{
		Use:   "revoke <grant-id>",
		Short: "Revoke a session grant",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runGrantRevoke(cmd, args[0], expectSubject)
		},
	}
	revoke.Flags().StringVar(&expectSubject, "expect-subject", "", "Refuse before sending unless the selected identity has this alias")
	for command, use := range map[*cobra.Command]string{list: "List", show: "Show", revoke: "Revoke"} {
		var human, humanDomain string
		addPersonFlags(command, &human, &humanDomain, use)
	}
	grant.AddCommand(newIDGrantMintCommand(), newIDGrantSeatCommand(), list, show, revoke)
	return grant
}

// grantHolder is whose grants a command is about, with their client of the
// selected team: the selected home, or a person (actingPerson), whose
// messaging is set.
type grantHolder struct {
	client *aweb.Client
	signed standinghome.SignedService
	home   standinghome.Home
	person *personSelection
	m      *messaging
}

func (h grantHolder) close() {
	if h.m != nil {
		h.m.Close()
	}
}

// revokeCommand is the revoke of grantID by the same holder.
func (h grantHolder) revokeCommand(grantID, expectSubject string) string {
	if h.person != nil {
		return endGrantCommand(h.person, h.signed.Team, grantID)
	}
	return grantRevokeRetry(h.home.Root, grantID, h.signed.Team, expectSubject)
}

// grantHolderOf is the holder cmd selects. selection, when set, sees their
// reading before any network use.
func grantHolderOf(cmd *cobra.Command, selection func(standinghome.SignedService) error) (grantHolder, error) {
	p, err := actingPerson(cmd)
	if err != nil {
		return grantHolder{}, err
	}
	if p != nil {
		m, err := personMessaging(cmd.Context(), p, selectedTeam(cmd), cmd.CommandPath())
		if err != nil {
			return grantHolder{}, err
		}
		if selection != nil {
			if err := selection(m.standing.signed); err != nil {
				m.Close()
				return grantHolder{}, err
			}
		}
		return grantHolder{client: m.Client, signed: m.standing.signed, person: p, m: &m}, nil
	}
	home, err := selectedHome(cmd)
	if err != nil {
		return grantHolder{}, err
	}
	client, signed, err := signedTeamClient(cmd.Context(), home, selectedTeam(cmd), selection)
	return grantHolder{client: client, signed: signed, home: home}, err
}

func runGrantShow(cmd *cobra.Command, args []string) error {
	grantID := strings.TrimSpace(args[0])
	if grantID == "" {
		return usage("grant id is required")
	}
	holder, err := grantHolderOf(cmd, nil)
	if err != nil {
		return err
	}
	defer holder.close()
	signed := holder.signed
	resp, err := holder.client.ListIdentityGrants(cmd.Context())
	if err != nil {
		return err
	}
	for i := range resp.Grants {
		if strings.TrimSpace(resp.Grants[i].GrantID) == grantID {
			return printOutput(cmd, &resp.Grants[i], formatIdentityGrant)
		}
	}
	return grantNotFoundInTeam(grantID, signed.Team)
}

// grantNotFoundInTeam keeps the selected-team boundary (docs/aweb-sot.md:346)
// and names the recovery in that same team.
func grantNotFoundInTeam(grantID, teamID string) *refusal {
	r := refuse(codeGrantNotFound, "Grant %s was not found in team %s. Run `aweb --team %s id grant list` with the same identity home to choose a grant ID.", termtext.Line(grantID), termtext.Line(teamID), termtext.Line(teamID))
	r.exit = 1
	return r
}

// runGrantRevoke revokes one grant and reports the release. Every outcome
// but a confirmed one is a *refusal carrying the release: subject_mismatch
// before sending (exit 2), a definitive refusal or a request never sent
// (exit 1), and outcome_unknown when nothing settles a sent request (exit 1).
// The release names the team and resident wherever the home's reading could
// be made.
func runGrantRevoke(cmd *cobra.Command, rawGrantID, expectSubject string) error {
	grantID := strings.TrimSpace(rawGrantID)
	release := grantRelease{Effect: releaseRevokeGrant, Target: grantTarget{GrantID: grantID}}
	refused := func(r *refusal) *refusal {
		rel := release
		rel.Outcome, rel.Code = releaseRefused, r.code
		r.release = &rel
		return r
	}
	if grantID == "" {
		return refused(usage("grant id is required"))
	}
	holder, err := grantHolderOf(cmd, func(s standinghome.SignedService) error {
		release.TeamID = s.Team
		release.Subject = releaseSubject{Alias: strings.TrimSpace(s.Certificate.Alias), DID: strings.TrimSpace(s.Certificate.MemberDIDKey), StableID: strings.TrimSpace(s.Identity.StableID)}
		return grantRevocationPrecondition(release.Subject, expectSubject)
	})
	if err != nil {
		return refused(failed(err))
	}
	defer holder.close()

	service := ""
	if holder.person != nil {
		// Whose grant it is, for what the person is told when it ends.
		if listed, err := holder.client.ListIdentityGrants(cmd.Context()); err == nil {
			for _, grant := range listed.Grants {
				if sameGrantID(grant.GrantID, grantID) {
					service = serviceOf(grant)
				}
			}
		}
	}
	kind, revokedAt, sendErr := requestGrantRevocation(cmd.Context(), holder.client, grantID, release.TeamID)
	switch kind {
	case revocationConfirmed:
		release.Outcome = releaseConfirmed
		said := ""
		if holder.person != nil {
			if said, err = holder.m.endedServiceGrant(cmd.Context(), holder.person, service); err != nil {
				r := failed(err)
				r.release = &release
				return r
			}
		}
		return printOutput(cmd, grantRevokeOutput{Status: "revoked", GrantID: grantID, RevokedAt: revokedAt, Release: release}, func(any) string {
			return fmt.Sprintf("Revoked identity grant %s.\n", grantID) + said
		})
	case revocationAmbiguous:
		release.Outcome, release.Code = releaseUnknown, codeOutcomeUnknown
		release.NextStep = holder.revokeCommand(grantID, expectSubject)
		cause := "the revoke reply was not the route's exact answer"
		if sendErr != nil {
			cause = sendErr.Error()
		}
		r := refuse(codeOutcomeUnknown, "%s; grant %s may be revoked: the read-back found no recorded revocation, so retain this identity home and run `%s`", cause, termtext.Line(grantID), release.NextStep)
		r.exit = 1
		r.release = &release
		return r
	}
	if status, isHTTP := awid.HTTPStatusCode(sendErr); isHTTP && status == http.StatusNotFound && awid.DescribeError(sendErr).Detail == "grant not found" {
		return refused(grantNotFoundInTeam(grantID, release.TeamID))
	}
	return refused(failed(sendErr))
}

// failed is err as a refusal: a typed refusal as it is, anything else with
// the code its error envelope reports and exit 1.
func failed(err error) *refusal {
	var typed *refusal
	if errors.As(err, &typed) {
		return typed
	}
	r := refuse(errorEnvelope(err, err.Error()).Error.Code, "%s", err.Error())
	r.exit = 1
	return r
}

// grantRevocationPrecondition is the caller's check on the selected
// resident, before anything is sent. The service's exact grant id, team and
// resident scope carry the binding of the operation itself.
func grantRevocationPrecondition(subject releaseSubject, expectAlias string) error {
	expect := strings.TrimSpace(expectAlias)
	if expect == "" {
		return nil
	}
	alias := strings.TrimSpace(subject.Alias)
	if alias == "" {
		return refuse(codeSubjectMismatch, "the selected identity's alias cannot be read, so --expect-subject %s cannot be proved; select the resident's identity home", termtext.Line(expect))
	}
	if !strings.EqualFold(alias, expect) {
		return refuse(codeSubjectMismatch, "the selected identity is %s, not %s; select the identity home of %s", termtext.Line(alias), termtext.Line(expect), termtext.Line(expect))
	}
	return nil
}

type revocationAttemptKind int

const (
	revocationConfirmed revocationAttemptKind = iota
	revocationRefused
	revocationNotSent
	revocationAmbiguous
)

// requestGrantRevocation sends one grant's revoke and classifies the
// answer. A lost or unusable reply is settled only by an exact read-back of
// the same grant from the same service, team and resident. It is the one
// revoke request, shared by revoke and by a mint whose app-tool snapshot
// could not be written.
func requestGrantRevocation(ctx context.Context, client *aweb.Client, grantID, teamID string) (revocationAttemptKind, string, error) {
	var reply grantRevocation
	sendErr := client.Post(ctx, "/v1/identity-grants/"+url.PathEscape(grantID)+"/revoke", nil, &reply)
	replied := &reply
	if sendErr != nil {
		replied = nil
	}
	kind, revokedAt := classifyGrantRevocation(grantID, replied, sendErr)
	if kind == revocationAmbiguous {
		listed, readErr := client.ListIdentityGrants(ctx)
		var grants []aweb.IdentityGrantView
		if listed != nil {
			grants = listed.Grants
		}
		if at, confirmed := confirmRevocationByReadBack(grantID, teamID, grants, readErr); confirmed {
			kind, revokedAt = revocationConfirmed, at
		}
	}
	return kind, revokedAt, sendErr
}

// classifyGrantRevocation says what one revoke request established. Only the
// route's exact reply confirms; a definitive refusal or a connection that was
// never made establishes that nothing was revoked; anything after dispatch
// that is not an exact reply (a server failure, a lost or unusable response)
// establishes nothing.
func classifyGrantRevocation(grantID string, reply *grantRevocation, err error) (revocationAttemptKind, string) {
	if err == nil {
		if reply != nil && sameGrantID(reply.GrantID, grantID) && reply.Status == "revoked" && strings.TrimSpace(reply.RevokedAt) != "" {
			return revocationConfirmed, reply.RevokedAt
		}
		return revocationAmbiguous, ""
	}
	if status, isHTTP := awid.HTTPStatusCode(err); isHTTP {
		if status >= 500 {
			return revocationAmbiguous, ""
		}
		return revocationRefused, ""
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return revocationNotSent, ""
	}
	return revocationAmbiguous, ""
}

// confirmRevocationByReadBack confirms an ambiguous attempt only from the
// service's recorded revocation of that exact grant in the selected team.
// Expiry, absence or a failed read confirm nothing.
func confirmRevocationByReadBack(grantID, teamID string, grants []aweb.IdentityGrantView, err error) (string, bool) {
	if err != nil {
		return "", false
	}
	for _, grant := range grants {
		if sameGrantID(grant.GrantID, grantID) && strings.EqualFold(strings.TrimSpace(grant.TeamID), strings.TrimSpace(teamID)) && strings.TrimSpace(grant.RevokedAt) != "" {
			return grant.RevokedAt, true
		}
	}
	return "", false
}

// sameGrantID compares grant ids as the route writes them, the canonical
// hyphenated UUID, whatever case the caller typed.
func sameGrantID(a, b string) bool {
	a, b = strings.TrimSpace(a), strings.TrimSpace(b)
	return a != "" && strings.EqualFold(a, b)
}

// grantRevokeRetry is the same revoke as one shell command: the same
// executable, identity home, grant, team and --expect-subject.
func grantRevokeRetry(homeRoot, grantID, teamID, expectSubject string) string {
	argv := []string{"aweb", "--identity-home", homeRoot, "id", "grant", "revoke", grantID, "--team", teamID}
	if expect := strings.TrimSpace(expectSubject); expect != "" {
		argv = append(argv, "--expect-subject", expect)
	}
	return shellCommand(append(argv, "--json")...)
}

func formatIdentityGrant(v any) string {
	grant := v.(*aweb.IdentityGrantView)
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Grant:     %s\n", grant.GrantID))
	if grant.Status != "" {
		sb.WriteString(fmt.Sprintf("Status:    %s\n", grant.Status))
	}
	if grant.Label != "" {
		sb.WriteString(fmt.Sprintf("Label:     %s\n", grant.Label))
	}
	sb.WriteString(fmt.Sprintf("Team:      %s\n", grant.TeamID))
	if grant.SubjectAlias != "" {
		sb.WriteString(fmt.Sprintf("Subject:   %s\n", grant.SubjectAlias))
	}
	if grant.SubjectDIDAW != "" {
		sb.WriteString(fmt.Sprintf("Stable ID: %s\n", grant.SubjectDIDAW))
	}
	if grant.GrantDIDKey != "" {
		sb.WriteString(fmt.Sprintf("Session:   %s\n", grant.GrantDIDKey))
	}
	sb.WriteString(fmt.Sprintf("Scopes:    %s\n", strings.Join(grant.Scopes, ", ")))
	if grant.IssuedAt != "" {
		sb.WriteString(fmt.Sprintf("Issued:    %s\n", grant.IssuedAt))
	}
	sb.WriteString(fmt.Sprintf("Expires:   %s\n", grant.ExpiresAt))
	return sb.String()
}

func formatIdentityGrants(v any) string {
	resp := v.(*aweb.IdentityGrantListResponse)
	if len(resp.Grants) == 0 {
		return "No identity grants.\n"
	}
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("GRANTS: %d\n", len(resp.Grants)))
	for _, grant := range resp.Grants {
		status := grant.Status
		if status == "" {
			status = "active"
		}
		line := fmt.Sprintf("  %s  %s  scopes=%s  expires=%s", grant.GrantID, status, strings.Join(grant.Scopes, ","), grant.ExpiresAt)
		if grant.Label != "" {
			line += fmt.Sprintf("  label=%s", grant.Label)
		}
		sb.WriteString(line + "\n")
	}
	return sb.String()
}

// Grant durations, as aw bounds them (cli/go/cmd/aw/id_grant.go:36-74).
const (
	grantNeverTTL time.Duration = -1
	grantMinTTL                 = 60 * time.Second
	grantMaxTTL                 = 2592000 * time.Second
)

// grantTTL is --ttl: never (revocation-only, the default) or a duration from
// 60s to 720h.
type grantTTL struct{ d time.Duration }

func (t *grantTTL) Set(value string) error {
	if value == "never" {
		t.d = grantNeverTTL
		return nil
	}
	d, err := time.ParseDuration(value)
	if err != nil {
		return err
	}
	if d < grantMinTTL || d > grantMaxTTL {
		return fmt.Errorf("grant duration must be 60s to 720h or never")
	}
	t.d = d
	return nil
}

func (t *grantTTL) String() string {
	if t.d == grantNeverTTL {
		return "never"
	}
	return t.d.String()
}

func (t *grantTTL) Type() string { return "string" }

// grantMintOutput is aw's mint answer (cli/go/cmd/aw/id_grant.go:104-114).
type grantMintOutput struct {
	SkippedApps       []skippedGrantApp       `json:"skipped_apps"`
	Apps              []grantAppInventoryItem `json:"apps"`
	GrantID           string                  `json:"grant_id"`
	ExpiresAt         string                  `json:"expires_at"`
	TeamID            string                  `json:"team_id"`
	Alias             string                  `json:"alias,omitempty"`
	Address           string                  `json:"address,omitempty"`
	Out               string                  `json:"out"`
	CustodySocketPath string                  `json:"custody_socket_path,omitempty"`
}

func newIDGrantMintCommand() *cobra.Command {
	var scopes []string
	var label, out, custodySocket, service, serviceCode, human, humanDomain string
	ttl := grantTTL{d: grantNeverTTL}
	cmd := &cobra.Command{
		Use:   "mint",
		Short: "Mint a session grant and write its grant seat",
		Long: "Mint a session grant and write its grant seat.\n\n" +
			"With --service and --service-code, the line a service's page shows, you let\n" +
			"that service read your mail in one team, until the date it shows or until you\n" +
			"end it. It asks you first, and writes no seat.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Flags().Changed("service") || cmd.Flags().Changed("service-code") {
				return mintForService(cmd, human, humanDomain, service, serviceCode, ttl.d)
			}
			if personRequested(cmd) {
				return usage("a person grants a service with --service and --service-code")
			}
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			answer, err := executeGrantMint(cmd.Context(), home, selectedTeam(cmd), grantMintRequest{
				Scopes: scopes, TTL: ttl.d, Label: label, Out: out, CustodySocket: custodySocket,
				ReservedNames: reservedRootCommandNames(cmd.Root()),
			}, &awid.NetTXTResolver{})
			if err != nil {
				return err
			}
			for _, skipped := range answer.SkippedApps {
				if len(skipped.RecoveryCommand) > 0 {
					fmt.Fprintf(cmd.ErrOrStderr(), "App %s excluded: %s. Re-approve for this team's installation: %s\n", skipped.AppID, skipped.Code, shellCommand(skipped.RecoveryCommand...))
				}
			}
			return printOutput(cmd, answer, formatGrantMint)
		},
	}
	cmd.Flags().StringArrayVar(&scopes, "scope", nil, "Grant scope, repeatable or comma-separated (mail.read, mail.send, chat.read, chat.send, events.read, coord.read, coord.write, presence.write, contacts.read, contacts.write)")
	cmd.Flags().Var(&ttl, "ttl", "Grant duration: never (revocation-only) or a duration from 60s to 720h")
	cmd.Flags().StringVar(&label, "label", "", "Optional label for the grant")
	cmd.Flags().StringVar(&out, "out", "", "Directory to write the grant seat (created fresh; a non-empty directory is refused)")
	cmd.Flags().StringVar(&custodySocket, "custody-socket", "", "Resident custody Unix socket path to write into grant.yaml")
	cmd.Flags().StringVar(&service, "service", "", "The service that asks to read your mail, as its page shows it")
	cmd.Flags().StringVar(&serviceCode, "service-code", "", "The one-time code that service's page shows")
	addPersonFlags(cmd, &human, &humanDomain, "Grant")
	return cmd
}

// grantMintRequest is one mint's flags.
type grantMintRequest struct {
	Scopes        []string
	TTL           time.Duration
	Label         string
	Out           string
	CustodySocket string
	ReservedNames map[string]bool
}

// executeGrantMint is aw's runGrantMint (cli/go/cmd/aw/id_grant.go:341-493).
// Every usage check runs before any request or write. Before
// minting it verifies the resident's binding as team connect does: the
// pinned registry against the domain's _awid record, and the team's server
// record there under the team's current key naming exactly the resident's
// service. The seat's aweb_url and team_did_key are that verified reading,
// in aw's format; the seat never reconfirms them itself (Antares a5514eeb).
// The seat is written only after the server minted the grant: the marker,
// then the session key, then grant.yaml, so a directory is a grant seat only
// once its credential is on disk.
func executeGrantMint(ctx context.Context, home standinghome.Home, teamSelector string, req grantMintRequest, resolver awid.TXTResolver) (grantMintOutput, error) {
	scopes := parseGrantScopes(req.Scopes)
	if len(scopes) == 0 {
		return grantMintOutput{}, usage("--scope is required (e.g. --scope mail.read,mail.send)")
	}
	ttl := req.TTL
	out, err := freshGrantSeat(req.Out)
	if err != nil {
		return grantMintOutput{}, err
	}
	socket, err := grantCustodySocket(req.CustodySocket)
	if err != nil {
		return grantMintOutput{}, err
	}
	client, signed, err := signedTeamClient(ctx, home, teamSelector, nil)
	if err != nil {
		return grantMintOutput{}, err
	}
	domain, team, err := awid.ParseTeamID(signed.Team)
	if err != nil {
		return grantMintOutput{}, err
	}
	if _, err := registrysel.CheckPin(ctx, resolver, domain, signed.Registry); err != nil {
		return grantMintOutput{}, fmt.Errorf("the resident's binding: %w", err)
	}
	teamKey, err := verifyTeamServer(ctx, home, resolver, signed.Registry, domain, team, signed.Team, signed.Base)
	if err != nil {
		return grantMintOutput{}, fmt.Errorf("the resident's binding: %w", err)
	}
	if socket != "" {
		if err := custodypath.Prepare(socket); err != nil {
			return grantMintOutput{}, usage("--custody-socket %s: %v", socket, err)
		}
	}

	// The grant's apps: the resident's approvals for this team, read under
	// the home's lock from the home the signed reading named, then each
	// checked against the team's current installation with no lock held.
	var apps map[string]grantapps.App
	var skipped []skippedGrantApp
	if err := withHomeLock(home, func() error {
		if err := requireSelectedResident(home, signed, "no grant was minted"); err != nil {
			return err
		}
		var err error
		apps, skipped, err = prepareGrantAppSnapshots(home.Root, signed.Team, grantapps.DeniedOrigins(signed.Base, signed.Registry), req.ReservedNames)
		return err
	}); err != nil {
		return grantMintOutput{}, err
	}
	skipped, err = bindGrantInstallations(ctx, client, signed.Team, home.Root, apps, skipped)
	if err != nil {
		return grantMintOutput{}, err
	}

	pub, sessionKey, err := awid.GenerateKeypair()
	if err != nil {
		return grantMintOutput{}, err
	}
	view, err := client.MintIdentityGrant(ctx, &aweb.IdentityGrantMintRequest{
		GrantDIDKey:  awid.ComputeDIDKey(pub),
		Scopes:       scopes,
		TTLSeconds:   int(ttl / time.Second),
		NeverExpires: ttl == grantNeverTTL,
		Label:        strings.TrimSpace(req.Label),
	})
	if err != nil {
		return grantMintOutput{}, err
	}

	cert := signed.Certificate
	grantedScopes := view.Scopes
	if len(grantedScopes) == 0 {
		grantedScopes = scopes
	}
	// A local member name is not a namespace-authorized identity address.
	address := ""
	if cert.IdentityScope != awid.IdentityModeLocal {
		address = firstNonEmpty(strings.TrimSpace(signed.Identity.Address), strings.TrimSpace(cert.MemberAddress))
	}
	teamID := firstNonEmpty(strings.TrimSpace(view.TeamID), strings.TrimSpace(signed.Team))
	state := &awconfig.GrantHome{
		Version: awconfig.GrantHomeSchemaVersion,
		GrantID: strings.TrimSpace(view.GrantID),
		TeamID:  teamID,
		Subject: awconfig.GrantSubject{
			DIDAW:   firstNonEmpty(strings.TrimSpace(view.SubjectDIDAW), strings.TrimSpace(signed.Identity.StableID)),
			DIDKey:  strings.TrimSpace(cert.MemberDIDKey),
			Address: address,
			Alias:   firstNonEmpty(strings.TrimSpace(view.SubjectAlias), strings.TrimSpace(cert.Alias)),
		},
		Scopes:    grantedScopes,
		ExpiresAt: strings.TrimSpace(view.ExpiresAt),
		// The verified service the grant was minted at.
		AwebURL:  signed.Base,
		MintedAt: firstNonEmpty(strings.TrimSpace(view.IssuedAt), time.Now().UTC().Format(time.RFC3339)),
	}
	state.Custody.SocketPath = socket
	// The seat holds no team certificate, so it records the team key the
	// team's server record verified under.
	if teamID == signed.Team {
		state.TeamDIDKey = teamKey
	}
	if len(apps) > 0 {
		snap := &grantapps.Snapshot{Version: grantapps.SnapshotVersion, GrantID: state.GrantID, TeamID: teamID, Apps: apps}
		if err := writeGrantAppSnapshot(home, signed, snap); err != nil {
			return grantMintOutput{}, revokeUnrecordedGrant(ctx, client, home.Root, state.GrantID, teamID, err)
		}
	}
	if err := writeGrantSeat(out, sessionKey, signed.Service, state); err != nil {
		return grantMintOutput{}, fmt.Errorf("write the grant seat for grant %s: %w; revoke it with `%s` and mint again", state.GrantID, err, grantRevokeRetry(home.Root, state.GrantID, teamID, ""))
	}

	return grantMintOutput{
		Apps: grantAppInventory(apps), SkippedApps: append([]skippedGrantApp{}, skipped...),
		GrantID: state.GrantID, ExpiresAt: state.ExpiresAt, TeamID: state.TeamID,
		Alias: state.Subject.Alias, Address: state.Subject.Address,
		Out: out, CustodySocketPath: socket,
	}, nil
}

func formatGrantMint(v any) string {
	answer := v.(grantMintOutput)
	text := fmt.Sprintf("Minted grant %s for %s (team %s), expires %s.\nGrant seat: %s\n",
		answer.GrantID, firstNonEmpty(answer.Address, answer.Alias), answer.TeamID, answer.ExpiresAt, answer.Out)
	if answer.CustodySocketPath != "" {
		text += fmt.Sprintf("Custody socket: %s\n", answer.CustodySocketPath)
	}
	return text
}

// parseGrantScopes is aw's parseGrantScopesWithBundles without bundles:
// repeatable or comma-separated, trimmed, first occurrence kept.
func parseGrantScopes(values []string) []string {
	scopes := []string{}
	seen := map[string]bool{}
	for _, value := range values {
		for _, scope := range strings.Split(value, ",") {
			scope = strings.TrimSpace(scope)
			if scope == "" || seen[scope] {
				continue
			}
			seen[scope] = true
			scopes = append(scopes, scope)
		}
	}
	return scopes
}

// freshGrantSeat is aw's prepareGrantHomeDir as a check only: --out made
// absolute and clean, resolved as a standing selection is, and refused unless
// it is absent or empty. Nothing is created here.
func freshGrantSeat(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", usage("--out is required")
	}
	abs, err := filepath.Abs(raw)
	if err != nil {
		return "", err
	}
	abs = filepath.Clean(abs)
	home, err := standinghome.Resolve("", &abs)
	if err != nil {
		return "", usage("--out %s is not empty; grant seats must be created fresh (%v)", abs, err)
	}
	if home.State != standinghome.StateFresh {
		return "", usage("--out %s is not empty; grant seats must be created fresh", abs)
	}
	return abs, nil
}

// grantCustodySocket checks --custody-socket: an absolute path, within the
// platform's socket path limit. Its directory is prepared only once the
// selection is checked.
func grantCustodySocket(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if !filepath.IsAbs(raw) {
		return "", usage("--custody-socket must be an absolute Unix socket path")
	}
	path := filepath.Clean(raw)
	// aw's validateCustodySocketPathLength (cli/go/cmd/aw/custody.go:1013-1030).
	if limit := custodySocketPathLimit(); limit > 0 && len(path) >= limit {
		return "", usage("custody_socket_path_too_long: custody socket path is %d bytes, platform limit is %d; use a shorter path", len(path), limit-1)
	}
	return path, nil
}

// custodySocketPathLimit is aw's (cli/go/cmd/aw/custody.go:1021-1030): the
// platform's Unix socket path size, including its terminator.
func custodySocketPathLimit() int {
	switch runtime.GOOS {
	case "darwin":
		return 104
	case "linux", "freebsd", "openbsd", "netbsd":
		return 108
	default:
		return 0
	}
}

// writeGrantSeat writes the seat in its local write phase, after the mint
// request: it creates the marker, takes the marker's exclusive lock (a busy
// lock refuses), and under it rechecks that the output still holds nothing
// but the marker before writing the session key, the registry pin (the
// resident's own registries, from the reading mint verified), then grant.yaml
// (docs/design/aweb-cli.md section 3.1, one writer at a time). A refused
// output keeps whatever another writer put there.
func writeGrantSeat(out string, sessionKey ed25519.PrivateKey, service standinghome.Service, state *awconfig.GrantHome) error {
	if err := standinghome.WriteMarker(out); err != nil {
		return err
	}
	lock, err := awconfig.TryLockExistingExclusive(filepath.Join(out, standinghome.MarkerFile))
	if err != nil {
		return fmt.Errorf("lock %s: %w", filepath.ToSlash(out), err)
	}
	defer lock.Close()
	entries, err := os.ReadDir(out)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if entry.Name() != standinghome.MarkerFile {
			return fmt.Errorf("%s now holds %s; grant seats must be created fresh", filepath.ToSlash(out), entry.Name())
		}
	}
	if err := awid.SaveSigningKeyExclusive(filepath.Join(out, standinghome.GrantSigningKeyFile), sessionKey); err != nil {
		return err
	}
	if err := standinghome.WriteGrantRegistry(out, service.Registry, service.IdentityRegistry); err != nil {
		return err
	}
	return awconfig.SaveGrantHomeTo(filepath.Join(out, standinghome.GrantFile), state)
}

// writeGrantAppSnapshot records the grant's app authority under the home's
// lock, after rechecking that the home is still the resident signed reading
// minted it for, and that the resident still approves each app for the same
// installation and origin: neither another resident's home nor an approval
// withdrawn or replaced while the grant was minted gets it.
func writeGrantAppSnapshot(home standinghome.Home, signed standinghome.SignedService, snap *grantapps.Snapshot) error {
	return withHomeLock(home, func() error {
		if err := requireSelectedResident(home, signed, "no snapshot was written"); err != nil {
			return err
		}
		catalog, err := loadAppApprovals(home.Root)
		if err != nil {
			return err
		}
		for name, app := range snap.Apps {
			approval := catalog.Installations[snap.TeamID][name]
			if approval.InstallationID != app.InstallationID || approval.Origin != app.App.Origin {
				return refuse("app_installation_changed", "app_installation_changed: the resident's approval of %s changed while the grant was minted", name)
			}
		}
		return grantapps.Save(home.Root, snap)
	})
}

// revokeUnrecordedGrant revokes a minted grant whose app-tool snapshot could
// not be written, through revoke's own request, as aw does
// (cli/go/cmd/aw/id_grant.go:413-428): no grant is left that custody could
// not sign for exactly.
//
// A refusal keeps its own code, and its message becomes the whole result, so
// the grant and its revoke reach the user, who is shown a refusal's message
// rather than the error around it (main.go).
func revokeUnrecordedGrant(ctx context.Context, client *aweb.Client, home, grantID, teamID string, cause error) error {
	kind, _, revokeErr := requestGrantRevocation(ctx, client, grantID, teamID)
	var result error
	if kind == revocationConfirmed {
		result = fmt.Errorf("record app tool policy for grant %s on team %s: %w (grant revoked)", grantID, teamID, cause)
	} else {
		detail := "the revoke was not confirmed"
		if revokeErr != nil {
			detail = revokeErr.Error()
		}
		result = fmt.Errorf("record app tool policy for grant %s on team %s: %w (revoking the grant also failed: %s; revoke it with `%s`)", grantID, teamID, cause, detail, grantRevokeRetry(home, grantID, teamID, ""))
	}
	var refused *refusal
	if errors.As(cause, &refused) {
		return &refusal{code: refused.code, message: result.Error(), exit: refused.exit}
	}
	return result
}
