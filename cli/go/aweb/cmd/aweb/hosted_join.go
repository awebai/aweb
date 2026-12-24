package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/agentinvitation"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// hostedJoinOutput is a hosted address invitation's join: the person's
// identity and the team admission, reported separately. A registered
// identity survives a pending or refused admission.
type hostedJoinOutput struct {
	Identity  hostedJoinIdentity  `json:"identity"`
	Admission hostedJoinAdmission `json:"admission"`
}

type hostedJoinIdentity struct {
	Status string `json:"status"` // "registered" or "pending"
	ID     string `json:"id,omitempty"`
	DIDKey string `json:"did_key,omitempty"`
	Domain string `json:"domain,omitempty"`
}

type hostedJoinAdmission struct {
	Status        string `json:"status"` // "joined", "already_joined", "pending" or "refused"
	Code          string `json:"code,omitempty"`
	TeamID        string `json:"team_id,omitempty"`
	Alias         string `json:"alias,omitempty"`
	CertificateID string `json:"certificate_id,omitempty"`
	Membership    string `json:"membership,omitempty"`
	// Connected is whether the person is connected to the team's service.
	Connected bool `json:"connected"`
	// reason is why a refused admission was refused, in words: said once,
	// under "You were not let in" (the first-run analysis, J31).
	reason string
}

// hostedInvitationPrefix begins every hosted invitation.
const hostedInvitationPrefix = "aw_inv_v1_"

// hostedJoinInput reads the private invitation and then the emailed code
// from one reader, so the code is never prefetched and lost; at a terminal
// each is read without echo.
type hostedJoinInput struct {
	in     io.Reader
	errOut io.Writer
	lines  *bufio.Reader
}

func newHostedJoinInput(in io.Reader, errOut io.Writer) *hostedJoinInput {
	return &hostedJoinInput{in: in, errOut: errOut, lines: bufio.NewReader(io.LimitReader(in, max(awid.HostedInvitationTokenInputLimit, teamInvitationMaxBytes)+256))}
}

func (h *hostedJoinInput) line(prompt string) (string, error) {
	if file, ok := h.in.(*os.File); ok && term.IsTerminal(int(file.Fd())) {
		fmt.Fprint(h.errOut, prompt)
		raw, err := term.ReadPassword(int(file.Fd()))
		fmt.Fprintln(h.errOut)
		defer clear(raw)
		return strings.TrimSpace(string(raw)), err
	}
	line, err := h.lines.ReadString('\n')
	if err != nil && !(errors.Is(err, io.EOF) && line != "") {
		return "", err
	}
	return strings.TrimSpace(line), nil
}

// hostedJoinOrigin is the hosted service's origin from the invitation's API
// base, which is that origin's /api mount.
func hostedJoinOrigin(token awid.HostedInvitationToken) (string, error) {
	base := strings.TrimSuffix(token.ServiceURL(), "/")
	if !strings.HasSuffix(base, "/api") {
		return "", usage("the invitation names no hosted service API base")
	}
	return awid.CanonicalRegistryServerOrigin(strings.TrimSuffix(base, "/api"))
}

// runHostedJoin joins the team of the hosted address invitation raw, signed
// in as address, with the emailed code read from input. With person set it is
// that existing person, signing through their own custody; without, it is
// hostedJoiner's, who may be a new ID the service issues. The intent is pinned per invitation before sign-in.
// hostedJoinFlags are the hosted service a driver names, which must be the
// invitation's, and, for a new ID only, its registry and sign-in home.
type hostedJoinFlags struct {
	Service, Registry, AuthHome string
}

func runHostedJoin(cmd *cobra.Command, input *hostedJoinInput, raw string, person *personSelection, address, name string, flags hostedJoinFlags, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
	defer cancel()
	token, err := awid.ParseHostedInvitationToken(raw)
	clear([]byte(raw))
	if err != nil {
		return err
	}
	origin, err := hostedJoinOrigin(token)
	if err != nil {
		return err
	}
	if service := strings.TrimSuffix(strings.TrimSpace(flags.Service), "/"); service != "" {
		named, err := awid.CanonicalRegistryServerOrigin(strings.TrimSuffix(service, "/api"))
		if err != nil || named != origin {
			return usage("--service %s is not the invitation's service %s", flags.Service, origin)
		}
	}
	address = strings.TrimSpace(address)
	if person == nil {
		join, err := openHostedJoin(token.Encoded())
		if err != nil {
			return err
		}
		pinned := join.Pinned()
		join.Close()
		if person, address, err = hostedJoiner(cmd, address, flags, pinned); err != nil {
			return err
		}
		if person != nil {
			defer askPassphraseOnce(person)()
		}
	}
	if address == "" {
		// The first-run analysis, J28. The person reruns their own command, so
		// the flags they gave stay (aweb-expert-reviewer's return of PR 586).
		return usage("This invitation is for an email address, and aweb needs to know which. Run the same command again with --address and the address it was sent to added, and paste the invitation again.")
	}
	readCode := func(ctx context.Context) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		// The read ends with the command's deadline, so input that stays
		// open does not keep the sign-in lock past it.
		terminal := -1
		if file, ok := input.in.(*os.File); ok && term.IsTerminal(int(file.Fd())) {
			terminal = int(file.Fd())
		}
		return founderauth.ReadUntil(ctx, terminal, func() (string, error) {
			return input.line("Enter the code from the email: ")
		})
	}
	out := hostedJoinOutput{Identity: hostedJoinIdentity{Status: "pending"}, Admission: hostedJoinAdmission{Status: "pending"}}
	admission, err := admitHosted(ctx, cmd, person, token, origin, address, name, flags, readCode, &out)
	if err != nil {
		if out.Identity.Status == "registered" {
			return hostedJoinRefused(cmd, out, err)
		}
		return err
	}
	if admission.Status != "admitted" {
		// The original acceptance stays pending; the same join resumes it.
		out.Admission.CertificateID = admission.CertificateID
		if err := printOutput(cmd, out, formatHostedJoin); err != nil {
			return err
		}
		// A step that ran and is not done yet (the first-run analysis, J30).
		return &retainedResult{exit: 1, message: "admission pending"}
	}

	// The admission phase has released the invitation, the person's custody
	// and the hosted sign-in. The registered certificate is the membership:
	// read it back active at the team's registry and install it, as a
	// fixed-person join does, through its own custody opening.
	domain, _, err := awid.ParseTeamID(admission.TeamID)
	if err != nil {
		return hostedJoinRefused(cmd, out, err)
	}
	registry, err := registrysel.DomainRegistry(ctx, teamServiceResolver, domain, "")
	if err != nil {
		return hostedJoinRefused(cmd, out, err)
	}
	encoded, err := encodeTeamInvitation(teamInvitation{V: 1, TeamID: admission.TeamID, RegistryURL: registry, CertificateID: admission.CertificateID, MemberDIDAW: out.Identity.ID, MemberDomain: out.Identity.Domain})
	if err != nil {
		return hostedJoinRefused(cmd, out, err)
	}
	selection := person
	if selection == nil {
		// A new ID is not selected while another person is, and only a
		// selected one's custody can sign for the install.
		if signed, err := personlocal.Selected(); err == nil && signed.ID != out.Identity.ID {
			return hostedJoinRefused(cmd, out, anotherPersonSelected(address, origin, flags))
		} else if err != nil && !errors.Is(err, personlocal.ErrNoSelection) {
			return hostedJoinRefused(cmd, out, err)
		}
		selection = &personSelection{ID: out.Identity.ID, Domain: out.Identity.Domain, Show: cmd.ErrOrStderr()}
		personAt(selection)
	}
	joined, err := hostedJoinInstall(ctx, selection, encoded, teamServiceResolver)
	if err != nil {
		return hostedJoinRefused(cmd, out, err)
	}
	if joined.TeamID != admission.TeamID || joined.CertificateID != admission.CertificateID || joined.Alias != admission.Name {
		return hostedJoinRefused(cmd, out, refuse("admission_target_mismatch", "the installed membership is not the admitted one"))
	}
	out.Admission = hostedJoinAdmission{Status: joined.Status, TeamID: joined.TeamID, Alias: joined.Alias, CertificateID: joined.CertificateID, Membership: joined.Membership}
	out.Admission.Connected = connectJoined(ctx, selection, strings.TrimSuffix(token.ServiceURL(), "/"), joined.TeamID, teamServiceResolver, cmd.ErrOrStderr())
	if err := printOutput(cmd, out, formatHostedJoin); err != nil {
		return err
	}
	startJoined(ctx, selection, joined.TeamID, teamServiceResolver, cmd.ErrOrStderr())
	return nil
}

// hostedJoiner is who joins when no person is named, and at which address:
// the person signed in on this machine, at the address they signed in with;
// or nobody, for a new ID, when a join pinned as one is resumed, when flags
// choose a new sign-in, when address is not the signed-in person's, or when
// nobody is signed in.
func hostedJoiner(cmd *cobra.Command, address string, flags hostedJoinFlags, pinned *hostedJoinContext) (*personSelection, string, error) {
	if pinned != nil {
		if address == "" {
			address = pinned.Address
		}
		if pinned.Branch == "new" {
			return nil, address, nil
		}
	}
	if flags.Registry != "" || flags.AuthHome != "" {
		return nil, address, nil
	}
	selection, err := personlocal.Selected()
	if errors.Is(err, personlocal.ErrNoSelection) {
		return nil, address, nil
	}
	if err != nil {
		return nil, "", err
	}
	if address == "" {
		address = selection.Address
	}
	if selection.Address != "" && !strings.EqualFold(selection.Address, address) {
		return nil, address, nil
	}
	person, err := signedInPerson(cmd, selection)
	if err != nil {
		return nil, "", err
	}
	return person, address, nil
}

// hostedJoinInstall installs an admitted certificate: the fixed-person
// join's own path, which opens the person's custody itself.
var hostedJoinInstall = executeTeamJoin

// admitHosted is the admission phase of a hosted join. It holds the
// invitation's join, the person's custody and the hosted sign-in, and
// releases all of them when it returns: signs in as the pinned person,
// binds or obtains their ID, inspects the invitation and accepts it with the
// retained acceptance until the service admits it or ctx ends. out records
// the identity as soon as it is registered.
func admitHosted(ctx context.Context, cmd *cobra.Command, person *personSelection, token awid.HostedInvitationToken, origin, address, name string, flags hostedJoinFlags, readCode func(context.Context) (string, error), out *hostedJoinOutput) (founderauth.TeamAdmission, error) {
	var none founderauth.TeamAdmission
	join, err := openHostedJoin(token.Encoded())
	if err != nil {
		return none, err
	}
	defer join.Close()
	// The invitation pins the join's service, person and sign-in home, so a
	// sign-in it refuses is resumed by the same join, not by aweb auth login
	// (aweb-expert-reviewer's return of PR 564, item 2).
	options := founderauth.Options{Origin: origin, Address: address, Resolver: teamServiceResolver, Show: cmd.ErrOrStderr(),
		Again: "the same " + cmd.CommandPath() + " command again, with the same invitation and flags"}

	var profile *founderauth.Profile
	if person != nil {
		if pinned := join.Pinned(); pinned != nil && pinned.Branch != "existing" {
			return none, refuse("join_subject_changed", "this invitation's join was started to obtain a new ID; resume it without --human")
		}
		custody, err := openPersonCustody(ctx, person)
		if err != nil {
			return none, err
		}
		defer custody.close()
		domain := strings.TrimSpace(person.Domain)
		selected, err := loadHumanParent(domain, strings.TrimSpace(person.ID))
		if err != nil {
			return none, err
		}
		record := selected.record
		if err := join.Pin(hostedJoinContext{Origin: origin, Address: address, Branch: "existing",
			Subject: &hostedJoinSubject{ID: record.StableID, Key: record.DIDKey, Domain: domain, Custody: selected.dir}}); err != nil {
			return none, err
		}
		session, err := custody.session(person, selected)
		if err != nil {
			return none, err
		}
		session.operation = "join a team at " + origin
		session.watchSignals()
		defer session.close()
		options.Scopes = []string{"cli.person_bind", "cli.team_accept"}
		profile, err = founderauth.OpenSubject(options, founderauth.Subject{ID: record.StableID, Key: record.DIDKey, Domain: domain, Chain: selected.chain, Sign: personSigner(session, domain, selected)})
		if err != nil {
			return none, err
		}
		defer profile.Close()
		if err := profile.LoginSession(ctx, readCode); err != nil {
			return none, err
		}
		if err := profile.BindSubject(ctx); err != nil {
			return none, err
		}
	} else {
		options.Scopes = []string{"cli.person_bind", "cli.person_issue", "cli.team_accept"}
		options.Registry = flags.Registry
		pinned := join.Pinned()
		if pinned == nil {
			// The first command chooses the person: the sign-in's own,
			// created or reused at its protected home.
			options.Home = flags.AuthHome
			profile, err = founderauth.Open(options)
		} else if pinned.Branch != "new" {
			return none, refuse("join_subject_changed", "this invitation's join was started with an existing ID; resume it with --human and --human-domain")
		} else {
			// A resume reopens the pinned person's sign-in and never makes
			// another: missing state refuses.
			if flags.AuthHome != "" {
				if home, err := filepath.Abs(flags.AuthHome); err != nil || home != pinned.Subject.Custody {
					return none, refuse("join_subject_changed", "this invitation's join was started at another sign-in home; resume it with its original --auth-home")
				}
			}
			options.Home = pinned.Subject.Custody
			profile, err = founderauth.OpenExisting(options)
		}
		if err != nil {
			return none, err
		}
		defer profile.Close()
		if err := join.Pin(hostedJoinContext{Origin: origin, Address: address, Branch: "new",
			Subject: &hostedJoinSubject{ID: profile.ID(), Key: profile.Key(), Custody: profile.Home()}}); err != nil {
			return none, err
		}
		if err := profile.LoginSession(ctx, readCode); err != nil {
			return none, err
		}
		if _, err := profile.WaitEnrollment(ctx, func() {
			fmt.Fprintln(cmd.ErrOrStderr(), "Waiting for the issuer to finish your new ID…")
		}); err != nil {
			return none, err
		}
	}
	out.Identity = hostedJoinIdentity{Status: "registered", ID: profile.ID(), DIDKey: profile.Key(), Domain: profile.Domain()}

	inspect, err := agentinvitation.BuildInspect(token)
	if err != nil {
		return none, err
	}
	claim, err := profile.InspectTeamInvitation(ctx, inspect.Body())
	if err != nil {
		return none, err
	}
	out.Admission.TeamID = claim.TeamID
	if claim.AliasHint != nil {
		if name != "" && !strings.EqualFold(strings.TrimSpace(name), *claim.AliasHint) {
			return none, refuse("commitment_mismatch", "the invitation fixes the name %q; --name %q differs", *claim.AliasHint, name)
		}
		name = *claim.AliasHint
	}
	if strings.TrimSpace(name) == "" {
		name = joinName(join.Pinned(), address)
	}
	if name == "" {
		return none, usage("--name is required: this invitation leaves your name in the team to you")
	}
	idChain, err := profile.Chain()
	if err != nil {
		return none, err
	}
	accept, err := agentinvitation.BuildPersonAccept(awid.IDChainSubject{ID: profile.ID(), DIDKey: profile.Key()}, idChain, token, name)
	if err != nil {
		return none, err
	}
	target := founderauth.TeamAdmissionTarget{InviteID: claim.InviteID, TeamID: claim.TeamID, Name: strings.ToLower(strings.TrimSpace(name))}
	if err := join.RecordAcceptance(hostedJoinTarget{InviteID: target.InviteID, TeamID: target.TeamID, Name: target.Name}, accept.Body()); err != nil {
		return none, err
	}
	for {
		admission, err := profile.AcceptTeamInvitation(ctx, accept.Body(), target)
		var refused *founderauth.Error
		if errors.As(err, &refused) && refused.Status == http.StatusConflict && refused.Code == nameTaken {
			if err := join.ReleaseAcceptance(); err != nil {
				return none, err
			}
			if claim.AliasHint != nil {
				return none, refuse(nameTaken, "%s already has a member named %s, the name this invitation gives you. Ask the person who invited you for an invitation with another name.", target.TeamID, target.Name)
			}
			// The first-run analysis, J32: the person's own join, with only the
			// name changed, keeps every other flag they gave (aweb-expert-
			// reviewer's return of PR 586).
			return none, refuse(nameTaken, "%s already has a member named %s. Run the same join again with --name and another name in place of that one, and paste the same invitation.", target.TeamID, target.Name)
		}
		if err != nil || admission.Status == "admitted" {
			return admission, err
		}
		wait := time.Duration(max(admission.RetryAfterSeconds, 1)) * time.Second
		select {
		case <-ctx.Done():
			return admission, nil
		case <-time.After(wait):
		}
	}
}

// anotherPersonSelected refuses to install a join's new ID while another
// person is selected, with the exact command that selects the sign-in this
// join made, at origin with the join's flags (the first-run analysis, J33).
func anotherPersonSelected(address, origin string, flags hostedJoinFlags) error {
	var selectors []string
	if !awid.SameRegistryOrigin(origin, personlocal.HostedDefaults.Origin) {
		selectors = append(selectors, "--service", origin)
	}
	if flags.AuthHome != "" {
		home, _ := filepath.Abs(flags.AuthHome)
		selectors = append(selectors, "--auth-home", home)
	}
	if flags.Registry != "" {
		selectors = append(selectors, "--registry", flags.Registry)
	}
	return refuse("selected_person_conflict", "This machine is set up for another person. To join as %s, switch to them with this, then run the same join again:\n\n  %s", address, personlocal.AuthCommand("select", address, selectors...))
}

// nameTaken is the service's refusal of an acceptance under a name another
// member of the team has. It records nothing, so the invitation stays open.
const nameTaken = "name_taken"

// joinName is the name a person joins under when neither they nor the
// invitation says one: the one this join was started with, or the part of
// their address before the @. It is empty where that holds no name.
func joinName(started *hostedJoinContext, address string) string {
	if started != nil && started.Target != nil {
		return started.Target.Name
	}
	local, _, _ := strings.Cut(address, "@")
	name, _ := orgcreate.PersonName(local)
	return name
}

// hostedJoinRefused reports a refused or failed admission beside the
// identity it leaves in place, and exits nonzero.
func hostedJoinRefused(cmd *cobra.Command, out hostedJoinOutput, err error) error {
	out.Admission.Status = "refused"
	out.Admission.Code = "admission_failed"
	var service *founderauth.Error
	var typed *refusal
	switch {
	case errors.As(err, &service):
		out.Admission.Code = service.Code
	case errors.As(err, &typed):
		out.Admission.Code = typed.code
	}
	out.Admission.reason = err.Error()
	if perr := printOutput(cmd, out, formatHostedJoin); perr != nil {
		return perr
	}
	return &retainedResult{exit: 2, message: err.Error()}
}

func formatHostedJoin(v any) string {
	out := v.(hostedJoinOutput)
	var b strings.Builder
	switch out.Admission.Status {
	case "joined", "already_joined":
		fmt.Fprintf(&b, "You are in %s as %s.\n", out.Admission.TeamID, out.Admission.Alias)
	case "pending":
		// The first-run analysis, J30.
		fmt.Fprintf(&b, "Your join to %s is waiting for approval. In a minute, run the same command again, with the same invitation.\n", out.Admission.TeamID)
	default:
		// The first-run analysis, J31: said once, with why, never the code,
		// which --json carries.
		b.WriteString("You were not let in")
		if out.Admission.TeamID != "" {
			b.WriteString(" to " + out.Admission.TeamID)
		}
		b.WriteString(".\n")
		if out.Admission.reason != "" {
			b.WriteString(out.Admission.reason + "\n")
		}
	}
	return b.String()
}
