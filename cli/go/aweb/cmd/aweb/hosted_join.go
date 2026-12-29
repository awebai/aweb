package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/agentinvitation"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/foundercli"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/termtext"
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
	// KeyNotice is what losing the ID's key means, when this join made it
	// the person's.
	KeyNotice string `json:"key_notice,omitempty"`
	// signIn is the sign-in the ID was obtained in, for who is in use here.
	signIn personlocal.Selection
}

// identify records profile's person as the registered identity.
func (out *hostedJoinOutput) identify(profile *founderauth.Profile) {
	out.Identity = hostedJoinIdentity{Status: "registered", ID: profile.ID(), DIDKey: profile.Key(), Domain: profile.Domain(), KeyNotice: out.Identity.KeyNotice, signIn: profile.Selection()}
}

// anotherSelected is why a person whose ID the join has just obtained cannot
// be let in yet: somebody else is in use on this machine, or err, the reason
// nobody can be read as in use. It gives the command that switches (the
// first-run analysis, J33).
func (i hostedJoinIdentity) anotherSelected(err error) error {
	if err != nil && !errors.Is(err, personlocal.ErrNoSelection) {
		return err
	}
	return refuse("selected_person_conflict", "This machine is set up for another person. To join as %s, switch to them with this, then run the same join again:\n\n  %s", i.signIn.Address, i.signIn.SelectCommand())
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

// hostedSignIn is the email sign-in of somebody whose ID the invitation
// gives: its address, and its home and registry, empty for the defaults.
type hostedSignIn struct {
	Address, Home, Registry string
}

// runHostedJoin joins the team of the hosted address invitation raw, signed
// in as signIn's address, with the emailed code read from input. With person
// set it is that existing person, signing through their own custody;
// without, it is hostedJoiner's: the person signed in here, or somebody with
// no ID yet, whom the inviting organisation gives one in the same command.
// The intent is pinned per invitation before sign-in. service, when a driver
// names it, must be the invitation's.
func runHostedJoin(cmd *cobra.Command, input *hostedJoinInput, raw string, person *personSelection, signIn hostedSignIn, name, service string, timeout time.Duration) error {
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
	if given := strings.TrimSuffix(strings.TrimSpace(service), "/"); given != "" {
		named, err := awid.CanonicalRegistryServerOrigin(strings.TrimSuffix(given, "/api"))
		if err != nil || named != origin {
			return usage("--service %s is not the invitation's service %s", service, origin)
		}
	}
	signIn.Address = strings.TrimSpace(signIn.Address)
	if person == nil {
		join, err := openHostedJoin(token.Encoded())
		if err != nil {
			return err
		}
		pinned := join.Pinned()
		join.Close()
		if person, signIn, err = hostedJoiner(cmd, origin, signIn, pinned); err != nil {
			return err
		}
		if person != nil {
			defer askPassphraseOnce(person)()
		}
	}
	if signIn.Address == "" {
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
	admission, err := admitHosted(ctx, cmd, person, token, origin, signIn, name, readCode, &out)
	if err != nil {
		if out.Identity.Status == "registered" {
			return hostedJoinRefused(cmd, out, err)
		}
		return heldRefusal(err)
	}
	if admission.Status != "admitted" {
		return hostedJoinWaits(cmd, out, admission)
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
		return hostedJoinStopped(ctx, cmd, out, admission, err)
	}
	encoded, err := encodeTeamInvitation(teamInvitation{V: 1, TeamID: admission.TeamID, RegistryURL: registry, CertificateID: admission.CertificateID, MemberDIDAW: out.Identity.ID, MemberDomain: out.Identity.Domain})
	if err != nil {
		return hostedJoinRefused(cmd, out, err)
	}
	if person == nil {
		// Only the custody of the person in use here can sign for the install.
		selection, err := personlocal.Selected()
		if err != nil || selection.ID != out.Identity.ID {
			return hostedJoinRefused(cmd, out, out.Identity.anotherSelected(err))
		}
		person = &personSelection{ID: out.Identity.ID, Domain: out.Identity.Domain, Show: cmd.ErrOrStderr()}
		personAt(person)
	}
	joined, err := hostedJoinInstall(ctx, person, encoded, teamServiceResolver)
	if err != nil {
		return hostedJoinStopped(ctx, cmd, out, admission, err)
	}
	if joined.TeamID != admission.TeamID || joined.CertificateID != admission.CertificateID || joined.Alias != admission.Name {
		return hostedJoinRefused(cmd, out, refuse("admission_target_mismatch", "the installed membership is not the admitted one"))
	}
	out.Admission = hostedJoinAdmission{Status: joined.Status, TeamID: joined.TeamID, Alias: joined.Alias, CertificateID: joined.CertificateID, Membership: joined.Membership}
	out.Admission.Connected = connectJoined(ctx, person, strings.TrimSuffix(token.ServiceURL(), "/"), joined.TeamID, teamServiceResolver, cmd.ErrOrStderr())
	if err := printOutput(cmd, out, formatHostedJoin); err != nil {
		return err
	}
	startJoined(ctx, person, joined.TeamID, teamServiceResolver, cmd.ErrOrStderr())
	return nil
}

// hostedJoiner is who joins when no person is named: the person signed in on
// this machine, at the address they signed in with unless signIn gives one;
// or nobody yet, and then signIn is the sign-in whose key the inviting
// organisation issues an ID for (the person model: an organisation issues an
// ID, never a sign-in). That is so when the join was started that way, when
// flags choose a sign-in, and when whoever is signed in has no ID.
func hostedJoiner(cmd *cobra.Command, origin string, signIn hostedSignIn, pinned *hostedJoinContext) (*personSelection, hostedSignIn, error) {
	if pinned != nil && signIn.Address == "" {
		signIn.Address = pinned.Address
	}
	if pinned != nil && pinned.Branch == hostedJoinNew {
		if signIn.Home == "" {
			signIn.Home = pinned.Subject.Custody
		}
		return nil, signIn, nil
	}
	if signIn.Home != "" || signIn.Registry != "" {
		return nil, signIn, nil
	}
	selection, err := personlocal.SignedIn()
	if errors.Is(err, personlocal.ErrNoSelection) {
		return nil, signIn, nil
	}
	if err != nil {
		return nil, signIn, err
	}
	if signIn.Address == "" {
		signIn.Address = selection.Address
	}
	if selection.ID == "" {
		// Their own sign-in, when the invitation is that service's and sent
		// to that address; otherwise another one, at its usual home.
		if awid.SameRegistryOrigin(selection.Origin, origin) && strings.EqualFold(selection.Address, signIn.Address) {
			signIn.Home, signIn.Registry = selection.Home, selection.Registry
		}
		return nil, signIn, nil
	}
	person, err := signedInPerson(cmd, selection)
	return person, signIn, err
}

// joinNeedsAnID is what a join says to somebody with no ID whom the
// invitation cannot give one: the person who made it may not issue IDs, or
// no longer may. What is true, then who can change it, then the other way.
const joinNeedsAnID = "You have no ID yet, and the person who invited you cannot give you one. Ask them to have an admin of their organization invite you.\n\n" +
	"An ID also comes with an organization of your own, and you can join with that one. " + personlocal.MakeFirstOrganization

// hostedJoinInstall installs an admitted certificate: the fixed-person
// join's own path, which opens the person's custody itself.
var hostedJoinInstall = executeTeamJoin

// admitHosted is the admission phase of a hosted join. It holds the
// invitation's join, the person's custody and the hosted sign-in, and
// releases all of them when it returns: signs in as the pinned person,
// binds their ID, or gives them the one the invitation issues, inspects the
// invitation and accepts it with the retained acceptance until the service
// admits it or ctx ends. out records the identity as soon as it is
// registered.
func admitHosted(ctx context.Context, cmd *cobra.Command, person *personSelection, token awid.HostedInvitationToken, origin string, signIn hostedSignIn, name string, readCode func(context.Context) (string, error), out *hostedJoinOutput) (founderauth.TeamAdmission, error) {
	var none founderauth.TeamAdmission
	join, err := openHostedJoin(token.Encoded())
	if err != nil {
		return none, err
	}
	defer join.Close()
	// The invitation pins the join's service, person and sign-in home, so a
	// sign-in it refuses is resumed by the same join, not by aweb auth login
	// (aweb-expert-reviewer's return of PR 564, item 2).
	options := founderauth.Options{Origin: origin, Address: signIn.Address, Resolver: teamServiceResolver, Show: cmd.ErrOrStderr(),
		Again: "the same " + cmd.CommandPath() + " command again, with the same invitation and flags"}

	var profile *founderauth.Profile
	if person != nil {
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
		if err := join.Pin(hostedJoinContext{Origin: origin, Address: signIn.Address, Branch: hostedJoinExisting,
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
		out.identify(profile)
	} else {
		options.Home, options.Registry = signIn.Home, signIn.Registry
		options.OwnKey = func(ctx context.Context) error {
			notice := foundercli.AccountKeyNotice(origin)
			out.Identity.KeyNotice = notice.Loss
			return notice.Say(ctx, cmd, foundercli.AskAtTerminal(cmd))
		}
		if join.Pinned() != nil {
			// A resume reopens the sign-in it was started with, and never
			// makes another.
			profile, err = founderauth.OpenExisting(options)
		} else {
			profile, err = founderauth.Open(options)
		}
		if err != nil {
			return none, err
		}
		defer profile.Close()
		if err := join.Pin(hostedJoinContext{Origin: origin, Address: signIn.Address, Branch: hostedJoinNew,
			Subject: &hostedJoinSubject{ID: profile.ID(), Key: profile.Key(), Custody: profile.Home()}}); err != nil {
			return none, err
		}
		if err := profile.LoginSession(ctx, readCode); err != nil {
			return none, err
		}
	}

	inspect, err := agentinvitation.BuildInspect(token)
	if err != nil {
		return none, err
	}
	claim, err := profile.InspectTeamInvitation(ctx, inspect.Body())
	if err != nil {
		return none, err
	}
	out.Admission.TeamID = claim.TeamID
	if person == nil {
		pending, err := takeInvitedID(ctx, cmd, profile, token, claim)
		if err != nil || pending {
			return none, err
		}
		out.identify(profile)
	}
	if strings.TrimSpace(name) == "" {
		name = joinName(join.Pinned(), claim.AliasHint, signIn.Address)
	}
	if name == "" {
		return none, usage("--name is required: neither the invitation nor your address gives a name for you in the team")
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
	// waiting is the service's last answer while the acceptance is unsettled,
	// and silent whether the person was told that it gave none.
	var waiting founderauth.TeamAdmission
	silent := false
	for {
		admission, err := profile.AcceptTeamInvitation(ctx, accept.Body(), target)
		var refused *founderauth.Error
		if errors.As(err, &refused) && refused.Status == http.StatusConflict && (refused.Code == nameTaken || refused.Code == nameFixed) {
			if err := join.ReleaseAcceptance(); err != nil {
				return none, err
			}
			if refused.Code == nameFixed {
				return none, refuse(nameFixed, "This service lets you join only under the name in the invitation. Run the same join again without --name, and paste the same invitation.")
			}
			// The first-run analysis, J32: the person's own join, with only the
			// name changed, keeps every other flag they gave (aweb-expert-
			// reviewer's return of PR 586).
			return none, refuse(nameTaken, "%s already has a member named %s. Run the same join again with --name and another name in place of that one, and paste the same invitation.", target.TeamID, target.Name)
		}
		pause := time.Second
		switch {
		case err == nil && admission.Status == "admitted":
			return admission, nil
		case err == nil:
			waiting = admission
		case ctx.Err() != nil && errors.Is(err, ctx.Err()):
			// The time ended before the service answered. Nobody was refused,
			// and the recorded acceptance stands, as between two asks.
			return waiting, nil
		case founderauth.Unanswered(err):
			// Nor did a request that got no answer refuse anybody.
			pause = hostedJoinSilentPause
			if !silent {
				silent = true
				fmt.Fprintf(cmd.ErrOrStderr(), "No answer from %s yet. Asking again. If this goes on, check your connection.\n", origin)
			}
		default:
			return admission, err
		}
		wait := max(time.Duration(waiting.RetryAfterSeconds)*time.Second, pause)
		select {
		case <-ctx.Done():
			return waiting, nil
		case <-time.After(wait):
		}
	}
}

// hostedJoinSilentPause is the least time a join waits before it asks a
// service again that gave no answer.
const hostedJoinSilentPause = 2 * time.Second

// takeInvitedID gives profile's account the ID its invitation carries, and
// makes that person the one in use here, unless somebody else is. pending is
// an organisation that has not signed it within the wait an issuer gets
// (issuerWait): the same join, run again, goes on from there.
func takeInvitedID(ctx context.Context, cmd *cobra.Command, profile *founderauth.Profile, token awid.HostedInvitationToken, claim founderauth.TeamInvitationClaim) (pending bool, err error) {
	domain, _, err := awid.ParseTeamID(claim.TeamID)
	if err != nil {
		return false, err
	}
	signing := newIssuerWait(cmd.ErrOrStderr(), domain)
	for {
		err := profile.TakeInvitedID(ctx, token.Encoded(), claim)
		var refused *founderauth.Error
		switch {
		case err == nil:
			_, err = personlocal.SelectForCompletion(profile.Selection())
			return false, err
		case !errors.As(err, &refused):
			return false, err
		case refused.Code == "issuing_team_required":
			return false, refuse("join_needs_an_id", "%s", joinNeedsAnID)
		case refused.Code != founderauth.IssuerPending:
			return false, err
		}
		if !signing.pause(ctx, refused.RetryAfter) {
			return true, nil
		}
	}
}

// nameTaken is the service's refusal of an acceptance under a name another
// member of the team has. It records nothing, so the invitation stays open.
const nameTaken = "name_taken"

// nameFixed is the refusal, by a service up to the release of 0.1.10, of a
// name other than the invitation's. It records nothing either: what is sent
// for an invitation is always the one acceptance recorded here.
const nameFixed = "commitment_mismatch"

// joinName is the name a person joins under when they say none: the one this
// join was started with, the one the invitation proposes, or the part of
// their address before the @. It is empty where that holds no name.
func joinName(started *hostedJoinContext, proposed *string, address string) string {
	if started != nil && started.Target != nil {
		return started.Target.Name
	}
	if proposed != nil && strings.TrimSpace(*proposed) != "" {
		return *proposed
	}
	local, _, _ := strings.Cut(address, "@")
	name, _ := orgcreate.PersonName(local)
	return name
}

// hostedJoinWaits reports a join whose time ended before the person was in
// the team here, with admission, the service's last answer. The recorded
// acceptance stays, and the same join goes on with it.
func hostedJoinWaits(cmd *cobra.Command, out hostedJoinOutput, admission founderauth.TeamAdmission) error {
	out.Admission.CertificateID = admission.CertificateID
	if err := printOutput(cmd, out, formatHostedJoin); err != nil {
		return err
	}
	// A step that ran and is not done yet (the first-run analysis, J30).
	return &retainedResult{exit: 1, message: "admission pending"}
}

// hostedJoinStopped reports err, which stopped the install of admission's
// membership. When the join's time ended it waits, unless err is a refusal
// that more time would not change.
func hostedJoinStopped(ctx context.Context, cmd *cobra.Command, out hostedJoinOutput, admission founderauth.TeamAdmission, err error) error {
	var refused *refusal
	if ctx.Err() != nil && (!errors.As(err, &refused) || refused.code == string(awid.CurrentCertificateUnavailable)) {
		return hostedJoinWaits(cmd, out, admission)
	}
	return hostedJoinRefused(cmd, out, err)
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
		fmt.Fprintf(&b, "You are in %s as %s.\n", out.Admission.TeamID, termtext.Line(out.Admission.Alias))
	case "pending":
		if out.Identity.Status == "pending" {
			_, domain, _ := strings.Cut(out.Admission.TeamID, ":")
			fmt.Fprintf(&b, "%s has not signed your ID yet. In a minute, run the same command again, with the same invitation.\n", domain)
			break
		}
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
