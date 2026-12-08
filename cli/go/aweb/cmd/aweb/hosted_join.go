package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/agentinvitation"
	"github.com/awebai/aw/aweb/internal/founderauth"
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
}

// hostedJoinInput reads the private invitation and then the emailed code
// from one reader, so the code is never prefetched and lost; at a terminal
// each is read without echo.
type hostedJoinInput struct {
	in     io.Reader
	errOut io.Writer
	lines  *bufio.Reader
}

func newHostedJoinInput(in io.Reader, errOut io.Writer) *hostedJoinInput {
	return &hostedJoinInput{in: in, errOut: errOut, lines: bufio.NewReader(io.LimitReader(in, awid.HostedInvitationTokenInputLimit+256))}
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

// runHostedJoin joins the team of a hosted address invitation read from
// stdin, signed in as address. With person set it is that existing person,
// signing through their own custody; without, it obtains a new ID from the
// service. The intent is pinned per invitation before sign-in.
func runHostedJoin(cmd *cobra.Command, person *personSelection, address, name string, timeout time.Duration) error {
	ctx, cancel := context.WithTimeout(cmd.Context(), timeout)
	defer cancel()
	input := newHostedJoinInput(cmd.InOrStdin(), cmd.ErrOrStderr())
	raw, err := input.line("Paste the team invitation you were sent: ")
	if err != nil {
		return usage("supply the team invitation as one line on stdin")
	}
	token, err := awid.ParseHostedInvitationToken(raw)
	clear([]byte(raw))
	if err != nil {
		return err
	}
	origin, err := hostedJoinOrigin(token)
	if err != nil {
		return err
	}
	address = strings.TrimSpace(address)
	if address == "" {
		return usage("--address is required: the email address the invitation was sent to")
	}
	readCode := func(ctx context.Context) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		return input.line("Enter the code from the email: ")
	}
	out := hostedJoinOutput{Identity: hostedJoinIdentity{Status: "pending"}, Admission: hostedJoinAdmission{Status: "pending"}}
	options := founderauth.Options{Origin: origin, Address: address, Resolver: teamServiceResolver}

	var profile *founderauth.Profile
	var chain map[string]any
	if person != nil {
		custody, err := openPersonCustody(ctx, person, teamServiceResolver)
		if err != nil {
			return err
		}
		defer custody.close()
		domain := strings.TrimSpace(person.Domain)
		selected, err := loadHumanParent(domain, strings.TrimSpace(person.ID))
		if err != nil {
			return err
		}
		record := selected.record
		session, err := custody.session(person, selected)
		if err != nil {
			return err
		}
		session.operation = "join a team at " + origin
		session.watchSignals()
		defer session.close()
		subject := founderauth.Subject{ID: record.StableID, Key: record.DIDKey, Domain: domain, Chain: selected.chain, Sign: personSigner(session, domain, selected)}
		if _, err := pinHostedJoin(token.Encoded(), hostedJoinContext{Origin: origin, Address: address, Branch: "existing",
			Subject: &hostedJoinSubject{ID: subject.ID, Key: subject.Key, Domain: domain}}); err != nil {
			return err
		}
		options.Scopes = []string{"cli.person_bind", "cli.team_accept"}
		profile, err = founderauth.OpenSubject(options, subject)
		if err != nil {
			return err
		}
		defer profile.Close()
		if err := profile.LoginSession(ctx, readCode); err != nil {
			return err
		}
		if err := profile.BindSubject(ctx); err != nil {
			return err
		}
		chain = profile.Chain()
		out.Identity = hostedJoinIdentity{Status: "registered", ID: subject.ID, DIDKey: subject.Key, Domain: domain}
	} else {
		if _, err := pinHostedJoin(token.Encoded(), hostedJoinContext{Origin: origin, Address: address, Branch: "new"}); err != nil {
			return err
		}
		options.Scopes = []string{"cli.person_bind", "cli.person_issue", "cli.team_accept"}
		profile, err = founderauth.Open(options)
		if err != nil {
			return err
		}
		defer profile.Close()
		if err := profile.LoginSession(ctx, readCode); err != nil {
			return err
		}
		issued, err := profile.WaitEnrollment(ctx, func() {
			fmt.Fprintln(cmd.ErrOrStderr(), "Waiting for the issuer to finish your new ID…")
		})
		if err != nil {
			return err
		}
		chain = profile.Chain()
		out.Identity = hostedJoinIdentity{Status: "registered", ID: issued.ID, DIDKey: issued.Key, Domain: issued.Domain}
	}

	inspect, err := agentinvitation.BuildInspect(token)
	if err != nil {
		return err
	}
	claim, err := profile.InspectTeamInvitation(ctx, inspect.Body())
	if err != nil {
		return hostedJoinRefused(cmd, out, err)
	}
	out.Admission.TeamID = claim.TeamID
	if claim.AliasHint != nil {
		if name != "" && !strings.EqualFold(strings.TrimSpace(name), *claim.AliasHint) {
			return hostedJoinRefused(cmd, out, refuse("commitment_mismatch", "the invitation fixes the name %q; --name %q differs", *claim.AliasHint, name))
		}
		name = *claim.AliasHint
	}
	if strings.TrimSpace(name) == "" {
		return hostedJoinRefused(cmd, out, usage("--name is required: this invitation leaves your name in the team to you"))
	}
	idChain, err := awid.IDChainFromBundle(chain)
	if err != nil {
		return err
	}
	accept, err := agentinvitation.BuildPersonAccept(awid.IDChainSubject{ID: out.Identity.ID, DIDKey: out.Identity.DIDKey}, idChain, token, name)
	if err != nil {
		return err
	}
	target := founderauth.TeamAdmissionTarget{InviteID: claim.InviteID, TeamID: claim.TeamID, Name: strings.ToLower(strings.TrimSpace(name))}
	var admission founderauth.TeamAdmission
	for {
		admission, err = profile.AcceptTeamInvitation(ctx, accept.Body(), target)
		if err != nil {
			return hostedJoinRefused(cmd, out, err)
		}
		if admission.Status == "admitted" {
			break
		}
		out.Admission.CertificateID = admission.CertificateID
		wait := time.Duration(max(admission.RetryAfterSeconds, 1)) * time.Second
		select {
		case <-ctx.Done():
			// The original acceptance stays pending; the same bytes resume it.
			if err := printOutput(cmd, out, formatHostedJoin); err != nil {
				return err
			}
			return &retainedResult{exit: 2, message: "admission pending"}
		case <-time.After(wait):
		}
	}

	// The registered certificate is the membership: read it back active at
	// the team's registry and install it, as a fixed-person join does.
	domain, _, err := awid.ParseTeamID(admission.TeamID)
	if err != nil {
		return err
	}
	registry, err := registrysel.DomainRegistry(ctx, teamServiceResolver, domain, "")
	if err != nil {
		return hostedJoinRefused(cmd, out, err)
	}
	encoded, err := encodeTeamInvitation(teamInvitation{V: 1, TeamID: admission.TeamID, RegistryURL: registry, CertificateID: admission.CertificateID, MemberDIDAW: out.Identity.ID, MemberDomain: out.Identity.Domain})
	if err != nil {
		return err
	}
	selection := person
	if selection == nil {
		selection = &personSelection{ID: out.Identity.ID, Domain: out.Identity.Domain, Show: cmd.ErrOrStderr()}
		personAt(selection)
	}
	joined, err := executeTeamJoin(ctx, selection, encoded, teamServiceResolver)
	if err != nil {
		return hostedJoinRefused(cmd, out, err)
	}
	out.Admission = hostedJoinAdmission{Status: joined.Status, TeamID: joined.TeamID, Alias: joined.Alias, CertificateID: joined.CertificateID, Membership: joined.Membership}
	return printOutput(cmd, out, formatHostedJoin)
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
	fmt.Fprintln(cmd.ErrOrStderr(), err)
	if perr := printOutput(cmd, out, formatHostedJoin); perr != nil {
		return perr
	}
	return &retainedResult{exit: 2, message: err.Error()}
}

func formatHostedJoin(v any) string {
	out := v.(hostedJoinOutput)
	var b strings.Builder
	if out.Identity.Status == "registered" {
		fmt.Fprintf(&b, "Identity: %s (%s)\n", out.Identity.ID, out.Identity.Domain)
	}
	switch out.Admission.Status {
	case "joined", "already_joined":
		fmt.Fprintf(&b, "Joined %s as %s (%s)\n", out.Admission.TeamID, out.Admission.Alias, out.Admission.Membership)
	case "pending":
		fmt.Fprintf(&b, "Admission to %s is pending; run the same join again to resume it\n", out.Admission.TeamID)
	default:
		fmt.Fprintf(&b, "Admission refused: %s\n", out.Admission.Code)
	}
	return b.String()
}
