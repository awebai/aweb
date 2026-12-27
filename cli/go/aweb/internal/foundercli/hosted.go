package foundercli

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/spf13/cobra"
)

// DefaultTeamService serves the teams of an organisation on its own domain
// that the default registry records.
const DefaultTeamService = founderauth.DefaultOrigin + "/api"

func AddHostedOrgFlags(cmd *cobra.Command) {
	cmd.Flags().String("service", founderauth.DefaultOrigin, "The service: by email sign-in, its origin; on your own domain, the address its teams are served at (by default "+DefaultTeamService+" with "+orgcreate.DefaultFounderRegistry+")")
	cmd.Flags().String("auth-home", "", "Original protected email sign-in home, checked against the selected person")
	cmd.Flags().Duration("timeout", 10*time.Minute, "Maximum time to await current organisation and first-admin verification")
}

// RunHostedCreate creates the organisation slug as the person signed in by
// email, then has connect connect them to its first team's service.
func RunHostedCreate(cmd *cobra.Command, slug string, resolver awid.TXTResolver, connect func(ctx context.Context, id, domain, teamID string) bool) error {
	asJSON, _ := cmd.Root().PersistentFlags().GetBool("json")
	result := orgcreate.Result{Status: "pending", Name: slug, CreationGrade: "unproved"}
	write := func(err error) error { return WriteAnswer(cmd, asJSON, result, err) }
	if flag := cmd.Flag("identity-home"); flag != nil && flag.Changed {
		return write(&founderauth.Error{Code: "identity_home_conflict", Message: "--identity-home selects an acting identity. Hosted creation uses the selected person's original auth login ADDRESS instead."})
	}
	for _, name := range []string{"home", "controller-key", "founder-key", "admin-key", "founder-id"} {
		if cmd.Flags().Changed(name) {
			return fmt.Errorf("--%s is an own-domain input; supply --root-domain DOMAIN explicitly", name)
		}
	}
	proof, _ := cmd.Flags().GetBool("prove-human")
	budget, _ := cmd.Flags().GetDuration("timeout")
	if budget <= 0 {
		return fmt.Errorf("--timeout must be positive; no organisation was instructed")
	}
	o, err := authOptions(cmd, "")
	if err != nil {
		// Nobody signed in is told so once, with the command to type;
		// --json still names sign_in_required (the first-run analysis, J2).
		if errors.Is(err, personlocal.ErrNoSelection) {
			return write(err)
		}
		return write(&signInRequired{text: hostedSignInNeeded(cmd, err)})
	}
	o.Resolver = resolver
	keyNotice := ""
	o.OwnKey = func(ctx context.Context) error {
		notice := AccountKeyNotice(o.Origin)
		keyNotice = notice.Loss
		return notice.Say(ctx, cmd, AskAtTerminal(cmd))
	}
	if !asJSON {
		o.SettingUp = func(domain string) {
			fmt.Fprintf(cmd.ErrOrStderr(), "Setting up %s. This can take a minute.\n", domain)
		}
	}
	p, err := founderauth.OpenExisting(o)
	if err != nil {
		return write(err)
	}
	defer p.Close()
	ctx, cancel := context.WithTimeout(cmd.Context(), budget)
	defer cancel()
	member, _ := cmd.Flags().GetString("member-name")
	result, err = p.WaitOrganisation(ctx, slug, "", member, proof)
	result.KeyNotice = keyNotice
	domain := p.Domain()
	// The sign-in is released before the same person signs again.
	p.Close()
	if err == nil && result.MainTeamID != "" {
		result.Connected = connect(ctx, result.FounderID, domain, result.MainTeamID)
	}
	return write(err)
}

// signInRequired is a refusal of the person in use, said without its code;
// --json names sign_in_required.
type signInRequired struct{ text string }

func (e *signInRequired) Error() string { return e.text }

// hostedSignInNeeded is what org create says when the person in use cannot
// make an organization here, with the command that switches to one who can
// (aweb-expert-reviewer's return of PR 560, item 3; the first-run analysis,
// J2). org create takes no email address, so the command is auth select,
// or auth login when that sign-in is not on this machine.
//
// The commands keep every sign-in flag given, together and shell-quoted
// (aweb-expert-reviewer's second return of PR 560), so they name the
// sign-in the flags name.
func hostedSignInNeeded(cmd *cobra.Command, err error) string {
	var selectors []string
	for _, flag := range []string{"service", "registry", "auth-home"} {
		if cmd.Flags().Changed(flag) {
			value, _ := cmd.Flags().GetString(flag)
			// An empty --auth-home is the default profile home to auth
			// login and select too, so only a given one is made absolute
			// (aweb-expert-reviewer's third return of PR 560).
			if flag == "auth-home" && value != "" {
				if home, err := filepath.Abs(value); err == nil {
					value = home
				}
			}
			selectors = append(selectors, "--"+flag, value)
		}
	}
	commands := "\n\n  " + personlocal.AuthCommand("select", "", selectors...) +
		"\n\nIf you have not signed in with it on this machine, run:\n\n  " + personlocal.AuthCommand("login", "", selectors...)
	var conflict *selectionConflict
	switch {
	case errors.Is(err, errSelectedFounder):
		return "You are acting as the founder of your own domain, and making an organization here needs the sign-in with your email address. To use it, run this, with your email address in place of EMAIL:" + commands
	case errors.As(err, &conflict):
		return fmt.Sprintf("--%s names another sign-in than the one in use. Run the same command without it, or switch to that sign-in with this, with its email address in place of EMAIL:", conflict.flag) + commands
	}
	return err.Error()
}
