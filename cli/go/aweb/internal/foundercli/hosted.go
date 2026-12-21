package foundercli

import (
	"context"
	"errors"
	"fmt"
	"time"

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
func RunHostedCreate(cmd *cobra.Command, slug string, connect func(ctx context.Context, id, domain, teamID string) bool) error {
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
		return write(&founderauth.Error{Code: "sign_in_required", Message: err.Error()})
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
	domain := p.Domain()
	// The sign-in is released before the same person signs again.
	p.Close()
	if err == nil && result.MainTeamID != "" {
		result.Connected = connect(ctx, result.FounderID, domain, result.MainTeamID)
	}
	return write(err)
}
