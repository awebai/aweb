package foundercli

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/personmembership"
	"github.com/spf13/cobra"
	"strings"
)

func AddFlags(cmd *cobra.Command, create bool) {
	cmd.Flags().String("root-domain", "", "Exact own-domain namespace; no hosted login is required")
	cmd.Flags().String("registry", "", "Registry origin (prepare defaults to "+orgcreate.DefaultFounderRegistry+"; create checks saved/DNS selection)")
	cmd.Flags().String("home", "", "Protected founder setup directory (default .aweb-founder/DOMAIN)")
	if create {
		cmd.Flags().String("controller-key", "", "Protected Ed25519 PEM namespace-controller key file (direct create)")
		cmd.Flags().String("founder-key", "", "Protected Ed25519 PEM founder-subject key file (direct create)")
		cmd.Flags().String("admin-key", "", "Protected Ed25519 PEM initial admin-team key file (direct create)")
		cmd.Flags().String("founder-id", "", "Fresh founder did:aw matching --founder-key (otherwise derived)")
		cmd.Flags().Bool("prove-human", false, "Require creation-time authenticator evidence; refuse explicitly when unavailable")
	}
}
func Options(cmd *cobra.Command, name, identityHome string) (orgcreate.Options, error) {
	get := func(flag string) string { s, _ := cmd.Flags().GetString(flag); return s }
	o := orgcreate.Options{Domain: get("root-domain"), Name: strings.TrimSpace(name), Registry: get("registry"), Home: get("home"), ControllerKey: get("controller-key"), FounderKey: get("founder-key"), AdminKey: get("admin-key"), FounderID: get("founder-id")}
	o.ProveHuman, _ = cmd.Flags().GetBool("prove-human")
	if strings.TrimSpace(o.Domain) == "" {
		return o, fmt.Errorf("--root-domain DOMAIN is required for own-domain founding")
	}
	if identityHome != "" {
		return o, fmt.Errorf("--identity-home selects an acting identity; use --home for the fresh founder setup")
	}
	if cmd.Flags().Changed("name") {
		return o, fmt.Errorf("Supply the organisation name as NAME, without --name, on the own-domain path")
	}
	// Resolve policy options in Prepare/Create, whose typed result goes through
	// WriteAnswer. Returning a policy refusal here would lose its code in the
	// root's generic usage/error reporter. Flag/usage checks above stay here.
	return o, nil
}

// WriteAnswer keeps one result document and the typed refusal code; a public
// original in a failed answer is never success.
func WriteAnswer(cmd *cobra.Command, asJSON bool, out orgcreate.Result, err error) error {
	if err != nil {
		var refusal *orgcreate.Error
		out.Status = "failed"
		out.Code = "founding_unavailable"
		out.Message = err.Error()
		if errors.As(err, &refusal) {
			out.Code = refusal.Code
			out.Message = refusal.Message
		}
		var selection *personlocal.SelectionError
		if errors.As(err, &selection) {
			out.Code, out.Message = selection.Code, selection.Message
		}
		var hosted *founderauth.Error
		if errors.As(err, &hosted) {
			out.Code, out.Message = hosted.Code, hosted.Error()
			if hosted.Status == 202 {
				out.Status = "pending"
			}
		}
		var membership *personmembership.Refusal
		if errors.As(err, &membership) {
			out.Code, out.Message = membership.Code, membership.Message
		}
		var current *awid.CurrentTeamCertificateError
		if errors.As(err, &current) {
			out.Code, out.Message = string(current.Code), current.Error()
		}
		if strings.Contains(out.Code, "conflict") || (out.Code == "organisation_already_founded" || out.Code == "admin_team_already_in_use") {
			out.Status = "conflict"
		}
		if out.Code == "proof_unavailable" || out.Code == "founding_in_progress" {
			out.Status = "pending"
		}
	}
	if asJSON {
		if e := json.NewEncoder(cmd.OutOrStdout()).Encode(out); e != nil {
			return e
		}
	} else {
		fmt.Fprintf(cmd.OutOrStdout(), "%s: %s\n", out.Status, out.Message)
		if out.Status == "created" {
			fmt.Fprintf(cmd.OutOrStdout(), "Organisation: %s\nDomain: %s\nFounder: %s\nAdmin team: %s\nDefinition: aweb-org.yaml\n", out.Name, out.Domain, out.FounderID, out.AdminTeamID)
		} else if out.DNS.Name != "" {
			fmt.Fprintf(cmd.OutOrStdout(), "DNS TXT %s\n%s\nFinish: %s\n", out.DNS.Name, out.DNS.Value, out.FinishCommand)
		}
	}
	if err != nil {
		return err
	}
	return nil
}
