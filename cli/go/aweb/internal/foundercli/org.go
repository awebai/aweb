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

// endPersonCommand and nameFounderCommand are the key holder's own commands
// (key-holder/README.md), which its operator runs on its host.
const endPersonCommand = "aweb-key-holder revoke-person --person ITS-ID"

func nameFounderCommand(person, identityKey string) string {
	return "aweb-key-holder found --person " + person + " --identity-key " + identityKey
}

func AddFlags(cmd *cobra.Command, create bool) {
	cmd.Flags().String("root-domain", "", "Your organization's own domain, exactly; no hosted sign-in is needed")
	cmd.Flags().String("registry", "", "Registry origin (prepare defaults to "+orgcreate.DefaultFounderRegistry+"; create checks saved/DNS selection)")
	cmd.Flags().String("home", "", "Protected founder setup directory (default: with your other keys, outside this directory)")
	cmd.Flags().String("member-name", "", "Your name in the organisation's teams (default: yours from your email address, or your account on this computer)")
	cmd.Flags().String("holder", "", "The address of the server that keeps your organization's key: your computer then keeps the keys of its teams only")
	if create {
		cmd.Flags().String("controller-key", "", "The organization's key, as a protected Ed25519 PEM file (direct create)")
		cmd.Flags().String("founder-key", "", "Protected Ed25519 PEM founder-subject key file (direct create)")
		cmd.Flags().String("admin-key", "", "Protected Ed25519 PEM initial admin-team key file (direct create)")
		cmd.Flags().String("founder-id", "", "Fresh founder did:aw matching --founder-key (otherwise derived)")
		cmd.Flags().Bool("prove-human", false, "Require creation-time authenticator evidence; refuse explicitly when unavailable")
	}
}
func Options(cmd *cobra.Command, name, identityHome string) (orgcreate.Options, error) {
	get := func(flag string) string { s, _ := cmd.Flags().GetString(flag); return s }
	o := orgcreate.Options{Domain: get("root-domain"), Name: strings.TrimSpace(name), Registry: get("registry"), Home: get("home"), ControllerKey: get("controller-key"), FounderKey: get("founder-key"), AdminKey: get("admin-key"), FounderID: get("founder-id"), MemberName: get("member-name")}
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

// formatAnswer is a founding's answer in words; what failed is the error's
// to say.
func formatAnswer(out orgcreate.Result) string {
	var b strings.Builder
	if out.Status == "created" {
		settings := "Its settings are in aweb-org.yaml, in this directory."
		if out.DefinitionMissing {
			settings = "Its settings have changed since you made it: put your copy of its aweb-org.yaml in this directory."
		}
		fmt.Fprintf(&b, "%s is ready, at %s. %s\n", out.Name, out.Domain, settings)
		if out.Selection != nil {
			fmt.Fprintln(&b, out.Selection.Message)
		}
		for _, team := range out.TeamsNotTakenUp {
			fmt.Fprintf(&b, "Your membership of %s is not on this computer: %s.\n", team.TeamID, team.Reason)
		}
		if out.KeysDirectory != "" && out.Holder != "" {
			fmt.Fprintf(&b, "The keys of its teams are in %s. Back them up, and keep them private: whoever has them controls its teams.\n", out.KeysDirectory)
			fmt.Fprintf(&b, "Its own key is kept on the server at %s. If the key of one of its people is stolen or lost, whoever runs that server ends that ID there, with: %s\n", out.Holder, endPersonCommand)
		} else if out.KeysDirectory != "" {
			fmt.Fprintf(&b, "Its keys are in %s. Back them up, and keep them private: whoever has them controls it.\n", out.KeysDirectory)
			fmt.Fprintf(&b, "If the key of one of its people or agents is stolen or lost, end that ID: run aweb id revoke ITS-ID --domain %s, with that directory as --founder-home.\n", out.Domain)
		}
		if out.Service != "" {
			fmt.Fprintf(&b, "Its teams are served at %s.\n", out.Service)
			if out.DeliveryOriginCommand != "" {
				fmt.Fprintf(&b, "\nMail from other servers reaches its addresses only once %s names where to deliver it. ", out.Domain)
				if out.DeliveryOriginUnchecked {
					fmt.Fprintf(&b, "Whether it does could not be read; if it does not, run this to name its service:\n\n  %s\n", out.DeliveryOriginCommand)
				} else {
					fmt.Fprintf(&b, "To name its service, run:\n\n  %s\n", out.DeliveryOriginCommand)
				}
			}
		} else if out.KeysDirectory != "" {
			fmt.Fprintf(&b, "\nNothing serves its teams yet, so no agent can start in them. To have a server of yours do it, run this with its address:\n\n  %s --service https://YOUR-SERVER\n", out.FinishCommand)
			return b.String()
		}
		b.WriteString("\nNext, so your agents can run on this computer:\n\n  aweb machine add\n")
		if out.AlreadyFounded {
			b.WriteString("\nIf you lost the computer you had before, then end it, before you start an agent here:\n\n  aweb machine remove ID-OR-NAME\n\nIts agents still work, and they still hold their names.\n")
		}
		if out.MainTeamID != "" {
			fmt.Fprintf(&b, "\nThen start your first one:\n\n  aweb spawn %s\n", orgcreate.FirstSoul)
		}
	} else if out.Code == "dns_pending" && out.Holder != "" {
		if out.Name != "" {
			fmt.Fprintf(&b, "%s is not ready: the DNS record is not there yet.\n\n", out.Name)
		}
		fmt.Fprintf(&b, "The key of %s is kept on the server at %s. Whoever runs it does two things before you go on.\n\n", out.Domain, out.Holder)
		fmt.Fprintf(&b, "They add this record to the DNS of %s:\n\n", out.Domain)
		fmt.Fprintf(&b, "  Type:   TXT\n  Name:   %s\n  Value:  %s\n\n", out.DNS.Name, out.DNS.Value)
		fmt.Fprintf(&b, "And they name you as its founder, on that server:\n\n  %s\n\n", nameFounderCommand(out.FounderID, out.FounderKey))
		fmt.Fprintf(&b, "Once both are done, run:\n\n  %s\n", out.FinishCommand)
		if out.Name == "" {
			b.WriteString("\nNAME is what to call your organisation, in lowercase letters, digits and hyphens.\n")
		}
	} else if out.Code == "dns_pending" {
		if out.Name != "" {
			fmt.Fprintf(&b, "%s is not ready: the DNS record is not there yet.\n\n", out.Name)
		}
		fmt.Fprintf(&b, "Add this record to the DNS of %s, where you manage the domain (often the company you bought it from):\n\n", out.Domain)
		fmt.Fprintf(&b, "  Type:   TXT\n  Name:   %s\n  Value:  %s\n\n", out.DNS.Name, out.DNS.Value)
		b.WriteString("Some of them add the domain to the name themselves; leave it off there.\n")
		fmt.Fprintf(&b, "Once it is there, which can take a while, run:\n\n  %s\n", out.FinishCommand)
		if out.Name == "" {
			b.WriteString("\nNAME is what to call your organisation, in lowercase letters, digits and hyphens.\n")
		}
	} else if out.Code == "founding_unavailable" && out.FinishCommand != "" {
		// What failed, such as a registry out of reach, may be gone next time.
		fmt.Fprintf(&b, "To try again, run:\n\n  %s\n", out.FinishCommand)
	}
	return b.String()
}

// WriteAnswer keeps one result document and the typed refusal code; a public
// original in a failed answer is never success.
func WriteAnswer(cmd *cobra.Command, asJSON bool, out orgcreate.Result, err error) error {
	if err != nil {
		var refusal *orgcreate.Error
		out.Status = "failed"
		out.Code = "founding_unavailable"
		out.Message = err.Error()
		var needed *signInRequired
		if errors.Is(err, personlocal.ErrNoSelection) || errors.As(err, &needed) {
			out.Code = "sign_in_required"
		}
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
		fmt.Fprint(cmd.OutOrStdout(), formatAnswer(out))
	}
	if err != nil {
		return err
	}
	return nil
}
