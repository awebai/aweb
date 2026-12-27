package main

import (
	"context"
	"fmt"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/foundercli"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/spf13/cobra"
)

// The installed new-line entrypoint owns the founder journey. The frozen aw
// executable retains its released service and commands.
func newOrgCommand() *cobra.Command {
	org := &cobra.Command{Use: "org", Short: "Create and manage an organisation"}
	options := func(cmd *cobra.Command, name string) (orgcreate.Options, error) {
		identity, _ := cmd.Root().PersistentFlags().GetString("identity-home")
		return foundercli.Options(cmd, name, identity)
	}
	answer := func(cmd *cobra.Command, out orgcreate.Result, err error) error {
		asJSON, _ := cmd.Root().PersistentFlags().GetBool("json")
		return foundercli.WriteAnswer(cmd, asJSON, out, err)
	}
	prepare := &cobra.Command{Use: "prepare DOMAIN", Short: "Start an organisation on your own domain: make its keys and show the DNS record to add", Args: cobra.MaximumNArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		if len(args) == 1 {
			if flag := cmd.Flag("root-domain"); flag.Changed && flag.Value.String() != args[0] {
				return usage("DOMAIN and --root-domain name two domains; give one")
			} else if err := flag.Value.Set(args[0]); err != nil {
				return err
			}
		}
		o, err := options(cmd, "")
		if err != nil {
			return err
		}
		if o, err = atHolder(cmd, o); err != nil {
			return answer(cmd, orgcreate.Result{}, err)
		}
		keyNotice := ""
		o.OwnKey = func(directory string) error {
			notice := foundercli.DomainKeyNotice(directory, o.Holder != "")
			keyNotice = notice.Loss
			return notice.Say(cmd.Context(), cmd, foundercli.AskAtTerminal(cmd))
		}
		out, err := orgcreate.Prepare(o)
		out.KeyNotice = keyNotice
		return answer(cmd, out, err)
	}}
	foundercli.AddFlags(prepare, false)
	create := &cobra.Command{Use: "create [--root-domain DOMAIN] NAME", Short: "Create an organisation, or finish creating it", Args: func(cmd *cobra.Command, args []string) error {
		if len(args) != 1 {
			return fmt.Errorf("Usage: %s\nSupply NAME, the organisation name, exactly once.", cmd.UseLine())
		}
		return nil
	}, RunE: func(cmd *cobra.Command, args []string) error {
		if !cmd.Flags().Changed("root-domain") {
			connect := func(ctx context.Context, id, domain, teamID string) bool {
				person := &personSelection{ID: id, Domain: domain, Show: cmd.ErrOrStderr()}
				personAt(person)
				defer askPassphraseOnce(person)()
				return connectJoined(ctx, person, "", teamID, teamServiceResolver, cmd.ErrOrStderr())
			}
			// An organization the person already has at the service gets
			// its directory here; any other name is a creation.
			if handled, err := connectServedOrganization(cmd, args[0], connect); handled || err != nil {
				return err
			}
			return foundercli.RunHostedCreate(cmd, args[0], teamServiceResolver, connect)
		}
		for _, flag := range []string{"auth-home", "timeout"} {
			if cmd.Flags().Changed(flag) {
				return fmt.Errorf("--%s is a hosted account option; own-domain creation uses its retained --home and --registry", flag)
			}
		}
		o, err := options(cmd, args[0])
		if err != nil {
			return err
		}
		if marker := agentRuntimeMarker(); marker != "" {
			return usage("own-domain founding needs a person's environment; %s is set", marker)
		}
		if home, err := resolveHome(cmd); err != nil {
			return err
		} else if !noHome(home) {
			return usage("an agent's identity is selected here (%s); run own-domain founding outside that identity", home.Root)
		}
		if prior, err := personlocal.SignedIn(); err == nil && prior.Kind == "hosted" {
			o.PriorLogin = &prior
		}
		if cmd.Flags().Changed("service") {
			given, _ := cmd.Flags().GetString("service")
			if o.Service, _, err = awid.CanonicalTeamServerURL(strings.TrimSpace(given)); err != nil {
				return usage("--service: %v", err)
			}
		}
		if o, err = atHolder(cmd, o); err != nil {
			return answer(cmd, orgcreate.Result{}, err)
		}
		o.Resolver = teamServiceResolver
		o.Serve = func(ctx context.Context, out *orgcreate.Result) error {
			return serveFounding(ctx, out, o.Service, teamServiceResolver)
		}
		out, err := orgcreate.Create(cmd.Context(), o)
		if err == nil && out.Status == "created" && out.Service != "" {
			connectFounding(cmd.Context(), &out, teamServiceResolver, cmd.ErrOrStderr())
			startKeyHolder(cmd.Context(), hostWakeService, cmd.ErrOrStderr())
		}
		return answer(cmd, out, err)
	}}
	foundercli.AddFlags(create, true)
	foundercli.AddHostedOrgFlags(create)
	org.AddCommand(prepare, create, newOrgCheckCommand(), newOrgPlanCommand(), newOrgApplyCommand(), newOrgSetDeliveryOriginCmd(), newOrgAppliedCommand())
	return org
}

// atHolder has o found an organisation whose key the key holder named by
// --holder keeps, when the flag is given: the holder is read once, now.
func atHolder(cmd *cobra.Command, o orgcreate.Options) (orgcreate.Options, error) {
	if !cmd.Flags().Changed("holder") {
		return o, nil
	}
	given, _ := cmd.Flags().GetString("holder")
	origin, err := awid.CanonicalServerOrigin(strings.TrimSpace(given))
	if err != nil {
		return o, usage("the server that keeps your organization's key: %q is not an address: %v", given, err)
	}
	return orgcreate.AtHolder(cmd.Context(), o, origin)
}
