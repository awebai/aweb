package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/spf13/cobra"
)

func newOrgApplyCommand() *cobra.Command {
	var home, human, humanDomain string
	var timeout time.Duration
	cmd := &cobra.Command{
		Use:   "apply",
		Short: "Sign aweb-org.yaml into the registry as the organization's definition",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			asJSON, _ := cmd.Root().PersistentFlags().GetBool("json")
			return runOrgApply(cmd.Context(), cmd.OutOrStdout(), &awid.NetTXTResolver{}, orgApply{
				home: home, wait: timeout, named: personRequested(cmd),
				person: func() (*personSelection, error) { return selectedOrNamedPerson(cmd, human, humanDomain) },
			}, asJSON)
		},
	}
	cmd.Flags().StringVar(&home, "home", "", "Protected founder setup directory, for a domain whose key you hold (default: the one org create made)")
	addPersonFlags(cmd, &human, &humanDomain, "Apply a hosted organization's file")
	cmd.Flags().DurationVar(&timeout, "timeout", 2*time.Minute, "How long to wait for the hosted service to apply the file")
	return cmd
}

// orgApply is whose authority an apply uses: the key that the founder home
// holds, or, for a hosted organisation, the person's membership of the admin
// team. Their service is waited for that long.
type orgApply struct {
	home   string
	person func() (*personSelection, error)
	// named is whether the command names that person.
	named bool
	wait  time.Duration
	// shown is whether the person has read the whole plan and said yes to it.
	shown bool
	// confirm asks whether to apply what removes something; nil asks the
	// person at the terminal.
	confirm awid.ConfirmPrompt
}

// runOrgApply publishes the working directory's aweb-org.yaml as the
// organisation's record, signed with the key the founder home holds or, for
// a hosted organisation, by the hosted service.
func runOrgApply(ctx context.Context, out io.Writer, resolver awid.TXTResolver, request orgApply, asJSON bool) error {
	definition, err := validOrgDefinition(ctx, out, asJSON)
	if err != nil {
		return err
	}
	plan, err := planOrg(ctx, resolver, definition)
	if err != nil {
		return err
	}
	return applyOrgPlan(ctx, out, resolver, definition, plan, definitionCommit(ctx, definition.source), request, asJSON)
}

// applyOrgPlan signs plan, which compares definition, at commit, with the
// organisation. What is signed is what plan says: where the file, its commit
// or the organisation is another by the time the person has answered, nothing
// is.
func applyOrgPlan(ctx context.Context, out io.Writer, resolver awid.TXTResolver, definition *orgDefinition, plan *orgPlan, commit any, request orgApply, asJSON bool) error {
	if plan.stopsReports && commit == nil {
		return refuse("definition_not_committed", "aweb-org.yaml no longer says report-agents: true, and that holds only from a committed file. Commit aweb-org.yaml, push it, and run aweb org apply again. Nothing was applied, so the organization's agents are still reported.")
	}
	plan.record["definition_commit"] = commit
	if len(plan.changes) == 0 && (commit == nil || commit == plan.current["definition_commit"]) {
		plan.notePermanentMembership()
		return plan.write(out, asJSON, "unchanged", nothingToApply)
	}
	// Product spec section 7: an admin applies the file.
	if marker := agentRuntimeMarker(); marker != "" {
		return refuse("definition_not_applied", "aweb-org.yaml was not applied: an agent cannot apply it (%s is set). See what it changes with aweb org plan, and run aweb org apply at your own terminal.", marker)
	}
	if plan.hosted {
		if request.home != "" {
			return usage("--home is for a domain whose key you hold; the hosted service holds the key of %s", definition.Organization)
		}
		if err := confirmPlan(ctx, resolver, definition, plan, commit, request); err != nil {
			return err
		}
		return applyHostedOrg(ctx, out, resolver, plan, request, asJSON)
	}
	if request.named {
		return usage("--human is for a hosted organization; the key of %s signs its file", definition.Organization)
	}
	home, err := request.home, error(nil)
	if home == "" {
		if home, err = orgcreate.FounderHome(".", definition.Organization); err != nil {
			return err
		}
	}
	if home, err = filepath.Abs(home); err != nil {
		return err
	}
	if err := confirmPlan(ctx, resolver, definition, plan, commit, request); err != nil {
		return err
	}
	check := func() error {
		return plan.checkPermanentAgents(ctx, resolver, definition.Organization)
	}
	if err := orgcreate.Apply(ctx, home, definition.Organization, plan.client, plan.record, check); err != nil {
		var refused *orgcreate.Error
		if errors.As(err, &refused) {
			return refuse(refused.Code, "%s", refused.Message)
		}
		return err
	}
	plan.notePermanentMembership()
	return plan.write(out, asJSON, "applied", "Applied.")
}

// confirmPlan has the person confirm what plan removes, unless they have said
// yes to all of it, and then holds that what they read is still so.
func confirmPlan(ctx context.Context, resolver awid.TXTResolver, definition *orgDefinition, plan *orgPlan, commit any, request orgApply) error {
	if !request.shown {
		if err := confirmRemovals(plan, request.confirm); err != nil {
			return err
		}
	}
	held, err := os.ReadFile(orgDefinitionFile)
	if err != nil || !bytes.Equal(held, definition.source) || definitionCommit(ctx, definition.source) != commit {
		return refuse("definition_changed", "aweb-org.yaml, or its commit, changed meanwhile, so nothing was applied. Run this again to see what it changes now.")
	}
	if !request.shown && len(plan.removes) == 0 {
		return nil
	}
	// Publishing replaces whatever record is there, and what was confirmed is
	// what it would change of this one.
	now, err := readOrgRecord(ctx, resolver, definition.Organization)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(now.current, plan.current) {
		return refuse("organization_changed", "The organization changed meanwhile, so nothing was applied. See how aweb-org.yaml differs now with aweb org plan.")
	}
	return nil
}

// confirmRemovals asks, naming everything that plan removes, whether to apply
// it. A plan that removes nothing is not asked about.
func confirmRemovals(plan *orgPlan, confirm awid.ConfirmPrompt) error {
	if len(plan.removes) == 0 {
		return nil
	}
	if confirm == nil {
		confirm = confirmAtTerminal
	}
	removes := strings.Join(plan.removes, "\n") + "\n"
	confirmed, err := confirm(fmt.Sprintf("Applying aweb-org.yaml to %s will:\n%sApply it? [y/N] ", plan.record["domain"], removes))
	if err != nil {
		return refuse("confirmation_required", "Applying aweb-org.yaml to %s will:\n%sIt needs a person at a terminal to confirm that. Nothing was applied.", plan.record["domain"], removes)
	}
	if !confirmed {
		return refuse("apply_not_confirmed", "Nothing was applied.")
	}
	return nil
}

// confirmAtTerminal asks the person at the terminal, and fails when there is
// none.
func confirmAtTerminal(question string) (bool, error) {
	if err := humanAtTerminal(); err != nil {
		return false, err
	}
	return awid.TerminalConfirmPrompt()(question)
}

// definitionCommit is the commit checked out here when its aweb-org.yaml is
// exactly source, else nil: a file that is not in Git, or differs from what
// is committed, names none.
func definitionCommit(ctx context.Context, source []byte) any {
	head, err := exec.CommandContext(ctx, "git", "rev-parse", "--verify", "HEAD^{commit}").Output()
	if err != nil {
		return nil
	}
	commit := strings.TrimSpace(string(head))
	committed, err := exec.CommandContext(ctx, "git", "cat-file", "blob", commit+":./"+orgDefinitionFile).Output()
	if err != nil || !bytes.Equal(committed, source) {
		return nil
	}
	return commit
}
