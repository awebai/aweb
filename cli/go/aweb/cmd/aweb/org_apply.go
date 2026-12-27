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
	"slices"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/spf13/cobra"
	"golang.org/x/term"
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
	// What runs, runs from the applied commit: a record that names none would
	// stop it.
	if applied, _ := plan.current["definition_commit"].(string); applied != "" && commit == nil && len(plan.changes) > 0 {
		return refuse("definition_not_committed", "aweb-org.yaml isn't committed yet. Applied like this, every automation would stop and no permanent agent would start. Commit it, then run aweb org apply again. Nothing was applied.")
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
		if held, err := request.yesInBrowser(ctx, resolver); err != nil {
			return err
		} else if held {
			if commit == nil {
				return refuse("definition_not_committed", "Commit aweb-org.yaml, then run aweb org apply again. Nothing was applied.")
			}
			request.confirm = shownForThePage(os.Stderr)
		}
		if err := confirmPlan(ctx, out, resolver, definition, plan, commit, request, asJSON); err != nil {
			return err
		}
		if err := applyHostedOrg(ctx, out, resolver, plan, request, asJSON); err != nil || asJSON {
			return err
		}
		return sayToPush(ctx, out, commit)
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
	if err := confirmPlan(ctx, out, resolver, definition, plan, commit, request, asJSON); err != nil {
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
	if err := plan.write(out, asJSON, "applied", "Applied."); err != nil || asJSON {
		return err
	}
	return sayToPush(ctx, out, commit)
}

// shownForThePage takes the place of the terminal's question where the person
// says yes on a page: what the question would have shown, since the output goes
// elsewhere, is written to out, beside the page's address. The page names the
// commit alone, and so no removal.
func shownForThePage(out io.Writer) awid.ConfirmPrompt {
	return func(question string) (bool, error) {
		if end := strings.LastIndex(question, "\n"); end >= 0 {
			fmt.Fprintln(out, question[:end])
		}
		return true, nil
	}
}

// yesInBrowser is whether the person who applies says yes in their browser,
// since the service holds their key.
func (r orgApply) yesInBrowser(ctx context.Context, resolver awid.TXTResolver) (bool, error) {
	person, err := r.person()
	if err != nil {
		return false, nil // The apply says so, once it needs them.
	}
	held, _, err := heldSignIn(ctx, person.ID, person.Domain, resolver)
	if err != nil || held == nil {
		return false, heldRefusal(err)
	}
	held.Close()
	return true, nil
}

func sayToPush(ctx context.Context, out io.Writer, commit any) error {
	if note := pushNote(ctx, commit, "this"); note != "" {
		_, err := fmt.Fprintln(out, note)
		return err
	}
	return nil
}

// pushNote asks for a push of the applied commit, so that the organisation's
// other computers know what, when no remote has it, as far as this computer
// knows: they look for this very commit. Empty without a remote.
func pushNote(ctx context.Context, commit any, what string) string {
	applied, _ := commit.(string)
	if applied == "" || !hasRemote(ctx) {
		return ""
	}
	if there, err := exec.CommandContext(ctx, "git", "branch", "-r", "--contains", applied).Output(); err != nil || len(bytes.TrimSpace(there)) > 0 {
		return ""
	}
	branch := gitBranch(ctx)
	if branch == "" {
		branch = "this commit"
	}
	return fmt.Sprintf("Push %s, so that your other computers know %s too. Don't squash it: they look for this very commit.", branch, what)
}

func hasRemote(ctx context.Context) bool {
	remotes, err := exec.CommandContext(ctx, "git", "remote").Output()
	return err == nil && len(bytes.TrimSpace(remotes)) > 0
}

// gitBranch is the branch that is checked out here, or empty.
func gitBranch(ctx context.Context) string {
	branch, err := exec.CommandContext(ctx, "git", "symbolic-ref", "--short", "-q", "HEAD").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(branch))
}

// confirmPlan shows what plan changes before any of it is signed, has the
// person at the terminal confirm it, unless they have said yes to all of it,
// and then holds that what they read is still so. With nobody at a terminal a
// plan that removes nothing goes on, as a person's own script needs.
func confirmPlan(ctx context.Context, out io.Writer, resolver awid.TXTResolver, definition *orgDefinition, plan *orgPlan, commit any, request orgApply, asJSON bool) error {
	asked := request.shown
	if !request.shown {
		if !asJSON {
			if err := plan.announce(out); err != nil {
				return err
			}
		}
		var err error
		if asked, err = confirmChanges(plan, request.confirm, asJSON); err != nil {
			return err
		}
	}
	held, err := os.ReadFile(orgDefinitionFile)
	if err != nil || !bytes.Equal(held, definition.source) || definitionCommit(ctx, definition.source) != commit {
		return refuse("definition_changed", "aweb-org.yaml, or its commit, changed meanwhile, so nothing was applied. Run this again to see what it changes now.")
	}
	if !asked {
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

// confirmChanges asks whether to apply what plan changes, and reports whether
// it did. A plan that removes something is always asked about; any other, also
// one whose applied file cannot be read here, only at a terminal, and not for a program that reads JSON.
func confirmChanges(plan *orgPlan, confirm awid.ConfirmPrompt, asJSON bool) (bool, error) {
	present := confirm != nil || humanAtTerminal() == nil
	if len(plan.changes) == 0 && !plan.unread || len(plan.removes) == 0 && (asJSON || !present) {
		return false, nil
	}
	if confirm == nil {
		confirm = confirmAtTerminal
	}
	question := fmt.Sprintf("Apply these changes to %s? [y/N] ", plan.record["domain"])
	if asJSON || !term.IsTerminal(int(os.Stdout.Fd())) {
		// The plan went elsewhere, or was not printed: it is not on the screen.
		lines := slices.Clone(plan.changes)
		if plan.unread {
			lines = append(lines, plan.notCompared())
		}
		question = strings.Join(append(lines, question), "\n")
	}
	confirmed, err := confirm(question)
	if err != nil && len(plan.removes) > 0 {
		return false, refuse("confirmation_required", "Applying aweb-org.yaml to %s will:\n%s\nIt needs a person at a terminal to confirm that. Nothing was applied.", plan.record["domain"], strings.Join(plan.removes, "\n"))
	}
	if err != nil {
		return false, err
	}
	if !confirmed {
		return false, refuse("apply_not_confirmed", "Nothing was applied.")
	}
	return true, nil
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
