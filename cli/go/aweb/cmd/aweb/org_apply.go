package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os/exec"
	"path/filepath"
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
	cmd.Flags().StringVar(&home, "home", "", "Protected founder setup directory, for a domain whose key you hold (default .aweb-founder/DOMAIN)")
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
	commit := definitionCommit(ctx, definition.source)
	plan.record["definition_commit"] = commit
	if len(plan.changes) == 0 && (commit == nil || commit == plan.current["definition_commit"]) {
		return plan.write(out, asJSON, "unchanged", nothingToApply)
	}
	if plan.hosted {
		if request.home != "" {
			return usage("--home is for a domain whose key you hold; the hosted service holds the key of %s", definition.Organization)
		}
		return applyHostedOrg(ctx, out, resolver, plan, request, asJSON)
	}
	if request.named {
		return usage("--human is for a hosted organization; the key of %s signs its file", definition.Organization)
	}
	home := request.home
	if home == "" {
		home = filepath.Join(".aweb-founder", definition.Organization)
	}
	if home, err = filepath.Abs(home); err != nil {
		return err
	}
	if err := orgcreate.Apply(ctx, home, definition.Organization, plan.client, plan.record); err != nil {
		var refused *orgcreate.Error
		if errors.As(err, &refused) {
			return refuse(refused.Code, "%s", refused.Message)
		}
		return err
	}
	return plan.write(out, asJSON, "applied", "Applied.")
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
