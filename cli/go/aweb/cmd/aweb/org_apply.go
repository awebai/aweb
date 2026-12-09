package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/spf13/cobra"
)

func newOrgApplyCommand() *cobra.Command {
	var home string
	cmd := &cobra.Command{
		Use:   "apply [--home DIR]",
		Short: "Sign aweb-org.yaml into the registry as the organization's definition",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			asJSON, _ := cmd.Root().PersistentFlags().GetBool("json")
			return runOrgApply(cmd.Context(), cmd.OutOrStdout(), &awid.NetTXTResolver{}, home, asJSON)
		},
	}
	cmd.Flags().StringVar(&home, "home", "", "Protected founder setup directory (default .aweb-founder/DOMAIN)")
	return cmd
}

// runOrgApply publishes the working directory's aweb-org.yaml as the
// organisation's record, signed with the key the founder home holds.
func runOrgApply(ctx context.Context, out io.Writer, resolver awid.TXTResolver, home string, asJSON bool) error {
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
		return plan.write(out, asJSON, "unchanged", "The registry holds what aweb-org.yaml says. There is nothing to apply.")
	}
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

// write prints the plan's changes, one line each, then conclusion.
func (p *orgPlan) write(out io.Writer, asJSON bool, status, conclusion string) error {
	if asJSON {
		return json.NewEncoder(out).Encode(map[string]any{"status": status, "organization": p.record["domain"], "registry_url": p.registryURL, "changes": p.changes})
	}
	_, err := fmt.Fprintln(out, strings.Join(append(p.changes, conclusion), "\n"))
	return err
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
