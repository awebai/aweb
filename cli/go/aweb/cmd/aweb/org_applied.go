package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/awebai/aw/aweb/awid"
	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

// orgAppliedOutput is the applied organisation record's link to its file:
// the commit whose aweb-org.yaml it was applied from.
type orgAppliedOutput struct {
	Organization     string `json:"organization"`
	RegistryURL      string `json:"registry_url"`
	DefinitionCommit string `json:"definition_commit"`
}

// newOrgAppliedCommand is the framework's read of which commit the
// organisation's record was applied from (product spec section 12: what runs
// unattended is what was reviewed and applied). It is not for people, so help
// does not list it.
func newOrgAppliedCommand() *cobra.Command {
	return &cobra.Command{
		Use:    "applied [DOMAIN]",
		Short:  "Show the commit the organisation's applied record names",
		Hidden: true,
		Args:   cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			domain := ""
			if len(args) == 1 {
				domain = args[0]
			}
			asJSON, _ := cmd.Root().PersistentFlags().GetBool("json")
			return runOrgApplied(cmd.Context(), cmd.OutOrStdout(), &awid.NetTXTResolver{}, domain, asJSON)
		},
	}
}

// runOrgApplied reads the record domain's registry holds, verified as plan and
// the permanent run read it, and answers the commit it names. With no domain,
// the working directory's aweb-org.yaml names it: only its organization key is
// read, and only to find the record, which alone says what was applied.
func runOrgApplied(ctx context.Context, out io.Writer, resolver awid.TXTResolver, domain string, asJSON bool) error {
	if domain == "" {
		named, err := organizationIn(".")
		if err != nil {
			return err
		}
		domain = named
	}
	plan, err := readOrgRecord(ctx, resolver, domain)
	if err != nil {
		return err
	}
	commit, _ := plan.current["definition_commit"].(string)
	if commit == "" {
		return refuse("definition_commit_unavailable", "The applied record of %s names no commit: it was not applied from a committed aweb-org.yaml. Commit it, push it, and apply it again.", domain)
	}
	answer := orgAppliedOutput{Organization: domain, RegistryURL: plan.registryURL, DefinitionCommit: commit}
	if asJSON {
		return json.NewEncoder(out).Encode(answer)
	}
	_, err = fmt.Fprintf(out, "%s was applied from commit %s.\n", domain, commit)
	return err
}

// organizationIn is the organization key of the aweb-org.yaml in dir, read
// alone: the rest of the file may be mid-edit.
func organizationIn(dir string) (string, error) {
	data, err := os.ReadFile(filepath.Join(dir, orgDefinitionFile))
	if err != nil {
		return "", usage("aweb org applied needs a domain, or %s in the working directory: %v", orgDefinitionFile, err)
	}
	var file struct {
		Organization string `yaml:"organization"`
	}
	if err := yaml.Unmarshal(data, &file); err != nil || file.Organization == "" {
		return "", usage("%s names no organization; pass the domain", orgDefinitionFile)
	}
	return file.Organization, nil
}
