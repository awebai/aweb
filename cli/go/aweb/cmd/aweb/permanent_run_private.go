package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"

	"github.com/spf13/cobra"
)

// The verified native owner attaches this command only after it has selected
// the person and installed the protected resident lookup.
func newPermanentRunCommand(owner permanentRunOwner) *cobra.Command {
	group := &cobra.Command{Use: "permanent-run", Hidden: true}
	for _, op := range []string{"prepare", "mint", "release"} {
		var request string
		command := &cobra.Command{
			Use: op, Args: cobra.NoArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				asJSON, _ := cmd.Root().PersistentFlags().GetBool("json")
				if request != "-" || !asJSON {
					return usage("the private permanent run exchange requires --request-json - and --json")
				}
				return owner.run(cmd.Context(), op, cmd.InOrStdin(), cmd.OutOrStdout())
			},
		}
		command.Flags().StringVar(&request, "request-json", "", "Read the private request from stdin")
		group.AddCommand(command)
	}
	return group
}

// This is the native side of the private paired invocation. The outer
// owner adapter supplies the protected lookup separately from stdin.
func (o permanentRunOwner) run(ctx context.Context, operation string, input io.Reader, output io.Writer) error {
	raw, err := io.ReadAll(io.LimitReader(input, seatBindingInputMaxBytes+1))
	if err != nil {
		return err
	}
	if len(raw) > seatBindingInputMaxBytes {
		return usage("permanent run request exceeds the input limit")
	}

	var answer any
	switch operation {
	case "prepare":
		var request permanentRunDeclaration
		if err := decodePermanentRun(raw, &request); err != nil {
			return err
		}
		binding, err := o.prepare(ctx, request)
		if err != nil {
			return err
		}
		answer = struct {
			Binding permanentRunBinding `json:"binding"`
		}{binding}
	case "mint":
		var request permanentRunMint
		if err := decodePermanentRun(raw, &request); err != nil {
			return err
		}
		answer, err = o.mint(ctx, request)
	case "release":
		var request permanentRunRelease
		if err := decodePermanentRun(raw, &request); err != nil {
			return err
		}
		answer, err = o.release(ctx, request)
	default:
		return usage("unknown permanent run operation")
	}
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(answer)
}

func decodePermanentRun(raw []byte, into any) error {
	const name = "the permanent run document"
	obj, err := parseSeatBindingObject(raw, name)
	if err != nil {
		return err
	}
	declaration := []string{"organization", "team_id", "name", "soul", "owner_did_aw"}
	members := []string{"binding", "run_id", "runtime_home"}
	switch into.(type) {
	case *permanentRunDeclaration:
		members = declaration
	case *permanentRunMint:
		members = append(members, "grant_home")
	case *permanentRunRelease:
		if _, ok := obj["grant_id"]; ok {
			members = append(members, "grant_id")
		}
	case *permanentRunIntent:
		members = append(members, "session_did_key", "phase")
		for _, optional := range []string{"grant_id", "issuer_certificate_id", "custody"} {
			if _, ok := obj[optional]; ok {
				members = append(members, optional)
			}
		}
	}
	if err := closedMembers(obj, name, members...); err != nil {
		return err
	}
	if binding, ok := obj["binding"]; ok {
		fields := append(declaration, "address", "did_aw", "definition_commit", "registry_url", "service_url")
		if err := closedMembers(binding, "binding", fields...); err != nil {
			return err
		}
	}
	if dependency, ok := obj["custody"]; ok {
		if err := closedMembers(dependency, "custody", "socket", "service_id", "certificate_id"); err != nil {
			return err
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return usage("invalid permanent run document: %v", err)
	}
	return nil
}
