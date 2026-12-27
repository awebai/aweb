package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

type permanentEndResult struct {
	Status  string `json:"status"`
	GrantID string `json:"grant_id,omitempty"`
}

// endOwnRun ends the grant that the working home at runtimeHome holds, with
// that grant's own session key (docs/identity.md, "A grant can end itself").
// So a run ends itself, and a stop ends what a killed run left, with nobody
// signed in. The key goes only once the grant is known to have ended. The
// agent's record of the run is closed by its next start.
func endOwnRun(ctx context.Context, runtimeHome string) (permanentEndResult, error) {
	if !filepath.IsAbs(runtimeHome) || filepath.Clean(runtimeHome) != runtimeHome {
		return permanentEndResult{}, usage("--runtime-home must be an absolute working home")
	}
	seat := filepath.Join(runtimeHome, permanentGrantDir)
	if _, err := os.Lstat(awconfig.GrantHomeStatePath(seat)); errors.Is(err, os.ErrNotExist) {
		return permanentEndResult{Status: "none"}, nil
	} else if err != nil {
		return permanentEndResult{}, err
	}
	home, err := standinghome.Resolve("", &seat)
	if err != nil {
		return permanentEndResult{}, err
	}
	held, err := standinghome.LoadGrantSeat(home, "")
	if err != nil {
		return permanentEndResult{}, err
	}
	client, err := aweb.NewWithGrant(held.Service.Base, held.SessionKey, held.Grant.GrantID)
	if err != nil {
		return permanentEndResult{}, err
	}
	var reply grantRevocation
	err = client.Post(ctx, "/v1/identity-grants/"+url.PathEscape(held.Grant.GrantID)+"/revoke", nil, &reply)
	if kind, _ := classifyGrantRevocation(held.Grant.GrantID, &reply, err); kind != revocationConfirmed && awid.GrantRefusalCode(err) == "" {
		return permanentEndResult{}, permanentRunPending(err)
	}
	if err := clearPermanentSeat(seat); err != nil {
		return permanentEndResult{}, err
	}
	return permanentEndResult{Status: "ended", GrantID: held.Grant.GrantID}, nil
}

func newPermanentRunEndCommand() *cobra.Command {
	var runtimeHome string
	command := &cobra.Command{Use: "end", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		result, err := endOwnRun(cmd.Context(), runtimeHome)
		if err != nil {
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(result)
	}}
	command.Flags().StringVar(&runtimeHome, "runtime-home", "", "The working home whose run has ended")
	return command
}
