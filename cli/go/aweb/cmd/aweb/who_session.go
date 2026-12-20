package main

import (
	"encoding/json"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// whoSession answers only from the locked local record. Its fields follow the
// subject and grant fields of aw whoami, without an assertion of live status.
type whoSession struct {
	Alias          string   `json:"alias,omitempty"`
	Address        string   `json:"address,omitempty"`
	Domain         string   `json:"domain,omitempty"`
	DID            string   `json:"did,omitempty"`
	StableID       string   `json:"stable_id,omitempty"`
	GrantID        string   `json:"grant_id"`
	GrantStatus    string   `json:"grant_status"`
	GrantScopes    []string `json:"grant_scopes,omitempty"`
	GrantExpiresAt string   `json:"grant_expires_at"`
}

func runWhoSession(cmd *cobra.Command) error {
	home, err := resolveHome(cmd)
	if err != nil {
		return err
	}
	if home.State != standinghome.StateGrantSeat {
		return refuse("grant_home_required", "Select the run's grant home with --identity-home, or run aweb who for verified identity responsibility.")
	}
	seat, err := standinghome.LoadGrantSeat(home, selectedTeam(cmd))
	if err != nil {
		return err
	}
	grant := seat.Grant
	status := "unknown"
	expired, err := localGrantExpired(grant.ExpiresAt, time.Now())
	if err != nil {
		return err
	}
	if expired {
		status = "expired"
	}
	address := strings.TrimSpace(grant.Subject.Address)
	domain, _, _ := awconfig.CutIdentityAddress(address)
	return json.NewEncoder(cmd.OutOrStdout()).Encode(whoSession{
		Alias: strings.TrimSpace(grant.Subject.Alias), Address: address, Domain: domain,
		DID: strings.TrimSpace(grant.Subject.DIDKey), StableID: strings.TrimSpace(grant.Subject.DIDAW),
		GrantID: strings.TrimSpace(grant.GrantID), GrantStatus: status,
		GrantScopes: grant.Scopes, GrantExpiresAt: strings.TrimSpace(grant.ExpiresAt),
	})
}

// localGrantExpired reads the locked grant's expiry. never does not expire;
// an unreadable expiry is refused, never shown as live.
func localGrantExpired(raw string, now time.Time) (bool, error) {
	if raw == "never" {
		return false, nil
	}
	expires, err := time.Parse(time.RFC3339, strings.TrimSpace(raw))
	if err != nil {
		return false, refuse("grant_freshness_unavailable", "The run grant has an invalid expiry. Mint a new grant from the resident's standing home and restart the worker.")
	}
	return !now.Before(expires), nil
}
