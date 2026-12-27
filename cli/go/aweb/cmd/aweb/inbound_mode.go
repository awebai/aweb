package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

// inboundModeOutput is aw's (cli/go/cmd/aw/inbound_mode.go:11-19).
type inboundModeOutput struct {
	AgentID      string `json:"agent_id,omitempty"`
	TeamID       string `json:"team_id,omitempty"`
	Alias        string `json:"alias,omitempty"`
	IdentityMode string `json:"identity_scope,omitempty"`
	InboundMode  string `json:"inbound_mode,omitempty"`
	Label        string `json:"label,omitempty"`
	Configurable bool   `json:"configurable"`
}

// newInboundModeCmd is aw's `inbound-mode` (cli/go/cmd/aw/inbound_mode.go:21-59)
// on the selected team client: it shows, or sets, the delivery policy of the
// selected identity itself, never another's: the selected home's, or a
// person's, signed through their own custody as their mail is
// (newPersonMessaging). The service keeps the policy per global identity and
// refuses to configure a local one (docs/identity-messaging-contract.md:90-123);
// a set the service does not retain is refused.
func newInboundModeCmd() *cobra.Command {
	var human, humanDomain string
	cmd := &cobra.Command{
		Use:   "inbound-mode [open|team-and-contacts|contacts-only]",
		Short: "Show or set who may write to an agent or to you",
		Long: "Show or set the inbound delivery mode of the current agent, or of the person\n" +
			"signed in here (or named with --human and --human-domain).\n\n" +
			"open accepts valid routed senders. team-and-contacts accepts verified teammates\n" +
			"and exact active contacts. contacts-only accepts only exact active identity\n" +
			"contacts, including for senders on the same team.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			mode := ""
			if len(args) == 1 {
				var err error
				if mode, err = normalizeInboundModeCLIValue(args[0]); err != nil {
					return err
				}
			}
			ctx := commandContext(cmd)
			c, err := newMessagingClient(ctx, cmd, keysUnused)
			if err != nil {
				return err
			}
			defer c.Close()
			var resp *awid.AgentInboundModeResponse
			if mode == "" {
				resp, err = c.Client.Client.GetMyInboundMode(ctx)
			} else {
				resp, err = c.Client.Client.UpdateMyInboundMode(ctx, mode)
				if err == nil && (resp == nil || resp.InboundMode != mode) {
					return fmt.Errorf("inbound_mode_mismatch: server did not retain requested mode %s", mode)
				}
			}
			if err != nil {
				return err
			}
			return printOutput(cmd, newInboundModeOutput(resp), formatInboundMode)
		},
	}
	addPersonFlags(cmd, &human, &humanDomain, "Show or set")
	return cmd
}

// normalizeInboundModeCLIValue is aw's (cli/go/cmd/aw/inbound_mode.go:61-74).
func normalizeInboundModeCLIValue(value string) (string, error) {
	switch strings.TrimSpace(strings.ToLower(value)) {
	case "open", "all":
		return "open", nil
	case "team-and-contacts", "team_and_contacts":
		return "team_and_contacts", nil
	case "contacts-only", "contacts_only":
		return "contacts_only", nil
	case "":
		return "", errors.New("inbound mode is required")
	default:
		return "", fmt.Errorf("inbound mode must be one of {open, team-and-contacts, contacts-only}; got %q", value)
	}
}

// inboundModeLabel is aw's (cli/go/cmd/aw/inbound_mode.go:76-87).
func inboundModeLabel(mode string) string {
	switch strings.TrimSpace(strings.ToLower(mode)) {
	case "open":
		return "All"
	case "team_and_contacts":
		return "Team and contacts"
	case "contacts_only":
		return "Contacts only"
	default:
		return strings.TrimSpace(mode)
	}
}

// newInboundModeOutput is aw's (cli/go/cmd/aw/inbound_mode.go:89-102).
func newInboundModeOutput(resp *awid.AgentInboundModeResponse) inboundModeOutput {
	if resp == nil {
		return inboundModeOutput{}
	}
	return inboundModeOutput{
		AgentID:      strings.TrimSpace(resp.AgentID),
		TeamID:       strings.TrimSpace(resp.TeamID),
		Alias:        strings.TrimSpace(resp.Alias),
		IdentityMode: strings.TrimSpace(resp.IdentityScope),
		InboundMode:  strings.TrimSpace(resp.InboundMode),
		Label:        inboundModeLabel(resp.InboundMode),
		Configurable: resp.Configurable,
	}
}

// formatInboundMode is aw's (cli/go/cmd/aw/inbound_mode.go:104-127).
func formatInboundMode(v any) string {
	out := v.(inboundModeOutput)
	var sb strings.Builder
	if out.Alias != "" {
		sb.WriteString(fmt.Sprintf("Name:       %s\n", termtext.Line(out.Alias)))
	}
	if out.AgentID != "" {
		sb.WriteString(fmt.Sprintf("Agent ID:   %s\n", out.AgentID))
	}
	if out.TeamID != "" {
		sb.WriteString(fmt.Sprintf("Team:       %s\n", out.TeamID))
	}
	if out.IdentityMode != "" {
		sb.WriteString(fmt.Sprintf("Identity:   %s\n", out.IdentityMode))
	}
	if out.InboundMode != "" {
		sb.WriteString(fmt.Sprintf("Inbound:    %s (%s)\n", out.Label, out.InboundMode))
	}
	if !out.Configurable {
		sb.WriteString("Config:     local identities do not have configurable public inbound delivery\n")
	}
	return sb.String()
}
