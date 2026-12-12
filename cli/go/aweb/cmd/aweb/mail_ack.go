package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/spf13/cobra"
)

// newMailAckCmd is aw's `mail ack` (cli/go/cmd/aw/mail.go:927-949): the
// selected home's identity marks one exact message it received read, through
// the team client. The service marks it once, keeping the first read time, and
// refuses mail the identity did not receive as not found
// (docs/messaging-contract-matrix.md:130-138). A refusal is reported as the
// service gives it, never as handled.
func newMailAckCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "ack <message-id>",
		Short: "Acknowledge one mail message as read",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			messageID := strings.TrimSpace(args[0])
			if messageID == "" {
				return errors.New("message id is required")
			}
			ctx := commandContext(cmd)
			c, err := newWorkerMailClient(ctx, cmd, keysUnused)
			if err != nil {
				return err
			}
			resp, err := c.AckMessage(ctx, messageID)
			if err != nil {
				return err
			}
			return printOutput(cmd, resp, formatMailAck)
		},
	}
}

// formatMailAck is aw's (cli/go/cmd/aw/mail.go:916-925).
func formatMailAck(v any) string {
	resp, ok := v.(*awid.AckResponse)
	if !ok || resp == nil {
		return ""
	}
	if resp.AcknowledgedAt != "" {
		return fmt.Sprintf("Acknowledged mail %s at %s\n", resp.MessageID, resp.AcknowledgedAt)
	}
	return fmt.Sprintf("Acknowledged mail %s\n", resp.MessageID)
}
