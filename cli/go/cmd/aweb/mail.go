package main

import (
	"context"
	"crypto/ecdh"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	aweb "github.com/awebai/aw"
	"github.com/awebai/aw/awid"
	"github.com/awebai/aw/internal/standinghome"
	"github.com/spf13/cobra"
)

func newMailCommand() *cobra.Command {
	mail := &cobra.Command{Use: "mail", Short: "Mail for the selected home's team"}
	mail.AddCommand(newMailShowCmd())
	return mail
}

// newMailShowCmd is aw's `mail show --message-id` (cli/go/cmd/aw/mail.go:952+):
// one exact message, read with the team client and decrypted with the home's
// own keys, printed as aw's InboxResponse.
func newMailShowCmd() *cobra.Command {
	var messageID string
	cmd := &cobra.Command{
		Use:   "show",
		Short: "Show an exact mail message",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			messageID = strings.TrimSpace(messageID)
			if messageID == "" {
				return errors.New("missing required flag: --message-id")
			}
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}
			c, _, err := newTeamClient(ctx, home, selectedTeam(cmd))
			if err != nil {
				return err
			}
			if err := configureE2EEForRead(cmd, c, home); err != nil {
				return err
			}
			resp, err := c.Message(ctx, messageID)
			if err != nil {
				return fmt.Errorf("show message %s: %w", messageID, err)
			}
			return printOutput(cmd, resp, formatMailExactMessage)
		},
	}
	cmd.Flags().StringVar(&messageID, "message-id", "", "Exact message to show")
	return cmd
}

// selectedTeam is the root --team selection, or "" for the home's active team.
func selectedTeam(cmd *cobra.Command) string {
	if flag := cmd.Flag("team"); flag != nil {
		return strings.TrimSpace(flag.Value.String())
	}
	return ""
}

// configureE2EEForRead is aw's read-side key setup (cli/go/cmd/aw/mail.go:578-660)
// on the standing keyring: the active key opens new mail, an archived key is
// loaded by the wrap's exact key ID, and an assertion is checked for this
// identity as of just before its expiry, so expired keys still open old mail.
// A home with no keyring reads without decryption, with a warning, as aw does.
func configureE2EEForRead(cmd *cobra.Command, c *aweb.Client, home standinghome.Home) error {
	active, err := standinghome.LoadActiveEncryptionKey(home.Root)
	if errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintf(cmd.ErrOrStderr(), "Warning: E2E decryption unavailable: %s has no encryption keys\n", home.Root)
		return nil
	}
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	if expiry, err := time.Parse(time.RFC3339Nano, active.Assertion.ExpiresAt); err == nil && !expiry.After(now) {
		now = expiry.Add(-time.Nanosecond)
		fmt.Fprintln(cmd.ErrOrStderr(), "Warning: local E2E encryption-key assertion is expired; existing messages remain decryptable.")
	}
	if err := awid.VerifyEncryptionKeyAssertion(active.Assertion, c.DID(), c.StableID(), now); err != nil {
		return fmt.Errorf("the home's active encryption key is not this identity's: %w", err)
	}
	c.Client.SetE2EEArchivedKeyLoader(func(keyID string) (*ecdh.PrivateKey, error) {
		key, err := standinghome.LoadEncryptionKey(home.Root, keyID)
		if err != nil {
			return nil, err
		}
		return key.Private, nil
	})
	c.Client.SetE2EEKey(active.Assertion, active.Private)
	return nil
}
