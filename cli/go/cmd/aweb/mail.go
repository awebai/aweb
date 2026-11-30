package main

import (
	"context"
	"crypto/ecdh"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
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
	mail.AddCommand(newMailReplyCmd())
	mail.AddCommand(newMailSendCmd())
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
			ctx := commandContext(cmd)
			c, err := newReadingClient(ctx, cmd, false)
			if err != nil {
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

func commandContext(cmd *cobra.Command) context.Context {
	if ctx := cmd.Context(); ctx != nil {
		return ctx
	}
	return context.Background()
}

// newReadingClient is the team client for the selected home and team, with
// the home's own keys set to open what it reads. The keys are read before the
// client and their assertion is checked among the client's local checks, so
// every local credential check runs before the team-key reconfirmation. With
// requireSend, the keys must also be able to encrypt now (requireSendKey),
// checked there too.
func newReadingClient(ctx context.Context, cmd *cobra.Command, requireSend bool) (reading, error) {
	home, err := selectedHome(cmd)
	if err != nil {
		return reading{}, err
	}
	keys, err := loadReadKeys(cmd, home)
	if err != nil {
		return reading{}, err
	}
	c, service, err := newTeamClient(ctx, home, selectedTeam(cmd), func(signingDID, stableID string) error {
		if err := verifyReadKey(cmd, keys, signingDID, stableID); err != nil {
			return err
		}
		if requireSend {
			return requireSendKey(keys, signingDID, stableID)
		}
		return nil
	})
	if err != nil {
		return reading{}, err
	}
	configureE2EEForRead(c, home, keys)
	return reading{Client: c, Keys: keys, Service: service}, nil
}

// reading is a team client with the home's keys set, the keys, nil when the
// home has none, and the checked service binding the client was built for.
type reading struct {
	*aweb.Client
	Keys    *standinghome.EncryptionKey
	Service standinghome.Service
}

// requireSendKey refuses keys that cannot encrypt a new message now: none, or
// an assertion not valid at this moment. Where aw creates, renews and
// publishes the key instead (cli/go/cmd/aw/mail.go:675
// ensureE2EEKeyReadyForSend), this client refuses until it has aw's key setup.
func requireSendKey(keys *standinghome.EncryptionKey, signingDID, stableID string) error {
	refusal := "E2E messaging requires a published encryption key, which this client cannot set up yet; pass --plaintext only for explicit server-readable messaging"
	if keys == nil {
		return errors.New(refusal)
	}
	if err := awid.VerifyEncryptionKeyAssertion(keys.Assertion, signingDID, stableID, time.Now().UTC()); err != nil {
		return fmt.Errorf("%s: %w", refusal, err)
	}
	return nil
}

// loadReadKeys reads the home's active encryption key, or nil when the home
// has no keyring at all, which reads without decryption with a warning, as
// aw does. A keyring that is present but whose files are missing, linked or
// wrong is refused (cli/go/cmd/aw/mail.go:621-650).
func loadReadKeys(cmd *cobra.Command, home standinghome.Home) (*standinghome.EncryptionKey, error) {
	if _, err := os.Lstat(filepath.Join(home.Root, standinghome.KeyringFile)); errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintf(cmd.ErrOrStderr(), "Warning: E2E decryption unavailable: %s has no encryption keys\n", home.Root)
		return nil, nil
	}
	active, err := standinghome.LoadActiveEncryptionKey(home.Root)
	if err != nil {
		return nil, fmt.Errorf("read the home's encryption keys: %w", err)
	}
	return &active, nil
}

// verifyReadKey checks the active key's assertion, its signature and its
// identity and stable ID, for the identity the team client was checked for,
// before any network use. It is checked as of just before its expiry, so an
// expired key still opens stored mail (docs/e2e-messaging-contract.md:223-230,
// 256-268).
func verifyReadKey(cmd *cobra.Command, active *standinghome.EncryptionKey, signingDID, stableID string) error {
	if active == nil {
		return nil
	}
	now := time.Now().UTC()
	if expiry, err := time.Parse(time.RFC3339Nano, active.Assertion.ExpiresAt); err == nil && !expiry.After(now) {
		now = expiry.Add(-time.Nanosecond)
		fmt.Fprintln(cmd.ErrOrStderr(), "Warning: local E2E encryption-key assertion is expired; existing messages remain decryptable.")
	}
	if err := awid.VerifyEncryptionKeyAssertion(active.Assertion, signingDID, stableID, now); err != nil {
		return fmt.Errorf("the home's active encryption key is not this identity's: %w", err)
	}
	return nil
}

// configureE2EEForRead is aw's read-side key setup (cli/go/cmd/aw/mail.go:578-660)
// on the standing keyring, once verifyReadKey has passed: the active key opens
// new mail, and an archived key is loaded by the wrap's exact key ID.
func configureE2EEForRead(c *aweb.Client, home standinghome.Home, active *standinghome.EncryptionKey) {
	if active == nil {
		return
	}
	c.Client.SetE2EEArchivedKeyLoader(func(keyID string) (*ecdh.PrivateKey, error) {
		key, err := standinghome.LoadEncryptionKey(home.Root, keyID)
		if err != nil {
			return nil, err
		}
		return key.Private, nil
	})
	c.Client.SetE2EEKey(active.Assertion, active.Private)
}
