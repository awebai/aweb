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
			c, err := newMessagingClient(ctx, cmd, keysForReading)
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

// keyUse is what a command needs of the home's encryption keys.
type keyUse int

const (
	// keysUnused reads no keys: a new plaintext thread, as in aw.
	keysUnused keyUse = iota
	// keysForReading opens what the command reads, and lets a continuation
	// inherit its conversation's encryption.
	keysForReading
	// keysForSending is an explicit --e2ee: as for reading, except that an
	// assertion for another identity binding is left for prepareToEncrypt to
	// re-sign, as aw does.
	keysForSending
)

// newMessagingClient is the team client for the selected home and team, with
// the home's own keys set as use asks. The keys are read before the client
// and their assertion is checked among the client's local checks, so every
// local credential check runs before the team-key reconfirmation.
func newMessagingClient(ctx context.Context, cmd *cobra.Command, use keyUse) (messaging, error) {
	return buildMessagingClient(ctx, cmd, use, newTeamClient)
}

// newContinuationClient is newMessagingClient for a command that continues
// an existing conversation, which a rotated global identity may continue
// signed by its current key alone (continuationTeamClient).
func newContinuationClient(ctx context.Context, cmd *cobra.Command, use keyUse) (messaging, error) {
	return buildMessagingClient(ctx, cmd, use, continuationTeamClient)
}

func buildMessagingClient(ctx context.Context, cmd *cobra.Command, use keyUse, build func(context.Context, standinghome.Home, string, ...localCheck) (*aweb.Client, standinghome.Service, error)) (messaging, error) {
	home, err := selectedMessagingHome(cmd)
	if err != nil {
		return messaging{}, err
	}
	if home.State == standinghome.StateGrantSeat {
		// A seat holds no keyring: it encrypts and decrypts through its
		// resident's custody, never with keys of its own.
		c, service, err := grantSeatClient(ctx, home, selectedTeam(cmd))
		if err != nil {
			return messaging{}, err
		}
		return messaging{Client: c, Service: service, Home: home}, nil
	}
	var keys *standinghome.EncryptionKey
	keyring := false
	if use != keysUnused {
		if keys, keyring, err = loadReadKeys(cmd, home, use == keysForReading); err != nil {
			return messaging{}, err
		}
	}
	c, service, err := build(ctx, home, selectedTeam(cmd), func(signingDID, stableID string) error {
		err := verifyReadKey(cmd, keys, signingDID, stableID)
		if use == keysForSending && shouldRefreshEncryptionKeyForIdentityBinding(err) {
			return nil
		}
		return err
	})
	if err != nil {
		return messaging{}, err
	}
	configureE2EEForRead(c, home, keyring, keys)
	m := messaging{Client: c, Keys: keys, Service: service, Home: home}
	m.maybeRenewEncryptionKey(ctx, cmd.ErrOrStderr())
	return m, nil
}

// messaging is a team client with the home's keys set, the keys, nil when the
// home has none or the command reads none, and the checked service binding
// the client was built for.
type messaging struct {
	*aweb.Client
	Keys    *standinghome.EncryptionKey
	Service standinghome.Service
	Home    standinghome.Home
}

// validatePublishedEncryptionKey is aw's (cli/go/cmd/aw/id_encryption_key.go):
// a published assertion valid now for this identity, not hosted custody for
// this self-custodial home, and naming the local active key.
func validatePublishedEncryptionKey(assertion *awid.EncryptionKeyAssertion, did, stableID, activeKeyID string) error {
	if assertion == nil {
		return errors.New("no encryption key is published")
	}
	// Signature verification also recomputes the key ID from the public key.
	if err := awid.VerifyEncryptionKeyAssertion(assertion, strings.TrimSpace(did), strings.TrimSpace(stableID), time.Now().UTC()); err != nil {
		return err
	}
	if strings.TrimSpace(assertion.Custody) == awid.EncryptionKeyCustodyHosted {
		return errors.New("published encryption key has hosted custody for a self-custodial identity")
	}
	if assertion.EncryptionKeyID != strings.TrimSpace(activeKeyID) {
		return errors.New("published encryption key does not match the local active key")
	}
	return nil
}

// loadReadKeys reads the home's active encryption key, and whether the home
// has a keyring at all. With no keyring, nothing is decrypted; with a valid
// keyring that names no active key, its retained keys still open stored mail
// by the wrap's key ID. Either way a reading command warns, as aw does, and a
// command that will set up the key does not. A keyring that is present but
// whose files are missing, linked or wrong is refused
// (cli/go/cmd/aw/mail.go:621-650).
func loadReadKeys(cmd *cobra.Command, home standinghome.Home, warn bool) (active *standinghome.EncryptionKey, keyring bool, err error) {
	if _, err := os.Lstat(filepath.Join(home.Root, standinghome.KeyringFile)); errors.Is(err, fs.ErrNotExist) {
		if warn {
			fmt.Fprintf(cmd.ErrOrStderr(), "Warning: E2E decryption unavailable: %s has no encryption keys\n", home.Root)
		}
		return nil, false, nil
	}
	key, err := standinghome.LoadActiveEncryptionKey(home.Root)
	if errors.Is(err, standinghome.ErrNoActiveEncryptionKey) {
		if warn {
			fmt.Fprintf(cmd.ErrOrStderr(), "Warning: E2E decryption unavailable: %s has no active encryption key\n", home.Root)
		}
		return nil, true, nil
	}
	if err != nil {
		return nil, true, fmt.Errorf("read the home's encryption keys: %w", err)
	}
	return &key, true, nil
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
// on the standing keyring, once verifyReadKey has passed. A home with a
// keyring loads a retained key by the wrap's exact key ID, whether or not a
// key is active, as aw installs its archive loader before it looks for the
// active record (mail.go:631-640); the active key, when there is one, opens
// new mail.
func configureE2EEForRead(c *aweb.Client, home standinghome.Home, keyring bool, active *standinghome.EncryptionKey) {
	if !keyring {
		return
	}
	c.Client.SetE2EEArchivedKeyLoader(func(keyID string) (*ecdh.PrivateKey, error) {
		key, err := standinghome.LoadEncryptionKey(home.Root, keyID)
		if err != nil {
			return nil, err
		}
		return key.Private, nil
	})
	if active != nil {
		c.Client.SetE2EEKey(active.Assertion, active.Private)
	}
}
