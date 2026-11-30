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
	// keysForSending is an explicit --e2ee: the keys must also be able to
	// encrypt now (requireSendKey).
	keysForSending
)

// newMessagingClient is the team client for the selected home and team, with
// the home's own keys set as use asks. The keys are read before the client
// and their assertion is checked among the client's local checks, so every
// local credential check runs before the team-key reconfirmation.
func newMessagingClient(ctx context.Context, cmd *cobra.Command, use keyUse) (messaging, error) {
	home, err := selectedHome(cmd)
	if err != nil {
		return messaging{}, err
	}
	var keys *standinghome.EncryptionKey
	if use != keysUnused {
		if keys, err = loadReadKeys(cmd, home); err != nil {
			return messaging{}, err
		}
	}
	c, service, err := newTeamClient(ctx, home, selectedTeam(cmd), func(signingDID, stableID string) error {
		if err := verifyReadKey(cmd, keys, signingDID, stableID); err != nil {
			return err
		}
		if use == keysForSending {
			return requireSendKey(keys, signingDID, stableID)
		}
		return nil
	})
	if err != nil {
		return messaging{}, err
	}
	configureE2EEForRead(c, home, keys)
	return messaging{Client: c, Keys: keys, Service: service}, nil
}

// messaging is a team client with the home's keys set, the keys, nil when the
// home has none or the command reads none, and the checked service binding
// the client was built for.
type messaging struct {
	*aweb.Client
	Keys    *standinghome.EncryptionKey
	Service standinghome.Service
}

// sendKeyRefusal is the interim refusal of an encrypted send this home's keys
// cannot make. Where aw creates, renews and publishes the key instead
// (cli/go/cmd/aw/mail.go:675-690 ensureE2EEKeyReadyForSend), this client
// refuses until it has aw's key setup.
const sendKeyRefusal = "E2E messaging requires a published encryption key, which this client cannot set up yet; pass --plaintext only for explicit server-readable messaging"

// requireSendKey is the local half of an encrypted send's key check: the
// home has keys whose assertion is valid now.
func requireSendKey(keys *standinghome.EncryptionKey, signingDID, stableID string) error {
	if keys == nil {
		return errors.New(sendKeyRefusal)
	}
	if err := awid.VerifyEncryptionKeyAssertion(keys.Assertion, signingDID, stableID, time.Now().UTC()); err != nil {
		return fmt.Errorf("%s: %w", sendKeyRefusal, err)
	}
	return nil
}

// requirePublishedKey is an encrypted send's whole key check, aw's
// prerequisite of publication evidence (cli/go/cmd/aw/mail.go:683-689),
// without publishing. The local key must be valid now. Its publication is
// then read where the contract places it (docs/e2e-messaging-contract.md:
// 223-243): for an identity with a did:aw, the home's pinned registry must
// hold the exact stable ID, signing key and active key
// (registryHasCurrentEncryptionKey, cli/go/cmd/aw/id_encryption_key.go:
// 893-901); for a local identity, the team's roster at the service must
// publish exactly the active key. The roster is not read for a did:aw
// identity: it omits people by design.
func requirePublishedKey(ctx context.Context, c messaging) error {
	if err := requireSendKey(c.Keys, c.DID(), c.StableID()); err != nil {
		return err
	}
	activeKeyID := c.Keys.Assertion.EncryptionKeyID
	stableID := strings.TrimSpace(c.StableID())
	if strings.HasPrefix(stableID, "did:aw:") {
		registry := awid.NewAWIDRegistryClient(nil, nil)
		if err := registry.Resolver.TrustRegistryOrigin(c.Service.Registry); err != nil {
			return err
		}
		resolved, err := registry.ResolveKeyAtOnce(ctx, c.Service.Registry, stableID)
		if err != nil {
			return fmt.Errorf("check that the encryption key is published at the registry: %w", err)
		}
		if resolved.DIDAW != stableID || resolved.CurrentDIDKey != c.DID() {
			return errors.New(sendKeyRefusal)
		}
		if err := validatePublishedEncryptionKey(resolved.EncryptionKey, c.DID(), stableID, activeKeyID); err != nil {
			return fmt.Errorf("%s: %w", sendKeyRefusal, err)
		}
		return nil
	}
	agents, err := c.Client.Client.ListAgents(ctx)
	if err != nil {
		return fmt.Errorf("check that the encryption key is published: %w", err)
	}
	for _, agent := range agents.Agents {
		if strings.TrimSpace(agent.DIDKey) != c.DID() {
			continue
		}
		if err := validatePublishedEncryptionKey(agent.EncryptionKey, c.DID(), stableID, activeKeyID); err != nil {
			return fmt.Errorf("%s: %w", sendKeyRefusal, err)
		}
		return nil
	}
	return errors.New(sendKeyRefusal)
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
