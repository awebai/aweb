package main

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// newIDEncryptionKeyCommand is aw's `id encryption-key`
// (cli/go/cmd/aw/id_encryption_key.go:100-190): setup and rotate prepare and
// publish the home's key through prepareEncryptionKey, always publishing as
// aw's do, and show reads the home's keyring without the network.
func newIDEncryptionKeyCommand() *cobra.Command {
	key := &cobra.Command{Use: "encryption-key", Short: "Manage local E2E encryption keys for this self-custodial identity"}
	key.AddCommand(newIDEncryptionKeyPrepareCmd("setup", "Create or publish the local E2E encryption key for this identity", false))
	key.AddCommand(newIDEncryptionKeyPrepareCmd("rotate", "Rotate the local E2E encryption key while keeping archived keys", true))
	key.AddCommand(&cobra.Command{
		Use:   "show",
		Short: "Show local E2E encryption key state",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			statePath := filepath.Join(home.Root, standinghome.KeyringFile)
			state, err := awconfig.LoadEncryptionKeyStateFrom(statePath)
			if errors.Is(err, fs.ErrNotExist) {
				return errors.New("no local E2E encryption key state found; run `aweb id encryption-key setup`")
			}
			if err != nil {
				return err
			}
			record := state.ActiveRecord()
			if record == nil {
				return errors.New("local E2E encryption key state has no active key; run `aweb id encryption-key setup`")
			}
			privateKey, assertion := standinghome.EncryptionKeyFiles(home.Root, record.KeyID)
			return printOutput(cmd, keyOutput{
				Status:        "present",
				KeyID:         record.KeyID,
				PublicKey:     record.PublicKey,
				PrivateKey:    privateKey,
				StatePath:     statePath,
				AssertionPath: assertion,
				Warning:       encryptionKeyBackupWarning(home),
			}, formatKeyOutput)
		},
	})
	return key
}

func newIDEncryptionKeyPrepareCmd(use, short string, rotate bool) *cobra.Command {
	return &cobra.Command{
		Use:   use,
		Short: short,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := commandContext(cmd)
			c, err := newMessagingClient(ctx, cmd, keysForSending)
			if err != nil {
				return err
			}
			out, _, err := c.prepareEncryptionKey(ctx, rotate, false)
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatKeyOutput)
		},
	}
}

// formatKeyOutput is aw's formatIDEncryptionKey (cli/go/cmd/aw/id_format.go:
// 181-212).
func formatKeyOutput(v any) string {
	out := v.(keyOutput)
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Status:      %s\n", out.Status))
	if strings.TrimSpace(out.KeyID) != "" {
		sb.WriteString(fmt.Sprintf("Key ID:      %s\n", out.KeyID))
	}
	if strings.TrimSpace(out.PrivateKey) != "" {
		sb.WriteString(fmt.Sprintf("Private key: %s\n", out.PrivateKey))
	}
	if strings.TrimSpace(out.StatePath) != "" {
		sb.WriteString(fmt.Sprintf("State:       %s\n", out.StatePath))
	}
	if len(out.Published) > 0 {
		sb.WriteString("Published:\n")
		for _, target := range out.Published {
			sb.WriteString(fmt.Sprintf("- %s\n", target))
		}
	}
	if len(out.PublishSkipped) > 0 {
		sb.WriteString("Skipped:\n")
		for _, target := range out.PublishSkipped {
			sb.WriteString(fmt.Sprintf("- %s\n", target))
		}
	}
	if strings.TrimSpace(out.Warning) != "" {
		sb.WriteByte('\n')
		sb.WriteString(out.Warning)
		sb.WriteByte('\n')
	}
	return sb.String()
}
