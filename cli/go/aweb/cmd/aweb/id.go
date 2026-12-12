package main

import "github.com/spf13/cobra"

// newIDCommand is aweb's identity command group. Every id subcommand is
// attached here, so there is one id root.
func newIDCommand() *cobra.Command {
	id := &cobra.Command{Use: "id", Short: "Manage IDs, of people and agents"}
	id.AddCommand(newPinStoreCommand())
	id.AddCommand(newIDTeamCommand())
	id.AddCommand(newIDNamespaceCommand())
	id.AddCommand(newIDAddressCommand())
	id.AddCommand(newIDCreateCmd())
	id.AddCommand(newIDEncryptionKeyCommand())
	id.AddCommand(newIDGrantCommand())
	id.AddCommand(newIDChildCommand())
	id.AddCommand(newIDParentCommand())
	id.AddCommand(newIDHumanCommand())
	id.AddCommand(newIDInviteCommand())
	id.AddCommand(newIDEnrollCommand())
	id.AddCommand(newIDSeatBindingCommand())
	return id
}
