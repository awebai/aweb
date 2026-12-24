package main

import "github.com/spf13/cobra"

// newThreadCommand is the group of the commands with which an agent handles
// its threads with the person. Help does not list it yet (help_visible.go).
func newThreadCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "thread",
		Short: "Your threads with the person you answer to",
		Long: "Your threads with the person you answer to.\n\n" +
			"  aweb thread card --conversation-id <id>\n" +
			"      what a thread is about, and what is owed in it now",
	}
	command.AddCommand(newThreadCardCommand())
	return command
}
