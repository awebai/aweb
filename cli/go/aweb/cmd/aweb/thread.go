package main

import "github.com/spf13/cobra"

// newThreadCommand is the group of the commands with which an agent handles
// its threads with the person. Help does not list it yet (help_visible.go).
func newThreadCommand() *cobra.Command {
	command := &cobra.Command{
		Use:   "thread",
		Short: "Your threads with the person you answer to",
		Long: "Your threads with the person you answer to.\n\n" +
			"  aweb thread open --title \"<title>\" --parent <id|none> --task <slug|none> --body-file <file>\n" +
			"      a new thread, with a message or with questions\n" +
			"  aweb thread ask --conversation-id <id> --question \"<question>\" --choice \"<choice>\" ...\n" +
			"      one to five questions at one time\n" +
			"  aweb thread update --conversation-id <id> --body-file <file>\n" +
			"      news that needs no answer\n" +
			"  aweb thread plan --conversation-id <id> --body-file <file> [--sign-off]\n" +
			"      a plan, with the question for feedback or for the sign-off\n" +
			"  aweb thread title --conversation-id <id> --title \"<title>\"\n" +
			"      another title\n" +
			"  aweb thread card --conversation-id <id>\n" +
			"      what a thread is about, and what is owed in it now",
	}
	command.AddCommand(newThreadOpenCommand(), newThreadAskCommand(), newThreadUpdateCommand(), newThreadPlanCommand(), newThreadTitleCommand(), newThreadCardCommand())
	return command
}
