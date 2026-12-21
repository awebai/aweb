package main

import (
	"slices"
	"strings"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// shownCommands are the commands help shows: what a person uses, as the
// install guides (docs/native-aweb-install.md, own-domain-install.md,
// own-servers-install.md) and the product spec's Appendix H, what people
// use it for, name them. Every other command is plumbing: hidden from help,
// and run as before (aweb-adyx.11.11).
var shownCommands = []string{
	// Signing in.
	"auth", "auth login", "auth logout", "auth select", "auth status",
	// An organization, its teams and this machine.
	"org", "org create", "org prepare", "org plan", "org check", "org apply", "org set-delivery-origin",
	"team", "team invite", "team join", "team connect",
	"machine", "machine add",
	// Agents.
	"spawn", "start", "stop", "status", "retire", "who",
	"wake", "wake service", "wake service install", "wake service remove", "wake service status",
	// Mail and chat between members. mail sync is a program's stream
	// (docs/mail-and-chat.md), not a person's.
	"mail", "mail ack", "mail answer", "mail ask", "mail draft", "mail inbox", "mail reopen", "mail reply",
	"mail resolve", "mail send", "mail show", "mail threads", "mail withdraw",
	"chat", "chat extend-wait", "chat history", "chat pending", "chat read", "chat send", "chat send-and-leave", "chat send-and-wait",
	"verify",
	"version",
}

// hidePlumbing hides from help every command under root that
// shownCommands does not name. cobra's own help and completion commands are
// left as they are.
func hidePlumbing(root *cobra.Command) {
	var walk func(*cobra.Command)
	walk = func(cmd *cobra.Command) {
		for _, child := range cmd.Commands() {
			path := strings.TrimPrefix(child.CommandPath(), root.Name()+" ")
			if child.Name() != "help" && child.Name() != "completion" && !slices.Contains(shownCommands, path) {
				child.Hidden = true
			}
			walk(child)
		}
	}
	walk(root)
}

// unknownSubcommand refuses a path that names a command group and then a
// word that is none of its subcommands, whether it is run, asked for with
// --help or after `aweb help`. cobra otherwise takes the group, prints its
// help and exits 0, so a renamed command (`workspace connect`, now `team
// connect`) would seem to succeed and do nothing. root's own unknown words
// are cobra's to refuse, as before.
func unknownSubcommand(root *cobra.Command, args []string) error {
	path := args
	if len(path) > 0 && path[0] == "help" {
		path = path[1:]
	}
	cmd, rest, err := root.Find(path)
	if err != nil || cmd == root || !cmd.HasSubCommands() || cmd.Runnable() {
		return nil
	}
	if word := firstPositional(cmd, rest); word != "" {
		return usage("unknown command %q for %q", word, cmd.CommandPath())
	}
	return nil
}

// firstPositional is the first of args that is neither a flag cmd knows nor
// such a flag's value.
func firstPositional(cmd *cobra.Command, args []string) string {
	cmd.InheritedFlags() // merges the parents' persistent flags into Flags
	flags := cmd.Flags()
	takesValue := func(flag *pflag.Flag) bool { return flag != nil && flag.NoOptDefVal == "" }
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--":
			if i+1 < len(args) {
				return args[i+1]
			}
			return ""
		case strings.HasPrefix(arg, "--"):
			if name := arg[2:]; !strings.Contains(name, "=") && takesValue(flags.Lookup(name)) {
				i++
			}
		case strings.HasPrefix(arg, "-") && len(arg) > 1:
			if short := arg[1:]; len(short) == 1 && takesValue(flags.ShorthandLookup(short)) {
				i++
			}
		default:
			return arg
		}
	}
	return ""
}
