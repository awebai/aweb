package main

import (
	"errors"
	"slices"
	"strconv"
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
	"auth", "auth list", "auth login", "auth logout", "auth select", "auth status",
	// An organization, its teams and this machine.
	"org", "org create", "org prepare", "org plan", "org check", "org apply", "org set-delivery-origin",
	"team", "team invite", "team join", "team connect", "team remove",
	"machine", "machine add", "machine remove",
	// Agents.
	"spawn", "start", "restart", "stop", "status", "retire", "who",
	// A program that is no agent and sends its person mail.
	"program",
	"wake", "wake service", "wake service install", "wake service remove", "wake service status",
	// Mail and chat between members. mail sync is a program's stream
	// (docs/mail-and-chat.md), not a person's.
	"mail", "mail ack", "mail answer", "mail answered", "mail ask", "mail draft", "mail inbox", "mail reopen", "mail reply",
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
// --help or after `aweb help`, with global flags anywhere. cobra otherwise
// takes the group, prints its help and exits 0, so a renamed command
// (`workspace connect`, now `team connect`) would seem to succeed and do
// nothing. root's own unknown words are cobra's to refuse, as before. It
// also says whether --json is given as a flag, for the refusal's form.
func unknownSubcommand(root *cobra.Command, args []string) (refused error, jsonOutput bool) {
	cmd := root
	askedHelp := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		cmd.InheritedFlags() // merges the parents' persistent flags into Flags
		flags := cmd.Flags()
		switch {
		case arg == "--":
			// What follows is no flag; a group takes no word.
			if i+1 < len(args) && cmd != root && cmd.HasSubCommands() && !cmd.Runnable() && refused == nil {
				refused = usage("unknown command %q for %q", args[i+1], cmd.CommandPath())
			}
			return refused, jsonOutput
		case strings.HasPrefix(arg, "--"):
			name, value, hasValue := strings.Cut(arg[2:], "=")
			flag := flags.Lookup(name)
			if name == "json" && flag != nil {
				jsonOutput = true
				if hasValue {
					parsed, err := strconv.ParseBool(value)
					if err != nil {
						// The flag's own refusal is cobra's to give.
						return nil, false
					}
					jsonOutput = parsed
				}
			}
			if !hasValue && takesValue(flag) {
				i++
			}
		case strings.HasPrefix(arg, "-") && len(arg) > 1:
			if short := arg[1:]; len(short) == 1 && takesValue(flags.ShorthandLookup(short)) {
				i++
			}
		case arg == "help" && cmd == root && !askedHelp:
			// `aweb help PATH` asks for PATH's help, as PATH --help does.
			// help is root's verb: inside a group it is an unknown word.
			askedHelp = true
		case refused != nil:
		default:
			if next := subcommandNamed(cmd, arg); next != nil {
				cmd = next
			} else if cmd != root && cmd.HasSubCommands() && !cmd.Runnable() {
				refused = usage("unknown command %q for %q", arg, cmd.CommandPath())
			} else {
				// root's unknown word, or a command's own argument.
				refused, cmd = errNoRefusal, nil
			}
		}
		if cmd == nil {
			break
		}
	}
	if errors.Is(refused, errNoRefusal) {
		refused = nil
	}
	return refused, jsonOutput
}

// errNoRefusal ends unknownSubcommand's walk with nothing refused.
var errNoRefusal = errors.New("no refusal")

func takesValue(flag *pflag.Flag) bool { return flag != nil && flag.NoOptDefVal == "" }

// subcommandNamed is cmd's subcommand called name, or by name as an alias.
func subcommandNamed(cmd *cobra.Command, name string) *cobra.Command {
	for _, sub := range cmd.Commands() {
		if sub.Name() == name || sub.HasAlias(name) {
			return sub
		}
	}
	return nil
}
