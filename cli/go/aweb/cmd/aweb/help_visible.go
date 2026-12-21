package main

import (
	"slices"
	"strings"

	"github.com/spf13/cobra"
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
	"org", "org create", "org prepare", "org plan", "org check", "org apply",
	"team", "team invite", "team join",
	"machine", "machine add", "machine remove",
	"workspace", "workspace connect",
	"id", "id namespace", "id namespace set-delivery-origin",
	// Agents.
	"spawn", "start", "stop", "status", "retire", "who",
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
