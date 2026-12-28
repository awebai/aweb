package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// A program's seat is a member of a team that is no agent, such as a script on
// a timer (docs/program-seats.md). It does one thing: it sends mail to the
// person it answers to. The service knows no such limit, so this client keeps
// it. It is a guard and no wall: whoever holds the seat's key can use another
// program.

const (
	// codeProgramSeatOnly refuses each thing that a program's seat may not do.
	// Nothing was written or sent.
	codeProgramSeatOnly = "program_seat_only"
	// codeProgramNotReady refuses a send from a seat that is half made, or
	// that is being removed.
	codeProgramNotReady = "program_not_ready"

	// agentTypeProgram is the label of a program's seat in its team. The
	// client sends it at each connect of a home that has the mark; no flag
	// sets it.
	agentTypeProgram = "program"

	// programSeatHome is the name of an identity home in the folder of its
	// agent or program (framework: aweb-messaging, lib/receipt.mjs SEAT_HOME).
	programSeatHome = ".aweb-standing-seat"
)

// programSeatFlags are the flags that a ready program's seat may give, for each
// command that it may run. A command or a flag that is not here is refused, so
// a new one is refused until somebody adds it.
var programSeatFlags = map[string][]string{
	"aweb":              {},
	"aweb help":         {},
	"aweb version":      {},
	"aweb mail":         {},
	"aweb mail send":    {"to", "to-did", "to-address", "conversation-id", "subject", "body", "body-file", "priority", "plaintext", "message-id"},
	"aweb mail threads": {"started"},
}

// programSeatRootFlags are aweb's own flags, which each of those commands takes.
var programSeatRootFlags = []string{"identity-home", "team", "json", "help"}

// programSeatPlumbing are the commands that make a program's seat and end it,
// each with the flag that says it is that step, not a person's command. They
// run only while the seat is not ready.
var programSeatPlumbing = map[string]string{
	"aweb id parent request":         "expected-binding-file",
	"aweb id parent import":          "expected-binding-file",
	"aweb id team accept-invitation": "expected-binding-file",
	"aweb id team fetch-cert":        "expected-binding-file",
	"aweb team connect":              "expected-binding-file",
	"aweb workspace delete":          "retire-member",
	"aweb id team leave":             "cert-id",
}

// programSeat is a program's seat that a command selected.
type programSeat struct {
	root string
	// program is nil when the mark is there and cannot be read (unreadable).
	program    *standinghome.Program
	unreadable error
	// here: nothing selected the seat but the working directory.
	here bool
}

func (s programSeat) name() string {
	if s.program != nil {
		return s.program.Name
	}
	return filepath.Base(filepath.Dir(s.root))
}

// only is the refusal of what, which the seat may not do.
func (s programSeat) only(format string, args ...any) error {
	where := ""
	if s.here {
		where = " You are in its folder: run other commands in another directory."
	}
	return refuse(codeProgramSeatOnly, "%s: %s is the seat of a program. It only sends mail to the person it answers to (aweb mail send), and lists the threads it started (aweb mail threads --started). Nothing was written or sent.%s",
		fmt.Sprintf(format, args...), s.name(), where)
}

// notReady is the refusal of a seat that cannot send now, or nil.
func (s programSeat) notReady() error {
	if s.program == nil {
		return refuse(codeProgramNotReady, "%s is the seat of a program, and its mark cannot be read (%v). Nothing was sent. Remove the seat with aweb program remove %s, and add it again.", s.name(), s.unreadable, s.name())
	}
	switch s.program.State {
	case standinghome.ProgramReady:
		return nil
	case standinghome.ProgramMaking:
		return refuse(codeProgramNotReady, "%s is the seat of a program, and it is not made yet. Nothing was sent. If no aweb program add runs, run it again: it undoes the half-made seat first.", s.name())
	}
	return refuse(codeProgramNotReady, "%s is the seat of a program, and it is being removed. Nothing was sent. If no aweb program remove runs, run it again: it goes on.", s.name())
}

// programSeatAt is the program's seat whose identity home is root, or nil. A
// person has no home (root is empty), and no seat has a relative one.
func programSeatAt(root string) *programSeat {
	if !filepath.IsAbs(root) {
		return nil
	}
	program, err := standinghome.ReadProgram(root)
	if program == nil && err == nil {
		return nil
	}
	return &programSeat{root: root, program: program, unreadable: err}
}

// programSeatHere is the program's seat whose folder, or a folder in it, is
// the working directory, or nil. Without it, a command that names no home
// would act there as the person who is signed in on this machine.
func programSeatHere() *programSeat {
	dir, err := os.Getwd()
	if err != nil {
		return nil
	}
	for ; ; dir = filepath.Dir(dir) {
		root := filepath.Join(dir, programSeatHome)
		if filepath.Base(dir) == programSeatHome {
			root = dir
		}
		if seat := programSeatAt(root); seat != nil {
			seat.here = true
			return seat
		}
		if dir == filepath.Dir(dir) {
			return nil
		}
	}
}

// selectedProgramSeat is the program's seat that a command selects, or nil:
// by --identity-home (explicit), else by the environment, else by the working
// directory, as standinghome.Resolve selects a home.
func selectedProgramSeat(explicit *string) *programSeat {
	if explicit != nil {
		return programSeatAt(*explicit)
	}
	if value, ok := os.LookupEnv(standinghome.EnvVar); ok {
		return programSeatAt(value)
	}
	return programSeatHere()
}

// checkProgramSeat refuses args when they select a program's seat and are none
// of what it may do. It runs before the framework, an installed app or a
// command gets args, so nothing has happened when it refuses. It reads files
// only.
func checkProgramSeat(args []string) error {
	named := slices.ContainsFunc(args, func(arg string) bool { return strings.HasPrefix(strings.TrimSpace(arg), "--identity-home") })
	if !named && selectedProgramSeat(nil) == nil {
		return nil
	}
	// The command and its flags as cobra reads them, on a tree that runs
	// nothing.
	root := newRootCommand(io.Discard, io.Discard)
	root.InitDefaultHelpCmd()
	cmd, rest, err := root.Find(args)
	// The verbs of the framework and the installed apps get args before cobra
	// does, by a reader of their own, which also takes the word after "--". So
	// cobra's answer counts only when both read the same first word.
	verb, index := firstNonFlagArg(args)
	if index < 0 {
		index = len(args)
	}
	if err != nil || cmd.DisableFlagParsing || !startsWith(cmd, verb) {
		globals, _ := parseDispatchGlobals(args[:index])
		if seat := selectedProgramSeat(globals.identityHome); seat != nil {
			return seat.only("%s", strings.TrimSpace("aweb "+verb))
		}
		if err != nil || cmd.DisableFlagParsing {
			return nil
		}
	}
	cmd.InitDefaultHelpFlag()
	cmd.FParseErrWhitelist.UnknownFlags = true
	// What cannot be parsed is refused by cobra later, before the command runs.
	_ = cmd.ParseFlags(rest)
	var explicit *string
	if flag := cmd.Flag("identity-home"); flag != nil && flag.Changed {
		value := flag.Value.String()
		explicit = &value
	}
	seat := selectedProgramSeat(explicit)
	if seat == nil {
		return nil
	}
	return seat.checkCommand(cmd)
}

// startsWith reports whether word is the first word of cmd's path after aweb:
// empty for aweb alone.
func startsWith(cmd *cobra.Command, word string) bool {
	if !cmd.HasParent() {
		return word == ""
	}
	for cmd.Parent().HasParent() {
		cmd = cmd.Parent()
	}
	return cmd.Name() == word || cmd.HasAlias(word)
}

// given reports whether cmd's flag called name has a value that turns it on:
// --name=false and --name= do not.
func given(cmd *cobra.Command, name string) bool {
	flag := cmd.Flags().Lookup(name)
	return flag != nil && flag.Changed && flag.Value.String() != "" && flag.Value.String() != "false"
}

// checkCommand refuses cmd, with its parsed flags, when the seat may not run it.
func (s programSeat) checkCommand(cmd *cobra.Command) error {
	if help, err := cmd.Flags().GetBool("help"); err == nil && help {
		return nil
	}
	path := cmd.CommandPath()
	if s.program != nil && s.program.State != standinghome.ProgramReady {
		if step, ok := programSeatPlumbing[path]; ok && given(cmd, step) {
			return nil
		}
	}
	allowed, ok := programSeatFlags[path]
	if !ok {
		return s.only("%s", path)
	}
	refused := ""
	cmd.Flags().Visit(func(flag *pflag.Flag) {
		if refused == "" && !slices.Contains(allowed, flag.Name) && !slices.Contains(programSeatRootFlags, flag.Name) {
			refused = flag.Name
		}
	})
	if refused != "" {
		return s.only("%s --%s", path, refused)
	}
	switch path {
	case "aweb mail send":
		return s.notReady()
	case "aweb mail threads":
		if !given(cmd, "started") {
			return s.only("%s without --started", path)
		}
		return s.notReady()
	}
	return nil
}

// checkProgramBody refuses the text of a mail of a program's seat when it is a
// line of the thread, such as a state, a title or points: those are an agent's
// or a person's. For any other sender it does nothing.
func checkProgramBody(cmd *cobra.Command, text string) error {
	home, err := resolveHome(cmd)
	if err != nil {
		return nil // The command's own client says why.
	}
	seat := programSeatAt(home.Root)
	if seat == nil {
		return nil
	}
	if key := threadLineKey(text); key != "" {
		return seat.only("a mail that is a line of the thread (%s:)", key)
	}
	return nil
}

// checkProgramRecipient refuses req, a new thread's mail of a program's seat
// whose recipient was named, unless it goes to the person whom the seat
// answers to. When that person cannot be told now, it refuses with
// person_check_unavailable. For any other sender it does nothing.
func checkProgramRecipient(ctx context.Context, c messaging, req *awid.SendMessageRequest, recipient string) error {
	seat := programSeatAt(c.Home.Root)
	if seat == nil {
		return nil
	}
	person, err := newThreadIsWithPerson(ctx, c, req)
	if err != nil {
		return err
	}
	if !person {
		return seat.only("a mail to %s", recipient)
	}
	return nil
}

// programAddressAlias is the member's name in value, an address that a
// program's seat sends to. The mail then goes to the member whom the team
// names, so what checkProgramRecipient checked is what the mail is sent to. An
// address outside the team's domain names no member of it, and is refused.
func programAddressAlias(c messaging, value string) (string, error) {
	domain, alias, ok := strings.Cut(strings.TrimSpace(value), "/")
	teamDomain, _, err := awid.ParseTeamID(c.Service.Team)
	if err != nil {
		return "", err
	}
	if seat := programSeatAt(c.Home.Root); seat != nil && (!ok || !strings.EqualFold(strings.TrimSpace(domain), teamDomain)) {
		return "", seat.only("a mail to %s, which is no address of the team's domain", value)
	}
	return strings.TrimSpace(alias), nil
}

// checkProgramThread refuses a mail of a program's seat into conversationID,
// unless the seat started that thread, with its person. For any other sender
// it does nothing.
func checkProgramThread(ctx context.Context, c messaging, conversationID string) error {
	seat := programSeatAt(c.Home.Root)
	if seat == nil {
		return nil
	}
	if !conversationUUID.MatchString(conversationID) {
		return notConversationID(conversationID)
	}
	person, err := programPerson(ctx, c)
	if err != nil {
		return err
	}
	first, err := startOfThread(ctx, c, conversationID)
	// The service shows a thread to its parties only.
	var answer *awid.APIError
	hidden := errors.As(err, &answer) && (answer.StatusCode == http.StatusNotFound || answer.StatusCode == http.StatusForbidden)
	if err != nil && !hidden {
		return fmt.Errorf("whether this seat started the thread %s could not be read: %w; nothing was sent", conversationID, err)
	}
	if hidden || first == nil || !startedWith(*first, person) {
		return seat.only("a mail into the thread %s, which the seat did not start with its person", conversationID)
	}
	return nil
}

// programPerson is the person whom a program's seat answers to, by its ID
// chain. When that cannot be told now, or there is none, it refuses with
// person_check_unavailable.
func programPerson(ctx context.Context, c messaging) (string, error) {
	who, err := c.parentStatus.checkSelf(ctx, c.Home)
	person, err := selfPerson(c, who, err)
	if err != nil {
		return "", err
	}
	if person == "" {
		return "", &refusal{code: codePersonCheckUnavailable, exit: exitParentCheckUnavailable,
			message: "this seat answers to no person now (" + strings.TrimSpace(who.Outcome+" "+who.Reason) + "); nothing was sent"}
	}
	return person, nil
}

// startedWith reports whether first, the first mail of a thread that the
// reader started, was sent to person.
func startedWith(first awid.InboxMessage, person string) bool {
	_, recipient := first.SignedMailParties()
	return person != "" && recipient == person
}
