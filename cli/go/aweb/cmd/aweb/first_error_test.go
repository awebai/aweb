package main

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
)

// A new person's first command, in a directory with no home and with nobody
// signed in on this machine, says how to sign in (aweb-adyx.11.11). A home
// named explicitly says which home has no ID; an agent session says it is
// one, and that a person signs in at a terminal of their own (the first-run
// analysis, T3).
func TestAnEmptyHomeSaysHowToSignIn(t *testing.T) {
	commands := [][]string{
		{"mail", "inbox"},
		{"mail", "threads"},
		{"chat", "pending"},
		{"contacts", "list"},
		{"who"},
		{"workspace", "status"},
		{"id", "team", "list"},
	}
	run := func(args ...string) string {
		t.Helper()
		var out, errOut bytes.Buffer
		if exit := runCLI(args, &out, &errOut); exit == 0 {
			t.Fatalf("%v succeeded: %s%s", args, out.String(), errOut.String())
		}
		return out.String() + errOut.String()
	}
	fresh := func(t *testing.T) {
		t.Helper()
		t.Setenv("HOME", t.TempDir())
		noHomeSelected(t)
		t.Chdir(t.TempDir())
	}

	t.Run("nobody signed in", func(t *testing.T) {
		fresh(t)
		for _, args := range commands {
			got := run(args...)
			if !strings.Contains(got, notSignedIn) || strings.Contains(got, "standing") {
				t.Fatalf("%v: %q, want only %q", args, got, notSignedIn)
			}
		}
	})
	// Signed in, in a directory with no agent, the person is told there is
	// no agent here and what to type next (aweb-adyx.11.18), whether or not
	// they act at a terminal: a command a person runs as themselves never
	// gets here.
	t.Run("signed in, no agent here", func(t *testing.T) {
		fresh(t)
		signedIn(t, "pat@example.test")
		atTerminal(t, errors.New("no terminal"))
		for _, args := range commands {
			if args[0] == "who" || args[0] == "chat" {
				continue // who answers for the signed-in person; chat sends them to mail (chat_person_test.go)
			}
			got := run(args...)
			if !strings.Contains(got, "see your organizations with: aweb status; make one, or give one you already have a directory, with: aweb org create <name>") || !strings.Contains(got, "aweb machine add") ||
				strings.Contains(got, "standing") || strings.Contains(got, notSignedIn) {
				t.Fatalf("%v: %q", args, got)
			}
		}
	})
	// An own-domain founder has an organization already: they are told to
	// add the machine and start an agent, never to create a hosted one.
	t.Run("signed in as a founder, no agent here", func(t *testing.T) {
		fresh(t)
		home, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOME", home)
		if err := personlocal.Select(personlocal.Selection{Version: 1, Kind: "founder", ID: "did:aw:founder", Domain: "acme.example",
			Home: filepath.Join(home, "founder"), Registry: "https://registry.example.test"}); err != nil {
			t.Fatal(err)
		}
		atTerminal(t, errors.New("no terminal"))
		got := run("mail", "inbox")
		if !strings.Contains(got, "aweb machine add") || !strings.Contains(got, "aweb spawn aweb-agent") || strings.Contains(got, "org create") || strings.Contains(got, "standing") {
			t.Fatalf("a founder is told %q", got)
		}
	})
	t.Run("a home named explicitly", func(t *testing.T) {
		fresh(t)
		empty := t.TempDir()
		for _, args := range commands {
			got := run(append([]string{"--identity-home", empty}, args...)...)
			if !strings.Contains(got, "There is no aweb ID at "+empty+".") || strings.Contains(got, notSignedIn) {
				t.Fatalf("%v with --identity-home: %q", args, got)
			}
		}
	})
	// Run from inside an agent runtime, as a person's own agent session runs
	// it, a selected person is told the same (aweb-adyx.11.19, item 7, from
	// the coordinator's run on a machine whose founder is selected).
	t.Run("an agent runtime, a person selected, no agent here", func(t *testing.T) {
		fresh(t)
		home, err := filepath.EvalSymlinks(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Setenv("HOME", home)
		if err := personlocal.Select(personlocal.Selection{Version: 1, Kind: "founder", ID: "did:aw:founder", Domain: "acme.example",
			Home: filepath.Join(home, "founder"), Registry: "https://registry.example.test"}); err != nil {
			t.Fatal(err)
		}
		t.Setenv("CLAUDECODE", "1")
		got := run("mail", "inbox")
		if !strings.Contains(got, "there is no agent in this directory") || !strings.Contains(got, "aweb machine add") || strings.Contains(got, "standing") {
			t.Fatalf("in an agent runtime, a founder is told %q", got)
		}
	})
	t.Run("an agent runtime", func(t *testing.T) {
		fresh(t)
		t.Setenv("CLAUDECODE", "1")
		for _, args := range commands {
			got := run(args...)
			if got != sessionNoAgent {
				t.Fatalf("%v in an agent runtime: %q", args, got)
			}
		}
	})
}

// The first-run refusals, as a person reads them (the first-run analysis,
// J1 and T3).
const (
	signIn         = "You are not signed in on this machine. Run this, with your email address in place of EMAIL:\n\n  aweb auth login EMAIL\n"
	sessionNoAgent = "You are inside an agent session (CLAUDECODE is set). There is no agent in this directory, and nobody is signed in on this machine.\n" +
		"To sign in, open a terminal of your own and run this, with your email address in place of EMAIL:\n\n  aweb auth login EMAIL\n"
	sessionNobody = "You are inside an agent session (CLAUDECODE is set). Nobody is signed in on this machine.\n" +
		"To sign in, open a terminal of your own and run this, with your email address in place of EMAIL:\n\n  aweb auth login EMAIL\n"
)

// The first-run refusals, word for word (the first-run analysis, W1: J1,
// J2, T3, J39 and home.go:105). Each says what is true in the person's
// words, then the command to type, and keeps the message standard.
func TestFirstRunRefusalsInWords(t *testing.T) {
	fresh := func(t *testing.T) {
		t.Helper()
		t.Setenv("HOME", t.TempDir())
		noHomeSelected(t)
		for _, name := range agentRuntimeMarkers {
			t.Setenv(name, "")
		}
		t.Chdir(t.TempDir())
	}
	for name, c := range map[string]struct {
		args    []string
		session bool
		want    string
	}{
		"J1, a home command":                   {[]string{"mail", "inbox"}, false, signIn},
		"J1, machine add":                      {[]string{"machine", "add"}, false, signIn},
		"J1, auth status":                      {[]string{"auth", "status"}, false, signIn},
		"J1, team invite":                      {[]string{"team", "invite", "bob@example.com"}, false, signIn},
		"J2, org create":                       {[]string{"org", "create", "acme"}, false, signIn},
		"T3, a home command in a session":      {[]string{"mail", "inbox"}, true, sessionNoAgent},
		"T3, machine add in a session":         {[]string{"machine", "add"}, true, sessionNobody},
		"T3, org create in a session":          {[]string{"org", "create", "acme"}, true, sessionNobody},
		"home.go:105, a home to make, unnamed": {[]string{"id", "namespace", "prepare-controller", "--domain", "acme.example", "--registry", "https://registry.example.test"}, false, "This directory holds no aweb ID. To make one, name a new, empty directory to keep it in, with --identity-home DIR.\n"},
	} {
		t.Run(name, func(t *testing.T) {
			fresh(t)
			if c.session {
				t.Setenv("CLAUDECODE", "1")
			}
			var out, errOut bytes.Buffer
			if exit := runCLI(c.args, &out, &errOut); exit == 0 || errOut.String() != c.want {
				t.Fatalf("%v exited %d, said:\n%s%s\nwant:\n%s", c.args, exit, out.String(), errOut.String(), c.want)
			}
			keepsTheStandard(t, errOut.String())
		})
	}
	// --json keeps the codes the sentences no longer carry.
	t.Run("J2, org create --json", func(t *testing.T) {
		fresh(t)
		var out, errOut bytes.Buffer
		runCLI([]string{"org", "create", "acme", "--json"}, &out, &errOut)
		if !strings.Contains(out.String(), `"code":"sign_in_required"`) || errOut.String() != signIn {
			t.Fatalf("said %s%s", out.String(), errOut.String())
		}
	})
	t.Run("J39, a person's command in a session", func(t *testing.T) {
		fresh(t)
		t.Setenv("CLAUDECODE", "1")
		err := humanAtTerminal()
		const want = "This command must be run by you, in a terminal of your own: you are inside an agent session (CLAUDECODE is set). Open a terminal and run the same command there."
		if err == nil || err.Error() != want {
			t.Fatalf("said %v, want %q", err, want)
		}
		if code := errorEnvelope(err, err.Error()).Error.Code; code != "human_approval_required" {
			t.Fatalf("--json code %q", code)
		}
		keepsTheStandard(t, err.Error())
	})
	t.Run("a home named explicitly", func(t *testing.T) {
		fresh(t)
		empty := t.TempDir()
		var out, errOut bytes.Buffer
		runCLI([]string{"--identity-home", empty, "mail", "inbox"}, &out, &errOut)
		want := "There is no aweb ID at " + empty + ". Name the directory that holds an agent's ID with --identity-home DIR, or run the command in that agent's own directory.\n"
		if errOut.String() != want {
			t.Fatalf("said %q, want %q", errOut.String(), want)
		}
	})
}

// retiredWords are the message standard's rule 1 and rule 8 (the first-run
// analysis, section 3), with the product spec's "Words that go": none of
// them is said to a person, except on a trailing "Detail:" line. The spec's
// word for the computer an agent runs on is "machine", which stays.
var retiredWords = regexp.MustCompile(`(?i)\b(namespaces?|workspaces?|instances?|operators?|deployments?|fleets?|seats?|standing|oats|controllers?|retained|original|custody|bundles?|brokers?|holders?|protected homes?|organisations?)\b|did:aw:|did:key:|\.aweb-`)

// pathInText is an absolute path in a message.
var pathInText = regexp.MustCompile(`/[^\s()]+`)

// keepsTheStandard checks a message a person reads against the message
// standard (the first-run analysis, section 3): no retired word or did
// (rules 1, 4 and 8), no error code at the head of a line (rule 7), no
// placeholder the program could fill in lower case or brackets (rule 3), and
// every command it prints, on a line of its own, is one this aweb has, with
// flags it takes (rule 3).
func keepsTheStandard(t *testing.T, text string) {
	t.Helper()
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "Detail:") {
			continue
		}
		// A path is named in full when the next step needs it (rule 2),
		// whatever its file is called.
		if word := retiredWords.FindString(pathInText.ReplaceAllString(line, "PATH")); word != "" {
			t.Errorf("%q says %q", line, word)
		}
		if code := regexp.MustCompile(`^[a-z]+_[a-z_]+: `).FindString(line); code != "" {
			t.Errorf("%q starts with the code %q", line, code)
		}
		for _, placeholder := range []string{"<email>", "ADDRESS", "<name>"} {
			if strings.Contains(line, placeholder) {
				t.Errorf("%q has the placeholder %s", line, placeholder)
			}
		}
		command, ok := strings.CutPrefix(line, "  aweb ")
		if !ok {
			continue
		}
		if err := printedCommandError(command); err != nil {
			t.Errorf("%q: %v", line, err)
		}
	}
}

// printedCommandError is why a printed command line, after "aweb ", would
// not run as printed: a command that does not exist, a word left over below
// a command group (a mistyped subcommand), a group that only prints help, a
// flag it does not take, or arguments it refuses.
func printedCommandError(command string) error {
	words, err := shellWords(command)
	if err != nil {
		return err
	}
	root := newRootCommand(io.Discard, io.Discard)
	found, rest, err := root.Find(words)
	if err != nil {
		return err
	}
	if found == root {
		return fmt.Errorf("not an aweb command")
	}
	if err := found.ParseFlags(rest); err != nil {
		return err
	}
	positional := found.Flags().Args()
	if found.HasSubCommands() && len(positional) > 0 {
		return fmt.Errorf("%q is not a command of %q", positional[0], found.CommandPath())
	}
	if !found.Runnable() {
		return fmt.Errorf("%q only prints its help", found.CommandPath())
	}
	return found.ValidateArgs(positional)
}

// shellWords splits a printed command line as a POSIX shell would split
// its words: single quotes, double quotes and backslashes, nothing run.
func shellWords(line string) ([]string, error) {
	var words []string
	var word strings.Builder
	inWord, quote := false, rune(0)
	runes := []rune(line)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		switch {
		case quote == '\'':
			if r == '\'' {
				quote = 0
			} else {
				word.WriteRune(r)
			}
		case quote == '"':
			if r == '"' {
				quote = 0
			} else if r == '\\' && i+1 < len(runes) && strings.ContainsRune("$`\"\\", runes[i+1]) {
				i++
				word.WriteRune(runes[i])
			} else {
				word.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote, inWord = r, true
		case r == '\\' && i+1 < len(runes):
			i++
			word.WriteRune(runes[i])
			inWord = true
		case r == ' ' || r == '\t':
			if inWord {
				words = append(words, word.String())
				word.Reset()
				inWord = false
			}
		default:
			word.WriteRune(r)
			inWord = true
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("an unclosed %c quote", quote)
	}
	if inWord {
		words = append(words, word.String())
	}
	return words, nil
}

// The printed-command check refuses what would not run as printed, and
// takes what would (aweb-expert-reviewer's return of PR 560, item 2).
func TestPrintedCommandsAreChecked(t *testing.T) {
	for _, good := range []string{"auth login EMAIL", "auth login EMAIL --registry https://registry.example", "machine add", "wake service install", "mail inbox --show-all", "org create NAME", "team join"} {
		if err := printedCommandError(good); err != nil {
			t.Errorf("aweb %s was refused: %v", good, err)
		}
	}
	if err := printedCommandError("auth select --auth-home '/tmp/a home' EMAIL"); err != nil {
		t.Errorf("a quoted path is one argument: %v", err)
	}
	for _, bad := range []string{"auth logni EMAIL", "auth", "wake service", "nosuch", "machine add --nosuch", "mail inbox --show-al", "auth select --auth-home /tmp/a home EMAIL", "auth select 'EMAIL"} {
		if printedCommandError(bad) == nil {
			t.Errorf("aweb %s was taken", bad)
		}
	}
}

// journeyMessageCeilings is, for each file on the first-run journey (the
// first-run analysis, section 2), how many of its message literals still say
// a retired word. A file may only go down: a new message keeps the standard
// from its first line, and a head that fixes messages lowers its number.
var journeyMessageCeilings = map[string]int{
	"../../internal/founderauth/organization.go":     20,
	"../../internal/founderauth/person.go":           3,
	"../../internal/founderauth/selected.go":         4,
	"../../internal/founderauth/session.go":          20,
	"../../internal/founderauth/subject.go":          4,
	"../../internal/founderauth/team_invitation.go":  1,
	"../../internal/foundercli/auth.go":              5,
	"../../internal/foundercli/hosted.go":            2,
	"../../internal/foundercli/org.go":               1,
	"../../internal/frameworkbundle/binding.go":      1,
	"../../internal/frameworkbundle/bundle_unix.go":  5,
	"../../internal/frameworkbundle/proof_other.go":  2,
	"../../internal/personlocal/person.go":           8,
	"../../internal/wakeservice/managed_pid_unix.go": 1,
	"../../internal/wakeservice/wakeservice.go":      1,
	"home.go":                 1,
	"hosted_invite.go":        1,
	"hosted_join_context.go":  3,
	"mail.go":                 1,
	"mail_send.go":            1,
	"mail_sync.go":            1,
	"mail_team_recipient.go":  1,
	"org.go":                  2,
	"person_custody.go":       4,
	"person_participation.go": 2,
	"spawn.go":                2,
	"team_invite.go":          1,
	"wake_service.go":         6,
}

// journeyFiles are the files the first-run analysis counts (section 2): the
// command files of the journey and the packages behind them.
func journeyFiles(t *testing.T) []string {
	t.Helper()
	var files []string
	for _, pattern := range []string{"main.go", "machine_add.go", "home.go", "wake_service.go", "team_invite.go", "hosted_invite.go", "hosted_join.go", "hosted_join_context.go",
		"join_connect.go", "join_start.go", "org.go", "spawn.go", "framework.go", "mail*.go", "who.go", "human_session.go", "person_participation.go", "person_custody.go",
		"../../internal/founderauth/*.go", "../../internal/foundercli/*.go", "../../internal/personlocal/*.go", "../../internal/frameworkbundle/*.go", "../../internal/wakeservice/*.go"} {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatal(err)
		}
		for _, match := range matches {
			if !strings.HasSuffix(match, "_test.go") {
				files = append(files, match)
			}
		}
	}
	return files
}

// messageLiterals are the string literals of path that a person may read:
// the text of an error, a refusal or a print, a message field, and the
// values of a string-to-string table such as an advice table. A refusal's
// code, its first argument, is for --json and is not counted.
func messageLiterals(t *testing.T, path string) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[token.Pos]bool{}
	var literals []string
	collect := func(node ast.Node) {
		ast.Inspect(node, func(n ast.Node) bool {
			if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING && !seen[lit.Pos()] {
				seen[lit.Pos()] = true
				if value, err := strconv.Unquote(lit.Value); err == nil {
					literals = append(literals, value)
				}
			}
			return true
		})
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			name := ""
			switch fun := n.Fun.(type) {
			case *ast.Ident:
				name = fun.Name
			case *ast.SelectorExpr:
				name = fun.Sel.Name
			}
			switch name {
			case "New", "Errorf", "Sprintf", "Fprintf", "Fprintln", "Fprint", "Printf", "Println", "usage":
				for _, arg := range n.Args {
					collect(arg)
				}
			case "refuse", "refusal":
				for _, arg := range n.Args[min(1, len(n.Args)):] {
					collect(arg)
				}
			}
		case *ast.KeyValueExpr:
			if key, ok := n.Key.(*ast.Ident); ok && (key.Name == "Message" || key.Name == "message" || key.Name == "text") {
				collect(n.Value)
			}
		case *ast.CompositeLit:
			if m, ok := n.Type.(*ast.MapType); ok {
				if v, ok := m.Value.(*ast.Ident); ok && v.Name == "string" {
					for _, elt := range n.Elts {
						if kv, ok := elt.(*ast.KeyValueExpr); ok {
							collect(kv.Value)
						}
					}
				}
			}
		}
		return true
	})
	return literals
}

// The journey's messages get no worse (the first-run analysis, W11): no
// file says a retired word in more message literals than its ceiling.
func TestJourneyMessagesKeepTheStandard(t *testing.T) {
	counts := map[string]int{}
	for _, path := range journeyFiles(t) {
		for _, literal := range messageLiterals(t, path) {
			if retiredWords.MatchString(literal) {
				counts[path]++
			}
		}
	}
	for path, count := range counts {
		if count > journeyMessageCeilings[path] {
			t.Errorf("%s has %d messages with a retired word, more than its %d: say it in the product's words (the first-run analysis, section 3)", path, count, journeyMessageCeilings[path])
		}
	}
	for path, ceiling := range journeyMessageCeilings {
		if counts[path] < ceiling {
			t.Logf("%s is down to %d from %d: lower its ceiling", path, counts[path], ceiling)
		}
	}
	if testing.Verbose() {
		paths := make([]string, 0, len(counts))
		for path := range counts {
			paths = append(paths, path)
		}
		sort.Strings(paths)
		for _, path := range paths {
			t.Logf("%q: %d,", path, counts[path])
		}
	}
}

// Each success on the journey says what is now true and the command to
// type next (the first-run analysis, W4: J29, J35, J36, J37).
func TestJourneySuccessesSayWhatIsNext(t *testing.T) {
	// The expiry is said in this machine's time zone: time.Local is read
	// once per process, so the wanted text is computed in it, not set.
	expires, err := time.Parse(time.RFC3339, "2026-12-28T14:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	until := expires.Local().Format("Mon 2 Jan 15:04 MST")
	scoped := mailSelection{team: "main:acme.aweb.ai", identityHome: "/tmp/a home"}
	for name, c := range map[string]struct{ got, want string }{
		"J35, a new thread": {newThreadSent("aweb-agent-1", " Hello ", "c-1", "m-1", mailSelection{}),
			"Sent to aweb-agent-1: \"Hello\". The answer comes by mail; read it with:\n\n  aweb mail inbox\n\nDetail: conversation_id=c-1, message_id=m-1\n"},
		// The answer comes to the mailbox the send was made from
		// (aweb-expert-reviewer's second return of PR 565, item 2).
		"J35, a new thread from a selected mailbox": {newThreadSent("aweb-agent-1", "Hello", "c-1", "m-1", scoped),
			"Sent to aweb-agent-1: \"Hello\". The answer comes by mail; read it with:\n\n  aweb mail inbox --team main:acme.aweb.ai --identity-home '/tmp/a home'\n\nDetail: conversation_id=c-1, message_id=m-1\n"},
		"J36, no unread mail": {formatMailInbox(&awid.InboxResponse{}, inboxContinuation{}),
			"No new messages. Mail you have already read is listed with:\n\n  aweb mail inbox --show-all\n"},
		"J36, no mail at all": {formatMailInbox(&awid.InboxResponse{}, inboxContinuation{showAll: true}), "No messages.\n"},
		"J37, one new message": {formatMailInbox(&awid.InboxResponse{Messages: []awid.InboxMessage{{MessageID: "m-1", FromAlias: "aweb-agent-1", FromAddress: "acme.aweb.ai/aweb-agent-1", Subject: "Done", Body: "The report is ready.", VerificationStatus: awid.Verified}}}, inboxContinuation{}),
			"1 new message:\n\n- acme.aweb.ai/aweb-agent-1 — Done: The report is ready.\n  Message ID: m-1\n\n" +
				"To reply, write your answer in a file and run this, with the file's name in place of FILE:\n\n  aweb mail reply m-1 --body-file FILE\n"},
		"J37, read messages": {formatMailInbox(&awid.InboxResponse{Messages: []awid.InboxMessage{{MessageID: "m-1", FromAlias: "a", Body: "x", VerificationStatus: awid.Verified}, {MessageID: "m-2", FromAlias: "b", Body: "y", VerificationStatus: awid.Verified}}}, inboxContinuation{showAll: true}),
			"2 messages:\n\n- a: x\n  Message ID: m-1\n- b: y\n  Message ID: m-2\n\n" +
				"To reply, write your answer in a file and run this, with the Message ID of the mail you answer in place of MESSAGE_ID and the file's name in place of FILE:\n\n  aweb mail reply MESSAGE_ID --body-file FILE\n"},
		// The commands a listing prints act on the mailbox it read
		// (aweb-expert-reviewer's return of PR 565, item 2).
		"J36, no unread mail in a selected mailbox": {formatMailInbox(&awid.InboxResponse{}, inboxContinuation{mailSelection: scoped}),
			"No new messages. Mail you have already read is listed with:\n\n  aweb mail inbox --team main:acme.aweb.ai --identity-home '/tmp/a home' --show-all\n"},
		"J37, one new message in a selected mailbox": {formatMailInbox(&awid.InboxResponse{Messages: []awid.InboxMessage{{MessageID: "m-1", FromAlias: "a", Body: "x", VerificationStatus: awid.Verified}}}, inboxContinuation{mailSelection: scoped}),
			"1 new message:\n\n- a: x\n  Message ID: m-1\n\n" +
				"To reply, write your answer in a file and run this, with the file's name in place of FILE:\n\n  aweb mail reply --team main:acme.aweb.ai --identity-home '/tmp/a home' m-1 --body-file FILE\n"},
		"J37, a message shown from a selected mailbox": {formatMailShowResponse(&awid.InboxResponse{Messages: []awid.InboxMessage{{MessageID: "m-1", FromAlias: "a", Body: "x", VerificationStatus: awid.Verified}}}, "", scoped),
			"Mail conversation (1 messages):\n\n- a: x\n  Message ID: m-1\n\n" +
				"To reply, write your answer in a file and run this, with the file's name in place of FILE:\n\n  aweb mail reply --team main:acme.aweb.ai --identity-home '/tmp/a home' m-1 --body-file FILE\n"},
		"J29, an invitation": {formatHostedInvite(hostedInviteOutput{Address: "bob@example.com", TeamID: "main:acme.aweb.ai", AliasHint: "bob",
			ExpiresAt: "2026-12-28T14:00:00Z", Invitation: "aw_inv_v1_example", Service: "https://dashboard.aweb.ai"}),
			"Invited bob@example.com to main:acme.aweb.ai, until " + until + ".\nTheir name will be bob, unless they choose another when they accept.\n" +
				"Send them this, privately; the invitation works only for bob@example.com:\n\n" +
				"  1. Install aweb.\n  2. Run: aweb auth login bob@example.com\n  3. Run: aweb auth select bob@example.com\n  4. Run: aweb team join\n     and paste this invitation when it asks:\n\naw_inv_v1_example\n"},
	} {
		if c.got != c.want {
			t.Errorf("%s says:\n%s\nwant:\n%s", name, c.got, c.want)
		}
		keepsTheStandard(t, c.got)
	}
}

// org create with a person in use who cannot make an organization here says
// how to switch to one who can, with commands that run, and --json keeps
// sign_in_required and the exit of nobody signed in, 2 (aweb-expert-reviewer's return of PR 560, item 3).
func TestOrgCreateSaysHowToSwitchSignIn(t *testing.T) {
	login := "\n\nIf you have not signed in with it on this machine, run:\n\n  aweb auth login EMAIL"
	for name, c := range map[string]struct {
		selection personlocal.Selection
		args      []string
		want      string
	}{
		"an own-domain founder in use": {personlocal.Selection{Version: 1, Kind: "founder", ID: "did:aw:founder", Domain: "acme.example", Registry: "https://registry.example.test"},
			[]string{"org", "create", "acme"},
			"You are acting as the founder of your own domain, and making an organization here needs the sign-in with your email address. To use it, run this, with your email address in place of EMAIL:\n\n  aweb auth select EMAIL" + login + "\n"},
		"another service named": {personlocal.Selection{Version: 1, Kind: "hosted", ID: "did:aw:example", Domain: "hosted.example", Registry: "https://registry.example.test", Origin: "https://cloud.example.test", Address: "alice@example.test"},
			[]string{"org", "create", "acme", "--service", "https://other.example.test"},
			"--service names another sign-in than the one in use. Run the same command without it, or switch to that sign-in with this, with its email address in place of EMAIL:\n\n  aweb auth select --service https://other.example.test EMAIL" +
				"\n\nIf you have not signed in with it on this machine, run:\n\n  aweb auth login --service https://other.example.test EMAIL\n"},
		"every sign-in flag, a home with a space": {personlocal.Selection{Version: 1, Kind: "hosted", ID: "did:aw:example", Domain: "hosted.example", Registry: "https://registry.example.test", Origin: "https://cloud.example.test", Address: "alice@example.test"},
			[]string{"org", "create", "acme", "--service", "https://other.example.test", "--registry", "https://registry.other.test", "--auth-home", "/tmp/a home"},
			"--service names another sign-in than the one in use. Run the same command without it, or switch to that sign-in with this, with its email address in place of EMAIL:\n\n  aweb auth select --service https://other.example.test --registry https://registry.other.test --auth-home '/tmp/a home' EMAIL" +
				"\n\nIf you have not signed in with it on this machine, run:\n\n  aweb auth login --service https://other.example.test --registry https://registry.other.test --auth-home '/tmp/a home' EMAIL\n"},
		"an empty sign-in home": {personlocal.Selection{Version: 1, Kind: "hosted", ID: "did:aw:example", Domain: "hosted.example", Registry: "https://registry.example.test", Origin: "https://cloud.example.test", Address: "alice@example.test"},
			[]string{"org", "create", "acme", "--service", "https://other.example.test", "--auth-home", ""},
			"--service names another sign-in than the one in use. Run the same command without it, or switch to that sign-in with this, with its email address in place of EMAIL:\n\n  aweb auth select --service https://other.example.test --auth-home '' EMAIL" +
				"\n\nIf you have not signed in with it on this machine, run:\n\n  aweb auth login --service https://other.example.test --auth-home '' EMAIL\n"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("HOME", canonicalDir(t))
			noHomeSelected(t)
			for _, marker := range agentRuntimeMarkers {
				t.Setenv(marker, "")
			}
			t.Chdir(t.TempDir())
			c.selection.Home = filepath.Join(t.TempDir(), "original")
			if err := personlocal.Select(c.selection); err != nil {
				t.Fatal(err)
			}
			var out, errOut bytes.Buffer
			if exit := runCLI(c.args, &out, &errOut); exit != 2 || errOut.String() != c.want {
				t.Fatalf("%v exited %d, said:\n%s%s\nwant:\n%s", c.args, exit, out.String(), errOut.String(), c.want)
			}
			keepsTheStandard(t, errOut.String())
			// A shell reads each printed command as the words it means:
			// the home with a space stays one argument.
			for _, line := range strings.Split(errOut.String(), "\n") {
				command, ok := strings.CutPrefix(line, "  aweb ")
				if !ok {
					continue
				}
				argv, err := exec.Command("sh", "-c", "for a in "+command+`; do printf '%s\n' "$a"; done`).Output()
				if err != nil {
					t.Fatalf("sh could not read %q: %v", command, err)
				}
				words, _ := shellWords(command)
				if want := strings.Join(words, "\n") + "\n"; string(argv) != want {
					t.Errorf("sh reads %q as %q, the check as %q", command, argv, want)
				}
			}
			out.Reset()
			errOut.Reset()
			runCLI(append(c.args, "--json"), &out, &errOut)
			if !strings.Contains(out.String(), `"code":"sign_in_required"`) {
				t.Fatalf("--json: %s", out.String())
			}
		})
	}
}

// The hand-off's numbered commands run as printed through the real parser,
// also for an address that starts with a hyphen (aweb-expert-reviewer's
// return of PR 565, item 1): each "Run:" line parses, and the address is
// the one argument after the flags.
// The mailbox commands a listing or a send prints select the same mailbox
// when pasted, byte for byte: a home whose path ends in a space is another
// directory than its sibling without it (aweb-expert-reviewer's second
// return of PR 565, item 1).
func TestPrintedMailboxCommandsSelectTheSameMailbox(t *testing.T) {
	selection := mailSelection{team: "main:acme.aweb.ai", identityHome: "/tmp/agents/agent ", human: "alice@example.com"}
	printed := map[string]string{
		"empty inbox": formatMailInbox(&awid.InboxResponse{}, inboxContinuation{mailSelection: selection}),
		"reply":       formatMailInbox(&awid.InboxResponse{Messages: []awid.InboxMessage{{MessageID: "m-1", FromAlias: "a", Body: "x", VerificationStatus: awid.Verified}}}, inboxContinuation{mailSelection: selection}),
		"send":        newThreadSent("a", "Hello", "c-1", "m-1", selection),
	}
	for name, said := range printed {
		var found bool
		for _, line := range strings.Split(said, "\n") {
			command, ok := strings.CutPrefix(line, "  aweb ")
			if !ok {
				continue
			}
			found = true
			words, err := shellWords(command)
			if err != nil {
				t.Fatal(err)
			}
			c, rest, err := newRootCommand(io.Discard, io.Discard).Find(words)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.ParseFlags(rest); err != nil {
				t.Fatalf("%s: %q does not parse: %v", name, line, err)
			}
			for flag, want := range map[string]string{"team": selection.team, "identity-home": selection.identityHome, "human": selection.human} {
				if got := c.Flag(flag).Value.String(); got != want {
					t.Errorf("%s: %q selects --%s %q, want %q", name, line, flag, got, want)
				}
			}
		}
		if !found {
			t.Errorf("%s printed no command:\n%s", name, said)
		}
	}
}

func TestTheInvitationHandOffCommandsParse(t *testing.T) {
	for _, address := range []string{"bob@example.com", "-bob@example.test"} {
		said := formatHostedInvite(hostedInviteOutput{Address: address, TeamID: "main:acme.aweb.ai", ExpiresAt: "2026-12-28T14:00:00Z", Invitation: "aw_inv_v1_example"})
		var run int
		for _, line := range strings.Split(said, "\n") {
			_, command, ok := strings.Cut(line, "Run: aweb ")
			if !ok {
				continue
			}
			run++
			if err := printedCommandError(command); err != nil {
				t.Errorf("%s: %q: %v", address, line, err)
			}
			words, err := shellWords(command)
			if err != nil {
				t.Fatal(err)
			}
			if words[0] == "auth" {
				c, rest, err := newRootCommand(io.Discard, io.Discard).Find(words)
				if err != nil {
					t.Fatal(err)
				}
				if err := c.ParseFlags(rest); err != nil {
					t.Errorf("%s: %q does not parse: %v", address, line, err)
				} else if args := c.Flags().Args(); len(args) != 1 || args[0] != address {
					t.Errorf("%s: %q reads the address as %q", address, line, args)
				}
			}
		}
		if run != 3 {
			t.Errorf("%s: %d commands in:\n%s", address, run, said)
		}
	}
}
