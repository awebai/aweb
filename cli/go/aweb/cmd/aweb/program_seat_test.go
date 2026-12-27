package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
	"github.com/spf13/pflag"
)

// programHome is the identity home of a program's seat whose mark says state:
// <folder>/programs/reminders/.aweb-standing-seat, with a key and no team. The
// person has no files here, and each request goes to a server that counts it.
func programHome(t *testing.T, state standinghome.ProgramState) (root string, requests func() int32) {
	t.Helper()
	t.Setenv("HOME", canonicalDir(t))
	for _, name := range []string{"XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", standinghome.EnvVar, "AWEB_IDENTITY_HOME"} {
		t.Setenv(name, "")
		os.Unsetenv(name)
	}
	server, asked := countingServer(t)
	t.Setenv("AWEB_URL", server.URL)
	t.Setenv("AWID_REGISTRY_URL", server.URL)
	t.Setenv("AW_NO_UPDATE_CHECK", "1")
	t.Chdir(canonicalDir(t))
	root = filepath.Join(canonicalDir(t), "programs", "reminders", programSeatHome)
	if err := os.MkdirAll(filepath.Dir(root), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := executeUnaddressedCreate(context.Background(), freshHomeAt(t, root), unaddressedCreate{}); err != nil {
		t.Fatal(err)
	}
	markProgram(t, root, fmt.Sprintf(`{"v":1,"name":"reminders","team":"main:example.com","person":"did:aw:person","state":%q}`, state))
	return root, asked.Load
}

func markProgram(t *testing.T, root, mark string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, standinghome.ProgramFile), []byte(mark), 0o600); err != nil {
		t.Fatal(err)
	}
}

// programRefuses runs the command line args with --json, which must be refused with
// code and exit 2, and gives its message.
func programRefuses(t *testing.T, code string, args ...string) string {
	t.Helper()
	var stdout, stderr bytes.Buffer
	exit := runCLI(append(args, "--json"), &stdout, &stderr)
	var answer struct {
		Error struct{ Code, Message string } `json:"error"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &answer); err != nil || exit != 2 || answer.Error.Code != code {
		t.Errorf("aweb %v: exit %d: %s %s; want %s", args, exit, stdout.String(), stderr.String(), code)
	}
	return answer.Error.Message
}

// A program's seat runs only what is on its list: each other command of aweb,
// each verb of the framework, each installed app, and each other flag of the
// commands that it may run is refused with one code, before anything is read,
// written or sent. A command that is added to aweb later is refused too.
func TestAProgramsSeatRunsOnlyWhatIsOnItsList(t *testing.T) {
	root, requests := programHome(t, standinghome.ProgramReady)
	before := treeOf(t, filepath.Dir(root))

	commands, flags := 0, 0
	var walk func(*cobra.Command)
	walk = func(cmd *cobra.Command) {
		for _, child := range cmd.Commands() {
			walk(child)
		}
		path := cmd.CommandPath()
		words := append([]string{"--identity-home", root}, strings.Fields(path)[1:]...)
		allowed, ok := programSeatFlags[path]
		if !ok {
			commands++
			if message := programRefuses(t, codeProgramSeatOnly, words...); !strings.Contains(message, "reminders is the seat of a program") {
				t.Errorf("%s: %s", path, message)
			}
			return
		}
		cmd.InitDefaultHelpFlag()
		cmd.Flags().VisitAll(func(flag *pflag.Flag) {
			if slices.Contains(allowed, flag.Name) || slices.Contains(programSeatRootFlags, flag.Name) {
				return
			}
			flags++
			value := map[string]string{"bool": "true", "int": "1", "duration": "1m"}[flag.Value.Type()]
			if value == "" {
				value = "x"
			}
			programRefuses(t, codeProgramSeatOnly, append(slices.Clone(words), "--"+flag.Name+"="+value)...)
		})
	}
	tree := newRootCommand(&bytes.Buffer{}, &bytes.Buffer{})
	tree.InitDefaultHelpCmd()
	walk(tree)
	if commands < 50 || flags < 8 {
		t.Fatalf("the test walked %d commands and %d flags", commands, flags)
	}
	for verb := range maps.Keys(frameworkVerbs) {
		programRefuses(t, codeProgramSeatOnly, "--identity-home", root, verb)
		programRefuses(t, codeProgramSeatOnly, "--identity-home", root, verb, "reminders", "--dir", root)
		// The verbs' own reader also takes the word after "--".
		programRefuses(t, codeProgramSeatOnly, "--identity-home", root, "--", verb, "reminders")
		programRefuses(t, codeProgramSeatOnly, " --identity-home", root, verb)
	}
	programRefuses(t, codeProgramSeatOnly, "--identity-home", root, "--", "an-app", "run")
	programRefuses(t, codeProgramSeatOnly, "--identity-home", root, "an-app", "run")
	// Its threads are the ones that it started.
	programRefuses(t, codeProgramSeatOnly, "--identity-home", root, "mail", "threads")
	for _, off := range []string{"false", "0", "f", "FALSE"} {
		programRefuses(t, codeProgramSeatOnly, "--identity-home", root, "mail", "threads", "--started="+off)
		programRefuses(t, codeProgramSeatOnly, "--identity-home", root, "mail", "threads", "--started", "--started="+off)
	}
	// A flag that turns a refused one off is refused as well: it is not on the list.
	programRefuses(t, codeProgramSeatOnly, "--identity-home", root, "mail", "send", "--to", "person", "--subject", "S", "--body", "B", "--human=")

	if after := treeOf(t, filepath.Dir(root)); !maps.Equal(before, after) {
		t.Error("a refused command changed the seat's files")
	}
	if n := requests(); n != 0 {
		t.Errorf("refused commands made %d requests", n)
	}
}

// The limit holds however the seat is chosen, and in its own folder, where a
// command that names no identity would act as the person of this machine.
func TestAProgramsSeatIsKnownHoweverItIsChosen(t *testing.T) {
	root, requests := programHome(t, standinghome.ProgramReady)
	commands := [][]string{{"mail", "inbox"}, {"chat", "pending"}, {"who"}, {"an-app"}, {"mail", "send", "--to", "a", "--subject", "S", "--body", "B", "--human", "did:aw:person"},
		{"--", "an-app", "run"}, {"--json", "--", "an-app"}, {"--", "mail", "inbox"}, {"--", "who"}, {"", "--", "an-app"}}
	for verb := range maps.Keys(frameworkVerbs) {
		commands = append(commands, []string{verb, "reminders"}, []string{"--", verb, "reminders"}, []string{"--json", "--", verb}, []string{" ", verb})
	}
	each := func(t *testing.T, before, after []string, want string) {
		t.Helper()
		for _, args := range commands {
			message := programRefuses(t, codeProgramSeatOnly, slices.Concat(before, args, after)...)
			if !strings.Contains(message, want) {
				t.Errorf("aweb %v: %s; want %q", args, message, want)
			}
		}
	}
	t.Run("by the flag", func(t *testing.T) {
		each(t, []string{"--identity-home", root}, nil, "Nothing was written or sent.")
		each(t, []string{"--identity-home=" + root}, nil, "Nothing was written or sent.")
		programRefuses(t, codeProgramSeatOnly, "mail", "inbox", "--identity-home", root)
	})
	t.Run("by the environment", func(t *testing.T) {
		t.Setenv(standinghome.EnvVar, root)
		each(t, nil, nil, "Nothing was written or sent.")
	})
	for _, dir := range []string{filepath.Dir(root), root} {
		t.Run("in "+filepath.Base(dir), func(t *testing.T) {
			t.Chdir(dir)
			each(t, nil, nil, "run other commands in another directory")
		})
	}
	// Beside the program's folder, and with another identity chosen in it, the
	// commands are not the seat's.
	t.Run("elsewhere", func(t *testing.T) {
		other := filepath.Join(canonicalDir(t), programSeatHome)
		if _, err := executeUnaddressedCreate(context.Background(), freshHomeAt(t, other), unaddressedCreate{}); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"id", "show"}, {"--identity-home", other, "id", "show"}} {
			t.Chdir(filepath.Dir(filepath.Dir(root)))
			if len(args) > 2 {
				t.Chdir(filepath.Dir(root))
			}
			var out bytes.Buffer
			runCLI(append(args, "--json"), &out, &out)
			if strings.Contains(out.String(), codeProgramSeatOnly) {
				t.Errorf("aweb %v: %s", args, out.String())
			}
		}
	})
	if n := requests(); n != 0 {
		t.Errorf("the commands made %d requests", n)
	}
}

// Help and the version are for everybody.
func TestAProgramsSeatGetsHelp(t *testing.T) {
	root, _ := programHome(t, standinghome.ProgramReady)
	for _, args := range [][]string{{"--help"}, {"help", "mail", "send"}, {"mail", "send", "--help"}, {"mail", "inbox", "--help"}, {"version"}, {"mail"}} {
		var out bytes.Buffer
		if exit := runCLI(append([]string{"--identity-home", root}, args...), &out, &out); exit != 0 || out.Len() == 0 {
			t.Errorf("aweb %v: exit %d: %s", args, exit, out.String())
		}
	}
}

// Only a seat that is whole sends: one that is half made, that is being
// removed, or whose mark cannot be read sends nothing, and says what to run.
func TestAProgramsSeatThatIsNotReadySendsNothing(t *testing.T) {
	root, requests := programHome(t, standinghome.ProgramMaking)
	for name, c := range map[string]struct{ mark, says string }{
		"making":     {`{"v":1,"name":"reminders","state":"making"}`, "aweb program add"},
		"removing":   {`{"v":1,"name":"reminders","state":"removing"}`, "aweb program remove"},
		"no JSON":    {`{"v":1`, "aweb program remove reminders"},
		"a new form": {`{"v":2,"name":"reminders","state":"ready"}`, "aweb program remove reminders"},
		"no state":   {`{"v":1,"name":"reminders"}`, "aweb program remove reminders"},
	} {
		t.Run(name, func(t *testing.T) {
			markProgram(t, root, c.mark)
			for _, args := range [][]string{
				{"mail", "send", "--to", "person", "--subject", "S", "--body", "B"},
				{"mail", "send", "--conversation-id", "11111111-1111-4111-8111-111111111111", "--body", "B"},
				{"mail", "threads", "--started"},
			} {
				if message := programRefuses(t, codeProgramNotReady, append([]string{"--identity-home", root}, args...)...); !strings.Contains(message, c.says) {
					t.Errorf("%v: %s; want %q", args, message, c.says)
				}
			}
			programRefuses(t, codeProgramSeatOnly, "--identity-home", root, "mail", "inbox")
			// The steps that make a seat and end it are no way round.
			programRefuses(t, codeProgramSeatOnly, "--identity-home", root, "team", "connect", "--service", "http://127.0.0.1:1", "--team", "main:example.com")
			programRefuses(t, codeProgramSeatOnly, "--identity-home", root, "workspace", "delete", "w")
		})
	}
	if n := requests(); n != 0 {
		t.Errorf("a seat that is not ready made %d requests", n)
	}
}

// Every step that makes a seat and ends it is a command of this client, with
// the flag that says it is that step.
func TestTheStepsOfAProgramsSeatAreCommands(t *testing.T) {
	root := newRootCommand(&bytes.Buffer{}, &bytes.Buffer{})
	for path, flag := range programSeatPlumbing {
		cmd, _, err := root.Find(strings.Fields(path)[1:])
		if err != nil || cmd.CommandPath() != path || cmd.Flags().Lookup(flag) == nil {
			t.Errorf("%s --%s is no command: %v", path, flag, err)
		}
	}
	for path, flags := range programSeatFlags {
		if path == "aweb help" {
			continue // Cobra's own.
		}
		cmd, _, err := root.Find(strings.Fields(path)[1:])
		if err != nil || cmd.CommandPath() != path {
			t.Errorf("%s is no command: %v", path, err)
			continue
		}
		for _, flag := range flags {
			if cmd.Flags().Lookup(flag) == nil {
				t.Errorf("%s has no flag --%s", path, flag)
			}
		}
	}
}

// While a seat is made or removed, the guard lets each of its steps run, on
// every way to be admitted: a hosted team's accept and leave too. Without the
// flag that says it is a step, or once the seat is ready, it refuses them.
func TestTheGuardLetsTheStepsOfASeatRunUntilItIsReady(t *testing.T) {
	for _, state := range []standinghome.ProgramState{standinghome.ProgramMaking, standinghome.ProgramRemoving, standinghome.ProgramReady} {
		root, _ := programHome(t, state)
		for path, flag := range programSeatPlumbing {
			words := append([]string{"--identity-home", root}, strings.Fields(path)[1:]...)
			if err := checkProgramSeat(words); err == nil {
				t.Errorf("%s: %s without --%s is let through", state, path, flag)
			}
			value, off := "x", ""
			if flag == "retire-member" {
				value, off = "true", "false"
			}
			if err := checkProgramSeat(append(slices.Clone(words), "--"+flag+"="+off)); err == nil {
				t.Errorf("%s: %s --%s=%s is let through", state, path, flag, off)
			}
			err := checkProgramSeat(append(words, "--"+flag+"="+value))
			if state == standinghome.ProgramReady {
				if err == nil {
					t.Errorf("%s: %s --%s is let through", state, path, flag)
				}
			} else if err != nil {
				t.Errorf("%s: %s --%s: %v", state, path, flag, err)
			}
		}
	}
}

// A mail of a program's seat that is a line of the thread is refused before
// anything is sent, however its text is given.
func TestAProgramsSeatWritesNoLineOfAThread(t *testing.T) {
	root, requests := programHome(t, standinghome.ProgramReady)
	for _, key := range threadLineKeys {
		body := key + ": x"
		if key == "view" {
			body = "view:\nx"
		}
		for _, text := range [][]string{{"--body", body}, {"--body-file", bodyFile(t, "\n "+body)}} {
			for _, into := range [][]string{{"--to", "person", "--subject", "S"}, {"--conversation-id", "11111111-1111-4111-8111-111111111111"}} {
				message := programRefuses(t, codeProgramSeatOnly, slices.Concat([]string{"--identity-home", root, "mail", "send"}, into, text)...)
				if !strings.Contains(message, "("+key+":)") {
					t.Errorf("%q: %s", body, message)
				}
			}
		}
	}
	if n := requests(); n != 0 {
		t.Errorf("a refused line made %d requests", n)
	}
}

// When the retirement of a seat has to run again, it names the command by
// which a person ends that seat.
func TestTheRetirementOfAProgramNamesItsOwnCommand(t *testing.T) {
	root, _ := programHome(t, standinghome.ProgramRemoving)
	if got := (&retirement{home: resolvedHome(t, root)}).command(); got != "aweb program remove" {
		t.Errorf("a program's seat: %s", got)
	}
	if err := os.Remove(filepath.Join(root, standinghome.ProgramFile)); err != nil {
		t.Fatal(err)
	}
	if got := (&retirement{home: resolvedHome(t, root)}).command(); got != "aweb retire" {
		t.Errorf("an agent's seat: %s", got)
	}
}
