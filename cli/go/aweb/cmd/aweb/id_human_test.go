package main

// aw's `id human init` tests (cli/go/cmd/aw/id_human_test.go at 81d110e41c)
// for the request path, the only one this client carries: the binary
// refusals at :28-109 and the in-process cases at :221-235, :318-340 and
// :392-460. The --as-root arguments, the root harness state and the root
// tails are not carried; the binary is aweb's (awebBinary) and the registry
// is aweb's real stack.

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/creack/pty"
	"github.com/zalando/go-keyring"
)

const humanInitDomain = "humans.example.invalid"

// runHumanInitBinary runs the real aweb binary with a fresh HOME. With
// terminal it runs under a pty that becomes its controlling terminal;
// without, it runs with no controlling terminal at all.
func runHumanInitBinary(t *testing.T, terminal bool, env []string, args ...string) (string, error, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	bin := awebBinary(t)
	home := t.TempDir()
	cmd := exec.CommandContext(ctx, bin, append([]string{"id", "human", "init"}, args...)...)
	cmd.Dir = t.TempDir()
	baseEnv := []string{"HOME=" + home, "USERPROFILE=" + home}
	// Isolate the terminal boundary from the harness launching this test. Tests
	// of runtime refusal add their chosen marker back through env below.
	for _, marker := range agentRuntimeMarkers {
		baseEnv = append(baseEnv, marker+"=")
	}
	cmd.Env = append(os.Environ(), append(baseEnv, env...)...)
	var output bytes.Buffer
	var err error
	if terminal {
		var tty *os.File
		tty, err = pty.Start(cmd)
		if err != nil {
			t.Fatal(err)
		}
		defer tty.Close()
		done := make(chan struct{})
		go func() { _, _ = io.Copy(&output, tty); close(done) }()
		err = cmd.Wait()
		<-done
	} else {
		cmd.Stdin = nil
		cmd.Stdout = &output
		cmd.Stderr = &output
		configureHumanInitWithoutTerminal(cmd)
		err = cmd.Run()
	}
	return output.String(), err, home
}

func assertNoHumanCreated(t *testing.T, home string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(home, ".awid", "humans")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("human records were written: %v", err)
	}
}

func TestHumanInitRefusesWithoutAControllingTerminal(t *testing.T) {
	out, err, home := runHumanInitBinary(t, false, nil, "--domain", humanInitDomain)
	if err == nil || !strings.Contains(out, "This command must be run by you, at a terminal of your own") {
		t.Fatalf("err=%v output:\n%s", err, out)
	}
	assertNoHumanCreated(t, home)
}

func TestHumanInitRefusesInsideAnAgentRuntimeEvenAtATerminal(t *testing.T) {
	for _, marker := range agentRuntimeMarkers {
		t.Run(marker, func(t *testing.T) {
			out, err, home := runHumanInitBinary(t, true, []string{marker + "=/somewhere"}, "--domain", humanInitDomain)
			if err == nil || !strings.Contains(out, "you are inside an agent session ("+marker+" is set)") {
				t.Fatalf("err=%v output:\n%s", err, out)
			}
			assertNoHumanCreated(t, home)
		})
	}
}

func TestHumanInitHasNoFlagThatApproves(t *testing.T) {
	for _, flag := range []string{"--yes", "--confirm", "--passphrase=correct horse battery", "--non-interactive"} {
		out, err, home := runHumanInitBinary(t, true, nil, "--domain", humanInitDomain, flag)
		if err == nil || !strings.Contains(out, "unknown flag") {
			t.Fatalf("%s: err=%v output:\n%s", flag, err, out)
		}
		assertNoHumanCreated(t, home)
	}
}

// humanInitHarness runs the command in-process, with the human's passphrase
// typed by answers. The keychain is go-keyring's in-memory store.
type humanInitHarness struct {
	t       *testing.T
	home    string
	answers []string
	prompts []string
	away    bool
	// stop is what the person's answer before the key is made gives.
	stop error
}

func newHumanInitHarness(t *testing.T) *humanInitHarness {
	t.Helper()
	keyring.MockInit()
	h := &humanInitHarness{t: t, home: t.TempDir()}
	t.Setenv("HOME", h.home)
	return h
}

func (h *humanInitHarness) run(answers ...string) (idHumanInitOutput, error) {
	h.answers = append(h.answers, answers...)
	return executeIDHumanInit(context.Background(), idHumanInitOptions{
		Domain: humanInitDomain,
		HumanAtTerminal: func() error {
			if h.away {
				return &awid.IDCertificateError{Code: "human_approval_required"}
			}
			return nil
		},
		OwnKey:   func() error { return h.stop },
		Keychain: awconfig.HumanKeychain{},
		Prompt: func(prompt string) ([]byte, error) {
			h.prompts = append(h.prompts, prompt)
			if len(h.answers) == 0 {
				return nil, errors.New("no answer left for " + prompt)
			}
			answer := h.answers[0]
			h.answers = h.answers[1:]
			return []byte(answer), nil
		},
	})
}

func (h *humanInitHarness) records() []*awconfig.HumanRecord {
	h.t.Helper()
	records, err := awconfig.HumanRecords(humanInitDomain)
	if err != nil {
		h.t.Fatal(err)
	}
	return records
}

const humanPassphrase = "correct horse battery"

func TestHumanInitMismatchedPassphrasesCreateNothing(t *testing.T) {
	h := newHumanInitHarness(t)
	if _, err := h.run(humanPassphrase, humanPassphrase+"!"); err == nil || len(h.prompts) != 2 {
		t.Fatalf("err=%v prompts=%d", err, len(h.prompts))
	}
	if len(h.records()) != 0 {
		t.Fatal("a record was written")
	}
	// Typing the same passphrase twice creates the human.
	if out, err := h.run(humanPassphrase, humanPassphrase); err != nil || out.Status != "prepared" {
		t.Fatalf("out=%+v err=%v", out, err)
	}
	if len(h.records()) != 1 {
		t.Fatal("matching passphrases created no human")
	}
}

// A command that asks for the passphrase once still has a new one typed
// twice: a slip would otherwise lock the person out of their own key. The
// signatures after it ask for nothing more.
func TestANewPassphraseIsTypedTwiceWhereItIsAskedOnce(t *testing.T) {
	for _, c := range []struct {
		again   string
		created int
	}{{humanPassphrase + "!", 0}, {humanPassphrase, 1}} {
		h := newHumanInitHarness(t)
		answers := []string{humanPassphrase, c.again}
		person := &personSelection{Prompt: func(prompt string) ([]byte, error) {
			h.prompts = append(h.prompts, prompt)
			if len(answers) == 0 {
				return nil, errors.New("no answer left for " + prompt)
			}
			answer := answers[0]
			answers = answers[1:]
			return []byte(answer), nil
		}}
		forget := askPassphraseOnce(person)
		_, err := executeIDHumanInit(context.Background(), idHumanInitOptions{
			Domain: humanInitDomain, HumanAtTerminal: func() error { return nil }, Keychain: awconfig.HumanKeychain{}, Prompt: person.Prompt,
		})
		if (err == nil) != (c.created == 1) || len(h.prompts) != 2 || len(h.records()) != c.created {
			t.Fatalf("typed again as %q: err=%v prompts=%q records=%d", c.again, err, h.prompts, len(h.records()))
		}
		if c.created == 1 {
			if given, err := person.Prompt("Passphrase for that human key: "); err != nil || string(given) != humanPassphrase || len(h.prompts) != 2 {
				t.Fatalf("a signature after it: %v, prompts=%q", err, h.prompts)
			}
		}
		forget()
	}
}

// One unfinished human on the request path is returned as it is; two are
// refused before either is touched.
func TestHumanInitRefusesToGuessBetweenUnfinishedHumans(t *testing.T) {
	for _, ids := range [][]string{
		{"did:aw:3YDAM5ZLRKg7eHH1Zs6sSMwkga8w"},
		{"did:aw:3YDAM5ZLRKg7eHH1Zs6sSMwkga8w", "did:aw:2e2SPDJNyxg5Dt6EFJX3Tcn8Tauj"},
	} {
		h := newHumanInitHarness(t)
		for _, id := range ids {
			if err := awconfig.SaveHumanRecord(&awconfig.HumanRecord{StableID: id, DIDKey: "did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX", Domain: humanInitDomain, State: awconfig.HumanPrepared, Path: awconfig.HumanPathRequest}); err != nil {
				t.Fatal(err)
			}
		}
		out, err := h.run(humanPassphrase, humanPassphrase)
		if one := len(ids) == 1; (err == nil) != one || (one && out.ID != ids[0]) {
			t.Fatalf("%d unfinished: out=%+v err=%v", len(ids), out, err)
		}
		if len(h.records()) != len(ids) || len(h.prompts) != 0 {
			t.Fatalf("%d unfinished: records=%d prompts=%d", len(ids), len(h.records()), len(h.prompts))
		}
	}
}

// init only prepares a human for an issuer elsewhere: its key in the
// keychain and a record on the request path. Nothing is registered or
// issued, and a rerun returns the same human.
func TestHumanInitWithoutAsRootOnlyPrepares(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	h := newHumanInitHarness(t)
	stack := startRealStack(t, ctx, freshDomain(t), didOf(newKey(t)), "")
	out, err := h.run(humanPassphrase, humanPassphrase)
	if err != nil || out.Status != "prepared" {
		t.Fatalf("out=%+v err=%v", out, err)
	}
	records := h.records()
	if len(records) != 1 || records[0].State != awconfig.HumanPrepared || records[0].Path != awconfig.HumanPathRequest || records[0].StableID != out.ID {
		t.Fatalf("records %+v", records)
	}
	if _, err := (awconfig.HumanKeychain{}).LoadHumanKey(out.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := awid.NewAWIDRegistryClient(nil, nil).ResolveKeyAt(ctx, stack.RegistryURL, out.ID); err == nil {
		t.Fatal("a prepared human was registered")
	}
	prompts := len(h.prompts)
	again, err := h.run()
	if err != nil || again.ID != out.ID || len(h.prompts) != prompts || len(h.records()) != 1 {
		t.Fatalf("rerun %+v (%v) prompts=%d", again, err, len(h.prompts)-prompts)
	}
}

// Prepare-only is still the human's act, and still one human.
func TestHumanInitPrepareOnlyNeedsTheHumanAndRefusesAQuietSecond(t *testing.T) {
	h := newHumanInitHarness(t)
	h.away = true
	if _, err := h.run(humanPassphrase, humanPassphrase); awid.IDCertificateErrorCode(err) != "human_approval_required" {
		t.Fatalf("without the human: %v", err)
	}
	if len(h.records()) != 0 || len(h.prompts) != 0 {
		t.Fatalf("records=%d prompts=%d", len(h.records()), len(h.prompts))
	}
	h.away = false
	done := &awconfig.HumanRecord{StableID: "did:aw:3YDAM5ZLRKg7eHH1Zs6sSMwkga8w", DIDKey: "did:key:z6Mkon3Necd6NkkyfoGoHxid2znGc59LU3K7mubaRcFbLfLX", Domain: humanInitDomain, RegistryURL: "https://registry.example.com", State: awconfig.HumanRegistered, Path: awconfig.HumanPathRoot}
	if err := awconfig.SaveHumanRecord(done); err != nil {
		t.Fatal(err)
	}
	var typed *refusal
	if _, err := h.run(humanPassphrase, humanPassphrase); !errors.As(err, &typed) || typed.exit != 2 {
		t.Fatalf("a quiet second human: %v", err)
	}
	if len(h.records()) != 1 || len(h.prompts) != 0 {
		t.Fatalf("records=%d prompts=%d", len(h.records()), len(h.prompts))
	}
}
