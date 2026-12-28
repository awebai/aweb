//go:build unix

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/signaturewire"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/wake"
	"github.com/awebai/aw/aweb/internal/wakeservice"
)

// askHolder runs the guarded admit of the agent key, of file, as the machine
// that issued it runs it: it asks the holder of the team's key.
func (w keyHolderWorld) askHolder(t *testing.T, key, file string) commandRun {
	t.Helper()
	previous := teamServiceResolver
	teamServiceResolver = w.op.stack.TXTResolver()
	defer func() { teamServiceResolver = previous }()
	var stdout, stderr bytes.Buffer
	exit := runCLI([]string{"id", "team", "add-member", "--team", w.binding.Team.Name, "--namespace", w.binding.Team.Namespace,
		"--did", key, "--name", "seat-agent", "--local", "--expected-binding-file", file, "--key-holder", "--json"}, &stdout, &stderr)
	return commandRun{stdout: stdout.Bytes(), stderr: stderr.Bytes(), exit: exit}
}

// newAgent is the file of the admit effect of a new agent, and its key.
func (w keyHolderWorld) newAgent(t *testing.T, bindingID string) (key, file string) {
	t.Helper()
	binding, key := w.handedOff(t, bindingID)
	return key, w.admitEffect(t, binding, key, admitAttempt)
}

// TestKeyHolderServiceLetsAMachinesAgentIn: a colleague's machine asks at the
// team's service, and the founder's computer, when it is on, lets the agent
// in.
func TestKeyHolderServiceLetsAMachinesAgentIn(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 9*time.Minute)
	defer cancel()
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	receipts := filepath.Join(t.TempDir(), "requests.jsonl")
	w := newKeyHolderWorld(t, ctx, "AW_COMMAND_HTTP_RECEIPTS="+receipts, "AWID_RATE_LIMITS=namespace_get=1000") // Two holders and the machines ask from one address, more in a minute than one does.
	w.publish(t, ctx, w.publishedTeam())
	if chosen, err := personlocal.Selected(); err != nil || chosen.Home != w.founded.home {
		t.Fatalf("the founder is %+v, %v", chosen, err)
	}
	holder := newTeamKeyHolder(w.op.stack.TXTResolver(), func(format string, args ...any) { t.Errorf(format, args...) })

	refused := func(run commandRun, exit int, code, message string) {
		t.Helper()
		got := run.refusal(t)
		if run.exit != exit || got["code"] != code || !strings.Contains(got["message"].(string), message) {
			t.Fatalf("exit %d, %v; want %d, %s: %s", run.exit, got, exit, code, message)
		}
	}
	admitted := func(run commandRun, key string) {
		t.Helper()
		if run.exit != 0 {
			t.Fatalf("exit %d; %s%s", run.exit, run.stdout, run.stderr)
		}
		var out map[string]any
		if err := json.Unmarshal(run.stdout, &out); err != nil || out["status"] != admissionStatusAdmitted || !strings.Contains(string(run.stdout), key) {
			t.Fatalf("answered %s, %v", run.stdout, err)
		}
	}

	key, file := w.newAgent(t, "0a1b2c3d-4e5f-4a6b-8c7d-9e0f1a2b3c4d")
	refused(w.askHolder(t, key, file), 1, codeKeyHolderWaiting, "the computer of whoever set up "+w.founded.domain)
	asked, err := os.ReadFile(file + ".request")
	if err != nil {
		t.Fatal(err)
	}
	// No holder has ever asked for this team's requests. Past a short grace, for a
	// holder that has only just started, the request is refused with a code of its
	// own that says what to start, rather than waited out.
	unseen := func() commandRun {
		seatEvidenceNow = func() time.Time { return time.Now().Add(keyHolderUnseen) }
		defer func() { seatEvidenceNow = time.Now }()
		return w.askHolder(t, key, file)
	}()
	refused(unseen, 2, codeKeyHolderUnseen, "No key holder has ever asked for the requests of main")
	if message, _ := unseen.refusal(t)["message"].(string); !strings.Contains(message, "aweb wake service install") {
		t.Fatalf("the refusal does not say what to start: %s", message)
	}
	if again, err := os.ReadFile(file + ".request"); err != nil || !bytes.Equal(again, asked) {
		t.Fatalf("the refusal changed the retained request: %v", err)
	}
	// With its founder at work in the home, the computer leaves it waiting.
	holder.logf = func(string, ...any) {}
	opened, err := orgcreate.OpenFounderTeamAuthority(w.founded.home, w.binding.Team.ID)
	if err != nil {
		t.Fatal(err)
	}
	holder.answerAll(ctx)
	opened.Close()
	holder.logf = func(format string, args ...any) { t.Errorf(format, args...) }
	refused(w.askHolder(t, key, file), 1, codeKeyHolderWaiting, "founder's computer to let this agent into main")
	if again, err := os.ReadFile(file + ".request"); err != nil || !bytes.Equal(again, asked) {
		t.Fatalf("it asked anew: %v", err)
	}
	holder.said = map[string]string{}
	holder.answerAll(ctx)
	admitted(w.askHolder(t, key, file), key)
	admitted(w.askHolder(t, key, file), key)
	t.Run("retained request names this responsible person", func(t *testing.T) {
		wrong := resigned(t, asked, w.machineKey, func(r map[string]any) { r["person"] = w.binding.Issuer.ID })
		if err := os.WriteFile(file+".request", wrong, 0o600); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			if err := os.WriteFile(file+".request", asked, 0o600); err != nil {
				t.Error(err)
			}
		})
		run := w.askHolder(t, key, file)
		if out := run.refusal(t); run.exit != 2 || out["code"] != codeSeatBindingMismatch || !strings.Contains(out["message"].(string), "retained request does not match") {
			t.Fatalf("recovery accepted another request: exit %d, %v", run.exit, out)
		}
	})

	namesake, file := w.newAgent(t, "2c3d4e5f-6a7b-4c8d-9e8f-1a2b3c4d5e6f")
	refused(w.askHolder(t, namesake, file), 1, codeKeyHolderWaiting, "")
	holder.answerAll(ctx)
	refused(w.askHolder(t, namesake, file), 2, nameTaken, "already called seat-agent")

	// Another agent's certificate lets no agent in.
	effect, err := readSeatBindingEffect(file, "admit")
	if err != nil {
		t.Fatal(err)
	}
	first, err := w.answer(t, ctx, asked)
	if err != nil || first.certificate == nil {
		t.Fatalf("answered %+v, %v", first, err)
	}
	var mismatch *refusal
	if _, err := admittedByHolder(ctx, effect, first.certificate, w.op.stack.TXTResolver()); !errors.As(err, &mismatch) || mismatch.code != codeSeatBindingMismatch {
		t.Fatalf("with another agent's certificate: %v", err)
	}

	// The first leaves, so that its name is free.
	authority, err := orgcreate.OpenFounderTeamAuthority(w.founded.home, w.binding.Team.ID)
	if err != nil {
		t.Fatal(err)
	}
	teamKey := append(ed25519.PrivateKey{}, authority.Key...)
	authority.Close()
	registry := w.op.registry(t)
	leaves := func(key string) {
		t.Helper()
		listed, err := registry.ListCertificates(ctx, w.founded.pin, w.founded.domain, orgcreate.MainTeam, true, teamKey)
		if err != nil {
			t.Fatal(err)
		}
		for _, certificate := range listed {
			if certificate.MemberDIDKey == key {
				if err := registry.RevokeCertificate(ctx, w.founded.pin, w.founded.domain, orgcreate.MainTeam, certificate.CertificateID, teamKey); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	leaves(key)

	t.Run("a request that ended", func(t *testing.T) {
		late, file := w.newAgent(t, "3d4e5f6a-7b8c-4d9e-8f9a-2b3c4d5e6f7a")
		refused(w.askHolder(t, late, file), 1, codeKeyHolderWaiting, "")
		signed, err := os.ReadFile(file + ".request")
		if err != nil {
			t.Fatal(err)
		}
		over := func() commandRun {
			seatEvidenceNow = func() time.Time { return time.Now().Add(teamAdmissionRequestLife) }
			defer func() { seatEvidenceNow = time.Now }()
			return w.askHolder(t, late, file)
		}
		pending := func(t *testing.T, run commandRun) {
			t.Helper()
			if run.exit != 1 {
				t.Errorf("without a signed answer: exit %d, %s%s", run.exit, run.stdout, run.stderr)
				return
			}
			out := run.refusal(t)
			if out["code"] != codeSeatBindingUnavailable || !strings.Contains(out["message"].(string), file) {
				t.Errorf("without a signed answer: %v", out)
			}
			// A start passes this message to whoever started the agent, often the founder on
			// the holder's own computer: it says the holder did not answer and how to see why.
			for _, says := range []string{"did not answer within 60s", "aweb wake service status", "aweb wake service install"} {
				if message, _ := out["message"].(string); !strings.Contains(message, says) {
					t.Errorf("without a signed answer, the message does not say %q: %s", says, message)
				}
			}
		}
		t.Run("expires while the service answers", func(t *testing.T) {
			request, err := readTeamAdmissionRequest(signed)
			if err != nil {
				t.Fatal(err)
			}
			before, err := os.Stat(receipts)
			if err != nil {
				t.Fatal(err)
			}
			answered := func() bool {
				t.Helper()
				raw, err := os.ReadFile(receipts)
				if err != nil || int64(len(raw)) < before.Size() {
					t.Fatalf("read the service receipts: %v", err)
				}
				return bytes.Contains(raw[before.Size():], []byte(`"path": "/api`+teamAdmissionPath+`", "status": 200`))
			}
			seatEvidenceNow = func() time.Time {
				if answered() {
					return request.ends
				}
				return request.ends.Add(-time.Nanosecond)
			}
			defer func() { seatEvidenceNow = time.Now }()
			pending(t, w.askHolder(t, late, file))
			if !answered() {
				t.Fatal("the service did not answer the original request")
			}
		})
		pending(t, over())
		// The registry has the admission, but the client has no signed answer.
		answer, err := w.answer(t, ctx, signed)
		if err != nil || answer.certificate == nil {
			t.Fatalf("answered %+v, %v", answer, err)
		}
		pending(t, over())
		// Once the holder's signed answer arrives, that same request can finish.
		holder.answerAll(ctx)
		for range 2 {
			run := over()
			admitted(run, late)
			var out guardedAdmitOutput
			if err := json.Unmarshal(run.stdout, &out); err != nil || out.Admission.CertificateID != answer.certificate.CertificateID {
				t.Fatalf("retry did not return the original admission: %s, %v", run.stdout, err)
			}
		}
		if again, err := os.ReadFile(file + ".request"); err != nil || !bytes.Equal(again, signed) {
			t.Fatalf("deadline retry changed the request: %v", err)
		}
		listed, err := registry.ListCertificates(ctx, w.founded.pin, w.founded.domain, orgcreate.MainTeam, false, teamKey)
		if err != nil {
			t.Fatal(err)
		}
		count := 0
		for _, cert := range listed {
			if cert.MemberDIDKey == late {
				count++
			}
		}
		if count != 1 {
			t.Fatalf("registry has %d certificates for the seat after retry, want 1", count)
		}
		leaves(late)
	})

	t.Run("a request that ended, which the service no longer has", func(t *testing.T) {
		binding, gone := w.handedOff(t, "6a7b8c9d-0e1f-4a2b-9c2d-5e6f7a8b9c0d")
		file := w.admitEffect(t, binding, gone, admitAttempt)
		effect, err := readSeatBindingEffect(file, "admit")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file+".request", w.asks(t, effect, time.Now().Add(-2*teamAdmissionRequestLife)), 0o600); err != nil {
			t.Fatal(err)
		}
		refused(w.askHolder(t, gone, file), 1, codeSeatBindingUnavailable, "Retry the same admission")
		if answer, err := w.answer(t, ctx, w.asks(t, effect, time.Now())); err != nil || answer.certificate == nil {
			t.Fatalf("answered %+v, %v", answer, err)
		}
		refused(w.askHolder(t, gone, file), 1, codeSeatBindingUnavailable, "Retry the same admission")
		leaves(gone)
	})

	t.Run("two computers with the team's key", func(t *testing.T) {
		teams, err := orgcreate.HeldTeams(chosenFounding())
		if err != nil || len(teams) != 1 || teams[0].TeamID != w.binding.Team.ID {
			t.Fatalf("the founder home holds %+v, %v", teams, err)
		}
		second := teams[0]
		second.Home = filepath.Join(t.TempDir(), "founder")
		if out, err := exec.Command("cp", "-a", w.founded.home, second.Home).CombinedOutput(); err != nil {
			t.Fatalf("copy the founder home: %v: %s", err, out)
		}
		// silences are the lines that say of an answer that it is left to another.
		silences := func(lines []string) (left []string) {
			for _, line := range lines {
				if strings.Contains(line, "the answer is left to it") {
					left = append(left, line)
				}
			}
			return left
		}
		var logged []string
		secondHolder := newTeamKeyHolder(w.op.stack.TXTResolver(), func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) })
		firstLetsIn := func(t *testing.T, signed []byte) *awid.TeamCertificate {
			t.Helper()
			answer, err := w.answer(t, ctx, signed)
			if err != nil || answer.certificate == nil {
				t.Fatalf("the first decided %+v, %v", answer, err)
			}
			return answer.certificate
		}
		asks := func(t *testing.T, bindingID string) (key, file string, signed []byte) {
			t.Helper()
			key, file = w.newAgent(t, bindingID)
			t.Cleanup(func() { leaves(key) })
			refused(w.askHolder(t, key, file), 1, codeKeyHolderWaiting, "")
			signed, err := os.ReadFile(file + ".request")
			if err != nil {
				t.Fatal(err)
			}
			return key, file, signed
		}
		// The start has its certificate from the first, whose answer comes last.
		startsWith := func(t *testing.T, key, file string, cert *awid.TeamCertificate) {
			t.Helper()
			refused(w.askHolder(t, key, file), 1, codeKeyHolderWaiting, "")
			holder.answerAll(ctx)
			run := w.askHolder(t, key, file)
			admitted(run, key)
			var out guardedAdmitOutput
			if err := json.Unmarshal(run.stdout, &out); err != nil || out.Admission.CertificateID != cert.CertificateID {
				t.Fatalf("the start got %s, %v; want certificate %s", run.stdout, err, cert.CertificateID)
			}
		}

		t.Run("the second finds the agent let in", func(t *testing.T) {
			key, file, signed := asks(t, "7b8c9d0e-1f2a-4b3c-8d3e-6f7a8b9c0d1e")
			cert := firstLetsIn(t, signed)
			request, err := readTeamAdmissionRequest(signed)
			if err != nil {
				t.Fatal(err)
			}
			// Whose name the first has by now.
			later, laterFile, _ := asks(t, "0e1f2a3b-4c5d-4e6f-9a6b-9c0d1e2f3a4b")
			registry := registryRequests{receipts: receipts}
			for round := range 2 {
				before := len(registry.since(t, 0))
				undecided, err := secondHolder.answerTeam(ctx, second)
				// It decides a request that it leaves to the first only once.
				if read := registry.since(t, before); slices.Contains(read, "GET /v1/namespaces/{}/teams/{}/certificates") != (round == 0) {
					t.Fatalf("round %d of the second read %q at the registries", round, read)
				}
				refused(w.askHolder(t, key, file), 1, codeKeyHolderWaiting, "")
				if err != nil || undecided != nil {
					t.Fatalf("the second: undecided %v, %v", undecided, err)
				}
				if left := silences(logged); len(left) != 1 || !strings.Contains(left[0], key) {
					t.Fatalf("the second logged %q; want one line on %s", left, key)
				}
				if record, err := readAdmissionRecord(second.Home, request.effect.binding.BindingID); err != nil || record != nil {
					t.Fatalf("the second kept %+v, %v", record, err)
				}
			}
			// It goes on with the other requests of the team.
			refused(w.askHolder(t, later, laterFile), 2, nameTaken, "")
			startsWith(t, key, file, cert)
		})

		t.Run("the first lets the agent in while the second does", func(t *testing.T) {
			key, file, signed := asks(t, "9d0e1f2a-3b4c-4d5e-8f5a-8b9c0d1e2f3a")
			var cert *awid.TeamCertificate
			afterGuardedAdmitRetained = func() error {
				afterGuardedAdmitRetained = nil
				cert = firstLetsIn(t, signed)
				return nil
			}
			defer func() { afterGuardedAdmitRetained = nil }()
			for range 2 {
				if undecided, err := secondHolder.answerTeam(ctx, second); err != nil || undecided == nil {
					t.Fatalf("the second: undecided %v, %v", undecided, err)
				}
			}
			startsWith(t, key, file, cert)
		})

		// Here the copy lets the agent in, and the holder of the founder home is
		// the silent one: a round of its own, with what it reports.
		for name, c := range map[string]struct {
			failing, left       string
			failsAgo, leavesAgo time.Duration
		}{
			"a silence after a failure":  {"2a3b4c5d-6e7f-4a8b-8c8d-1e2f3a4b5c6d", "3b4c5d6e-7f8a-4b9c-8d9e-2f3a4b5c6d7e", 9 * time.Second, 3 * time.Second},
			"a silence before a failure": {"4c5d6e7f-8a9b-4c0d-8e0f-3a4b5c6d7e8f", "5d6e7f8a-9b0c-4d1e-8f1a-4b5c6d7e8f9a", 3 * time.Second, 9 * time.Second},
		} {
			t.Run(name+" is not the last error", func(t *testing.T) {
				// The service lists the request that ends first first.
				askedAgo := func(ago time.Duration, bindingID string) (string, string, *teamAdmissionRequest) {
					seatEvidenceNow = func() time.Time { return time.Now().Add(-ago) }
					defer func() { seatEvidenceNow = time.Now }()
					key, file, signed := asks(t, bindingID)
					request, err := readTeamAdmissionRequest(signed)
					if err != nil {
						t.Fatal(err)
					}
					return key, file, request
				}
				_, _, failing := askedAgo(c.failsAgo, c.failing)
				key, file, request := askedAgo(c.leavesAgo, c.left)
				copied := w.held()
				copied.home = second.Home
				if answer, err := answerTeamAdmission(ctx, copied, request, w.op.stack.TXTResolver()); err != nil || answer.certificate == nil {
					t.Fatalf("the copy decided %+v, %v", answer, err)
				}
				lock, err := awconfig.TryLockExclusive(admissionLockPath(w.founded.home, failing.effect.binding.BindingID))
				if err != nil {
					t.Fatal(err)
				}
				defer lock.Close()

				var lines []string
				var reported []wake.KeyHolderStatus
				silent := newTeamKeyHolder(w.op.stack.TXTResolver(), func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) })
				silent.report = func(state wake.KeyHolderStatus) { reported = append(reported, state) }
				failed := func() {
					t.Helper()
					if len(reported) != 1 || !strings.Contains(reported[0].LastError, "another run of binding") || silent.state.LastError != reported[0].LastError || !silent.state.LastErrorAt.Equal(reported[0].LastErrorAt) {
						t.Fatalf("it reported %+v, and holds %+v; want the one failure", reported, silent.state)
					}
					if left := silences(lines); len(left) != 1 || !strings.Contains(left[0], key) || len(lines) != 2 {
						t.Fatalf("it logged %q; want the failure and one silence", lines)
					}
				}
				silent.answerAll(ctx)
				failed()
				silent.answerAll(ctx)
				failed()
				// A round with the silence alone.
				lock.Close()
				silent.answerAll(ctx)
				silent.answerAll(ctx)
				failed()
				if undecided, err := secondHolder.answerTeam(ctx, second); err != nil || undecided != nil {
					t.Fatalf("the copy: undecided %v, %v", undecided, err)
				}
				admitted(w.askHolder(t, key, file), key)
			})
		}

		t.Run("the second finds that the agent has left", func(t *testing.T) {
			key, file, signed := asks(t, "1f2a3b4c-5d6e-4f7a-8b7c-0d1e2f3a4b5c")
			firstLetsIn(t, signed)
			leaves(key)
			if undecided, err := secondHolder.answerTeam(ctx, second); err != nil || undecided != nil {
				t.Fatalf("the second: undecided %v, %v", undecided, err)
			}
			refused(w.askHolder(t, key, file), 2, codeAgentAdmittedAlready, "")
		})
	})

	t.Run("an agent leaves with its own key", func(t *testing.T) {
		binding, agent := w.handedOff(t, "8c9d0e1f-2a3b-4c4d-8e4f-7a8b9c0d1e2f")
		file := w.admitEffect(t, binding, agent, admitAttempt)
		refused(w.askHolder(t, agent, file), 1, codeKeyHolderWaiting, "")
		holder.answerAll(ctx)
		run := w.askHolder(t, agent, file)
		admitted(run, agent)
		var out struct {
			Admission struct {
				CertificateID string `json:"certificate_id"`
			} `json:"admission"`
		}
		if err := json.Unmarshal(run.stdout, &out); err != nil || out.Admission.CertificateID == "" {
			t.Fatalf("%s: %v", run.stdout, err)
		}
		id := out.Admission.CertificateID
		seat := binding["seat_home"].(string)
		leave := func(home string) commandRun {
			return runCommandLine(t, w.op.stack.TXTResolver(), home, "id", "team", "leave", "--team", w.binding.Team.Name, "--namespace", w.binding.Team.Namespace, "--cert-id", id, "--service", w.op.base, "--key-holder")
		}
		keyHolderLeaves, keyHolderLeaveAsks = 0, 10*time.Millisecond
		defer func() { keyHolderLeaves, keyHolderLeaveAsks = 20*time.Second, time.Second }()
		refused(leave(seat), 1, codeKeyHolderWaiting, "founder's computer to take this agent off main")
		// Nobody leaves for another.
		refused(leave(w.machine.Root), 1, codeSeatBindingUnavailable, "not readable by this DID")

		key, err := awid.LoadSigningKey(filepath.Join(seat, "signing.key"))
		if err != nil {
			t.Fatal(err)
		}
		cert, header, err := registry.FetchTeamCertificateHeaderWithSigner(ctx, w.founded.pin, w.founded.domain, orgcreate.MainTeam, id, agent, func(payload []byte, _ string) (string, []byte, error) {
			return awid.KeySigner(key)(payload)
		})
		if err != nil {
			t.Fatal(err)
		}
		person, err := awid.SignTeamCertificate(teamKey, awid.TeamCertificateFields{
			Team: w.binding.Team.ID, MemberDIDKey: agent, MemberDIDAW: w.person.Person.StableID, Alias: "person", IdentityScope: awid.IdentityModeGlobal,
		})
		if err != nil {
			t.Fatal(err)
		}
		global, err := awid.EncodeTeamCertificateHeader(person)
		if err != nil {
			t.Fatal(err)
		}
		for name, c := range map[string]struct {
			key    ed25519.PrivateKey
			header string
			at     time.Time
		}{
			"signed by another key": {newKey(t), header, time.Now()},
			"a person's":            {key, global, time.Now()},
			"dated in the future":   {key, header, time.Now().Add(time.Hour)},
			"ended":                 {key, header, time.Now().Add(-teamAdmissionRequestLife)},
		} {
			signed, err := signTeamLeaveRequest(cert, c.header, w.founded.pin, w.op.base, c.key, c.at)
			if err != nil {
				t.Fatal(err)
			}
			if answer, err := decide(ctx, w.held(), signed, w.op.stack.TXTResolver()); err == nil {
				t.Errorf("%s: decided %+v", name, answer)
			} else if refused, ok := err.(*refusal); c.at.Before(time.Now()) && name != "ended" && (!ok || refused.code != codeSeatBindingMismatch) {
				t.Errorf("%s: %v", name, err)
			}
		}
		other := w.held()
		other.id = awid.BuildTeamID(w.founded.domain, "crew")
		if signed, err := signTeamLeaveRequest(cert, header, w.founded.pin, w.op.base, key, time.Now()); err != nil {
			t.Fatal(err)
		} else if answer, err := decide(ctx, other, signed, w.op.stack.TXTResolver()); err == nil {
			t.Errorf("a holder of another team's key decided %+v", answer)
		}

		keyHolderLeaves = time.Minute
		on, off := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			for on.Err() == nil {
				holder.answerAll(ctx)
			}
		}()
		for range 2 {
			run := leave(seat)
			if out := run.answer(t, "status", "team_id", "certificate_id"); out["status"] != "left" {
				t.Errorf("it answered %s", run.stdout)
			}
		}
		off()
		<-done
	})

	t.Run("a team with powers takes no request", func(t *testing.T) {
		w.publish(t, ctx, w.publishedTeam("team.create"))
		defer w.publish(t, ctx, w.publishedTeam())
		other, file := w.newAgent(t, "4e5f6a7b-8c9d-4e0f-9a0b-3c4d5e6f7a8b")
		refused(w.askHolder(t, other, file), 2, codePersonMustAdmit, "")
		if _, err := os.Stat(file + ".request"); !os.IsNotExist(err) {
			t.Fatalf("it kept a request it never made: %v", err)
		}
	})

	// A service older than this client has no admission-request routes: the
	// real server answers its uncoded 404 for a path it does not serve. Both
	// sides say so at once rather than wait or poll in silence.
	older := w.op.base + "/older"
	t.Run("a service without key-holder admission refuses the request at once", func(t *testing.T) {
		binding, other := w.handedOff(t, "7b8c9d0e-1f2a-4b3c-8d4e-6f7a8b9c0d1e")
		team := binding["team"].(map[string]any)
		team["api_base"] = older
		file := w.admitEffect(t, binding, other, admitAttempt)
		refused(w.askHolder(t, other, file), 2, codeKeyHolderUnsupported, "does not support key-holder admission")
	})

	t.Run("a holder whose service lacks key-holder admission says so, once, and reports it", func(t *testing.T) {
		var logged []string
		holder := newTeamKeyHolder(w.op.stack.TXTResolver(), func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) })
		var reported []wake.KeyHolderStatus
		holder.report = func(state wake.KeyHolderStatus) { reported = append(reported, state) }
		holder.services[w.binding.Team.ID] = heldService{base: older, origin: w.op.origin, readAt: time.Now()}
		holder.answerAll(ctx)
		if len(logged) != 1 || !strings.Contains(logged[0], "does not support key-holder admission") {
			t.Fatalf("it said %q", logged)
		}
		if len(reported) != 1 || !strings.Contains(reported[0].LastError, "does not support key-holder admission") {
			t.Fatalf("it reported %+v", reported)
		}
	})

	t.Run("a service out of reach is asked again", func(t *testing.T) {
		binding, other := w.handedOff(t, "5f6a7b8c-9d0e-4f1a-8b1c-4d5e6f7a8b9c")
		team := binding["team"].(map[string]any)
		team["api_base"], team["service_origin"] = "http://localhost:1/api", "http://localhost:1"
		file := w.admitEffect(t, binding, other, admitAttempt)
		refused(w.askHolder(t, other, file), 1, codeSeatBindingUnavailable, "")
		original, err := os.ReadFile(file + ".request")
		if err != nil {
			t.Fatalf("request was lost once the service failed: %v", err)
		}
		seatEvidenceNow = func() time.Time { return time.Now().Add(2 * time.Second) }
		defer func() { seatEvidenceNow = time.Now }()
		refused(w.askHolder(t, other, file), 1, codeSeatBindingUnavailable, "")
		if again, err := os.ReadFile(file + ".request"); err != nil || !bytes.Equal(again, original) {
			t.Fatalf("retry changed the request: %v", err)
		}
	})

	t.Run("a holder leaves a service that fails it alone for a while", func(t *testing.T) {
		var logged []string
		failing := newTeamKeyHolder(w.op.stack.TXTResolver(), func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) })
		var reported []wake.KeyHolderStatus
		failing.report = func(state wake.KeyHolderStatus) { reported = append(reported, state) }
		failing.services[w.binding.Team.ID] = heldService{base: "http://localhost:1", origin: "http://localhost:1", readAt: time.Now()}
		var until []time.Time
		for range 2 {
			failing.answerAll(ctx)
			until = append(until, failing.faults[w.binding.Team.ID].until)
		}
		if until[0].IsZero() || until[1] != until[0] || len(logged) != 1 {
			t.Fatalf("it rests until %v and said %q", until, logged)
		}
		// The error it logged is kept, with its time, for the status file.
		if len(reported) != 1 || !strings.HasPrefix(reported[0].LastError, w.binding.Team.ID+" ") || reported[0].LastErrorAt.IsZero() {
			t.Fatalf("it reported %+v", reported)
		}
	})

	t.Run("a holder says once, as it starts, which teams it holds and where", func(t *testing.T) {
		var logged []string
		starting := newTeamKeyHolder(w.op.stack.TXTResolver(), func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) })
		var reported []wake.KeyHolderStatus
		starting.report = func(state wake.KeyHolderStatus) { reported = append(reported, state) }
		starting.announce()
		if len(logged) != 1 || !strings.Contains(logged[0], w.binding.Team.ID+" at "+w.binding.Team.RegistryURL) {
			t.Fatalf("it said %q", logged)
		}
		if len(reported) != 1 || !slices.Contains(reported[0].Teams, wake.KeyHolderTeam{TeamID: w.binding.Team.ID, Registry: w.binding.Team.RegistryURL}) || reported[0].None != "" {
			t.Fatalf("it reported %+v", reported)
		}
	})

	t.Run("a founding stands where the wake service cannot run", func(t *testing.T) {
		var said bytes.Buffer
		startKeyHolder(ctx, func() (wakeservice.Service, error) {
			return wakeservice.Service{}, refuse(wakeservice.CodeManager, "no wake service here")
		}, &said)
		if !strings.Contains(said.String(), "no wake service here") || !strings.Contains(said.String(), "aweb machine add") {
			t.Fatalf("it said %q", said.String())
		}
	})

	t.Run("only the team's own answer to the request counts", func(t *testing.T) {
		request, err := readTeamAdmissionRequest(asked)
		if err != nil {
			t.Fatal(err)
		}
		text := teamAdmissionAnswerText{TeamID: w.binding.Team.ID, ServiceURL: w.op.origin, RequestSHA256: request.digest, Refused: &teamAdmissionRefused{Code: "the_teams", Message: "no"}}
		for name, c := range map[string]struct {
			change func(*teamAdmissionAnswerText)
			key    ed25519.PrivateKey
			kind   string
			code   string
		}{
			"its own":         {func(*teamAdmissionAnswerText) {}, teamKey, teamAdmissionAnswerType, "the_teams"},
			"another key's":   {func(*teamAdmissionAnswerText) {}, newKey(t), teamAdmissionAnswerType, codeSeatBindingMismatch},
			"a list":          {func(*teamAdmissionAnswerText) {}, teamKey, teamAdmissionListType, codeSeatBindingMismatch},
			"another request": {func(a *teamAdmissionAnswerText) { a.RequestSHA256 = strings.Repeat("0", 64) }, teamKey, teamAdmissionAnswerType, codeSeatBindingMismatch},
			"another service": {func(a *teamAdmissionAnswerText) { a.ServiceURL = "https://other.example" }, teamKey, teamAdmissionAnswerType, codeSeatBindingMismatch},
			"another team":    {func(a *teamAdmissionAnswerText) { a.TeamID = "crew:" + w.founded.domain }, teamKey, teamAdmissionAnswerType, codeSeatBindingMismatch},
			"no certificate":  {func(a *teamAdmissionAnswerText) { a.Refused = nil }, teamKey, teamAdmissionAnswerType, codeSeatBindingMismatch},
		} {
			answer := text
			c.change(&answer)
			raw, err := json.Marshal(answer)
			if err != nil {
				t.Fatal(err)
			}
			_, err = signedAnswer{Answer: string(raw), Signature: signaturewire.SignStd(c.key, []byte(c.kind+string(raw)))}.certificate(request, w.teamKey, w.op.origin)
			if got, ok := err.(*refusal); !ok || got.code != c.code {
				t.Errorf("%s: %v, want %s", name, err, c.code)
			}
		}
	})
}

// countingResolver counts the lookups that each of the holder's questions to a
// registry begins with.
type countingResolver struct {
	awid.TXTResolver
	asked int
}

func (r *countingResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	r.asked++
	return r.TXTResolver.LookupTXT(ctx, name)
}

// A team with no server has nobody who could ask for it: its holder asks the
// registry about it ever less often, and at once when its server is set here.
func TestKeyHolderLeavesATeamWithNoServerAlone(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	w := newFoundedWorld(t, ctx)
	selectedFounder(t, w)
	resolver := &countingResolver{TXTResolver: w.stack.TXTResolver()}
	holder := newTeamKeyHolder(resolver, func(format string, args ...any) { t.Errorf(format, args...) })
	round := func() int {
		before := resolver.asked
		holder.answerAll(ctx)
		return resolver.asked - before
	}
	main := awid.BuildTeamID(w.domain, "main")
	if first := round(); first == 0 || holder.faults[main].length != 2*keyHolderAsks {
		t.Fatalf("the first round asked %d times and left %+v", first, holder.faults[main])
	}
	if again := round(); again != 0 {
		t.Fatalf("the next round asked %d times about teams with no server", again)
	}
	for range 5 {
		for team, pause := range holder.faults {
			pause.until = time.Now()
			holder.faults[team] = pause
		}
		round()
	}
	if holder.faults[main].length != keyHolderRests {
		t.Fatalf("it asks again after %s, want %s", holder.faults[main].length, keyHolderRests)
	}
	if _, err := setTeamServer(ctx, "main", w.domain, w.stack.ServerURL, w.stack.TXTResolver(), founderTeamAuthority(w.home, w.stack.TXTResolver())); err != nil {
		t.Fatal(err)
	}
	round()
	if holder.services[main].base != w.stack.ServerURL {
		t.Fatalf("after its server was set it knows %+v, pause %+v", holder.services[main], holder.faults[main])
	}
}

// A holder that finds no founding says so once as it starts, naming where it
// looked, rather than polling nothing in silence.
func TestKeyHolderWithNoFoundingSaysSo(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	var logged []string
	var reported []wake.KeyHolderStatus
	holder := newTeamKeyHolder(nil, func(format string, args ...any) { logged = append(logged, fmt.Sprintf(format, args...)) })
	holder.report = func(state wake.KeyHolderStatus) { reported = append(reported, state) }
	holder.announce()
	if len(logged) != 1 || !strings.Contains(logged[0], "holds no team's key") || !strings.Contains(logged[0], filepath.Join(home, ".config", "aw", "founder")) {
		t.Fatalf("it said %q", logged)
	}
	if len(reported) != 1 || len(reported[0].Teams) != 0 || !strings.Contains(reported[0].None, filepath.Join(home, ".config", "aw", "founder")) {
		t.Fatalf("it reported %+v", reported)
	}
}

// `aweb wake service status` says what the running holder reported.
func TestWakeServiceStatusShowsTheKeyHolder(t *testing.T) {
	at := time.Date(2026, 12, 19, 22, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		holder *wake.KeyHolderStatus
		says   []string
	}{
		{nil, []string{"has reported nothing"}},
		{&wake.KeyHolderStatus{None: "no completed founding under /h/.config/aw/founder"}, []string{"holds no team's key: no completed founding under /h/.config/aw/founder."}},
		{&wake.KeyHolderStatus{Teams: []wake.KeyHolderTeam{{TeamID: "main:example.org", Registry: "https://api.example.org"}}, LastError: "main:example.org refused", LastErrorAt: at},
			[]string{"holds main:example.org, read at https://api.example.org.", "last error, at 2026-12-19T22:00:00Z: main:example.org refused"}},
	} {
		said := keyHolderLines(c.holder)
		for _, says := range c.says {
			if !strings.Contains(said, says) {
				t.Errorf("for %+v it says %q, not %q", c.holder, said, says)
			}
		}
	}
}
