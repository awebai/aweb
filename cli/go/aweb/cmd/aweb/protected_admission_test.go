//go:build unix

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/standingregistry"
)

func TestPublishedTeamFirstStartWithProtectedHolder(t *testing.T) {
	python := os.Getenv("AWEB_TEST_PROTECTED_HOLDER_PYTHON")
	if python == "" {
		t.Skip("set AWEB_TEST_PROTECTED_HOLDER_PYTHON to the absolute path of the locked holder Python")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	t.Setenv(standinghome.EnvVar, "")
	t.Setenv("AWEB_IDENTITY_HOME", "")
	world := newFoundedWorld(t, ctx)
	resolver := world.stack.TXTResolver()
	selected, _ := selectedFounder(t, world)
	person := noKeychain(t, selected.ID, selected.Domain, &bytes.Buffer{})
	person.Terminal = func() error { return nil }
	person.Confirm = func(string) (bool, error) { return true, nil }
	if _, err := executeMachineAdd(ctx, person, selected.Registry, resolver); err != nil {
		t.Fatal(err)
	}

	team := "protected"
	teamID := awid.BuildTeamID(world.domain, team)
	holderHome := canonicalDir(t)
	// The Linux run uses two synthetic numeric UIDs inside a disposable
	// container. No user database entry is needed.
	isolated := os.Getenv("AWEB_TEST_PROTECTED_HOLDER_UIDS") == "1"
	const holderUID, launcherUID = 22001, 22002
	runAs := func(command *exec.Cmd, uid uint32) {
		if isolated {
			if command.SysProcAttr == nil {
				command.SysProcAttr = &syscall.SysProcAttr{}
			}
			command.SysProcAttr.Credential = &syscall.Credential{Uid: uid, Gid: uid, Groups: []uint32{}}
		}
	}
	if isolated {
		if runtime.GOOS != "linux" || os.Geteuid() != 0 {
			t.Fatal("numeric UID fixture must run as root inside the disposable Linux test container")
		}
		if err := os.Chmod(filepath.Dir(holderHome), 0711); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(holderHome, holderUID, holderUID); err != nil {
			t.Fatal(err)
		}
		ca := world.stack.RegistryCAFile
		if err := os.Chmod(filepath.Dir(ca), 0711); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(ca, 0644); err != nil {
			t.Fatal(err)
		}
	}
	state := filepath.Join(holderHome, "holder")
	fixture, err := filepath.Abs("../../../../../key-holder/tests/admission_fixture.py")
	if err != nil {
		t.Fatal(err)
	}
	operator := func(args ...string) []byte {
		t.Helper()
		command := exec.CommandContext(ctx, python, append([]string{fixture}, args...)...)
		runAs(command, holderUID)
		var stderr bytes.Buffer
		command.Stderr = &stderr
		output, err := command.Output()
		if err != nil {
			t.Fatalf("prepare synthetic protected team: %v, %s", err, stderr.String())
		}
		return output
	}
	var descriptor struct {
		DIDKey string `json:"did_key"`
	}
	if err := json.Unmarshal(operator("init", state, world.domain, team), &descriptor); err != nil || descriptor.DIDKey == "" {
		t.Fatalf("protected team descriptor: %+v, %v", descriptor, err)
	}
	controller, err := orgcreate.OpenFounderController(world.home, world.domain)
	if err != nil {
		t.Fatal(err)
	}
	founderKey := controller.FounderDID
	_, err = standingregistry.CreateTeam(ctx, resolver, world.pin, world.domain, team, team, descriptor.DIDKey, controller.Key)
	controller.Close()
	if err != nil {
		t.Fatal(err)
	}

	record := orgcreate.InitialOrganisationRecord(world.domain, world.pin, true)
	record["teams"] = append(record["teams"].([]any), map[string]any{
		"team_id": teamID, "machine_ids": []any{}, "permanent_agents": []any{}, "operations": []any{},
	})
	registry := awid.NewAWIDRegistryClient(world.stack.RegistryHTTPClient(t), resolver)
	if err := registry.Resolver.TrustRegistryOrigin(world.pin); err != nil {
		t.Fatal(err)
	}
	if err := orgcreate.Apply(ctx, world.home, world.domain, registry, record, nil); err != nil {
		t.Fatal(err)
	}
	var header string
	if err := json.Unmarshal(operator("publish", state, world.pin, world.stack.ServerURL, selected.ID, founderKey, team), &header); err != nil {
		t.Fatal(err)
	}
	certificate, err := awid.DecodeTeamCertificateHeader(header)
	if err != nil {
		t.Fatal(err)
	}
	client, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executePersonInstallCert(ctx, person, world.domain, team, certificate.CertificateID, world.pin, false, resolver); err != nil {
		t.Fatalf("install the fixture person's membership: %v", err)
	}
	childContext, stop := context.WithCancel(ctx)
	defer stop()
	holder := exec.CommandContext(childContext, python, fixture, "worker", state,
		"--registry-origin", world.pin, "--origin", "https://holder.example.test",
		"admission", "--team", team, "--service", world.stack.ServerURL, "--holder", "protected fixture", "--aweb", client)
	holder.Env = append(os.Environ(), clientZoneEnv+"="+world.stack.zoneAddress())
	runAs(holder, holderUID)
	holder.Stderr = os.Stderr
	holder.Cancel = func() error { return holder.Process.Signal(syscall.SIGTERM) }
	holder.WaitDelay = 5 * time.Second
	if err := holder.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- holder.Wait(); close(exited) }()
	defer func() {
		stop()
		<-exited
	}()

	var prepare func(*exec.Cmd, ...string)
	if isolated {
		probe := exec.CommandContext(ctx, python, "-c", `
import errno, os, sys
assert os.getuid() == 22002
for operation in (os.O_RDONLY, os.O_WRONLY):
    try:
        os.open(sys.argv[1], operation)
    except OSError as error:
        assert error.errno == errno.EACCES
    else:
        raise AssertionError("launcher could open protected storage")
print("launcher UID 22002: protected storage refused read and write")
`, filepath.Join(state, "holder.sqlite"))
		runAs(probe, launcherUID)
		output, err := probe.CombinedOutput()
		if err != nil {
			t.Fatalf("protected store probe: %v: %s", err, output)
		}
		t.Log(strings.TrimSpace(string(output)))
		prepare = func(command *exec.Cmd, paths ...string) {
			t.Helper()
			runAs(command, launcherUID)
			for _, root := range append(paths, os.Getenv("HOME")) {
				parent := filepath.Dir(root)
				if filepath.Base(root) == "framework" {
					parent = filepath.Dir(parent)
					if err := os.Chmod(filepath.Dir(root), 0711); err != nil {
						t.Fatal(err)
					}
				}
				if err := os.Chmod(parent, 0711); err != nil {
					t.Fatal(err)
				}
				if err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
					if err != nil {
						return err
					}
					if !entry.IsDir() && (entry.Name() == "controller.key" || entry.Name() == "admin.key" ||
						strings.Contains(path, string(os.PathSeparator)+"team-keys"+string(os.PathSeparator))) {
						return nil
					}
					return os.Lchown(path, launcherUID, launcherUID)
				}); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	start := founderSeatStart(t, ctx, world, teamID, prepare)
	first := start("protected-first", "false", routeKeyHolder)
	if !first.Result.OK || first.Receipt.Steps["connect"].State != "done" || first.Receipt.Binding["person"] != selected.ID {
		t.Fatalf("protected first seat: %+v", first)
	}
	t.Log("first ordinary seat connected within the verified request lifetime")
	recovered := start("protected-recovered", "false", routeKeyHolder)
	if !recovered.Result.OK || recovered.Receipt.Steps["connect"].State != "done" {
		t.Fatalf("protected seat recovery: %+v", recovered)
	}
	recoveredHome, _ := recovered.Receipt.Binding["seat_home"].(string)
	recoveredCert, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(recoveredHome, teamID)
	if err != nil {
		t.Fatal(err)
	}
	lost, err := os.ReadFile(filepath.Join(state, "fixture-lost-registration"))
	if err != nil || string(lost) != recoveredCert.CertificateID {
		t.Fatalf("recovered certificate %q did not match the withheld reply %q: %v", recoveredCert.CertificateID, lost, err)
	}
	duplicate := start("protected-first", "false", routeKeyHolder)
	duplicate.requireUnconnected(t, nameTaken)
	seatHome, _ := first.Receipt.Binding["seat_home"].(string)
	seatCert, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(seatHome, teamID)
	if err != nil {
		t.Fatal(err)
	}
	var effects []struct {
		Operation     string `json:"operation"`
		CertificateID string `json:"certificate_id"`
	}
	if err := json.Unmarshal(operator("effects", state), &effects); err != nil {
		t.Fatal(err)
	}
	counts := make(map[string]map[string]int)
	for _, effect := range effects {
		if counts[effect.CertificateID] == nil {
			counts[effect.CertificateID] = make(map[string]int)
		}
		counts[effect.CertificateID][effect.Operation]++
	}
	if len(effects) != 6 {
		t.Fatalf("want one issue and registration per certificate, including the founder: %+v", effects)
	}
	for _, id := range []string{certificate.CertificateID, seatCert.CertificateID, recoveredCert.CertificateID} {
		if counts[id]["team_certificate_issue"] != 1 || counts[id]["certificate_register"] != 1 {
			t.Fatalf("certificate %s did not have exactly one issue and registration: %+v", id, counts[id])
		}
	}
	t.Log("recovered the same retained certificate after the committed registration reply was withheld, with one issue and one registration")
	for range 2 {
		leave := exec.CommandContext(ctx, client, "--identity-home", seatHome,
			"id", "team", "leave", "--key-holder", "--team", team, "--namespace", world.domain,
			"--cert-id", seatCert.CertificateID, "--service", world.stack.ServerURL, "--json")
		leave.Env = append(os.Environ(), clientZoneEnv+"="+world.stack.zoneAddress())
		runAs(leave, launcherUID)
		var result teamRemoveMemberOutput
		output, err := leave.CombinedOutput()
		if err != nil || json.Unmarshal(output, &result) != nil || result.Status != "left" {
			t.Fatalf("seat-signed leave: %v: %s", err, output)
		}
	}
	stop()
	if err := <-exited; err != nil && err != context.Canceled {
		t.Fatalf("stop protected holder: %v", err)
	}
	waiting := start("protected-next", "true", routeKeyHolder)
	waiting.requireUnconnected(t, codeKeyHolderWaiting)
}
