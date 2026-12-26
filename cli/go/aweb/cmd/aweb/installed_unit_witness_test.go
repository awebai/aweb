//go:build linux

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/wake"
	"github.com/awebai/aw/aweb/internal/wakeservice"
)

// The manager-provenance witness (Trust Web d4e630e0, choice b): an installed
// pair's custody unit, run by the real systemd user manager, passes its own
// manager proof, and the broker then configures the machine custody owner;
// a broker or companion started by hand does not.
//
// It runs only on a disposable Linux machine, as the ordinary login whose
// home is AWEB_UNIT_WITNESS_HOME, with passwordless sudo for the stack's CA
// and the resolver route, and the pair installed at AWEB_UNIT_WITNESS_PAIR.
// It writes its receipt to AWEB_UNIT_WITNESS_RECEIPT.
func TestInstalledUnitManagerWitness(t *testing.T) {
	pair := os.Getenv("AWEB_UNIT_WITNESS_PAIR")
	home := os.Getenv("AWEB_UNIT_WITNESS_HOME")
	receiptPath := os.Getenv("AWEB_UNIT_WITNESS_RECEIPT")
	if pair == "" || home == "" || receiptPath == "" {
		t.Skip("runs on a disposable systemd machine with the installed pair")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer cancel()
	receipt := map[string]any{}
	defer func() {
		data, _ := json.MarshalIndent(receipt, "", "  ")
		if err := os.WriteFile(receiptPath, append(data, '\n'), 0o600); err != nil {
			t.Error(err)
		}
	}()
	bin := filepath.Join(pair, "aweb")
	companion := filepath.Join(pair, "framework", "aweb-resident-custody")
	receipt["pair"] = map[string]string{"aweb": bin, "aweb_sha256": fileSHA(t, bin), "companion_sha256": fileSHA(t, companion)}

	w, selection, env := installedPairStack(t, ctx, home)
	installed := func(args ...string) string {
		t.Helper()
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env, cmd.Dir = env, home
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("installed aweb %v: %v %s", args, err, out)
		}
		return string(out)
	}
	unit := wakeservice.Label + ".service"
	show := func() map[string]string {
		t.Helper()
		out, err := exec.CommandContext(ctx, "systemctl", "--user", "show", "--no-pager", "-p",
			"Id,LoadState,ActiveState,SubState,MainPID,FragmentPath,ExecStart", unit).Output()
		if err != nil {
			t.Fatal(err)
		}
		fields := map[string]string{}
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			key, value, _ := strings.Cut(line, "=")
			fields[key] = value
		}
		return fields
	}
	// What one process of the unit logged.
	journal := func(pid string) string {
		out, _ := exec.CommandContext(ctx, "journalctl", "--user", "--no-pager", "-o", "cat", "_PID="+pid).CombinedOutput()
		return string(out)
	}
	store, err := wakeStore("", true)
	if err != nil {
		t.Fatal(err)
	}
	socket := store.SocketPath()
	probe := func() string {
		t.Helper()
		for until := time.Now().Add(30 * time.Second); ; time.Sleep(250 * time.Millisecond) {
			answer, err := attachProbe(socket)
			if err == nil {
				return answer
			}
			if time.Now().After(until) {
				t.Fatalf("no broker answered on %s: %v", socket, err)
			}
		}
	}
	const (
		noOwner      = "resident custody requires the installed machine owner"
		ownerCrossed = "resident custody requires the exact paired native foreground owner"
	)

	// 1. The machine added (installing a custody unit drains under its
	// owner), then the unit installed by the installed aweb and run by the
	// manager: the broker's manager proof and owner check pass, and the
	// owner answers the probe.
	person := noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{})
	person.Terminal = func() error { return nil }
	person.Confirm = func(string) (bool, error) { return true, nil }
	if _, err := executeMachineAdd(ctx, person, selection.Registry, w.stack.TXTResolver()); err != nil {
		t.Fatalf("add the machine: %v", err)
	}
	receipt["install"] = installed("wake", "service", "install", "--json")
	t.Cleanup(func() {
		cmd := exec.Command(bin, "wake", "service", "remove", "--json")
		cmd.Env, cmd.Dir = env, home
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("remove the unit: %v %s", err, out)
		}
	})
	first := show()
	receipt["unit"] = first
	if first["Id"] != unit || first["LoadState"] != "loaded" || first["ActiveState"] != "active" ||
		first["SubState"] != "running" || first["MainPID"] == "0" ||
		!strings.Contains(first["ExecStart"], "path="+bin+" ;") {
		t.Fatalf("the installed unit is not the running pair: %v", first)
	}
	answer := probe()
	logged := journal(first["MainPID"])
	receipt["probe"], receipt["journal"] = answer, logged
	if answer != ownerCrossed || !strings.Contains(logged, "wake broker listening") || strings.Contains(logged, "resident custody unavailable") {
		t.Fatalf("the managed broker did not configure its owner: answer %q, journal %s", answer, logged)
	}

	// 2. Restarted by its manager: a new process passes the same proof.
	if out, err := exec.CommandContext(ctx, "systemctl", "--user", "restart", unit).CombinedOutput(); err != nil {
		t.Fatalf("restart the unit: %v %s", err, out)
	}
	second := show()
	receipt["unit_after_restart"] = second
	if second["SubState"] != "running" || second["MainPID"] == "0" || second["MainPID"] == first["MainPID"] {
		t.Fatalf("the manager did not restart the unit: %v", second)
	}
	answer = probe()
	logged = journal(second["MainPID"])
	receipt["probe_after_restart"], receipt["journal_after_restart"] = answer, logged
	if answer != ownerCrossed || !strings.Contains(logged, "wake broker listening") || strings.Contains(logged, "resident custody unavailable") {
		t.Fatalf("the restarted broker did not configure its owner: answer %q, journal %s", answer, logged)
	}

	// 3. The companion started by hand, holding a socket at FD 3: it refuses
	// on its parent before it reads the descriptor.
	pairFDs, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	ours, theirs := os.NewFile(uintptr(pairFDs[0]), "witness"), os.NewFile(uintptr(pairFDs[1]), "companion")
	defer ours.Close()
	helper := exec.CommandContext(ctx, companion)
	helper.Env, helper.Dir, helper.ExtraFiles = env, home, []*os.File{theirs}
	out, err := helper.CombinedOutput()
	theirs.Close()
	receipt["hand_started_companion"] = string(out)
	if err == nil || !strings.Contains(string(out), "requires its paired machine unit process") {
		t.Fatalf("a hand-started companion: %v %s", err, out)
	}
	_ = ours.SetReadDeadline(time.Now().Add(time.Second))
	if n, _ := ours.Read(make([]byte, 1)); n != 0 {
		t.Fatal("the hand-started companion wrote on its descriptor")
	}

	// 4. The same broker program started by hand, the unit stopped: its
	// manager proof fails, and no owner is configured.
	if out, err := exec.CommandContext(ctx, "systemctl", "--user", "stop", unit).CombinedOutput(); err != nil {
		t.Fatalf("stop the unit: %v %s", err, out)
	}
	argv := execArgv(t, second["ExecStart"])
	var stderr bytes.Buffer
	broker := exec.CommandContext(ctx, argv[0], argv[1:]...)
	broker.Env, broker.Dir, broker.Stderr, broker.Stdout = env, home, &stderr, &stderr
	if err := broker.Start(); err != nil {
		t.Fatal(err)
	}
	answer = probe()
	_ = broker.Process.Signal(os.Interrupt)
	_ = broker.Wait()
	receipt["hand_started_broker"] = map[string]string{"probe": answer, "log": stderr.String()}
	if answer != noOwner || !strings.Contains(stderr.String(), "the service manager did not verify the installed aweb custody process") {
		t.Fatalf("a hand-started broker: answer %q, log %s", answer, stderr.String())
	}
	receipt["result"] = "pass"
}

// realTasksHost is where the hosted Tasks is served, and the only place but
// loopback where it may call itself tasks: a journey with the real app serves
// it there, on its own machine.
const realTasksHost = "tasks.aweb.ai"

// installedPairStack founds a world whose founder is the login whose home is
// home, on a disposable Linux machine with passwordless sudo, and makes the
// machine's own TLS and DNS reach its stack: the stack's CA in system trust,
// .test routed to the stack's DNS, and its registry host the machine's own
// name. The installed pair and the units it installs then reach the stack as a
// person's would. It returns the world, the founder's selection and the
// environment the installed pair runs with.
func installedPairStack(t *testing.T, ctx context.Context, home string, settings ...string) (foundedWorld, personlocal.Selection, []string) {
	t.Helper()
	foundingHome = home
	t.Cleanup(func() { foundingHome = "" })
	w := newFoundedWorld(t, ctx, settings...)
	selection, _ := selectedFounder(t, w)
	sudo := func(args ...string) {
		t.Helper()
		if out, err := exec.CommandContext(ctx, "sudo", append([]string{"-n"}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("sudo %v: %v %s", args, err, out)
		}
	}
	// The unit gives the broker only PATH, so its TLS and DNS are the
	// machine's own: the stack's CA in system trust, and .test routed to the
	// stack's authoritative DNS.
	const anchor = "/usr/local/share/ca-certificates/aegi1-unit-witness.crt"
	sudo("install", "-m", "0644", w.stack.RegistryCAFile, anchor)
	sudo("update-ca-certificates")
	t.Cleanup(func() {
		_ = exec.Command("sudo", "-n", "rm", "-f", anchor).Run()
		_ = exec.Command("sudo", "-n", "update-ca-certificates", "--fresh").Run()
	})
	sudo("ip", "link", "add", "aegiw", "type", "dummy")
	t.Cleanup(func() { _ = exec.Command("sudo", "-n", "ip", "link", "del", "aegiw").Run() })
	sudo("ip", "address", "add", "192.0.2.53/32", "dev", "aegiw")
	sudo("ip", "link", "set", "aegiw", "up")
	sudo("resolvectl", "dns", "aegiw", w.stack.zoneAddress())
	sudo("resolvectl", "domain", "aegiw", "~test", "~"+realTasksHost)
	// The stack's registry host, which the test process reaches through its
	// loopback proxy, is the machine's own name here.
	registryURL, err := url.Parse(selection.Registry)
	if err != nil {
		t.Fatal(err)
	}
	// A gate operator may add the exact line as root beforehand and own its
	// removal; the test then neither writes nor removes it.
	if host := registryURL.Hostname(); host != "localhost" {
		line := "127.0.0.1 " + host + " # aegi1-unit-witness"
		hosts, err := os.ReadFile("/etc/hosts")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(strings.Split(string(hosts), "\n"), line) {
			sudo("sh", "-c", "echo '"+line+"' >> /etc/hosts")
			t.Cleanup(func() { _ = exec.Command("sudo", "-n", "sed", "-i", "/aegi1-unit-witness/d", "/etc/hosts").Run() })
		}
	}
	if records, err := net.DefaultResolver.LookupTXT(ctx, "_awid."+w.domain); err != nil || len(records) == 0 {
		status, _ := exec.Command("resolvectl", "status", "aegiw").CombinedOutput()
		query, _ := exec.Command("resolvectl", "query", "-t", "TXT", "_awid."+w.domain).CombinedOutput()
		direct, directErr := zoneResolver(w.stack.zoneAddress()).LookupTXT(ctx, "_awid."+w.domain)
		t.Fatalf("the system resolver does not answer the founded domain: %v\n%s\n%s\ndirect %v %v", err, status, query, direct, directErr)
	}

	env := []string{"HOME=" + home, "PATH=/usr/local/bin:/usr/bin:/bin", "LANG=C", "AW_NO_UPDATE_CHECK=1",
		"XDG_RUNTIME_DIR=" + os.Getenv("XDG_RUNTIME_DIR"), "DBUS_SESSION_BUS_ADDRESS=" + os.Getenv("DBUS_SESSION_BUS_ADDRESS")}
	return w, selection, env
}

// attachProbe asks the broker on socket to attach resident custody with an
// empty binding, and returns its refusal.
func attachProbe(socket string) (string, error) {
	conn, err := net.DialTimeout("unix", socket, 2*time.Second)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	request, err := json.Marshal(wake.ControlRequest{Op: wake.OpAttachResidentCustody, CustodyBinding: json.RawMessage(`{}`)})
	if err != nil {
		return "", err
	}
	if _, err := conn.Write(append(request, '\n')); err != nil {
		return "", err
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		return "", err
	}
	var response wake.ControlResponse
	if err := json.Unmarshal(line, &response); err != nil {
		return "", fmt.Errorf("broker answered %q: %w", line, err)
	}
	return response.Error, nil
}

// execArgv reads argv[] from systemd's ExecStart property.
func execArgv(t *testing.T, execStart string) []string {
	t.Helper()
	_, rest, ok := strings.Cut(execStart, "argv[]=")
	if !ok {
		t.Fatalf("no argv in %q", execStart)
	}
	argv, _, ok := strings.Cut(rest, " ;")
	if !ok {
		t.Fatalf("unterminated argv in %q", execStart)
	}
	return strings.Fields(argv)
}

func fileSHA(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
