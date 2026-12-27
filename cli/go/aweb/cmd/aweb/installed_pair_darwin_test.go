package main

import (
	"context"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/personlocal"
)

// installedPairStack is the real stack with a founding whose founder's home is
// home, on a disposable Mac with passwordless sudo, and makes the stack
// reachable for what launchd starts, which has neither this process's
// environment nor its proxy: its CA in the System keychain, and .test answered
// by the stack's authoritative DNS. (installed_unit_witness_test.go has the
// same for systemd.)
func installedPairStack(t *testing.T, ctx context.Context, home string) (foundedWorld, personlocal.Selection, []string) {
	t.Helper()
	foundingHome = home
	t.Cleanup(func() { foundingHome = "" })
	run := func(name string, args ...string) string {
		t.Helper()
		out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
		if err != nil {
			t.Fatalf("%s %v: %v %s", name, args, err, out)
		}
		return string(out)
	}
	// Before the founding: this process's own clients verify with the keychain.
	// It stays: taking trust away waits for a person's yes on the screen, and
	// the CA, made for this run, ends within the hour.
	foundingTrust = func(ca string) {
		run("sudo", "-n", "security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", "/Library/Keychains/System.keychain", ca)
	}
	t.Cleanup(func() { foundingTrust = nil })
	w := newFoundedWorld(t, ctx)
	selection, _ := selectedFounder(t, w)

	// Go reads TXT records from the servers of /etc/resolv.conf, at port 53.
	before, err := os.ReadFile("/etc/resolv.conf")
	if err != nil {
		t.Fatal(err)
	}
	upstream := ""
	for _, line := range strings.Split(string(before), "\n") {
		if fields := strings.Fields(line); len(fields) == 2 && fields[0] == "nameserver" && upstream == "" {
			upstream = net.JoinHostPort(fields[1], "53")
		}
	}
	if upstream == "" {
		t.Fatalf("no DNS server in %q", before)
	}
	relayDNS(t, w.stack.zoneAddress(), upstream)
	for _, service := range strings.Split(run("networksetup", "-listallnetworkservices"), "\n")[1:] {
		if service = strings.TrimSpace(service); service == "" || strings.HasPrefix(service, "*") {
			continue
		}
		run("sudo", "-n", "networksetup", "-setdnsservers", service, "127.0.0.1")
		t.Cleanup(func() { _ = exec.Command("sudo", "-n", "networksetup", "-setdnsservers", service, "Empty").Run() })
	}
	registryURL, err := url.Parse(selection.Registry)
	if err != nil {
		t.Fatal(err)
	}
	if host := registryURL.Hostname(); host != "localhost" {
		line := "127.0.0.1 " + host + " # aweb-installed-pair"
		hosts, err := os.ReadFile("/etc/hosts")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(strings.Split(string(hosts), "\n"), line) {
			run("sudo", "-n", "sh", "-c", "echo '"+line+"' >> /etc/hosts")
			t.Cleanup(func() { _ = exec.Command("sudo", "-n", "sed", "-i", "", "/aweb-installed-pair/d", "/etc/hosts").Run() })
		}
	}
	// The settings reach /etc/resolv.conf a moment later.
	for until := time.Now().Add(time.Minute); ; time.Sleep(time.Second) {
		records, err := (&net.Resolver{PreferGo: true}).LookupTXT(ctx, "_awid."+w.domain)
		if err == nil && len(records) > 0 {
			break
		}
		if time.Now().After(until) {
			now, _ := os.ReadFile("/etc/resolv.conf")
			t.Fatalf("this Mac does not answer the founded domain: %v\n%s", err, now)
		}
	}
	// An agent's channel is a Node program: the Node that a login finds must
	// trust the stack too, or every agent is deaf. (Not with -p ssl above, and
	// not Homebrew's 24.24 of GitHub's Macs at all, 26 Dec 2026.)
	node, err := exec.LookPath("node")
	if err != nil {
		t.Fatal(err)
	}
	ask := exec.CommandContext(ctx, "/bin/zsh", "-lc", `command -v node; node --version; node -e 'fetch(process.argv[1]).then(() => {}, (e) => { console.log(e.cause?.code ?? e); process.exit(1) })' "$0"`, selection.Registry)
	ask.Env = []string{"HOME=" + home, "NODE_USE_SYSTEM_CA=1"}
	if out, err := ask.CombinedOutput(); err != nil {
		t.Fatalf("the Node of a login here does not trust the stack, so no agent could hear: %v\n%s", err, out)
	} else {
		t.Logf("an agent's Node trusts the stack: %s", out)
	}
	return w, selection, []string{"HOME=" + home, "PATH=" + filepath.Dir(node) + ":/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin", "LANG=en_US.UTF-8", "AW_NO_UPDATE_CHECK=1",
		"USER=" + os.Getenv("USER"), "LOGNAME=" + os.Getenv("USER"), "SHELL=/bin/zsh"}
}

// relayDNS answers DNS over UDP on this computer's port 53: names under .test
// from zone, every other from upstream.
func relayDNS(t *testing.T, zone, upstream string) {
	t.Helper()
	// A login may bind a low port here only on every address.
	server, err := net.ListenPacket("udp4", "0.0.0.0:53")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = server.Close() })
	go func() {
		for {
			buffer := make([]byte, 4096)
			n, from, err := server.ReadFrom(buffer)
			if err != nil {
				return
			}
			go func(question []byte) {
				to := upstream
				if underTest(question) {
					to = zone
				}
				conn, err := net.Dial("udp", to)
				if err != nil {
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				if _, err := conn.Write(question); err != nil {
					return
				}
				answer := make([]byte, 65535)
				if n, err := conn.Read(answer); err == nil {
					_, _ = server.WriteTo(answer[:n], from)
				}
			}(buffer[:n])
		}
	}()
}

// underTest reports whether the first name that a DNS message asks for ends in
// .test.
func underTest(message []byte) bool {
	last := ""
	for at := 12; at < len(message) && message[at] != 0; {
		end := at + 1 + int(message[at])
		if end > len(message) {
			return false
		}
		last, at = string(message[at+1:end]), end
	}
	return strings.EqualFold(last, "test")
}
