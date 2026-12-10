package testhome

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A test that has not set its own HOME can keep nothing in it, and neither
// can a process it starts.
func TestAHomeIsTheTestsOwn(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil || home == Real {
		t.Fatalf("home %q, %v; the user's is %q", home, err, Real)
	}
	if err := os.MkdirAll(filepath.Join(home, ".config", "aw"), 0o700); err == nil {
		t.Fatalf("wrote in %s", home)
	}
	child := exec.Command(os.Args[0], "-test.run=^TestChildHome$", "-test.v")
	child.Env = append(os.Environ(), "HOME="+Real, "AWEB_TEST_CHILD_HOME=1")
	if out, err := child.CombinedOutput(); err != nil || !strings.Contains(string(out), "home="+Unset+"\n") {
		t.Fatalf("a child given the user's home: %v\n%s", err, out)
	}
	own := t.TempDir()
	child.Env = append(os.Environ(), "HOME="+own, "AWEB_TEST_CHILD_HOME=1")
	child = &exec.Cmd{Path: child.Path, Args: child.Args, Env: child.Env}
	if out, err := child.CombinedOutput(); err != nil || !strings.Contains(string(out), "home="+own+"\n") {
		t.Fatalf("a child given a test's own home: %v\n%s", err, out)
	}
}

// A test run from an agent's session does not select that agent's identity.
func TestNoIdentityHomeIsInherited(t *testing.T) {
	child := exec.Command(os.Args[0], "-test.run=^TestChildHome$", "-test.v")
	child.Env = []string{"HOME=" + t.TempDir(), "PATH=" + os.Getenv("PATH"), "AWEB_TEST_CHILD_HOME=1", "AWEB_STANDING_IDENTITY_HOME=/live", "AWEB_IDENTITY_HOME=/live"}
	if out, err := child.CombinedOutput(); err != nil || strings.Contains(string(out), "/live") {
		t.Fatalf("%v\n%s", err, out)
	}
}

// A test run from an agent's session reaches no tmux server, and neither does
// a process it starts.
func TestTmuxIsRefused(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "socket")
	for _, args := range [][]string{{"list-sessions"}, {"-L", "oats", "list-sessions"}, {"-S", socket, "list-sessions"}} {
		out, err := exec.Command("/bin/sh", append([]string{"-c", `exec tmux "$@"`, "sh"}, args...)...).CombinedOutput()
		if err == nil || !strings.Contains(string(out), "test tmux refused") {
			t.Errorf("tmux %q: %v\n%s", args, err, out)
		}
	}
	child := exec.Command(os.Args[0], "-test.run=^TestChildHome$", "-test.v")
	child.Env = []string{"HOME=" + t.TempDir(), "PATH=" + os.Getenv("PATH"), "AWEB_TEST_CHILD_HOME=1", "TMUX=/live", "TMUX_PANE=/live"}
	if out, err := child.CombinedOutput(); err != nil || strings.Contains(string(out), "/live") {
		t.Fatalf("%v\n%s", err, out)
	}
}

func TestChildHome(t *testing.T) {
	if os.Getenv("AWEB_TEST_CHILD_HOME") == "" {
		t.Skip("the child of TestAHomeIsTheTestsOwn")
	}
	os.Stdout.WriteString("home=" + os.Getenv("HOME") + "\n")
	os.Stdout.WriteString("identity=" + os.Getenv("AWEB_STANDING_IDENTITY_HOME") + os.Getenv("AWEB_IDENTITY_HOME") + "\n")
	os.Stdout.WriteString("tmux=" + os.Getenv("TMUX") + os.Getenv("TMUX_PANE") + "\n")
}

// Every test binary that links awconfig, which finds the user's home, imports
// this package.
func TestEveryTestOfAHomeImportsThis(t *testing.T) {
	list := exec.Command("go", "list", "-test", "-f", `{{.ImportPath}}:{{join .Deps ","}}`, "../../...")
	out, err := list.Output()
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, line := range strings.Split(string(out), "\n") {
		name, deps, _ := strings.Cut(line, ":")
		links := func(pkg string) bool {
			for _, dep := range strings.Split(deps, ",") {
				dep, _, _ = strings.Cut(dep, " ")
				if strings.HasSuffix(dep, "/aweb/"+pkg) {
					return true
				}
			}
			return false
		}
		if !strings.HasSuffix(name, ".test") || !links("awconfig") {
			continue
		}
		checked++
		if !links("internal/testhome") {
			t.Errorf("%s can reach the user's home: add a home_test.go that imports internal/testhome", name)
		}
	}
	if checked == 0 {
		t.Fatal("no test binary links awconfig")
	}
}
