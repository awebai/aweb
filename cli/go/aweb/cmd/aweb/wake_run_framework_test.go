package main

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
	"github.com/awebai/aw/aweb/internal/wake"
)

// buildBoundAweb builds dir/aweb with binding stamped into it, as the release
// build stamps the four framework fields with -X.
func buildBoundAweb(t *testing.T, ctx context.Context, dir string, binding frameworkbundle.Binding) string {
	t.Helper()
	bin := filepath.Join(dir, "aweb")
	ldflags := strings.Join([]string{
		"-X main.version=0.1.0",
		"-X main.commit=abc1234",
		"-X main.frameworkSourceRevision=" + binding.SourceRevision,
		"-X main.frameworkSourceTree=" + binding.SourceTree,
		"-X main.frameworkComponentVersion=" + binding.ComponentVersion,
		"-X main.frameworkBundleSHA256=" + binding.BundleSHA256,
	}, " ")
	build := exec.CommandContext(ctx, "go", "build", "-ldflags", ldflags, "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build aweb: %v\n%s", err, out)
	}
	return bin
}

// releaseLayout is a bound release: dir/aweb stamped with the binding of
// dir/framework, whose launcher answers through oats and loads a dependency,
// and the pinned interpreter dir/bin/node.
func releaseLayout(t *testing.T, ctx context.Context, oats string) (bin string, framework frameworkbundle.Framework) {
	t.Helper()
	return releaseLayoutLauncher(t, ctx, frameworktest.Launcher(t, oats))
}

// releaseLayoutLauncher is releaseLayout with launcher as the bundle's
// launcher code, after the line that loads its dependency.
func releaseLayoutLauncher(t *testing.T, ctx context.Context, launcher string) (bin string, framework frameworkbundle.Framework) {
	t.Helper()
	dir := frameworktest.Dir(t)
	framework = frameworktest.WriteLauncher(t, dir, "require(\"./lib.js\");\n"+launcher)
	writeFileMode(t, filepath.Join(filepath.Dir(framework.Launcher), "lib.js"), "module.exports = 1;\n", 0o644)
	digest, err := frameworkbundle.Digest(filepath.Dir(framework.Launcher))
	if err != nil {
		t.Fatal(err)
	}
	framework.Binding = frameworktest.Binding(digest)
	return buildBoundAweb(t, ctx, dir, framework.Binding), framework
}

func writeFileMode(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

// relocateFramework copies framework's bundle, file by file with its modes,
// to a fresh protected directory and returns the copy's launcher.
func relocateFramework(t *testing.T, framework frameworkbundle.Framework) string {
	t.Helper()
	from := filepath.Dir(framework.Launcher)
	to := filepath.Join(frameworktest.Dir(t), "framework")
	err := filepath.WalkDir(from, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(from, path)
		if err != nil {
			return err
		}
		target := filepath.Join(to, rel)
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if entry.IsDir() {
			if err := os.Mkdir(target, 0o755); err != nil {
				return err
			}
			return os.Chmod(target, 0o755)
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		writeFileMode(t, target, string(content), info.Mode().Perm())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return filepath.Join(to, frameworkbundle.LauncherName)
}

func copyExecutable(t *testing.T, from, to string) string {
	t.Helper()
	in, err := os.Open(from)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
	return to
}

// A managed start proves the framework before it takes the store lock: each
// failed step is refused with wake_service_path naming the step and its
// repair (the reinstall, or for the interpreter `aweb wake service install`
// with the wanted Node.js first on PATH, aweb-aeih), and leaves no lock,
// socket or worker behind. A retargeted link is accepted now (aweb-aeih,
// TestCheckNodeFollowsALinkItsOwnerRetargets); a link to nothing is refused.
func TestWakeRunRefusesAFrameworkThatFailsItsProofBeforeTheLock(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	ran := filepath.Join(frameworktest.Dir(t), "ran")
	oats := filepath.Join(frameworktest.Dir(t), "oats")
	writeFileMode(t, oats, "#!/bin/sh\ntouch '"+ran+"'\nexit 1\n", 0o755)
	bin, framework := releaseLayout(t, ctx, oats)
	unbound := buildAweb(t, ctx)
	other := frameworktest.Write(t, oats)
	older := frameworktest.Dir(t)
	writeFileMode(t, filepath.Join(older, "node"), "#!/bin/sh\necho v20.18.0\n", 0o755)
	link := filepath.Join(frameworktest.Dir(t), "node")
	if err := os.Symlink(filepath.Join(filepath.Dir(link), "removed", "node"), link); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		bin    func(t *testing.T) string
		args   []string
		env    []string
		detail string
	}{
		{"an executable with no release binding", func(t *testing.T) string {
			dir := frameworktest.Dir(t)
			frameworktest.WriteLauncher(t, dir, frameworktest.Launcher(t, oats))
			return copyExecutable(t, unbound, filepath.Join(dir, "aweb"))
		}, []string{"--framework-node", framework.Node}, nil, "at step binding"},
		{"a release with no framework", func(t *testing.T) string {
			return copyExecutable(t, bin, filepath.Join(frameworktest.Dir(t), "aweb"))
		}, []string{"--framework-node", framework.Node}, nil, "at step layout"},
		{"an executable not named aweb", func(t *testing.T) string {
			return copyExecutable(t, bin, filepath.Join(filepath.Dir(bin), "aweb-renamed"))
		}, []string{"--framework-node", framework.Node}, nil, "is not named aweb"},
		{"--framework-bin aimed at another bundle", func(t *testing.T) string { return bin },
			[]string{"--framework-bin", other.Launcher, "--framework-node", framework.Node}, nil, "at step digest"},
		{"AWEB_WAKE_FRAMEWORK_BIN aimed at another bundle", func(t *testing.T) string { return bin },
			[]string{"--framework-node", framework.Node}, []string{"AWEB_WAKE_FRAMEWORK_BIN=" + other.Launcher}, "at step digest"},
		{"no host interpreter", func(t *testing.T) string { return bin }, nil, nil, "--framework-node"},
		{"an unsupported interpreter", func(t *testing.T) string { return bin },
			[]string{"--framework-node", filepath.Join(older, "node")}, nil, "E_NODE_UNSUPPORTED"},
		{"an interpreter link to nothing", func(t *testing.T) string { return bin },
			[]string{"--framework-node", link}, nil, "which does not exist"},
		// Last: it alters the release's framework.
		{"an altered dependency", func(t *testing.T) string {
			writeFileMode(t, filepath.Join(filepath.Dir(framework.Launcher), "lib.js"), "module.exports = 2;\n", 0o644)
			return bin
		}, []string{"--framework-node", framework.Node}, nil, "at step digest"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := newWakeWorld(t)
			if r := w.run("", "wake", "register", "--home", w.instance, "--identity-home", w.verifiedHome("seat"), "--delivery", "session"); r.exit != 0 {
				t.Fatalf("register: exit %d stdout %q stderr %q", r.exit, r.stdout, r.stderr)
			}
			// Taking the lock writes the taker's pid into the lock file.
			lock := filepath.Join(w.defaultStore(), "daemon.lock")
			before, _ := os.ReadFile(lock)
			r := w.runBinary(tc.bin(t), tc.env, "", append([]string{"--json", "wake", "run"}, tc.args...)...)
			wantRefused(t, r, "wake_service_path")
			repair := "reinstall"
			if strings.Contains(r.stdout, "at step interpreter") {
				repair = wake.RepairInterpreter
			}
			for _, want := range []string{tc.detail, "managed_start", repair} {
				if !strings.Contains(r.stdout, want) {
					t.Fatalf("the refusal does not say %q: %s", want, r.stdout)
				}
			}
			if after, _ := os.ReadFile(lock); string(after) != string(before) {
				t.Fatalf("the refused start took the lock: %q, was %q", after, before)
			}
			if _, err := os.Stat(wakeSocketPath(w.defaultStore())); !os.IsNotExist(err) {
				t.Fatalf("the refused start left a socket: %v", err)
			}
			if _, err := os.Stat(ran); err == nil {
				t.Fatal("the launcher ran after a failed proof")
			}
			w.wantFrozenUntouched()
		})
	}
}
