package wake

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
	"github.com/awebai/aw/aweb/internal/wake/session"
)

// A worker starts only from a framework that passes its proof: one that
// fails a step is refused with wake_service_path naming that step, and its
// interpreter never runs the worker.
func TestWorkerStartRefusesAFrameworkThatFailsItsProof(t *testing.T) {
	cases := []struct {
		name   string
		damage func(t *testing.T, framework *frameworkbundle.Framework)
		step   string
	}{
		{"no release binding", func(t *testing.T, framework *frameworkbundle.Framework) {
			framework.Binding = frameworkbundle.Binding{}
		}, frameworkbundle.StepBinding},
		{"a launcher outside the layout", func(t *testing.T, framework *frameworkbundle.Framework) {
			framework.Launcher = filepath.Join(filepath.Dir(framework.Launcher), "oats")
		}, frameworkbundle.StepLayout},
		{"altered launcher bytes", func(t *testing.T, framework *frameworkbundle.Framework) {
			appendTo(t, framework.Launcher, "\n// altered\n")
		}, frameworkbundle.StepDigest},
		{"a relative interpreter", func(t *testing.T, framework *frameworkbundle.Framework) {
			framework.Node = "node"
		}, frameworkbundle.StepInterpreter},
		{"a missing interpreter", func(t *testing.T, framework *frameworkbundle.Framework) {
			framework.Node = filepath.Join(filepath.Dir(framework.Node), "absent")
		}, frameworkbundle.StepInterpreter},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			ran := filepath.Join(root, "ran")
			framework := writeFakeNode(t, "#!/bin/sh\ntouch "+shellQuoteForTest(ran)+"\nexit 1\n")
			tc.damage(t, &framework)
			store, err := NewStore(filepath.Join(root, "state"))
			if err != nil {
				t.Fatal(err)
			}
			child := NewChannelCoreRunner(store).StartChild(context.Background(), Registration{Home: filepath.Join(root, "terminal")}, channelCoreChildConfig{Framework: framework})
			defer child.Stop()
			waitForStatus(t, child, func(st ChannelCoreStatus) bool {
				return strings.Contains(st.LastError, CodeServicePath) && strings.Contains(st.LastError, PhaseWorkerStart) &&
					strings.Contains(st.LastError, "at step "+tc.step) && strings.Contains(st.LastError, "reinstall")
			})
			if st := child.Status(); st.Running {
				t.Fatalf("a worker runs after a failed proof: %#v", st)
			}
			if _, err := os.Stat(ran); err == nil {
				t.Fatal("the interpreter ran after a failed proof")
			}
		})
	}
}

// Each restart proves the framework again. An unchanged bundle restarts; a
// dependency altered while the first worker ran is refused at the restart,
// before the interpreter runs again.
func TestWorkerRestartProvesTheFrameworkAgain(t *testing.T) {
	for _, alter := range []bool{false, true} {
		name := "unchanged"
		if alter {
			name = "altered"
		}
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			runs := filepath.Join(root, "runs")
			dir := frameworktest.Dir(t)
			framework := frameworktest.WriteLauncher(t, dir, "// the worker's launcher\n")
			dependency := filepath.Join(filepath.Dir(framework.Launcher), "lib.js")
			writeMode(t, dependency, "module.exports = 1;\n", 0o644)
			digest, err := frameworkbundle.Digest(filepath.Dir(framework.Launcher))
			if err != nil {
				t.Fatal(err)
			}
			framework.Binding = frameworktest.Binding(digest)
			alteration := ""
			if alter {
				alteration = "printf '\\n// altered\\n' >> " + shellQuoteForTest(dependency) + "\n"
			}
			setFakeNode(t, framework.Node, "#!/bin/sh\nIFS= read -r init || exit 1\nprintf x >> "+shellQuoteForTest(runs)+"\n"+
				"if [ \"$(wc -c < "+shellQuoteForTest(runs)+")\" -eq 1 ]; then\n"+alteration+"  exit 42\nfi\n"+
				"printf '{\"type\":\"status\",\"ready\":true}\\n'\nwhile IFS= read -r line; do :; done\n")
			store, err := NewStore(filepath.Join(root, "state"))
			if err != nil {
				t.Fatal(err)
			}
			child := NewChannelCoreRunner(store).StartChild(context.Background(), Registration{Home: filepath.Join(root, "terminal")}, channelCoreChildConfig{
				Framework: framework, RestartBackoffMin: 10 * time.Millisecond, RestartBackoffMax: 10 * time.Millisecond,
			})
			defer child.Stop()
			if !alter {
				waitForStatus(t, child, func(st ChannelCoreStatus) bool { return st.Running && st.RestartCount == 1 && st.LastError == "" })
				return
			}
			waitForStatus(t, child, func(st ChannelCoreStatus) bool {
				return st.RestartCount >= 2 && strings.Contains(st.LastError, "at step "+frameworkbundle.StepDigest)
			})
			if got, _ := os.ReadFile(runs); string(got) != "x" {
				t.Fatalf("the interpreter ran %d times; the restart after the alteration must not run it", len(got))
			}
		})
	}
}

// frameworkSession is the session client a broker of framework runs.
func frameworkSession(framework frameworkbundle.Framework) *session.ExecClient {
	return &session.ExecClient{Node: framework.Node, Launcher: framework.Launcher}
}

// writeFakeNode is a bound framework whose interpreter is script: it answers
// the version probe as a supported Node and otherwise stands in for the
// worker process the interpreter runs.
func writeFakeNode(t *testing.T, script string) frameworkbundle.Framework {
	t.Helper()
	framework := frameworktest.WriteLauncher(t, frameworktest.Dir(t), "// the worker's launcher\n")
	setFakeNode(t, framework.Node, script)
	return framework
}

func setFakeNode(t *testing.T, node, script string) {
	t.Helper()
	probe := "#!/bin/sh\nif [ \"$1\" = --version ] && [ $# -eq 1 ]; then echo v22.13.0; exit 0; fi\n"
	writeMode(t, node, probe+strings.TrimPrefix(script, "#!/bin/sh\n"), 0o755)
}

func writeMode(t *testing.T, path, content string, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
}

func appendTo(t *testing.T, path, content string) {
	t.Helper()
	file, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if _, err := file.WriteString(content); err != nil {
		t.Fatal(err)
	}
}
