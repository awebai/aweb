package main

import (
	"os"
	"path/filepath"

	"github.com/awebai/aw/aweb/internal/frameworkbundle"
)

// The release binding of the framework bundle this executable runs
// (docs/design/aweb-cli.md section 2.8.1, The release binding). The release
// build sets each with -X; an unset or malformed field is no binding.
var (
	frameworkSourceRevision   string
	frameworkSourceTree       string
	frameworkComponentVersion string
	frameworkBundleSHA256     string
)

// frameworkBinEnv names a relocated copy of the bound bundle's launcher for a
// foreground run or a test. It selects a path only: the copy goes through the
// same proof against this executable's own binding.
const frameworkBinEnv = "AWEB_WAKE_FRAMEWORK_BIN"

// releaseExecutableName is the basename the release layout requires of the
// executable that finds its bundle beside it.
const releaseExecutableName = "aweb"

func frameworkBinding() frameworkbundle.Binding {
	return frameworkbundle.Binding{
		SourceRevision:   frameworkSourceRevision,
		SourceTree:       frameworkSourceTree,
		ComponentVersion: frameworkComponentVersion,
		BundleSHA256:     frameworkBundleSHA256,
	}
}

// wakeFramework is the framework a broker proves and runs: this executable's
// binding, the launcher --framework-bin or frameworkBinEnv names, else the
// release layout's, and the pinned interpreter --framework-node names. No
// launcher or interpreter is ever found on PATH.
func wakeFramework(launcher, node string) (frameworkbundle.Framework, error) {
	if launcher == "" {
		launcher = os.Getenv(frameworkBinEnv)
	}
	if launcher == "" {
		var err error
		if launcher, err = releaseLauncher(); err != nil {
			return frameworkbundle.Framework{}, err
		}
	}
	if node == "" {
		return frameworkbundle.Framework{}, &frameworkbundle.Refusal{Step: frameworkbundle.StepInterpreter,
			Detail: "no host interpreter is named: pass the absolute path of the pinned node with --framework-node"}
	}
	return frameworkbundle.Framework{Binding: frameworkBinding(), Launcher: launcher, Node: node}, nil
}

// releaseLauncher is the launcher of the release layout: framework/ beside
// the real path of this executable, whose basename must be aweb.
func releaseLauncher() (string, error) {
	executable, err := os.Executable()
	if err == nil {
		executable, err = filepath.EvalSymlinks(executable)
	}
	if err != nil {
		return "", &frameworkbundle.Refusal{Step: frameworkbundle.StepLayout, Detail: "this executable cannot name its own real path: " + err.Error()}
	}
	if filepath.Base(executable) != releaseExecutableName {
		return "", &frameworkbundle.Refusal{Step: frameworkbundle.StepLayout,
			Detail: "the executable " + executable + " is not named " + releaseExecutableName + ", so it has no release layout"}
	}
	return filepath.Join(filepath.Dir(executable), "framework", frameworkbundle.LauncherName), nil
}
