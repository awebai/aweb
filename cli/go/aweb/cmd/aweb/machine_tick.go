package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/awebai/aw/aweb/internal/frameworkbundle"
)

// machineTickOutput is what adding the machine did to the host timer that
// runs the organisation's automations (docs/design/aweb-cli.md section
// 2.8.2): the organisation's directory it registered and the declared
// machine its aweb-local.yaml names, or why it registered none.
type machineTickOutput struct {
	Installed bool     `json:"installed"`
	Directory string   `json:"directory,omitempty"`
	Machine   string   `json:"machine,omitempty"`
	Reason    string   `json:"reason,omitempty"`
	Warnings  []string `json:"warnings,omitempty"`
}

func (o machineTickOutput) lines() string {
	text := ""
	if o.Installed {
		text = fmt.Sprintf("The automations of the organization in %s now run here, as %s.\n", o.Directory, o.Machine)
	} else if o.Reason != "" {
		text = upperFirst(o.Reason) + ".\n"
	}
	for _, warning := range o.Warnings {
		text += "Warning: " + warning + ".\n"
	}
	return text
}

func upperFirst(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

// releaseFramework is the framework of this release: the node on PATH and
// the launcher beside this executable, the pair the wake service runs.
func releaseFramework() (frameworkbundle.Framework, error) {
	node, err := hostNode()
	if err != nil {
		return frameworkbundle.Framework{}, err
	}
	launcher, err := releaseLauncher()
	if err != nil {
		return frameworkbundle.Framework{}, err
	}
	return frameworkbundle.Framework{Binding: frameworkBinding(), Launcher: launcher, Node: node}, nil
}

// frameworkUnavailable reports whether err is this host's framework that
// cannot run at all (no node on PATH, no release layout, a failed proof): a
// machine that cannot have the timer, as one without launchd or systemd
// cannot have the wake service. What the framework ran and failed is not.
func frameworkUnavailable(err error) bool {
	var not *refusal
	return errors.As(err, &not) && not.code == codeFrameworkRefused
}

// frameworkTick runs the proved framework's private `tick-install`,
// `tick-renew` or `tick-remove` in dir and decodes its one JSON line into answer.
func frameworkTick(ctx context.Context, framework frameworkbundle.Framework, command, dir string, answer any) error {
	proof, interpreter, err := framework.Prove()
	if err != nil {
		return refuse(codeFrameworkRefused, "%v", err)
	}
	var stdout, stderr bytes.Buffer
	run := exec.CommandContext(ctx, interpreter.Path, proof.Launcher, command)
	run.Dir, run.Stdout, run.Stderr = dir, &stdout, &stderr
	runErr := run.Run()
	var failed struct {
		Error *struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(stdout.Bytes(), &failed) == nil && failed.Error != nil {
		return &refusal{code: "machine_tick", message: "the timer that runs the organization's automations: " + failed.Error.Message, exit: 1}
	}
	if runErr != nil {
		return &refusal{code: "machine_tick", message: fmt.Sprintf("the framework could not run %s: %v %s", command, runErr, strings.TrimSpace(stderr.String())), exit: 1}
	}
	if err := json.Unmarshal(stdout.Bytes(), answer); err != nil {
		return &refusal{code: "machine_tick", message: fmt.Sprintf("the framework's answer to %s is malformed", command), exit: 1}
	}
	return nil
}

// installMachineTick registers the organisation's directory dir is in with
// the host timer, and installs the timer, when its aweb-local.yaml names this
// machine. Anywhere else it installs nothing and says where to run the add.
func installMachineTick(ctx context.Context, framework frameworkbundle.Framework, dir string) (machineTickOutput, error) {
	var answer struct {
		Directory *string  `json:"directory"`
		Machine   *string  `json:"machine"`
		Reason    string   `json:"reason"`
		Warnings  []string `json:"warnings"`
	}
	if err := frameworkTick(ctx, framework, "tick-install", dir, &answer); err != nil {
		return machineTickOutput{}, err
	}
	if answer.Machine == nil || answer.Directory == nil || !filepath.IsAbs(*answer.Directory) {
		if answer.Reason == "" {
			return machineTickOutput{}, &refusal{code: "machine_tick", message: "the framework's answer to tick-install is malformed", exit: 1}
		}
		return machineTickOutput{Reason: answer.Reason}, nil
	}
	return machineTickOutput{Installed: true, Directory: *answer.Directory, Machine: *answer.Machine, Warnings: answer.Warnings}, nil
}

// machineTickRenewal is what an update did to the host timer: whether the
// timer ran an earlier version and now names this one, and whether it is on,
// which the update leaves as it was (nil without a timer of aweb's); or why it
// still names the earlier one,
// with the organisations' directories in which an add installs it again.
type machineTickRenewal struct {
	Renewed       bool     `json:"renewed"`
	Active        *bool    `json:"active"`
	Warnings      []string `json:"warnings"`
	Failed        string   `json:"failed"`
	Organisations []string `json:"organisations"`
}

// renewMachineTick has the host timer that an earlier version installed run
// this one, while a directory is registered with it. Where there is no such
// timer it does nothing. It runs from "/", as removeIdleMachineTick does.
func renewMachineTick(ctx context.Context, framework frameworkbundle.Framework) (machineTickRenewal, error) {
	var answer machineTickRenewal
	err := frameworkTick(ctx, framework, "tick-renew", "/", &answer)
	return answer, err
}

// removeIdleMachineTick removes the host timer when no organisation's
// directory is registered with it; it reports whether it removed it. It runs
// from "/": what it reads is the host's registry, never a directory.
func removeIdleMachineTick(ctx context.Context, framework frameworkbundle.Framework) (bool, error) {
	var answer struct {
		Removed     bool     `json:"removed"`
		Directories []string `json:"directories"`
	}
	if err := frameworkTick(ctx, framework, "tick-remove", "/", &answer); err != nil {
		return false, err
	}
	return answer.Removed, nil
}
