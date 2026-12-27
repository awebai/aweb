package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// agentsLeft is what is true of the agents started on a removed machine.
// Those in another organisation's directory still run. A service refuses an
// agent whose chain names the removed machine, but one with no registered ID
// can leave its chain out: what ends it is its removal from its team
// (docs/id-certificates.md, "Request disposition"; aweb-aemf).
const agentsLeft = "Agents started on it in other directories may still run: to stop one, run aweb stop NAME in its organisation's directory.\n" +
	"The agents started on it stay members of their teams: to remove one, run aweb retire NAME in its organisation's directory.\n" +
	"So do the programs added on it: to remove one, run aweb program remove NAME there.\n"

// stopAgentsHere stops each running agent that aweb status lists in the
// directory aweb runs in, through the framework's stop, as aweb stop does
// for one (walk 0.1.4, aweb-aeho; Fable's option A). Outside an
// organisation's directory it stops nothing. It returns the agents it
// stopped and, for each it could not, why: the machine is already removed,
// so nothing here undoes that.
func stopAgentsHere(ctx context.Context) (stopped, notStopped []string) {
	running, dir, err := agentsRunningHere(ctx)
	if err != nil {
		return nil, []string{"the agents in this directory (" + err.Error() + ")"}
	}
	for _, name := range running {
		if _, err := runFrameworkIn(ctx, dir, "stop", name); err != nil {
			notStopped = append(notStopped, name+" ("+err.Error()+")")
			continue
		}
		stopped = append(stopped, name)
	}
	return stopped, notStopped
}

// agentsRunningHere is the agents the framework's status lists as running
// in the organisation's directory aweb runs in, and that directory; none
// outside one, or where no agent was ever started.
func agentsRunningHere(ctx context.Context) ([]string, string, error) {
	dir, err := os.Getwd()
	if err != nil || !inOrganizationDirectory(dir) {
		return nil, "", nil
	}
	out, runErr := runFrameworkIn(ctx, dir, "status", "--json")
	var answer struct {
		Agents []struct {
			Instances []struct {
				Instance string `json:"instance"`
				Running  bool   `json:"running"`
			} `json:"instances"`
		} `json:"agents"`
		Error *struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(out, &answer); err != nil {
		if runErr != nil {
			return nil, dir, runErr
		}
		return nil, dir, fmt.Errorf("the framework's status is malformed: %v", err)
	}
	if answer.Error != nil {
		if answer.Error.Code == "E_NO_DEPLOYMENT" {
			return nil, dir, nil
		}
		if runErr != nil {
			return nil, dir, runErr
		}
		return nil, dir, fmt.Errorf("the framework's status answered %s", answer.Error.Code)
	}
	var running []string
	for _, agent := range answer.Agents {
		for _, instance := range agent.Instances {
			if instance.Running && instance.Instance != "" {
				running = append(running, instance.Instance)
			}
		}
	}
	return running, dir, nil
}

// runFrameworkIn runs the proved foreground framework, the one aweb stop
// and aweb status hand over to, with args in dir and aweb's environment. It
// returns what it printed; a failed run is an error naming what it said.
func runFrameworkIn(ctx context.Context, dir string, args ...string) ([]byte, error) {
	framework, err := foregroundFramework()
	if err != nil {
		return nil, err
	}
	proof, interpreter, err := framework.Prove()
	if err != nil {
		return nil, err
	}
	var stdout, stderr bytes.Buffer
	run := exec.CommandContext(ctx, interpreter.Path, append([]string{proof.Launcher}, args...)...)
	run.Dir, run.Env, run.Stdout, run.Stderr = dir, foregroundExecEnv(), &stdout, &stderr
	if err := run.Run(); err != nil {
		said := strings.TrimSpace(stderr.String())
		if said == "" {
			said = err.Error()
		}
		return stdout.Bytes(), fmt.Errorf("%s", said)
	}
	return stdout.Bytes(), nil
}
