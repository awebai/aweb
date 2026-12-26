package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

// An agent started on a machine since removed is refused by its team and
// cannot start again: its ID is a child of the revoked machine (product spec
// section 13; aweb-aehv (b), Protocol 326e09d1). The framework knows nothing
// of machines, so aweb says it, before it hands status, start or stop over.

// machineGoneRead bounds the registry read of a candidate's machine: status
// must never fail or wait long because a registry is down.
const machineGoneRead = 3 * time.Second

// agentMachineResolver finds the registries a candidate's machine names.
var agentMachineResolver awid.TXTResolver = &awid.NetTXTResolver{}

const (
	machineRemoved = "removed" // the registry says the machine's ID is revoked
	machineUnknown = "unknown" // the registry could not say
)

// beforeFrameworkVerb is what aweb does for verb, in an organisation's
// directory, before the framework runs: status prints a line for each agent
// started on a machine since removed (to errOut in JSON mode, so stdout stays
// the framework's), start of such an agent is refused, and its stop runs the
// framework's stop with aweb's closing line in place of "start it again". It
// reports whether it handled the command itself, with the exit code; when it
// did not, the framework is handed the command unchanged. A check that cannot
// run changes nothing.
func beforeFrameworkVerb(ctx context.Context, verb string, args []string, jsonOutput bool, out, errOut io.Writer) (int, bool, error) {
	if verb != "status" && verb != "start" && verb != "stop" {
		return 0, false, nil
	}
	dir, err := os.Getwd()
	if err != nil || !inOrganizationDirectory(dir) {
		return 0, false, nil
	}
	if verb != "status" {
		name := firstPositional(args)
		if name == "" || (verb == "stop" && jsonOutput) {
			return 0, false, nil
		}
		if machineOfAgents(ctx, dir, name)[name] != machineRemoved {
			return 0, false, nil
		}
		if verb == "start" {
			return 1, false, refuse("agent_machine_removed", "%s cannot start: its machine was removed. Retire it with `aweb retire %s`, then spawn a new one.", name, name)
		}
		code := stopRemovedAgent(ctx, dir, name, out, errOut)
		return code, true, nil
	}
	notes := machineOfAgents(ctx, dir, "")
	w := out
	if jsonOutput {
		w = errOut
	}
	for _, name := range slices.Sorted(maps.Keys(notes)) {
		switch notes[name] {
		case machineRemoved:
			fmt.Fprintf(w, "%s was started on a machine that has since been removed. Its team refuses it and it cannot start again: retire it with `aweb retire %s`, then spawn a new one.\n", name, name)
		case machineUnknown:
			fmt.Fprintf(w, "%s was started on a machine that is not added here now; if that machine was removed, %s cannot start again.\n", name, name)
		}
	}
	return 0, false, nil
}

// stopRemovedAgent runs the framework's stop of name in dir and prints what
// it printed, except its closing line, which says the agent can start again:
// aweb's says why it cannot. A stop that fails prints the framework's
// failure, and its exit code is the command's.
func stopRemovedAgent(ctx context.Context, dir, name string, out, errOut io.Writer) int {
	stdout, stderr, code, err := runFrameworkCapture(ctx, dir, "stop", name)
	if err != nil {
		fmt.Fprintln(errOut, err)
		return 1
	}
	errOut.Write(stderr)
	if code != 0 {
		out.Write(stdout)
		return code
	}
	for _, line := range strings.SplitAfter(string(stdout), "\n") {
		if strings.HasPrefix(line, "stopped") && strings.Contains(line, " start it again with ") {
			fmt.Fprintf(out, "%s is stopped. Its machine was removed, so it cannot start again: retire it with `aweb retire %s`.\n", name, name)
			continue
		}
		io.WriteString(out, line)
	}
	return 0
}

// machineOfAgents reads the framework's status of the agents in dir and,
// for each (or for only, when it is not ""), whose seat was issued by this
// user's machine home under a machine that is no longer the one added here,
// asks that machine's registry whether its ID is revoked: removed, or unknown
// when the registry cannot say. Agents whose machine is current, or not
// revoked (a re-parent keeps the ID), and permanent agents, whose seat is not
// issued by the machine, are not in the answer.
func machineOfAgents(ctx context.Context, dir, only string) map[string]string {
	notes := map[string]string{}
	home, err := machineHomePath()
	if err != nil {
		return notes
	}
	current := ""
	if machine, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home, "identity.yaml")); err == nil {
		current = machine.StableID
	}
	stdout, _, _, err := runFrameworkCapture(ctx, dir, "status", "--json")
	if err != nil {
		return notes
	}
	var answer struct {
		Agents []struct {
			Instances []struct {
				Instance       string `json:"instance"`
				CapabilityMeta struct {
					Messaging struct {
						Binding struct {
							Issuer struct {
								IdentityHome string `json:"identity_home"`
								ID           string `json:"id"`
								Domain       string `json:"domain"`
								RegistryURL  string `json:"registry_url"`
							} `json:"issuer"`
						} `json:"binding"`
					} `json:"aweb.messaging"`
				} `json:"capabilityMeta"`
			} `json:"instances"`
		} `json:"agents"`
	}
	if json.Unmarshal(stdout, &answer) != nil {
		return notes
	}
	for _, agent := range answer.Agents {
		for _, instance := range agent.Instances {
			issuer := instance.CapabilityMeta.Messaging.Binding.Issuer
			if instance.Instance == "" || (only != "" && instance.Instance != only) ||
				issuer.ID == "" || issuer.ID == current || filepath.Clean(issuer.IdentityHome) != home {
				continue
			}
			read, cancel := context.WithTimeout(ctx, machineGoneRead)
			revoked, err := idRevokedAt(read, issuer.RegistryURL, issuer.Domain, issuer.ID)
			cancel()
			switch {
			case err != nil:
				notes[instance.Instance] = machineUnknown
			case revoked:
				notes[instance.Instance] = machineRemoved
			}
		}
	}
	return notes
}

// idRevokedAt reports whether the registry at registryURL holds id, of
// domain, revoked: the status read liveMachineCertificate makes. An ID the
// registry does not hold, or an answer that does not name it, is an error:
// it says nothing of a revocation.
func idRevokedAt(ctx context.Context, registryURL, domain, id string) (bool, error) {
	return idRevokedBy(ctx, agentMachineResolver, registryURL, domain, id)
}

// idRevokedBy is idRevokedAt with the resolver that finds the registry.
func idRevokedBy(ctx context.Context, resolver awid.TXTResolver, registryURL, domain, id string) (bool, error) {
	if registryURL == "" || domain == "" {
		return false, errors.New("no registry is named for the machine")
	}
	registry, err := registrysel.Client(resolver, registryURL)
	if err != nil {
		return false, err
	}
	status := &awid.IDStatusClient{Registry: registry, Route: func(context.Context, string) (string, error) { return registryURL, nil }}
	answer, err := status.FetchIDCertificateStatus(ctx, domain, map[string]any{"v": 1, "domain": domain, "ids": []any{id}})
	if err != nil {
		return false, err
	}
	rows, _ := answer["identities"].([]any)
	for _, raw := range rows {
		if row, _ := raw.(map[string]any); row != nil && row["id"] == id {
			return row["revocation"] != nil, nil
		}
	}
	return false, fmt.Errorf("the registry's answer does not name %s", id)
}

// runFrameworkCapture runs the proved foreground framework with args in dir,
// as runFrameworkIn does, and returns what it printed on each stream and its
// exit code; the error is only for a framework that could not run.
func runFrameworkCapture(ctx context.Context, dir string, args ...string) ([]byte, []byte, int, error) {
	framework, err := foregroundFramework()
	if err != nil {
		return nil, nil, 0, err
	}
	return captureFramework(ctx, framework, dir, nil, args...)
}

// captureFramework is runFrameworkCapture for the framework given, which it
// proves first, with stdin as the command's input.
func captureFramework(ctx context.Context, framework frameworkbundle.Framework, dir string, stdin []byte, args ...string) ([]byte, []byte, int, error) {
	proof, interpreter, err := framework.Prove()
	if err != nil {
		return nil, nil, 0, err
	}
	var stdout, stderr bytes.Buffer
	run := exec.CommandContext(ctx, interpreter.Path, append([]string{proof.Launcher}, args...)...)
	run.Dir, run.Env, run.Stdin, run.Stdout, run.Stderr = dir, os.Environ(), bytes.NewReader(stdin), &stdout, &stderr
	err = run.Run()
	var exited *exec.ExitError
	if errors.As(err, &exited) {
		return stdout.Bytes(), stderr.Bytes(), exited.ExitCode(), nil
	}
	if err != nil {
		return nil, nil, 0, err
	}
	return stdout.Bytes(), stderr.Bytes(), 0, nil
}

// firstPositional is the first argument that is not a flag: the agent a
// start or stop names.
func firstPositional(args []string) string {
	for _, arg := range args {
		if arg != "" && !strings.HasPrefix(arg, "-") {
			return arg
		}
	}
	return ""
}
