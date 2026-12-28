//go:build !darwin && !linux

package main

import (
	"context"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/wake"
)

func configureMachineCustody(context.Context, *wake.Config, frameworkbundle.Proof) error {
	return nil
}

func attachMachineCustody(context.Context, standinghome.Home, standinghome.SignedService,
	permanentRunRequest, func(string, string) error) (string, string, error) {
	return "", "", refuse("permanent_custody_unavailable", "Resident custody needs the installed launchd or systemd machine unit.")
}

type machineCustodyLease struct{ identity string }

func takeMachineCustodyLease(string) (*machineCustodyLease, error) {
	return nil, refuse("permanent_custody_unavailable", "Resident custody needs the installed launchd or systemd machine unit.")
}

func (*machineCustodyLease) release() {}

// No service manager here holds a permanent agent's identity; its start says so.
func computerForPermanentAgents(context.Context, awid.TXTResolver, []string) error { return nil }
