//go:build !darwin && !linux

package wakeservice

import "context"

func (s Service) VerifyManagedPID(context.Context, int, string) error {
	return fail(CodeUnsupported, "resident custody needs launchd or systemd")
}

func (s Service) runCustodyManager(context.Context, string, ...string) result {
	return result{err: fail(CodeUnsupported, "resident custody needs launchd or systemd")}
}
