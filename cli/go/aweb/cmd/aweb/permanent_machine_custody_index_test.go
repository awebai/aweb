package main

import (
	"os"
	"testing"
)

// A unit change that fails after its drain began ends that drain: the
// machine owner admits resident custody again and a later change can drain.
// Only a completed change discharges the recorded runs.
func TestMachineCustodyFailedChangeEndsItsDrain(t *testing.T) {
	dir := canonicalDir(t)
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	authorized := func(effect func() error) error { return effect() }
	finish, err := beginMachineCustodyDrain(dir, true, authorized)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := readMachineCustodyAdmission(dir); err == nil {
		t.Fatal("admission crossed a drain in progress")
	}
	if err := finish(false); err != nil {
		t.Fatal(err)
	}
	if _, err := readMachineCustodyAdmission(dir); err != nil {
		t.Fatalf("a failed change left custody admission closed: %v", err)
	}
	finish, err = beginMachineCustodyDrain(dir, false, authorized)
	if err != nil {
		t.Fatalf("a failed change blocked every later drain: %v", err)
	}
	if err := finish(true); err != nil {
		t.Fatal(err)
	}
	if _, err := readMachineCustodyAdmission(dir); err != nil {
		t.Fatal(err)
	}
}
