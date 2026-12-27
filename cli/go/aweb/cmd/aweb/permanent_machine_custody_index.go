package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/localcustody"
	"github.com/awebai/aw/aweb/internal/pathpreflight"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

const machineCustodyIndexLimit = 1024 * 1024
const machineCustodyIndexMarker = "aweb-machine-custody-v1\n"
const machineCustodyDrainLeaseFile = "machine-custody.drain"

// selectedMachineCustodyOwner is the person who added this computer where they
// are the one selected: only they end what its background service holds.
func selectedMachineCustodyOwner(ctx context.Context) (personlocal.Selection, error) {
	machine, err := machineHomePath()
	if err != nil {
		return personlocal.Selection{}, err
	}
	actor, err := personlocal.Selected()
	if err != nil {
		return personlocal.Selection{}, err
	}
	if _, err := addedMachine(ctx, machine, actor.ID, &awid.NetTXTResolver{}); err != nil {
		return personlocal.Selection{}, err
	}
	return actor, nil
}

// This index locates dependencies for the unit. Their phases and release
// remain in the original resident run intent.
type machineCustodyDependency struct {
	ResidentHome string               `json:"resident_home"`
	Request      permanentRunRequest  `json:"request"`
	Endpoint     permanentRunCustody  `json:"endpoint"`
	Previous     *permanentRunCustody `json:"previous,omitempty"`
	Device       uint64               `json:"device"`
	Inode        uint64               `json:"inode"`
}

type machineCustodyIndex struct {
	Version int    `json:"version"`
	Drain   string `json:"drain,omitempty"`
	// DrainOwner is the person who added the computer when Drain was recorded:
	// a drain whose process is gone is taken over for that person alone.
	DrainOwner string `json:"drain_owner,omitempty"`
	// DrainLease is the device and inode of the lease file the recording
	// process locked.
	DrainLease string                              `json:"drain_lease,omitempty"`
	Runs       map[string]machineCustodyDependency `json:"runs"`
}

func machineCustodyIndexLock(dir string) (func(), error) {
	if err := localcustody.Check(dir, true); err != nil {
		return nil, err
	}
	path := filepath.Join(dir, "machine-custody.lock")
	if err := pathpreflight.PreflightFile(path, "machine custody lock", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return nil, err
	}
	lock, err := awconfig.TryLockExclusive(path)
	if err != nil {
		return nil, fmt.Errorf("lock the installed custody owner: %w", err)
	}
	return func() { _ = lock.Close() }, nil
}

func readMachineCustodyIndex(dir string) (machineCustodyIndex, error) {
	var index machineCustodyIndex
	if err := checkMachineCustodyIndexMarker(dir); err != nil {
		return index, err
	}
	path := filepath.Join(dir, "machine-custody.json")
	raw, err := readSeatBindingPrivateFileBytes(path, machineCustodyIndexLimit)
	if err != nil {
		return index, err
	}
	if err := json.Unmarshal(raw, &index); err != nil || index.Version != 1 || index.Runs == nil ||
		(index.Drain != "" && !permanentRunUUID.MatchString(index.Drain)) ||
		(index.DrainOwner != "" && (index.Drain == "" || !strings.HasPrefix(index.DrainOwner, "did:aw:"))) ||
		(index.DrainLease != "" && (index.Drain == "" || !machineCustodyLeaseIdentity.MatchString(index.DrainLease))) {
		return index, errors.New("the original machine custody index is invalid")
	}
	canonical, err := json.Marshal(index)
	if err != nil || !bytes.Equal(raw, append(canonical, '\n')) {
		return index, errors.New("the original machine custody index is ambiguous")
	}
	for id, dep := range index.Runs {
		if id != dep.Request.RunID || dep.Request.validate() != nil || !dep.Endpoint.valid() ||
			dep.Inode == 0 || !filepath.IsAbs(dep.ResidentHome) || filepath.Clean(dep.ResidentHome) != dep.ResidentHome {
			return index, errors.New("the original machine custody index has an invalid dependency")
		}
		if dep.Previous != nil && (!dep.Previous.valid() || dep.Previous.Socket != dep.Endpoint.Socket ||
			dep.Previous.CertificateID != dep.Endpoint.CertificateID) {
			return index, errors.New("the original machine custody index has a crossed prior endpoint")
		}
	}
	return index, nil
}

// machineCustodyDrainKept is the next step for a drain no command may take
// over. Editing the index by hand is not one: a partial edit leaves it
// invalid and loses the record of what happened.
func machineCustodyDrainKept(dir string) string {
	return fmt.Sprintf("leave %s and %s exactly as they are, as the record of the interrupted change, and have the machine owner reconcile them", filepath.Join(dir, "machine-custody.json"), filepath.Join(dir, machineCustodyDrainLeaseFile))
}

var machineCustodyLeaseIdentity = regexp.MustCompile(`^[0-9]+:[0-9]+$`)

// machineCustodyDrainRecorded reports whether a drain is recorded in the
// store's index; a store with no index has none.
func machineCustodyDrainRecorded(dir string) (bool, error) {
	if _, err := os.Lstat(filepath.Join(dir, "machine-custody.json")); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	index, err := readMachineCustodyIndex(dir)
	if err != nil {
		return false, err
	}
	return index.Drain != "", nil
}

func readMachineCustodyAdmission(dir string) (machineCustodyIndex, error) {
	index, err := readMachineCustodyIndex(dir)
	if err == nil && index.Drain != "" {
		err = errors.New("the installed machine owner is draining resident custody")
	}
	return index, err
}

func checkMachineCustodyIndexMarker(dir string) error {
	marker, err := readSeatBindingPrivateFileBytes(filepath.Join(dir, "machine-custody.initialized"), 128)
	if err != nil {
		return err
	}
	if string(marker) != machineCustodyIndexMarker {
		return errors.New("the original machine custody index marker is invalid")
	}
	return nil
}

func initializeMachineCustodyIndex(dir string) error {
	if _, err := os.Lstat(filepath.Join(dir, "machine-custody.json")); !errors.Is(err, os.ErrNotExist) {
		return errors.New("cannot recreate the marker of a previously initialized custody index")
	}
	return atomicfile.WriteExclusive(filepath.Join(dir, "machine-custody.initialized"), []byte(machineCustodyIndexMarker), 0o600)
}

func writeMachineCustodyIndex(dir string, index machineCustodyIndex) error {
	raw, err := json.Marshal(index)
	if err != nil {
		return err
	}
	if len(raw)+1 > machineCustodyIndexLimit {
		return errors.New("the original machine custody index is full")
	}
	writer := atomicfile.Options{Mode: 0o600, ParentMode: 0o700}
	return writer.Write(filepath.Join(dir, "machine-custody.json"), append(raw, '\n'))
}

func (dep machineCustodyDependency) closed() error {
	home, err := standinghome.Resolve("", &dep.ResidentHome)
	if err != nil || home.Root != dep.ResidentHome || home.State != standinghome.StateStanding {
		return errors.New("the original custody resident is unavailable")
	}
	intent, err := lockPermanentRun(home, dep.Request, false)
	if err != nil {
		return err
	}
	defer intent.close()
	if intent.Custody != nil && !dep.matches(*intent.Custody) {
		return errors.New("the original run has a different custody reference")
	}
	if !intent.closed() {
		return errors.New("the original run still depends on custody")
	}
	return nil
}

func (dep machineCustodyDependency) matches(ref permanentRunCustody) bool {
	return ref == dep.Endpoint || dep.Previous != nil && ref == *dep.Previous
}

// Fence the management action before reading any run lock. The persisted
// fence survives a lost reply from the underlying service manager.
//
// The drain lease is taken first and released last, after the drain this
// process recorded is cleared. A drain recorded beside a free lease is one
// whose process is gone: it is taken over for the same owner, and no other. A
// takeover discharges nothing, and while a run still depends on custody the
// earlier drain stays recorded, keeping admission refused.
func beginMachineCustodyDrain(dir string, initialize bool, owner string, authorize func(func() error) error) (func(bool) error, error) {
	return beginConfirmedMachineCustodyDrain(dir, initialize, false, owner, authorize, nil)
}

// beginConfirmedMachineCustodyDrain is beginMachineCustodyDrain with a
// confirm step run under the lease, after the index is read and the owner
// checked, before anything is written. It is told whether an earlier drain is
// recorded; its error ends the attempt with the index untouched.
//
// With keepRuns the unit is changed for another that serves the same runs, as
// a restart of it does: no run has to be over, and the recorded runs stay, by
// which the new unit restores their custody and knows the sockets of the old.
func beginConfirmedMachineCustodyDrain(dir string, initialize, keepRuns bool, owner string, authorize func(func() error) error, confirm func(bool) error) (func(bool) error, error) {
	if !strings.HasPrefix(owner, "did:aw:") {
		return nil, errors.New("the machine custody drain needs its selected machine owner")
	}
	lease, err := takeMachineCustodyLease(dir)
	if err != nil {
		return nil, err
	}
	unlock, err := machineCustodyIndexLock(dir)
	if err != nil {
		lease.release()
		return nil, err
	}
	index, err := readMachineCustodyIndex(dir)
	firstUse := initialize && errors.Is(err, os.ErrNotExist) && errors.Is(checkMachineCustodyIndexMarker(dir), os.ErrNotExist)
	if err != nil && !firstUse {
		unlock()
		lease.release()
		return nil, err
	}
	if index.Drain != "" {
		refusal := ""
		switch {
		case index.DrainOwner == "":
			refusal = fmt.Sprintf("an earlier machine custody drain has no recorded owner and cannot be taken over, so resident custody stays unavailable on this machine: %s", machineCustodyDrainKept(dir))
		case index.DrainOwner != owner:
			refusal = "an earlier machine custody drain belongs to another machine owner"
		case index.DrainLease != lease.identity:
			// The lock the recording process held was on another file: a
			// free lock on this one does not show that process is gone.
			refusal = fmt.Sprintf("the lease of an earlier machine custody drain was replaced, so its process cannot be shown to have ended and resident custody stays unavailable on this machine: %s", machineCustodyDrainKept(dir))
		}
		if refusal != "" {
			unlock()
			lease.release()
			return nil, errors.New(refusal)
		}
		// The earlier drain already fences admission. While a run still
		// depends on custody it stays exactly as recorded: a takeover never
		// leaves a drain of its own behind a released lease.
		unlock()
		if confirm != nil {
			if err := confirm(true); err != nil {
				lease.release()
				return nil, err
			}
		}
		for id, dep := range index.Runs {
			if keepRuns {
				break
			}
			if err := dep.closed(); err != nil {
				lease.release()
				return nil, fmt.Errorf("resident custody remains in use by run %s: %w; the earlier machine custody drain stays recorded until a change completes", id, err)
			}
		}
		if unlock, err = machineCustodyIndexLock(dir); err != nil {
			lease.release()
			return nil, err
		}
		earlier := index.Drain
		if index, err = readMachineCustodyIndex(dir); err != nil || index.Drain != earlier {
			unlock()
			lease.release()
			return nil, errors.Join(errors.New("the installed custody drain changed"), err)
		}
	}
	if index.Drain == "" && confirm != nil {
		if err := confirm(false); err != nil {
			unlock()
			lease.release()
			return nil, err
		}
	}
	err = authorize(func() error {
		if firstUse {
			if err := initializeMachineCustodyIndex(dir); err != nil {
				return err
			}
			index = machineCustodyIndex{Version: 1, Runs: map[string]machineCustodyDependency{}}
		}
		token, err := awid.GenerateUUID4()
		if err != nil {
			return err
		}
		index.Drain, index.DrainOwner, index.DrainLease = token, owner, lease.identity
		return writeMachineCustodyIndex(dir, index)
	})
	unlock()
	if err != nil {
		lease.release()
		return nil, err
	}
	// A change that did not complete still ends its drain, keeping the
	// recorded runs: otherwise admission and every later change would stay
	// refused with nothing to resolve them. The lease goes only once the
	// drain it covered is cleared.
	finish := func(completed bool) error {
		if err := finishMachineCustodyDrain(dir, index.Drain, completed && !keepRuns); err != nil {
			return err
		}
		lease.release()
		return nil
	}
	for id, dep := range index.Runs {
		if keepRuns {
			break
		}
		if err := dep.closed(); err != nil {
			inUse := fmt.Errorf("resident custody remains in use by run %s: %w", id, err)
			if err := finishMachineCustodyDrain(dir, index.Drain, false); err != nil {
				return nil, errors.Join(inUse, err)
			}
			lease.release()
			return nil, inUse
		}
	}
	return finish, nil
}

func finishMachineCustodyDrain(dir, drain string, clear bool) error {
	unlock, err := machineCustodyIndexLock(dir)
	if err != nil {
		return err
	}
	defer unlock()
	index, err := readMachineCustodyIndex(dir)
	if err != nil {
		return err
	}
	if index.Drain != drain {
		return errors.New("the installed custody drain changed")
	}
	index.Drain, index.DrainOwner, index.DrainLease = "", "", ""
	if clear {
		index.Runs = map[string]machineCustodyDependency{}
	}
	return writeMachineCustodyIndex(dir, index)
}
