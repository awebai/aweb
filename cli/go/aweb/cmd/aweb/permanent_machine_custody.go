//go:build darwin || linux

package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/custodypath"
	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/standingwake"
	"github.com/awebai/aw/aweb/internal/wake"
	"golang.org/x/sys/unix"
)

const machineCustodyCompanion = "aweb-resident-custody"

type machineCustodyRequest struct {
	Home string          `json:"home"`
	Run  json.RawMessage `json:"run"`
}

type machineCustodyOwner struct {
	ctx        context.Context
	store      *wake.Store
	pair       frameworkbundle.Proof
	executable string
	owner      machineOwner
	children   map[string]*machineCustodyChild // protected by the machine index lock
}

type machineCustodyChild struct {
	endpoint permanentRunCustody
	pid      int
	done     <-chan struct{}
}

func configureMachineCustody(ctx context.Context, cfg *wake.Config, pair frameworkbundle.Proof) error {
	if os.Getenv(standingwake.EnvVar) != "" {
		return nil
	}
	if _, err := os.Lstat(filepath.Join(pair.Root, machineCustodyCompanion)); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	executable, err := processExecutable(os.Getpid())
	if err != nil {
		return err
	}
	if executable != filepath.Join(filepath.Dir(pair.Root), releaseExecutableName) {
		return nil
	}
	manager, err := bareWakeService()
	if err != nil {
		return err
	}
	if err := manager.VerifyManagedPID(ctx, os.Getpid(), executable); err != nil {
		return err
	}
	adder, err := installedMachineOwner(ctx, &awid.NetTXTResolver{})
	if err != nil {
		return err
	}
	if adder.ended {
		return errors.New("this computer, or the ID of the person who added it, was removed")
	}
	owner := &machineCustodyOwner{
		ctx: ctx, store: cfg.Store, pair: pair, executable: executable, owner: adder,
		children: map[string]*machineCustodyChild{},
	}
	cfg.AttachResidentCustody = owner.attach
	go owner.restore()
	return nil
}

func attachMachineCustody(ctx context.Context, home standinghome.Home, signed standinghome.SignedService,
	run permanentRunRequest, commit func(socket, serviceID string) error) (string, string, error) {
	socket, serviceID, err := attachToMachineUnit(ctx, home, signed, run, commit)
	if err != nil {
		// Where the service is why, the person is told that and what to run.
		if missing := backgroundServiceRuns(ctx); missing != nil {
			return "", "", missing
		}
	}
	return socket, serviceID, err
}

func attachToMachineUnit(ctx context.Context, home standinghome.Home, signed standinghome.SignedService,
	run permanentRunRequest, commit func(socket, serviceID string) error) (string, string, error) {
	if os.Getenv(standingwake.EnvVar) != "" {
		return "", "", errors.New("the machine custody owner uses the default wake store")
	}
	store, err := wakeStore("", false)
	if err != nil || store == nil {
		return "", "", errors.New("the installed machine custody owner is unavailable")
	}
	path := store.SocketPath()
	if err := custodypath.Check(path); err != nil {
		return "", "", err
	}
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", path)
	if err != nil {
		return "", "", err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	_ = conn.SetDeadline(time.Now().Add(55 * time.Second))
	peer, err := foregroundConnectionPeer(conn.(*net.UnixConn))
	if err != nil {
		return "", "", err
	}
	self, err := processExecutable(os.Getpid())
	if err != nil {
		return "", "", err
	}
	actual, err := processExecutable(peer)
	if err != nil || actual != self {
		return "", "", errors.New("the machine unit is from a different installed pair")
	}
	manager, err := bareWakeService()
	if err != nil {
		return "", "", err
	}
	if err := manager.VerifyManagedPID(ctx, peer, self); err != nil {
		return "", "", err
	}
	runBytes, err := json.Marshal(run)
	if err != nil {
		return "", "", err
	}
	payload, err := json.Marshal(machineCustodyRequest{Home: home.Root, Run: runBytes})
	if err != nil {
		return "", "", err
	}
	writer := json.NewEncoder(conn)
	if err := writer.Encode(wake.ControlRequest{Op: wake.OpAttachResidentCustody, CustodyBinding: payload}); err != nil {
		return "", "", err
	}
	reader := bufio.NewReaderSize(conn, seatBindingInputMaxBytes)
	line, err := reader.ReadSlice('\n')
	if err != nil {
		return "", "", err
	}
	var endpoint permanentRunCustody
	if err := json.Unmarshal(line, &endpoint); err != nil || !endpoint.valid() ||
		endpoint.CertificateID != signed.Certificate.CertificateID {
		return "", "", errors.New("the machine unit did not confirm the exact resident attachment")
	}
	if err := commit(endpoint.Socket, endpoint.ServiceID); err != nil {
		return "", "", err
	}
	if err := writer.Encode(true); err != nil {
		return "", "", err
	}
	line, err = reader.ReadSlice('\n')
	if err != nil || string(line) != "true\n" {
		return "", "", errors.New("the machine custody attachment remains unresolved")
	}
	return endpoint.Socket, endpoint.ServiceID, nil
}

func (o *machineCustodyOwner) attach(ctx context.Context, conn net.Conn, reader io.Reader, payload json.RawMessage) error {
	peer, err := foregroundConnectionPeer(conn.(*net.UnixConn))
	if err != nil {
		return err
	}
	actual, err := processExecutable(peer)
	if err != nil || actual != o.executable {
		return errors.New("resident custody requires the exact paired native foreground owner")
	}
	object, err := parseSeatBindingObject(payload, "machine custody request")
	if err != nil {
		return err
	}
	if err := closedMembers(object, "machine custody request", "home", "run"); err != nil {
		return err
	}
	var input machineCustodyRequest
	if err := json.Unmarshal(payload, &input); err != nil {
		return err
	}
	var run permanentRunRequest
	if err := decodePermanentRun(input.Run, &run); err != nil {
		return err
	}
	if err := run.validate(); err != nil {
		return err
	}
	if run.Binding.OwnerDID != o.owner.ID {
		return errors.New("the resident's declared owner differs from the machine owner")
	}
	home, err := standinghome.Resolve("", &input.Home)
	if err != nil {
		return err
	}
	if home.Root != input.Home || home.State != standinghome.StateStanding {
		return errors.New("the machine custody request needs its original standing resident home")
	}
	signed, err := o.verifiedResident(ctx, home, run.Binding)
	if err != nil {
		return err
	}
	unlock, err := machineCustodyIndexLock(o.store.Dir())
	if err != nil {
		return err
	}
	defer unlock()
	index, err := readMachineCustodyAdmission(o.store.Dir())
	if err != nil {
		return err
	}
	previous, exists := index.Runs[run.RunID]
	if exists &&
		(previous.Request != run || previous.ResidentHome != home.Root || previous.Endpoint.CertificateID != signed.Certificate.CertificateID) {
		return errors.New("the retained custody dependency differs from the requested run")
	}
	intent, err := readMachineCustodyIntent(home, run)
	if err != nil || intent.closed() {
		return errors.New("the original run has no open staged custody intent")
	}
	if intent.Custody != nil && (!exists || !previous.matches(*intent.Custody)) {
		return errors.New("the original run's dependency differs from its retained machine locator")
	}
	child, err := o.companion(ctx, home, signed, index)
	if err != nil {
		return err
	}
	writer := json.NewEncoder(conn)
	err = o.owner.whileStanding(func() error {
		if err := signed.RecheckCredentials(home); err != nil {
			return err
		}
		dep, err := machineCustodyLocator(home, run, child, intent.Custody)
		if err != nil {
			return err
		}
		// One entry for each agent, its last run's: the start has ended the
		// others, and what identifies the socket they left was used above.
		for id, other := range index.Runs {
			if other.ResidentHome == home.Root && other.Request.Binding.TeamID == run.Binding.TeamID {
				delete(index.Runs, id)
			}
		}
		index.Runs[run.RunID] = dep
		return writeMachineCustodyIndex(o.store.Dir(), index)
	})
	if err != nil {
		return err
	}
	if err := writer.Encode(child.endpoint); err != nil {
		return err
	}
	var committed bool
	if err := json.NewDecoder(io.LimitReader(reader, 16)).Decode(&committed); err != nil || !committed {
		return errors.New("the foreground custody dependency remains unresolved")
	}
	intent, err = readMachineCustodyIntent(home, run)
	if err != nil || intent.closed() || intent.Custody == nil || *intent.Custody != child.endpoint {
		return errors.New("the original run did not retain its exact custody dependency")
	}
	if err := o.owner.whileStanding(func() error {
		return signed.RecheckCredentials(home)
	}); err != nil {
		return err
	}
	return writer.Encode(true)
}

func (o *machineCustodyOwner) companion(ctx context.Context, home standinghome.Home, signed standinghome.SignedService, index machineCustodyIndex) (*machineCustodyChild, error) {
	key := fmt.Sprintf("%x", sha256.Sum256([]byte(home.Root+"\x00"+signed.Team)))
	if child := o.children[key]; child != nil {
		select {
		case <-child.done:
			delete(o.children, key)
		default:
			if child.endpoint.CertificateID != signed.Certificate.CertificateID {
				return nil, errors.New("the live resident custody holds another certificate")
			}
			return child, child.ready(ctx, home, signed)
		}
	}
	proof, err := frameworkbundle.Verify(frameworkBinding(), o.pair.Launcher)
	if err != nil || proof != o.pair {
		return nil, errors.New("the machine unit's verified framework pair changed")
	}
	helper := filepath.Join(proof.Root, machineCustodyCompanion)
	info, err := os.Lstat(helper)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o100 == 0 {
		return nil, errors.New("the paired resident custody companion is unavailable")
	}
	socket := custodypath.Shorten(filepath.Join(o.store.Dir(), "custody", key+".sock"), 103)
	if err := custodypath.Prepare(socket); err != nil {
		return nil, err
	}
	if err := replaceStoppedCustodySocket(ctx, socket, home, signed, index); err != nil {
		return nil, err
	}
	id, err := awid.GenerateUUID4()
	if err != nil {
		return nil, err
	}
	endpoint := permanentRunCustody{Socket: socket, ServiceID: id, CertificateID: signed.Certificate.CertificateID}
	syscall.ForkLock.RLock()
	fd, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_STREAM, 0)
	if err == nil {
		unix.CloseOnExec(fd[0])
		unix.CloseOnExec(fd[1])
	}
	syscall.ForkLock.RUnlock()
	if err != nil {
		return nil, err
	}
	unit, companion := os.NewFile(uintptr(fd[0]), "custody unit"), os.NewFile(uintptr(fd[1]), "custody companion")
	defer companion.Close()
	cmd := exec.Command(helper)
	cmd.ExtraFiles = []*os.File{companion}
	cmd.Env = os.Environ()
	cmd.Stderr = os.Stderr
	err = o.owner.whileStanding(func() error {
		if err := signed.RecheckCredentials(home); err != nil {
			return err
		}
		return cmd.Start()
	})
	if err != nil {
		_ = unit.Close()
		return nil, err
	}
	_ = companion.Close()
	done := make(chan struct{})
	stop := context.AfterFunc(o.ctx, func() { _ = unit.Close() })
	go func() {
		_ = cmd.Wait()
		stop()
		_ = unit.Close()
		close(done)
	}()
	payload := map[string]string{
		"home": home.Root, "team": signed.Team, "stable_id": signed.Identity.StableID, "did": signed.Identity.DID,
		"address": signed.Identity.Address, "certificate_id": endpoint.CertificateID,
		"registry": signed.Registry, "base": signed.Base, "socket": socket, "service_id": id,
	}
	if err := json.NewEncoder(unit).Encode(payload); err != nil {
		_ = unit.Close()
		return nil, err
	}
	child := &machineCustodyChild{endpoint: endpoint, pid: cmd.Process.Pid, done: done}
	o.children[key] = child
	for {
		err := child.ready(ctx, home, signed)
		if err == nil {
			return child, nil
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-done:
			return nil, fmt.Errorf("the installed resident custody companion exited: %w", err)
		case <-time.After(150 * time.Millisecond):
		}
	}
}

func (c *machineCustodyChild) ready(ctx context.Context, home standinghome.Home, signed standinghome.SignedService) error {
	return checkPermanentCustodyPeer(ctx, permanentResidentSelection{
		Home: home, CustodySocket: c.endpoint.Socket, CustodyServiceID: c.endpoint.ServiceID, CustodyServiceURL: signed.Base,
	}, signed, c.pid)
}

func readMachineCustodyIntent(home standinghome.Home, run permanentRunRequest) (*permanentRunIntent, error) {
	raw, err := readSeatBindingPrivateFileBytes(filepath.Join(home.Root, grantsDir, "permanent-runs", run.RunID+".json"), seatBindingInputMaxBytes)
	if err != nil {
		return nil, err
	}
	var intent permanentRunIntent
	if err := decodePermanentRun(raw, &intent); err != nil || intent.permanentRunRequest != run || intent.checkPhase() != nil {
		return nil, errors.New("the resident's original run intent is unavailable or crossed")
	}
	return &intent, nil
}

func machineCustodyLocator(home standinghome.Home, run permanentRunRequest, child *machineCustodyChild, old *permanentRunCustody) (machineCustodyDependency, error) {
	dev, inode, err := machineCustodySocketID(child.endpoint.Socket)
	locator := machineCustodyDependency{
		ResidentHome: home.Root, Request: run, Endpoint: child.endpoint, Device: dev, Inode: inode,
	}
	if old != nil && *old != child.endpoint {
		if old.Socket != child.endpoint.Socket || old.CertificateID != child.endpoint.CertificateID {
			return locator, errors.New("the restarted custody companion has a different socket or certificate")
		}
		locator.Previous = old
	}
	return locator, err
}

func machineCustodySocketID(path string) (uint64, uint64, error) {
	if err := custodypath.Check(path); err != nil {
		return 0, 0, err
	}
	var stat unix.Stat_t
	if err := unix.Lstat(path, &stat); err != nil {
		return 0, 0, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFSOCK || stat.Uid != uint32(os.Geteuid()) {
		return 0, 0, errors.New("the verified custody endpoint changed")
	}
	return uint64(stat.Dev), uint64(stat.Ino), nil
}

func replaceStoppedCustodySocket(ctx context.Context, path string, home standinghome.Home, signed standinghome.SignedService, index machineCustodyIndex) error {
	dev, inode, err := machineCustodySocketID(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	found := false
	for _, dep := range index.Runs {
		if dep.Endpoint.Socket == path && dep.ResidentHome == home.Root && dep.Request.Binding.TeamID == signed.Team &&
			dep.Endpoint.CertificateID == signed.Certificate.CertificateID && dep.Device == dev && dep.Inode == inode {
			found = true
			break
		}
	}
	if !found {
		return errors.New("the original custody endpoint could not be identified")
	}
	dialer := net.Dialer{Timeout: 500 * time.Millisecond}
	conn, err := dialer.DialContext(ctx, "unix", path)
	if err == nil {
		_ = conn.Close()
		return errors.New("the former custody endpoint still has a listener")
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return err
	}
	currentDev, currentInode, err := machineCustodySocketID(path)
	if err != nil || currentDev != dev || currentInode != inode {
		return errors.New("the former custody endpoint changed during recovery")
	}
	return os.Remove(path)
}

func (o *machineCustodyOwner) verifiedResident(ctx context.Context, home standinghome.Home, binding permanentRunBinding) (standinghome.SignedService, error) {
	authority, err := openPermanentOwnerOf(ctx, "start", ownerInUse{
		actor: o.owner.Selection, check: o.owner.standing,
		retain: func(_ string, effect func() error) error { return o.owner.whileStanding(effect) },
	}, func(string) (standinghome.Home, error) { return home, nil }, attachMachineCustody)
	if err != nil {
		return standinghome.SignedService{}, err
	}
	if authority.actorDID != o.owner.ID {
		return standinghome.SignedService{}, errors.New("the machine custody owner has changed")
	}
	resident, err := authority.lookup(binding.ResidentDID, binding.TeamID)
	if err != nil {
		return standinghome.SignedService{}, err
	}
	_, signed, _, err := authority.currentResident(ctx, resident, binding)
	return signed, err
}

func (o *machineCustodyOwner) restore() {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		index, err := readMachineCustodyIndex(o.store.Dir())
		if err == nil && index.Drain == "" {
			for _, dep := range index.Runs {
				ctx, cancel := context.WithTimeout(o.ctx, 20*time.Second)
				o.restoreDependency(ctx, dep)
				cancel()
			}
		}
		select {
		case <-o.ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (o *machineCustodyOwner) restoreDependency(ctx context.Context, dep machineCustodyDependency) {
	home, err := standinghome.Resolve("", &dep.ResidentHome)
	if err != nil || home.Root != dep.ResidentHome || home.State != standinghome.StateStanding {
		return
	}
	intent, err := lockPermanentRun(home, dep.Request, false)
	if err != nil {
		return
	}
	defer intent.close()
	if intent.closed() || intent.Custody == nil || !dep.matches(*intent.Custody) {
		return
	}
	// A live attachment remains under the unit's authority without opening
	// the network or rewriting the intent on every pass.
	unlock, err := machineCustodyIndexLock(o.store.Dir())
	if err != nil {
		return
	}
	key := fmt.Sprintf("%x", sha256.Sum256([]byte(home.Root+"\x00"+dep.Request.Binding.TeamID)))
	child := o.children[key]
	unlock()
	if child != nil && child.endpoint == *intent.Custody {
		select {
		case <-child.done:
		default:
			return
		}
	}
	signed, err := o.verifiedResident(ctx, home, dep.Request.Binding)
	if err != nil || signed.Certificate.CertificateID != dep.Endpoint.CertificateID {
		return
	}
	unlock, err = machineCustodyIndexLock(o.store.Dir())
	if err != nil {
		return
	}
	defer unlock()
	index, err := readMachineCustodyIndex(o.store.Dir())
	if err != nil || index.Drain != "" {
		return
	}
	current, exists := index.Runs[dep.Request.RunID]
	if !exists || current.Endpoint != dep.Endpoint || current.Request != dep.Request || current.ResidentHome != home.Root ||
		!current.matches(*intent.Custody) {
		return
	}
	child, err = o.companion(ctx, home, signed, index)
	if err != nil {
		return
	}
	_ = o.owner.whileStanding(func() error {
		if err := signed.RecheckCredentials(home); err != nil {
			return err
		}
		next, err := machineCustodyLocator(home, dep.Request, child, intent.Custody)
		if err != nil {
			return err
		}
		index.Runs[dep.Request.RunID] = next
		if err := writeMachineCustodyIndex(o.store.Dir(), index); err != nil {
			return err
		}
		intent.Custody = &child.endpoint
		return intent.save(intent.Phase, intent.GrantID)
	})
}
