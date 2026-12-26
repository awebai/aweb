package wake

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	awid "github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"github.com/awebai/aw/aweb/internal/wake/session"
	"github.com/awebai/aw/aweb/run"
)

// Defaults from docs/terminal-wake-broker.md §4, and the two bounds the note
// leaves to the implementation.
const (
	// DefaultMaxStreams is the accepted configurable initial bound, not a
	// measured one. Registrations beyond it are reported in status, never
	// silently dropped (§4).
	DefaultMaxStreams = 128

	// Deprecated compatibility defaults. Terminal delivery no longer coalesces
	// or waits between inputs; Config still accepts these legacy fields.
	DefaultCoalesce  = 2 * time.Second
	DefaultRateLimit = 30 * time.Second

	// DefaultPollInterval controls broker status persistence.
	DefaultPollInterval = 2 * time.Second

	// Deprecated compatibility default. The broker runs no periodic inspect of
	// an idle instance: the instance's channel-core child reports `stopped`,
	// and its runner then marks the instance inactive. Config still accepts
	// the field.
	DefaultIdleProbe = 30 * time.Second

	// Deprecated compatibility default. The broker does not expire
	// registrations; Config still accepts the field.
	DefaultPendingExpiry = 30 * time.Minute

	// DefaultReconcile is how often the daemon re-reads registry.d, so a
	// registration written by the socket fallback while the daemon was busy is
	// picked up without a restart.
	DefaultReconcile         = 10 * time.Second
	DefaultHeartbeatInterval = 5 * time.Minute
)

// Config configures a Broker.
type Config struct {
	Store                 *Store
	Session               session.Client
	ChannelCore           *ChannelCoreRunner
	AttachResidentCustody ResidentCustodyControl

	// OpenStream builds the event stream source for one identity home. It is
	// injected so the broker can be tested with no server and no credentials,
	// and so credential resolution stays in cmd/aw where it already lives.
	// The broker calls it when it creates a stream and, unless ReloadStream is
	// set, again before each retry of a refused one; anything it waits on must
	// end with ctx.
	OpenStream func(ctx context.Context, identityHome, teamID string) (run.EventStreamOpener, error)
	// ReloadStream, when set, is what the broker calls in place of OpenStream
	// before each retry of a refused stream. It reads the same identity home
	// again, and may do what only a refused stream needs, such as looking for
	// the server mount that answers; anything it waits on must end with ctx.
	ReloadStream func(ctx context.Context, identityHome, teamID string) (run.EventStreamOpener, error)
	// OpenCursorStream supplies both modes for the native broker. The worker's
	// hello determines whether to resume or open without an after parameter.
	OpenCursorStream func(ctx context.Context, identityHome, teamID string) (CursorStream, error)
	// Heartbeat uses the same explicit identity/team selection as OpenStream.
	// The runner calls it only after this tick's fresh inspect says present.
	Heartbeat         func(ctx context.Context, identityHome, teamID string) error
	HeartbeatInterval time.Duration

	MaxStreams    int
	Coalesce      time.Duration // Deprecated: ignored.
	RateLimit     time.Duration // Deprecated: ignored.
	PollInterval  time.Duration
	IdleProbe     time.Duration // Deprecated: ignored.
	PendingExpiry time.Duration // Deprecated: ignored.
	Reconcile     time.Duration
	// StreamPolicy supplies the timer and random source of the streams'
	// reconnect policy (docs/event-stream-client-policy.md); its clock
	// defaults to Now.
	StreamPolicy run.StreamPolicyConfig

	// Version and Commit identify the daemon's own build. They are reported in
	// Status so readers see the running daemon, not the CLI asking.
	Version string
	Commit  string

	// PinStorePath is the trust pin store the delivery workers read and
	// write; the broker's caller names it.
	PinStorePath string
	// AcceptRegistration judges a stored registration document by the
	// client's standing rules. RegisterExclusive answers an existing
	// registration as held only when this accepts it, and refuses when it is
	// not set.
	AcceptRegistration func(data []byte) error

	// Framework is the bound framework the broker's caller proved at the
	// managed start, which each delivery worker start proves again.
	Framework frameworkbundle.Framework

	Now func() time.Time
	Log func(string, ...any)
}

func (c *Config) applyDefaults() {
	if c.HeartbeatInterval <= 0 {
		c.HeartbeatInterval = DefaultHeartbeatInterval
	}
	if c.MaxStreams <= 0 {
		c.MaxStreams = DefaultMaxStreams
	}
	if c.PollInterval <= 0 {
		c.PollInterval = DefaultPollInterval
	}
	if c.IdleProbe <= 0 {
		c.IdleProbe = DefaultIdleProbe
	}
	if c.PendingExpiry <= 0 {
		c.PendingExpiry = DefaultPendingExpiry
	}
	if c.Reconcile <= 0 {
		c.Reconcile = DefaultReconcile
	}
	if c.Now == nil {
		c.Now = func() time.Time { return time.Now().UTC() }
	}
	if c.Log == nil {
		c.Log = func(string, ...any) {}
	}
}

// Broker is the host daemon: one reconnecting stream per registered identity
// home, one runner per registered instance home.
type Broker struct {
	cfg Config

	// passMu serializes disk sweeps, not controls. reconcileMu protects one
	// home mutation at a time, including durable writes and runner stop/delete.
	passMu      sync.Mutex
	reconcileMu sync.Mutex
	// Only lives for the current sweep. Controls invalidate that home's old
	// snapshot entry; no revisions or tombstones survive the pass.
	reconcileChanged map[string]bool

	mu        sync.Mutex
	streams   map[string]*streamRunner
	instances map[string]*instanceRunner
	// overBound holds identity homes refused a stream by MaxStreams.
	overBound map[string]struct{}
	// registrationFaults are the registry files the last sweep skipped.
	registrationFaults []RegistrationFault
	// keyHolder is the key holder's last report, nil until it reports.
	keyHolder *KeyHolderStatus
	// machineActs is the machine act loop's last report, nil until it
	// reports.
	machineActs *MachineActsStatus
	agentStates []AgentStatesStatus

	ctx context.Context
}

// NewBroker builds a Broker. Store and Session are required.
func NewBroker(cfg Config) (*Broker, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("wake: store is required")
	}
	if cfg.Session == nil {
		return nil, fmt.Errorf("wake: session client is required")
	}
	cfg.applyDefaults()
	return &Broker{
		cfg:       cfg,
		streams:   map[string]*streamRunner{},
		instances: map[string]*instanceRunner{},
		overBound: map[string]struct{}{},
	}, nil
}

// Run reconciles the registration files and serves until ctx is cancelled.
// It is safe to start at any time: all state is on disk and there is no cursor.
func (b *Broker) Run(ctx context.Context) error {
	b.mu.Lock()
	b.ctx = ctx
	b.mu.Unlock()
	b.Reconcile()
	b.startReconciledRunners(ctx)
	b.writeStatus()

	reconcile := time.NewTicker(b.cfg.Reconcile)
	defer reconcile.Stop()
	status := time.NewTicker(b.cfg.PollInterval)
	defer status.Stop()
	var ears *hearing
	if claims, ok := b.cfg.Session.(waitingClaims); ok {
		ears = newHearing(claims, b.cfg.Log, time.Now)
	}

	for {
		select {
		case <-ctx.Done():
			b.shutdown()
			return nil
		case <-reconcile.C:
			b.Reconcile()
		case <-status.C:
			b.writeStatus()
			if ears != nil {
				ears.look(ctx, b.Status().Instances)
			}
		}
	}
}

func (b *Broker) runningContext() context.Context {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.ctx
}

func (b *Broker) startReconciledRunners(ctx context.Context) {
	b.mu.Lock()
	streams := make([]*streamRunner, 0, len(b.streams))
	for _, s := range b.streams {
		streams = append(streams, s)
	}
	instances := make([]*instanceRunner, 0, len(b.instances))
	for _, r := range b.instances {
		instances = append(instances, r)
	}
	b.mu.Unlock()
	for _, s := range streams {
		s.start(ctx)
	}
	for _, r := range instances {
		r.start(ctx)
	}
}

func (b *Broker) shutdown() {
	b.mu.Lock()
	streams := make([]*streamRunner, 0, len(b.streams))
	for _, s := range b.streams {
		streams = append(streams, s)
	}
	instances := make([]*instanceRunner, 0, len(b.instances))
	for _, r := range b.instances {
		instances = append(instances, r)
	}
	b.streams = map[string]*streamRunner{}
	b.instances = map[string]*instanceRunner{}
	b.mu.Unlock()

	for _, r := range instances {
		r.stop()
	}
	for _, s := range streams {
		s.stop()
	}
	b.writeStatus()
}

// Reconcile brings the running set in line with registry.d. It is called on
// start and on a timer. Socket controls apply only their own home.
func (b *Broker) Reconcile() {
	b.passMu.Lock()
	defer b.passMu.Unlock()
	b.reconcileMu.Lock()
	b.reconcileChanged = map[string]bool{}
	b.reconcileMu.Unlock()
	defer func() {
		b.reconcileMu.Lock()
		b.reconcileChanged = nil
		b.reconcileMu.Unlock()
	}()

	// Reading and normalizing every durable registration can be slow. Controls
	// need only their own apply lock, not this whole disk snapshot.
	registrations, faults, err := b.cfg.Store.ListRegistrationsWithFaults()
	if err != nil {
		b.cfg.Log("reconcile failed err=%v", err)
		return
	}
	b.mu.Lock()
	b.registrationFaults = faults
	b.mu.Unlock()
	seen := map[string]bool{}
	bindingOwners := map[string]string{}
	for _, fault := range faults {
		b.cfg.Log("registration unreadable path=%s err=%s (skipped)", fault.Path, fault.Error)
		// A home whose own file became unreadable keeps its last-good runner.
		b.mu.Lock()
		runner, ok := b.instances[registrationFileKey(fault.Path)]
		b.mu.Unlock()
		if ok {
			seen[runner.home()] = true
			runner.recordRegistrationError(errors.New(fault.Error))
			claimRetainedBindings(bindingOwners, runner)
		}
	}
	for _, reg := range registrations {
		canonical, err := CanonicalHome(reg.Home)
		if err != nil {
			b.cfg.Log("registration refused home=%q err=%v", reg.Home, err)
			continue
		}
		reg.Home = canonical
		seen[canonical] = true
		validationErr := reg.Validate()
		b.reconcileMu.Lock()
		if b.reconcileChanged[canonical] {
			b.reconcileMu.Unlock()
			continue
		}
		if validationErr != nil {
			// A failed read/validation retains the last-good running home.
			if runner, ok := b.instanceRunner(canonical); ok {
				runner.recordRegistrationError(validationErr)
				claimRetainedBindings(bindingOwners, runner)
			}
			b.cfg.Log("registration refused home=%s err=%v (retained for retry)", canonical, validationErr)
			b.reconcileMu.Unlock()
			continue
		}
		// A control may have removed or replaced an owner since the snapshot.
		// Its accepted bindings take precedence over that stale ownership view.
		for key, owner := range bindingOwners {
			if b.reconcileChanged[owner] {
				delete(bindingOwners, key)
			}
		}
		for home := range b.reconcileChanged {
			if runner, ok := b.instanceRunner(home); ok {
				for _, binding := range runner.registrationSnapshot().ReceiveBindings() {
					key, _ := bindingKey(binding.IdentityHome, binding.TeamID)
					bindingOwners[key] = home
				}
				for _, binding := range runner.pendingReceiveBindings() {
					key, _ := bindingKey(binding.IdentityHome, binding.TeamID)
					bindingOwners[key] = home
				}
			}
		}
		conflictHome := ""
		for _, binding := range reg.ReceiveBindings() {
			key, _ := bindingKey(binding.IdentityHome, binding.TeamID)
			if owner := bindingOwners[key]; owner != "" && owner != reg.Home {
				conflictHome = owner
				break
			}
		}
		b.applyRegistrationLocked(reg, conflictHome)
		if conflictHome == "" {
			for _, binding := range reg.ReceiveBindings() {
				key, _ := bindingKey(binding.IdentityHome, binding.TeamID)
				bindingOwners[key] = reg.Home
			}
		}
		b.reconcileMu.Unlock()
	}

	b.mu.Lock()
	candidates := make([]*instanceRunner, 0, len(b.instances))
	for _, runner := range b.instances {
		candidates = append(candidates, runner)
	}
	b.mu.Unlock()
	for _, runner := range candidates {
		home := runner.home()
		b.reconcileMu.Lock()
		if !seen[home] && !b.reconcileChanged[home] {
			b.mu.Lock()
			delete(b.instances, HomeKey(home))
			b.mu.Unlock()
			b.cfg.Log("deregistered home=%s", home)
			runner.stop()
		}
		b.reconcileMu.Unlock()
	}
	b.pruneStreams()
}

// claimRetainedBindings records the bindings of a runner kept on its last-good
// registration as owned by it, so a later registration of the same binding is
// still refused. A runner that is itself refused claims nothing.
func claimRetainedBindings(bindingOwners map[string]string, runner *instanceRunner) {
	if runner.currentConflictHome() != "" {
		return
	}
	bindings := append(runner.registrationSnapshot().ReceiveBindings(), runner.pendingReceiveBindings()...)
	for _, binding := range bindings {
		key, err := bindingKey(binding.IdentityHome, binding.TeamID)
		if err != nil {
			continue
		}
		if _, owned := bindingOwners[key]; !owned {
			bindingOwners[key] = runner.home()
		}
	}
}

// applyRegistrationLocked applies just one accepted home, never a disk sweep.
func (b *Broker) applyRegistrationLocked(reg Registration, conflictHome string) {
	if runner, ok := b.instanceRunner(reg.Home); ok {
		pending := runner.updateRegistration(reg)
		runner.setConflictHome(conflictHome)
		if conflictHome == "" && !pending {
			// Release replaced bindings before admission, including at the cap.
			b.pruneStreamsLocked()
			b.admitRunnerStreams(runner)
		}
	} else {
		b.startInstance(reg, conflictHome)
	}
	if conflictHome != "" {
		b.cfg.Log("registration conflict home=%s winner=%s", reg.Home, conflictHome)
	}
}

func (b *Broker) registrationChangedLocked(home string) {
	if b.reconcileChanged != nil {
		b.reconcileChanged[home] = true
	}
}

func (b *Broker) startInstance(reg Registration, conflictHome string) *instanceRunner {
	state, err := b.cfg.Store.LoadInstance(reg.Home)
	if err != nil {
		b.cfg.Log("state unreadable home=%s err=%v", reg.Home, err)
		state = InstanceState{Home: reg.Home}
	}
	state.Home = reg.Home

	runner := newInstanceRunner(b, reg, state)
	runner.setConflictHome(conflictHome)
	b.mu.Lock()
	b.instances[HomeKey(reg.Home)] = runner
	b.mu.Unlock()

	bindings := reg.ReceiveBindings()
	admittedCount := 0
	if conflictHome == "" {
		for _, binding := range bindings {
			admitted := b.ensureStream(binding)
			runner.setStreamAdmitted(binding, admitted)
			if admitted {
				admittedCount++
			}
		}
	}
	b.cfg.Log("registered home=%s identity_home=%s receive_identities=%d backend=%s delivery=%s runtime_delivery=%s streams_admitted=%d",
		reg.Home, reg.IdentityHome, len(bindings), orDash(reg.Backend), reg.Delivery, orDash(reg.RuntimeDelivery), admittedCount)
	if ctx := b.runningContext(); ctx != nil {
		runner.start(ctx)
	}
	return runner
}

func (b *Broker) admitRunnerStreams(runner *instanceRunner) {
	for _, binding := range runner.receiveBindings() {
		runner.setStreamAdmitted(binding, b.ensureStream(binding))
	}
}

func orDash(s string) string {
	if strings.TrimSpace(s) == "" {
		return "-"
	}
	return s
}

// ensureStream opens the identity's stream if it is not already open and the
// stream bound allows it. It reports whether the identity is admitted: it has
// a stream and the server is not refusing it. A refused stream keeps its slot
// and its retries; it is reported as refused, never as admitted.
//
// Reconcile calls this for every binding on its timer, so it is not an
// explicit request for the stream: a quarantined stream keeps its pace. An
// explicit request is a registration (Register), which calls requestStreams.
func (b *Broker) ensureStream(binding ReceiveIdentity) bool {
	key, err := bindingKey(binding.IdentityHome, binding.TeamID)
	if err != nil || strings.TrimSpace(binding.IdentityHome) == "" {
		return false
	}
	teamID := binding.TeamID
	b.mu.Lock()
	if existing, ok := b.streams[key]; ok {
		b.mu.Unlock()
		return !existing.refused()
	}
	if len(b.streams) >= b.cfg.MaxStreams {
		b.overBound[key] = struct{}{}
		b.mu.Unlock()
		b.cfg.Log("stream bound reached identity_home=%s team=%s max_streams=%d (registration kept and reported in status)", binding.IdentityHome, teamID, b.cfg.MaxStreams)
		return false
	}
	b.mu.Unlock()

	if b.cfg.OpenStream == nil && b.cfg.OpenCursorStream == nil {
		return false
	}
	ctx := b.runningContext()
	if ctx == nil {
		ctx = context.Background()
	}
	identityHome := binding.IdentityHome
	var runner *streamRunner
	open := func(ctx context.Context, reload bool) (run.EventStreamOpener, error) {
		if b.cfg.OpenCursorStream != nil {
			source, err := b.cfg.OpenCursorStream(ctx, identityHome, teamID)
			if err != nil {
				return nil, err
			}
			return func(attemptCtx context.Context, deadline time.Time) (awid.EventSource, error) {
				if !cursorTargetsReady(b.streamTargets(key)) {
					return source.Open(attemptCtx, deadline, nil)
				}
				file := wakeCursorFile(b.cfg.Store.Dir(), identityHome, source)
				next, err := newWakeCursorAttempt(attemptCtx, file, func() {
					runner.requestSnapshot(snapshotBackoffMin)
				}, b.cfg.Log)
				if err != nil {
					return nil, err
				}
				runner.cursorAttempt = next
				return source.Open(attemptCtx, deadline, &next.last)
			}, nil
		}
		reopen := b.cfg.OpenStream
		if reload && b.cfg.ReloadStream != nil {
			reopen = b.cfg.ReloadStream
		}
		return reopen(ctx, identityHome, teamID)
	}
	opener, err := open(ctx, false)
	if err != nil {
		b.cfg.Log("stream unavailable identity_home=%s team=%s err=%v", identityHome, teamID, err)
		return false
	}
	runner = newStreamRunner(key, identityHome, teamID, opener, func(ctx context.Context) (run.EventStreamOpener, error) {
		return open(ctx, true)
	}, func(ev awid.AgentEvent) {
		b.dispatchStreamWithCursor(key, ev, runner.cursorAttempt)
	}, b.cfg.Log, b.cfg.Now, b.cfg.StreamPolicy)

	b.mu.Lock()
	if existing, ok := b.streams[key]; ok {
		b.mu.Unlock()
		return !existing.refused()
	}
	b.streams[key] = runner
	delete(b.overBound, key)
	b.mu.Unlock()
	if running := b.runningContext(); running != nil {
		runner.start(running)
	}
	return true
}

// requestStreams is the explicit request a registration makes for its
// identities' streams: one that is quarantined retries at once and, if refused
// again, continues from the 1-minute delay.
func (b *Broker) requestStreams(reg Registration) {
	for _, binding := range reg.ReceiveBindings() {
		key, err := bindingKey(binding.IdentityHome, binding.TeamID)
		if err != nil {
			continue
		}
		b.mu.Lock()
		stream := b.streams[key]
		b.mu.Unlock()
		if stream != nil {
			stream.requestNow()
		}
	}
}

// pruneStreams stops streams no registration needs any more.
func (b *Broker) pruneStreams() {
	b.reconcileMu.Lock()
	b.pruneStreamsLocked()
	b.reconcileMu.Unlock()
	b.retryPendingStreams()
}

func (b *Broker) pruneStreamsLocked() {
	needed := map[string]struct{}{}
	b.mu.Lock()
	for _, runner := range b.instances {
		for _, binding := range runner.receiveBindings() {
			if key, err := bindingKey(binding.IdentityHome, binding.TeamID); err == nil {
				needed[key] = struct{}{}
			}
		}
		for _, binding := range runner.pendingReceiveBindings() {
			if key, err := bindingKey(binding.IdentityHome, binding.TeamID); err == nil {
				needed[key] = struct{}{}
			}
		}
	}
	orphans := []*streamRunner{}
	for identityHome, runner := range b.streams {
		if _, ok := needed[identityHome]; !ok {
			orphans = append(orphans, runner)
			delete(b.streams, identityHome)
		}
	}
	for identityHome := range b.overBound {
		if _, ok := needed[identityHome]; !ok {
			delete(b.overBound, identityHome)
		}
	}
	b.mu.Unlock()
	for _, runner := range orphans {
		runner.stop()
	}
}

func (b *Broker) retryPendingStreams() {
	// A freed slot may now admit a registration that was over the bound.
	b.mu.Lock()
	pending := make([]*instanceRunner, 0)
	for _, runner := range b.instances {
		for _, binding := range runner.receiveBindings() {
			if !runner.streamAdmitted(binding) {
				pending = append(pending, runner)
				break
			}
		}
	}
	b.mu.Unlock()
	for _, runner := range pending {
		b.admitCurrentRunnerStreams(runner)
	}
}

// Deferred admission must not recreate streams for a removed/replaced runner.
func (b *Broker) admitCurrentRunnerStreams(runner *instanceRunner) {
	b.reconcileMu.Lock()
	defer b.reconcileMu.Unlock()
	if current, ok := b.instanceRunner(runner.home()); ok && current == runner && !runner.hasPendingRegistration() && runner.snapshot().ConflictHome == "" {
		b.admitRunnerStreams(runner)
	}
}

type dispatchTarget struct {
	runner     *instanceRunner
	binding    ReceiveIdentity
	generation int
}

func (b *Broker) streamTargets(key string) []dispatchTarget {
	b.mu.Lock()
	defer b.mu.Unlock()
	var targets []dispatchTarget
	for _, runner := range b.instances {
		if binding, generation, ok := runner.bindingForStreamKey(key); ok {
			targets = append(targets, dispatchTarget{runner: runner, binding: binding, generation: generation})
		}
	}
	return targets
}

func cursorTargetsReady(targets []dispatchTarget) bool {
	if len(targets) == 0 {
		return false
	}
	for _, target := range targets {
		if !target.runner.cursorReady(target.generation) {
			return false
		}
	}
	return true
}

func (b *Broker) dispatchStream(key string, ev awid.AgentEvent) {
	b.dispatchStreamWithCursor(key, ev, nil)
}

func (b *Broker) dispatchStreamWithCursor(key string, ev awid.AgentEvent, attempt *wakeCursorAttempt) {
	targets := b.streamTargets(key)
	if attempt != nil && !cursorTargetsReady(targets) {
		attempt.enqueue(ev.Cursor, 1).complete(false)
		return
	}
	if len(targets) == 0 {
		b.cfg.Log("event dropped stream_key=%s reason=no_registered_binding message_id=%s session_id=%s", key, ev.MessageID, ev.SessionID)
	}

	switch ev.Type {
	case awid.AgentEventControlPause, awid.AgentEventControlResume:
		paused := ev.Type == awid.AgentEventControlPause
		for _, target := range targets {
			if target.binding.Controls {
				target.runner.setPaused(paused, string(ev.Type))
			}
		}
		if attempt != nil {
			attempt.enqueue(ev.Cursor, 0)
		}
		return
	}

	class, allowed := eventDeliveryClass(ev)
	if allowed {
		eligible := targets[:0]
		for _, target := range targets {
			if target.binding.allowsEventClass(class) {
				eligible = append(eligible, target)
			}
		}
		targets = eligible
	} else {
		targets = nil
	}
	var delivery wakeDelivery
	if attempt != nil {
		// Controls are consumed by the server before delivery. Their ticket
		// closes when the broker hands them on, without waiting for a receipt.
		if ev.Type != awid.AgentEventControlInterrupt {
			delivery = attempt.enqueue(ev.Cursor, len(targets))
		}
	}
	for _, target := range targets {
		target.runner.offerWithReceipt(ev, target.binding, target.generation, delivery)
	}
	if attempt != nil && ev.Type == awid.AgentEventControlInterrupt {
		attempt.enqueue(ev.Cursor, 0)
	}
}

// Register durably stores and applies one home without waiting for a disk sweep.
func (b *Broker) Register(reg Registration) error {
	_, err := b.register(reg, false)
	return err
}

// RegisterExclusive registers a home that has no registration. A home already
// registered exactly so is answered existed, with nothing written; one
// registered otherwise is refused with ErrHomeRegistered and kept. The decision
// is taken under the same serialization as the write.
func (b *Broker) RegisterExclusive(reg Registration) (bool, error) {
	return b.register(reg, true)
}

func (b *Broker) register(reg Registration, exclusive bool) (bool, error) {
	canonical, err := CanonicalHome(reg.Home)
	if err != nil {
		return false, err
	}
	reg.Home = canonical
	reg, err = reg.Normalized()
	if err != nil {
		return false, err
	}
	b.reconcileMu.Lock()
	defer b.reconcileMu.Unlock()
	if exclusive {
		if b.cfg.AcceptRegistration == nil {
			return false, errors.New("register-exclusive: this broker has no standing acceptance to judge a stored registration")
		}
		held, err := b.cfg.Store.HoldsRegistration(reg, b.cfg.AcceptRegistration)
		if err != nil || held {
			return held, err
		}
	}
	if err := b.refuseDuplicateBinding(reg); err != nil {
		return false, err
	}
	if reg.RegisteredAt.IsZero() {
		reg.RegisteredAt = b.cfg.Now()
	}
	_, hadExistingRunner := b.instanceRunner(canonical)
	hadExistingRegistration := false
	bindingsChanged := false
	if existing, ok, _ := b.cfg.Store.LoadRegistration(canonical); ok {
		// Re-registration keeps the original registration time, so a retrying
		// hook does not change it.
		reg.RegisteredAt = existing.RegisteredAt
		hadExistingRegistration = true
		bindingsChanged = !sameReceiveBindings(existing.ReceiveBindings(), reg.ReceiveBindings())
	}
	if err := b.cfg.Store.SaveRegistration(reg); err != nil {
		return false, err
	}
	b.registrationChangedLocked(canonical)
	// Live runners own their state writes; resetting the file concurrently can
	// overwrite pause/liveness. Identical active registrations preserve lifecycle.
	if !hadExistingRunner {
		state, err := b.cfg.Store.LoadInstance(reg.Home)
		if err != nil {
			return false, err
		}
		if !hadExistingRegistration || state.Inactive || bindingsChanged {
			if err := b.cfg.Store.ResetInstanceLifecycle(reg.Home); err != nil {
				return false, err
			}
		}
	}
	// Before the registration is applied, so the request reaches only streams
	// that already exist: one this registration creates starts with an attempt.
	b.requestStreams(reg)
	b.applyRegistrationLocked(reg, "")
	if hadExistingRunner || hadExistingRegistration {
		if runner, ok := b.instanceRunner(reg.Home); ok && !runner.hasPendingRegistration() {
			runner.reactivateRegistration()
		}
	}
	return false, nil
}

func (b *Broker) refuseDuplicateBinding(reg Registration) error {
	// A file that cannot be read owns no binding the broker can serve.
	existing, _, err := b.cfg.Store.ListRegistrationsWithFaults()
	if err != nil {
		return err
	}
	// A file-only removal/rebind may not have stopped the old consumer yet.
	// Single-home admission must also respect retained and pending bindings.
	b.mu.Lock()
	for _, runner := range b.instances {
		other := runner.registrationSnapshot()
		other.ReceiveIdentities = append(other.ReceiveBindings(), runner.pendingReceiveBindings()...)
		other.bindingsNormalized = true
		existing = append(existing, other)
	}
	b.mu.Unlock()
	return refuseBindingOwnedByAnother(existing, reg)
}

// refuseBindingOwnedByAnother refuses reg when another registration in
// existing already owns one of its receive bindings: at most one registration
// serves an identity home's binding for a team
// (docs/terminal-wake-broker.md:85-88).
func refuseBindingOwnedByAnother(existing []Registration, reg Registration) error {
	want := map[string]ReceiveIdentity{}
	for _, binding := range reg.ReceiveBindings() {
		key, err := bindingKey(binding.IdentityHome, binding.TeamID)
		if err != nil {
			return fmt.Errorf("resolve receive binding team for %s: %w", binding.IdentityHome, err)
		}
		want[key] = binding
	}
	for _, other := range existing {
		if other.Home == reg.Home {
			continue
		}
		for _, binding := range other.ReceiveBindings() {
			key, err := bindingKey(binding.IdentityHome, binding.TeamID)
			if err != nil {
				continue
			}
			if _, ok := want[key]; ok {
				return fmt.Errorf("receive binding identity_home=%s team=%s is already owned by registration %s", binding.IdentityHome, strings.TrimSpace(binding.TeamID), other.Home)
			}
		}
	}
	return nil
}

func (b *Broker) instanceRunner(home string) (*instanceRunner, bool) {
	canonical, err := CanonicalHome(home)
	if err != nil {
		return nil, false
	}
	b.mu.Lock()
	runner := b.instances[HomeKey(canonical)]
	b.mu.Unlock()
	return runner, runner != nil
}

// RegisterInStore applies the daemon-down registration fallback semantics:
// refuse a receive binding another stored registration owns, write the
// registration and reset lifecycle status while preserving pause.
func RegisterInStore(store *Store, reg Registration) error {
	// A file that cannot be read owns no binding.
	stored, _, err := store.ListRegistrationsWithFaults()
	if err != nil {
		return err
	}
	if err := refuseBindingOwnedByAnother(stored, reg); err != nil {
		return err
	}
	if existing, ok, loadErr := store.LoadRegistration(reg.Home); loadErr == nil && ok {
		reg.RegisteredAt = existing.RegisteredAt
	}
	if err := store.SaveRegistration(reg); err != nil {
		return err
	}
	return store.ResetInstanceLifecycle(reg.Home)
}

// Deregister removes a registration and its state.
func (b *Broker) Deregister(home string) (bool, error) {
	canonical, err := CanonicalHome(home)
	if err != nil {
		return false, err
	}
	b.reconcileMu.Lock()
	defer b.reconcileMu.Unlock()
	b.registrationChangedLocked(canonical)
	key := HomeKey(canonical)
	b.mu.Lock()
	runner := b.instances[key]
	if runner != nil {
		delete(b.instances, key)
	}
	b.mu.Unlock()
	if runner != nil {
		runner.stop()
	}
	existed, err := b.cfg.Store.DeleteRegistration(canonical)
	if runner != nil {
		existed = true
	}
	if err != nil {
		return existed, err
	}
	b.pruneStreamsLocked()
	go b.retryPendingStreams()
	return existed, nil
}

// SetPaused sets the durable pause state for one instance home. It works
// whether or not the home is currently running.
func (b *Broker) SetPaused(home string, paused bool) error {
	canonical, err := CanonicalHome(home)
	if err != nil {
		return err
	}
	b.mu.Lock()
	runner := b.instances[HomeKey(canonical)]
	b.mu.Unlock()
	if runner != nil {
		runner.setPaused(paused, "command")
		return nil
	}
	return SetPausedInStore(b.cfg.Store, canonical, paused)
}

// SetPausedInStore writes durable pause state without a running daemon. The
// CLI uses it for the socket fallback path.
func SetPausedInStore(store *Store, home string, paused bool) error {
	state, err := store.LoadInstance(home)
	if err != nil {
		return err
	}
	state.Paused = paused
	return store.SaveInstance(state)
}

// Status builds the live status snapshot.
func (b *Broker) Status() Status {
	b.mu.Lock()
	streams := make([]StreamStatus, 0, len(b.streams)+len(b.overBound))
	for _, runner := range b.streams {
		streams = append(streams, runner.snapshot())
	}
	for key := range b.overBound {
		identityHome, teamID := splitBindingKey(key)
		streams = append(streams, StreamStatus{IdentityHome: identityHome, TeamID: teamID, Phase: "over-bound", Admitted: false})
	}
	instances := make([]InstanceStatus, 0, len(b.instances))
	for _, runner := range b.instances {
		instances = append(instances, runner.snapshot())
	}
	faults := append([]RegistrationFault(nil), b.registrationFaults...)
	var holder *KeyHolderStatus
	if b.keyHolder != nil {
		copied := *b.keyHolder
		copied.Teams = append([]KeyHolderTeam{}, b.keyHolder.Teams...)
		holder = &copied
	}
	var acts *MachineActsStatus
	if b.machineActs != nil {
		copied := *b.machineActs
		acts = &copied
	}
	states := slices.Clone(b.agentStates)
	b.mu.Unlock()

	enrichInstancesWithStreamStatus(instances, streams)
	sort.SliceStable(streams, func(i, j int) bool { return streams[i].IdentityHome < streams[j].IdentityHome })
	sort.SliceStable(instances, func(i, j int) bool { return instances[i].Home < instances[j].Home })

	return Status{
		UpdatedAt:     b.cfg.Now(),
		StateDir:      b.cfg.Store.Dir(),
		DaemonRunning: true,
		DaemonPID:     os.Getpid(),
		DaemonVersion: strings.TrimSpace(b.cfg.Version),
		DaemonCommit:  strings.TrimSpace(b.cfg.Commit),
		MaxStreams:    b.cfg.MaxStreams,
		Streams:       streams,
		Instances:     instances,

		RegistrationFaults: faults,
		KeyHolder:          holder,
		MachineActs:        acts,
		AgentStates:        states,
	}
}

// SetKeyHolder records the key holder's state and writes it into status.json,
// so that a running holder can be asked what it holds.
func (b *Broker) SetKeyHolder(state KeyHolderStatus) {
	state.Teams = append([]KeyHolderTeam{}, state.Teams...)
	b.mu.Lock()
	b.keyHolder = &state
	b.mu.Unlock()
	b.writeStatus()
}

// SetMachineActs records the machine act loop's state and writes it into
// status.json, as SetKeyHolder does the key holder's.
func (b *Broker) SetMachineActs(state MachineActsStatus) {
	b.mu.Lock()
	b.machineActs = &state
	b.mu.Unlock()
	b.writeStatus()
}

// SetAgentStates records which services are told what the agents do, as
// SetKeyHolder does the key holder's state.
func (b *Broker) SetAgentStates(states []AgentStatesStatus) {
	b.mu.Lock()
	b.agentStates = slices.Clone(states)
	b.mu.Unlock()
	b.writeStatus()
}

func enrichInstancesWithStreamStatus(instances []InstanceStatus, streams []StreamStatus) {
	byBinding := map[string]StreamStatus{}
	for _, stream := range streams {
		if key, err := bindingKey(stream.IdentityHome, stream.TeamID); err == nil {
			byBinding[key] = stream
		}
	}
	for i := range instances {
		for j := range instances[i].ReceiveIdentities {
			key, err := bindingKey(instances[i].ReceiveIdentities[j].IdentityHome, instances[i].ReceiveIdentities[j].TeamID)
			if err != nil {
				continue
			}
			stream, ok := byBinding[key]
			if !ok {
				continue
			}
			instances[i].ReceiveIdentities[j].StreamAdmitted = stream.Admitted
			if !stream.Admitted {
				instances[i].StreamAdmitted = false
			}
			instances[i].ReceiveIdentities[j].StreamPhase = stream.Phase
			instances[i].ReceiveIdentities[j].StreamCause = stream.Cause
			instances[i].ReceiveIdentities[j].StreamNextAttemptAt = stream.NextAttemptAt
			instances[i].ReceiveIdentities[j].StreamError = stream.LastError
			instances[i].ReceiveIdentities[j].StreamErrorDetail = stream.LastErrorDetail
			instances[i].ReceiveIdentities[j].UnreadCount = stream.UnreadCount
			instances[i].ReceiveIdentities[j].ConnectedAt = stream.ConnectedAt
		}
	}
}

func (b *Broker) writeStatus() {
	if err := b.cfg.Store.SaveStatus(b.Status()); err != nil {
		b.cfg.Log("status write failed err=%v", err)
	}
}

// MaxStreams reports the configured stream bound.
func (b *Broker) MaxStreams() int { return b.cfg.MaxStreams }
