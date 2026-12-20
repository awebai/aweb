package wake

import (
	"context"
	"crypto/rand"
	"fmt"
	"os"
	"reflect"
	"sync"
	"time"

	awid "github.com/awebai/aw/aweb/awid"
)

// instanceRunner owns one registered instance: its durable state, its inspect
// poll, and its submissions. One goroutine per instance is what makes "one
// submission is in flight at a time" (§4) true by construction rather than by
// a lock somebody has to remember to take.
// selfExecutable names this process's own executable, which a delivery
// worker runs for aw commands; a variable so a test can make it unavailable.
var selfExecutable = os.Executable

type instanceRunner struct {
	broker  *Broker
	ownerID string // Managed-owner identity; never restored or reused across runner creation.
	reg     Registration

	persistMu      sync.Mutex
	mu             sync.Mutex
	state          InstanceState
	admitted       map[string]bool
	generation     int
	receiptVersion int
	events         chan eventOffer
	updates        chan Registration
	inactive       chan inactiveSignal
	reactivate     chan reactivateRequest
	pauses         chan pauseRequest
	// livenessChanged asks the runner's writer to persist observed terminal
	// liveness; one pending request covers every change made before it is taken.
	livenessChanged chan struct{}
	child           *ChannelCoreChild
	pendingReg      *Registration
	conflictHome    string
	cancel          context.CancelFunc
	done            chan struct{}
	// startOnce keeps a registration reconciled before Broker.Run from being
	// launched twice once the daemon context becomes available.
	startOnce sync.Once
	// stopOnce keeps stop() safe to call from the reconcile path and the
	// expiry path at the same time.
	stopOnce sync.Once
}

type eventOffer struct {
	delivery   wakeDelivery
	event      awid.AgentEvent
	binding    ReceiveIdentity
	generation int
}

type inactiveSignal struct {
	generation int
	state      string
}

type pauseRequest struct {
	paused bool
	source string
	done   chan struct{}
}

type reactivateRequest struct {
	done chan struct{}
}

func newInstanceRunner(b *Broker, reg Registration, state InstanceState) *instanceRunner {
	return &instanceRunner{
		broker:          b,
		ownerID:         rand.Text(),
		reg:             reg,
		state:           state,
		admitted:        map[string]bool{},
		events:          make(chan eventOffer, 256),
		updates:         make(chan Registration, 1),
		inactive:        make(chan inactiveSignal, 1),
		reactivate:      make(chan reactivateRequest, 1),
		pauses:          make(chan pauseRequest, 16),
		livenessChanged: make(chan struct{}, 1),
		done:            make(chan struct{}),
	}
}

func (r *instanceRunner) start(ctx context.Context) {
	r.startOnce.Do(func() {
		ctx, cancel := context.WithCancel(ctx)
		r.mu.Lock()
		r.cancel = cancel
		r.mu.Unlock()
		go r.run(ctx)
	})
}

func (r *instanceRunner) updateRegistration(reg Registration) bool {
	r.mu.Lock()
	current := r.reg
	if r.pendingReg != nil {
		current = *r.pendingReg
	}
	changed := !sameReceiveBindings(current.ReceiveBindings(), reg.ReceiveBindings())
	started := r.cancel != nil
	if started && !changed && r.pendingReg != nil {
		// Keep the pending apply boundary; do not queue or publish it twice.
		r.mu.Unlock()
		return true
	}
	if !started || !changed {
		r.publishRegistrationLocked(reg, changed)
		r.mu.Unlock()
		if changed {
			r.persist()
		}
		return false
	}
	pending := reg.clone()
	r.pendingReg = &pending
	r.mu.Unlock()
	select {
	case r.updates <- reg:
	default:
		select {
		case <-r.updates:
		default:
		}
		r.updates <- reg
	}
	return true
}

func (r *instanceRunner) publishRegistrationLocked(reg Registration, bumpGeneration bool) {
	r.reg = reg
	if bumpGeneration {
		r.resetLifecycleLocked()
		r.generation++
	}
	if r.admitted == nil {
		r.admitted = map[string]bool{}
	}
	needed := map[string]struct{}{}
	for _, binding := range reg.ReceiveBindings() {
		if key, err := bindingKey(binding.IdentityHome, binding.TeamID); err == nil {
			needed[key] = struct{}{}
		}
	}
	for key := range r.admitted {
		if _, ok := needed[key]; !ok {
			delete(r.admitted, key)
		}
	}
}

func sameReceiveBindings(left, right []ReceiveIdentity) bool {
	if len(left) != len(right) {
		return false
	}
	leftKeys := make([]string, 0, len(left))
	rightKeys := make([]string, 0, len(right))
	for _, binding := range left {
		leftKeys = append(leftKeys, bindingID(binding))
	}
	for _, binding := range right {
		rightKeys = append(rightKeys, bindingID(binding))
	}
	return reflect.DeepEqual(leftKeys, rightKeys)
}

func (r *instanceRunner) setConflictHome(home string) {
	r.mu.Lock()
	r.conflictHome = home
	r.mu.Unlock()
}

func (r *instanceRunner) currentConflictHome() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.conflictHome
}

func (r *instanceRunner) reactivateRegistration() {
	r.mu.Lock()
	// Binding updates reactivate when published. An identical active hook retry
	// must not interrupt input or reset liveness.
	if !r.state.Inactive || r.pendingReg != nil {
		r.mu.Unlock()
		return
	}
	started := r.cancel != nil
	if !started {
		r.resetLifecycleLocked()
		r.generation++
		r.mu.Unlock()
		r.persist()
		return
	}
	r.mu.Unlock()
	done := make(chan struct{})
	req := reactivateRequest{done: done}
	select {
	case r.reactivate <- req:
		select {
		case <-done:
		case <-r.done:
		}
	case <-r.done:
	}
}

func (r *instanceRunner) resetLifecycleLocked() {
	r.state.FirstPresentAt = time.Time{}
	r.state.Inactive = false
	r.state.LastInspectAt = time.Time{}
	r.state.LastState = ""
	r.state.LastError = ""
	r.state.UnreadCount = 0
}

func (r *instanceRunner) registrationSnapshot() Registration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.reg.clone()
}

func (r *instanceRunner) home() string {
	return r.registrationSnapshot().Home
}

func (r *instanceRunner) receiveBindings() []ReceiveIdentity {
	return r.registrationSnapshot().ReceiveBindings()
}

func (r *instanceRunner) pendingReceiveBindings() []ReceiveIdentity {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.pendingReg == nil {
		return nil
	}
	return r.pendingReg.ReceiveBindings()
}

func (r *instanceRunner) hasPendingRegistration() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.pendingReg != nil
}

func (r *instanceRunner) bindingForStreamKey(key string) (ReceiveIdentity, int, bool) {
	r.mu.Lock()
	if r.conflictHome != "" {
		r.mu.Unlock()
		return ReceiveIdentity{}, 0, false
	}
	reg := r.reg.clone()
	generation := r.generation
	r.mu.Unlock()
	for _, binding := range reg.ReceiveBindings() {
		if got, err := bindingKey(binding.IdentityHome, binding.TeamID); err == nil && got == key {
			return binding, generation, true
		}
	}
	return ReceiveIdentity{}, 0, false
}

// stop is safe to call more than once, and safe to call on a runner that was
// never started — the expiry path and the reconcile path can both reach it.
func (r *instanceRunner) cursorReady(generation int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.generation == generation && !r.state.Inactive && r.receiptVersion == wakeReceiptVersion
}

func (r *instanceRunner) setReceiptVersion(generation, version int) {
	if r.broker.cfg.OpenCursorStream == nil {
		return
	}
	r.mu.Lock()
	if r.generation != generation || r.receiptVersion == version {
		r.mu.Unlock()
		return
	}
	r.receiptVersion = version
	bindings := r.reg.ReceiveBindings()
	r.mu.Unlock()
	for _, binding := range bindings {
		r.withBindingStream(generation, bindingID(binding), (*streamRunner).requestCursorModeChange)
	}
}

func (r *instanceRunner) stop() {
	r.stopOnce.Do(func() {
		if r.cancel != nil {
			r.cancel()
			return
		}
		close(r.done)
	})
	<-r.done
}

func (r *instanceRunner) run(ctx context.Context) {
	defer close(r.done)
	var child *ChannelCoreChild
	startChild := func() {
		if r.broker.cfg.ChannelCore == nil {
			return
		}
		r.mu.Lock()
		inactive := r.state.Inactive
		paused := r.state.Paused
		reg := r.reg.clone()
		generation := r.generation
		r.mu.Unlock()
		if inactive {
			return
		}
		// The worker runs this exact executable for aw commands, never one
		// found on PATH, so without it no worker starts.
		awCommand, err := selfExecutable()
		if err != nil {
			r.recordRegistrationError(fmt.Errorf("wake cannot name its own executable for the delivery worker, so it starts none: %w", err))
			return
		}
		newChild := r.broker.cfg.ChannelCore.StartChild(ctx, reg, channelCoreChildConfig{
			Framework: r.broker.cfg.Framework, AWCommand: awCommand, PinStorePath: r.broker.cfg.PinStorePath, AdmissionSize: 256, Paused: paused, Generation: generation, Log: r.broker.cfg.Log,
			OnReceiptVersion: func(version int) {
				r.setReceiptVersion(generation, version)
			},
			OnLiveness: func(at time.Time, state, inspectErr string) {
				r.recordChildLiveness(generation, at, state, inspectErr)
			},
			OnInputAccepted: func(bindingID string) {
				r.withBindingStream(generation, bindingID, (*streamRunner).resetSnapshotBackoff)
			},
			OnSnapshotRequest: func(bindingID string, immediate bool) {
				r.requestSnapshot(generation, bindingID, immediate)
			},
			OnInactive: func(state string) {
				select {
				case r.inactive <- inactiveSignal{generation: generation, state: state}:
				default:
				}
			},
		})
		r.mu.Lock()
		r.child = newChild
		r.mu.Unlock()
		child = newChild
	}
	stopChild := func() {
		if child == nil {
			return
		}
		child.Stop()
		r.mu.Lock()
		if r.child == child {
			r.child = nil
		}
		r.mu.Unlock()
		child = nil
	}
	// The liveness writer outlives the child, so the child's last observations
	// are written before the runner reports done.
	livenessStop := make(chan struct{})
	livenessDone := make(chan struct{})
	go func() {
		defer close(livenessDone)
		r.persistLiveness(livenessStop)
	}()
	defer func() { close(livenessStop); <-livenessDone }()
	startChild()
	defer stopChild()
	if r.broker.cfg.Heartbeat != nil {
		heartbeatCtx, cancelHeartbeat := context.WithCancel(ctx)
		heartbeatDone := make(chan struct{})
		go func() {
			defer close(heartbeatDone)
			r.runHeartbeats(heartbeatCtx)
		}()
		defer func() { cancelHeartbeat(); <-heartbeatDone }()
	}
	for {
		select {
		case <-ctx.Done():
			r.persist()
			return
		case signal := <-r.inactive:
			r.mu.Lock()
			currentGeneration := r.generation
			if signal.generation != currentGeneration {
				r.mu.Unlock()
				r.broker.cfg.Log("inactive ignored home=%s generation=%d current_generation=%d state=%s", r.home(), signal.generation, currentGeneration, signal.state)
				continue
			}
			r.state.Inactive = true
			r.state.LastState = signal.state
			r.mu.Unlock()
			r.persist()
			stopChild()
		case req := <-r.pauses:
			r.applyPause(req.paused, req.source, child)
			close(req.done)
		case req := <-r.reactivate:
			r.mu.Lock()
			inactive := r.state.Inactive
			r.mu.Unlock()
			if !inactive {
				close(req.done)
				continue
			}
			stopChild()
			r.mu.Lock()
			r.resetLifecycleLocked()
			r.generation++
			r.mu.Unlock()
			r.persist()
			startChild()
			close(req.done)
			go r.broker.admitCurrentRunnerStreams(r)
		case reg := <-r.updates:
			stopChild()
			r.mu.Lock()
			r.publishRegistrationLocked(reg, true)
			r.pendingReg = nil
			r.mu.Unlock()
			r.persist()
			startChild()
			go func() {
				r.broker.admitCurrentRunnerStreams(r)
				r.broker.pruneStreams()
			}()
		case offer := <-r.events:
			r.mu.Lock()
			inactive := r.state.Inactive
			currentGeneration := r.generation
			bindingAllowed := r.reg.hasBinding(offer.binding)
			if inactive || offer.generation != currentGeneration || !bindingAllowed {
				r.state.Evicted++
			}
			r.mu.Unlock()
			if inactive || offer.generation != currentGeneration || !bindingAllowed || child == nil {
				offer.delivery.complete(false)
				r.broker.cfg.Log("event dropped home=%s reason=no_current_worker message_id=%s session_id=%s", r.home(), offer.event.MessageID, offer.event.SessionID)
				continue
			}
			if offer.delivery.active() {
				child.offerWithReceipt(offer.binding, offer.event, offer.delivery)
			}
		}
	}
}

func (r *instanceRunner) runHeartbeats(ctx context.Context) {
	ticker := time.NewTicker(r.broker.cfg.HeartbeatInterval)
	defer ticker.Stop()
	r.heartbeat(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			r.heartbeat(ctx)
		}
	}
}

func (r *instanceRunner) heartbeat(ctx context.Context) {
	reg := r.registrationSnapshot()
	inspectCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	inspection, err := r.broker.cfg.Session.Inspect(inspectCtx, reg.Home)
	cancel()
	if err != nil {
		if ctx.Err() == nil {
			r.broker.cfg.Log("presence inspect failed home=%s err=%v", reg.Home, err)
		}
		return
	}
	if !inspection.Present || ctx.Err() != nil {
		return
	}
	targets := make([]PresenceIdentity, 0, len(reg.ReceiveIdentities)+len(reg.PresenceIdentities))
	for _, binding := range reg.ReceiveBindings() {
		targets = append(targets, PresenceIdentity{IdentityHome: binding.IdentityHome, TeamID: binding.TeamID})
	}
	targets = append(targets, reg.PresenceIdentities...)
	for _, binding := range targets {
		if ctx.Err() != nil {
			return
		}
		beatCtx, stop := context.WithTimeout(ctx, 5*time.Second)
		err := r.broker.cfg.Heartbeat(beatCtx, binding.IdentityHome, binding.TeamID)
		stop()
		if err != nil && ctx.Err() == nil {
			r.broker.cfg.Log("presence heartbeat failed identity_home=%s team=%s err=%v", binding.IdentityHome, binding.TeamID, err)
		}
	}
}

// offerEvent queues an event for the channel-core child. It never blocks the stream goroutine.
func (r *instanceRunner) offerEvent(ev awid.AgentEvent, binding ReceiveIdentity, generation int) {
	r.offerWithReceipt(ev, binding, generation, wakeDelivery{})
}

func (r *instanceRunner) offerWithReceipt(ev awid.AgentEvent, binding ReceiveIdentity, generation int, delivery wakeDelivery) {
	r.mu.Lock()
	inactive := r.state.Inactive
	currentGeneration := r.generation
	bindingAllowed := r.reg.hasBinding(binding)
	if inactive || generation != currentGeneration || !bindingAllowed {
		r.state.Evicted++
	}
	r.mu.Unlock()
	if inactive {
		delivery.complete(false)
		r.broker.cfg.Log("event dropped home=%s reason=inactive message_id=%s session_id=%s", r.home(), ev.MessageID, ev.SessionID)
		return
	}
	if generation != currentGeneration || !bindingAllowed {
		delivery.complete(false)
		r.broker.cfg.Log("event dropped home=%s reason=stale_binding generation=%d current_generation=%d message_id=%s session_id=%s", r.home(), generation, currentGeneration, ev.MessageID, ev.SessionID)
		return
	}
	offer := eventOffer{event: ev, binding: binding, generation: generation, delivery: delivery}
	select {
	case r.events <- offer:
	default:
		r.mu.Lock()
		r.state.Evicted++
		r.mu.Unlock()
		select {
		case evicted := <-r.events:
			evicted.delivery.complete(false)
		default:
		}
		select {
		case r.events <- offer:
		default:
			delivery.complete(false)
		}
	}
}

func (r *instanceRunner) setPaused(paused bool, source string) {
	r.mu.Lock()
	started := r.cancel != nil
	r.mu.Unlock()
	if !started {
		r.applyPause(paused, source, nil)
		return
	}
	done := make(chan struct{})
	req := pauseRequest{paused: paused, source: source, done: done}
	select {
	case r.pauses <- req:
		select {
		case <-done:
		case <-r.done:
		}
	case <-r.done:
	}
}

func (r *instanceRunner) recordRegistrationError(err error) {
	if err == nil {
		return
	}
	r.mu.Lock()
	r.state.LastError = err.Error()
	r.mu.Unlock()
	r.persist()
}

func (r *instanceRunner) recordChildLiveness(generation int, at time.Time, state, inspectErr string) {
	r.mu.Lock()
	if generation != r.generation {
		r.mu.Unlock()
		return
	}
	changed := false
	if state != "" || inspectErr != "" {
		r.state.LastInspectAt = at
		changed = true
	}
	if state != "" {
		r.state.LastState = state
		if state != "not-launched" && r.state.FirstPresentAt.IsZero() {
			r.state.FirstPresentAt = at
		}
		if inspectErr == "" && r.state.LastError != "" {
			r.state.LastError = ""
		}
	}
	if inspectErr != "" {
		r.state.LastError = inspectErr
		changed = true
	}
	r.mu.Unlock()
	if changed {
		select {
		case r.livenessChanged <- struct{}{}:
		default:
		}
	}
}

// Liveness arrives on the channel-core child's status reader, which also
// carries delivery control: snapshot requests and accepted input. A durable
// write there would hold that control behind the disk, so it is written here.
func (r *instanceRunner) persistLiveness(stop <-chan struct{}) {
	for {
		select {
		case <-stop:
			select {
			case <-r.livenessChanged:
				r.persist()
			default:
			}
			return
		case <-r.livenessChanged:
			r.persist()
		}
	}
}

func (r *instanceRunner) applyPause(paused bool, source string, child *ChannelCoreChild) {
	r.mu.Lock()
	changed := r.state.Paused != paused
	r.state.Paused = paused
	if child == nil {
		child = r.child
	}
	r.mu.Unlock()
	if child != nil {
		child.Pause(paused)
	}
	if changed {
		verb := "resumed"
		if paused {
			verb = "paused"
		}
		r.broker.cfg.Log("%s home=%s source=%s", verb, r.home(), source)
	}
	r.persist()
}

func (r *instanceRunner) setStreamAdmitted(binding ReceiveIdentity, admitted bool) {
	key, err := bindingKey(binding.IdentityHome, binding.TeamID)
	if err != nil {
		return
	}
	r.mu.Lock()
	if r.admitted == nil {
		r.admitted = map[string]bool{}
	}
	r.admitted[key] = admitted
	r.mu.Unlock()
}

func (r *instanceRunner) streamAdmitted(binding ReceiveIdentity) bool {
	key, err := bindingKey(binding.IdentityHome, binding.TeamID)
	if err != nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.admitted[key]
}

func (r *instanceRunner) persist() {
	// Serialize before taking the snapshot, so an old write cannot land last.
	r.persistMu.Lock()
	defer r.persistMu.Unlock()
	r.mu.Lock()
	state := r.state
	r.mu.Unlock()
	if err := r.broker.cfg.Store.SaveInstance(state); err != nil {
		r.broker.cfg.Log("state write failed home=%s err=%v", r.home(), err)
	}
}

func (r *instanceRunner) snapshot() InstanceStatus {
	r.mu.Lock()
	phase := PhasePending
	switch {
	case r.state.Inactive:
		phase = PhaseInactive
	case r.state.ConfirmedLive():
		phase = PhaseActive
	}
	receive := []ReceiveIdentityStatus{}
	allAdmitted := true
	for _, binding := range r.reg.ReceiveBindings() {
		key, err := bindingKey(binding.IdentityHome, binding.TeamID)
		admitted := err == nil && r.admitted[key]
		if !admitted {
			allAdmitted = false
		}
		receive = append(receive, ReceiveIdentityStatus{
			IdentityHome:   binding.IdentityHome,
			TeamID:         binding.TeamID,
			Label:          binding.Label,
			DeliveryOwner:  binding.DeliveryOwner,
			EventClasses:   append([]string(nil), binding.EventClasses...),
			Controls:       binding.Controls,
			StreamAdmitted: admitted,
		})
	}
	child := r.child
	status := InstanceStatus{
		Home:                r.reg.Home,
		IdentityHome:        r.reg.IdentityHome,
		RuntimeDelivery:     r.reg.RuntimeDelivery,
		PrimaryIdentityHome: r.reg.PrimaryIdentityHome,
		ReceiveIdentities:   receive,
		PresenceIdentities:  append([]PresenceIdentity(nil), r.reg.PresenceIdentities...),
		Backend:             r.reg.Backend,
		Delivery:            r.reg.Delivery,
		RegisteredAt:        r.reg.RegisteredAt,
		Phase:               phase,
		Paused:              r.state.Paused,
		Evicted:             r.state.Evicted,
		LastInspectAt:       r.state.LastInspectAt,
		LastState:           r.state.LastState,
		LastError:           r.state.LastError,
		UnreadCount:         r.state.UnreadCount,
		StreamAdmitted:      allAdmitted,
		ConflictHome:        r.conflictHome,
	}
	status.RegistrationPending = r.pendingReg != nil
	if r.pendingReg == nil && child != nil {
		snapshot := ManagedReceiver{Registration: r.reg.clone(), Generation: r.generation, OwnerID: r.ownerID}
		status.ManagedReceiver = &snapshot
	}
	r.mu.Unlock()
	if child != nil {
		status.ChannelCore = child.Status()
	}
	return status
}

// A request carries only binding identity, never held message content. Fence
// old child generations before asking the currently admitted stream to reopen.
func (r *instanceRunner) requestSnapshot(generation int, id string, immediate bool) {
	r.withBindingStream(generation, id, func(stream *streamRunner) {
		delay := snapshotBackoffMin
		if immediate {
			delay = 0
		}
		stream.requestSnapshot(delay)
	})
}

func (r *instanceRunner) withBindingStream(generation int, id string, apply func(*streamRunner)) {
	r.broker.mu.Lock()
	defer r.broker.mu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.generation != generation || r.state.Inactive || r.broker.instances[HomeKey(r.reg.Home)] != r {
		return
	}
	for _, binding := range r.reg.ReceiveBindings() {
		if bindingID(binding) != id {
			continue
		}
		key, err := bindingKey(binding.IdentityHome, binding.TeamID)
		if err != nil {
			return
		}
		if stream := r.broker.streams[key]; stream != nil {
			apply(stream)
		}
		return
	}
}
