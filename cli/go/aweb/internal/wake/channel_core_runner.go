package wake

import (
	"bufio"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"math/rand"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	awid "github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/childenv"
	"github.com/awebai/aw/aweb/internal/frameworkbundle"
)

//go:embed channel_core_runner_bundle.mjs
var channelCoreRunnerFS embed.FS
var wakePipe = os.Pipe

type ChannelCoreStatus struct {
	InvalidOutputLines uint64            `json:"invalid_output_lines,omitempty"`
	NodePath           string            `json:"node_path,omitempty"`
	BundlePath         string            `json:"bundle_path,omitempty"`
	LastError          string            `json:"last_error,omitempty"`
	LastRunAt          time.Time         `json:"last_run_at,omitempty"`
	LastSuccessAt      time.Time         `json:"last_success_at,omitempty"`
	LastInputAt        time.Time         `json:"last_input_at,omitempty"`
	AmbientQueued      int               `json:"ambient_queued"`
	AmbientDropped     int               `json:"ambient_dropped"`
	Evicted            int               `json:"evicted_events"`
	BindingErrors      map[string]string `json:"binding_errors,omitempty"`
	Generation         int               `json:"generation,omitempty"`
	Paused             bool              `json:"paused,omitempty"`
	ReadinessState     string            `json:"readiness_state,omitempty"`
	ReadinessError     string            `json:"readiness_error,omitempty"`
	ReadinessPaused    bool              `json:"readiness_paused,omitempty"`
	ReadinessWaiting   string            `json:"readiness_waiting,omitempty"`
	RestartCount       int               `json:"restart_count"`
	LastExit           string            `json:"last_exit,omitempty"`
	NextRetryAt        time.Time         `json:"next_retry_at,omitempty"`
	TraceStage         string            `json:"trace_stage,omitempty"`
	TraceBindingID     string            `json:"trace_binding_id,omitempty"`
	TraceMessageID     string            `json:"trace_message_id,omitempty"`
	TraceSessionID     string            `json:"trace_session_id,omitempty"`
	Running            bool              `json:"running"`
}

type ChannelCoreRunner struct {
	store           *Store
	snapshotCleanup sync.Once
}

type childPipes struct {
	stdinWriter  *os.File
	stdinReader  *os.File
	stdoutReader *os.File
	stdoutWriter *os.File
	stderrReader *os.File
	stderrWriter *os.File
}

func openChildPipes() (_ childPipes, err error) {
	var p childPipes
	defer func() {
		if err != nil {
			p.closeAll()
		}
	}()
	if p.stdinReader, p.stdinWriter, err = wakePipe(); err != nil {
		return p, err
	}
	if p.stdoutReader, p.stdoutWriter, err = wakePipe(); err != nil {
		return p, err
	}
	if p.stderrReader, p.stderrWriter, err = wakePipe(); err != nil {
		return p, err
	}
	return p, nil
}

func (p childPipes) closeChildEnds() {
	if p.stdinReader != nil {
		_ = p.stdinReader.Close()
	}
	if p.stdoutWriter != nil {
		_ = p.stdoutWriter.Close()
	}
	if p.stderrWriter != nil {
		_ = p.stderrWriter.Close()
	}
}

func (p childPipes) closeParentEnds() {
	if p.stdinWriter != nil {
		_ = p.stdinWriter.Close()
	}
	if p.stdoutReader != nil {
		_ = p.stdoutReader.Close()
	}
	if p.stderrReader != nil {
		_ = p.stderrReader.Close()
	}
}

func (p childPipes) closeAll() {
	p.closeChildEnds()
	p.closeParentEnds()
}

type ChannelCoreChild struct {
	runner *ChannelCoreRunner
	reg    Registration
	cfg    channelCoreChildConfig

	mu                 sync.Mutex
	st                 ChannelCoreStatus
	paused             bool
	lastStderr         string
	readyAt            time.Time
	ownedProcessGroups []int
	in                 chan childLine
	ctl                chan childLine
	cancel             context.CancelFunc
	done               chan struct{}
}

type channelCoreChildConfig struct {
	// Framework is the bound framework each worker start proves before its
	// interpreter runs the worker.
	Framework frameworkbundle.Framework
	AWCommand string
	// PinStorePath is the trust pin store every binding's worker reads and
	// writes.
	PinStorePath      string
	AdmissionSize     int
	Paused            bool
	Generation        int
	Log               func(string, ...any)
	OnSnapshotRequest func(string, bool)
	OnReceiptVersion  func(int)
	OnInputAccepted   func(string)
	OnInactive        func(string)
	OnLiveness        func(time.Time, string, string)
	RestartBackoffMin time.Duration
	RestartBackoffMax time.Duration
	RestartReadyReset time.Duration
	ShutdownTimeout   time.Duration
}

type childBinding struct {
	BindingID         string `json:"binding_id"`
	IdentityHome      string `json:"identity_home"`
	TeamID            string `json:"team_id"`
	DeliveryStorePath string `json:"delivery_store_path"`
	PinStorePath      string `json:"pin_store_path"`
}

type initLine struct {
	Type      string         `json:"type"`
	Home      string         `json:"home"`
	Node      string         `json:"node"`
	Launcher  string         `json:"launcher"`
	AWCommand string         `json:"awCommand,omitempty"`
	Paused    bool           `json:"paused,omitempty"`
	Bindings  []childBinding `json:"bindings"`
	// UserAgent is what node's requests are sent as: the broker's own.
	UserAgent string `json:"userAgent,omitempty"`
}

type childLine struct {
	delivery  wakeDelivery
	Ticket    uint64         `json:"ticket,omitempty"`
	Type      string         `json:"type"`
	BindingID string         `json:"binding_id,omitempty"`
	Event     map[string]any `json:"event,omitempty"`
}

type childStatusLine struct {
	ReceiptVersion    int     `json:"receipt_version,omitempty"`
	Ticket            uint64  `json:"ticket,omitempty"`
	Result            string  `json:"result,omitempty"`
	RequestSnapshot   bool    `json:"request_snapshot,omitempty"`
	SnapshotImmediate bool    `json:"snapshot_immediate,omitempty"`
	Type              string  `json:"type"`
	Inactive          string  `json:"inactive,omitempty"`
	LastInputAt       string  `json:"last_input_at,omitempty"`
	LastError         string  `json:"last_error,omitempty"`
	AmbientQueued     *int    `json:"ambient_queued,omitempty"`
	AmbientDropped    *int    `json:"ambient_dropped,omitempty"`
	Ready             bool    `json:"ready,omitempty"`
	Stopped           bool    `json:"stopped,omitempty"`
	Fatal             bool    `json:"fatal,omitempty"`
	Delivered         bool    `json:"delivered,omitempty"`
	Paused            *bool   `json:"paused,omitempty"`
	BindingID         string  `json:"binding_id,omitempty"`
	Error             string  `json:"error,omitempty"`
	ReadinessState    string  `json:"readiness_state,omitempty"`
	ReadinessError    *string `json:"readiness_error,omitempty"`
	ReadinessPaused   *bool   `json:"readiness_paused,omitempty"`
	ReadinessWaiting  string  `json:"readiness_waiting,omitempty"`
	TraceStage        string  `json:"trace_stage,omitempty"`
	TraceMessageID    string  `json:"trace_message_id,omitempty"`
	TraceSessionID    string  `json:"trace_session_id,omitempty"`
	Log               string  `json:"log,omitempty"`
}

const (
	defaultChildBackoffMin = 100 * time.Millisecond
	defaultChildBackoffMax = 60 * time.Second
	defaultChildReadyReset = 60 * time.Second
)

func NewChannelCoreRunner(store *Store) *ChannelCoreRunner { return &ChannelCoreRunner{store: store} }

func (r *ChannelCoreRunner) StartChild(ctx context.Context, reg Registration, cfg channelCoreChildConfig) *ChannelCoreChild {
	if cfg.AdmissionSize <= 0 {
		cfg.AdmissionSize = 256
	}
	ctx, cancel := context.WithCancel(ctx)
	c := &ChannelCoreChild{runner: r, reg: reg.clone(), cfg: cfg, paused: cfg.Paused, in: make(chan childLine, cfg.AdmissionSize), ctl: make(chan childLine, 16), cancel: cancel, done: make(chan struct{})}
	c.st.Generation = cfg.Generation
	go c.run(ctx)
	return c
}

func (c *ChannelCoreChild) Stop() {
	if c == nil {
		return
	}
	c.cancel()
	<-c.done
}

func (c *ChannelCoreChild) Pause(paused bool) {
	line := childLine{Type: "resume"}
	if paused {
		line.Type = "pause"
	}
	c.mu.Lock()
	c.paused = paused
	c.mu.Unlock()
	c.control(line)
}

func (c *ChannelCoreChild) Offer(binding ReceiveIdentity, ev awid.AgentEvent) {
	c.offerWithReceipt(binding, ev, wakeDelivery{})
}

func (c *ChannelCoreChild) offerWithReceipt(binding ReceiveIdentity, ev awid.AgentEvent, delivery wakeDelivery) {
	c.offer(childLine{Type: "event", BindingID: bindingID(binding), Event: agentEventForChannelCore(ev), delivery: delivery})
}

func (c *ChannelCoreChild) control(line childLine) {
	select {
	case c.ctl <- line:
		return
	default:
	}
	// Keep only the latest pending control when the bounded queue fills.
	// The authoritative pause value is also carried by every new init line.
	select {
	case <-c.ctl:
	default:
	}
	select {
	case c.ctl <- line:
	default:
	}
}

func (c *ChannelCoreChild) offer(line childLine) {
	select {
	case c.in <- line:
		return
	default:
	}
	c.mu.Lock()
	c.st.Evicted++
	c.mu.Unlock()
	select {
	case evicted := <-c.in:
		evicted.delivery.complete(false)
	default:
	}
	select {
	case c.in <- line:
	default:
		line.delivery.complete(false)
	}
}

func (c *ChannelCoreChild) Status() ChannelCoreStatus {
	if c == nil {
		return ChannelCoreStatus{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.st
	if c.st.BindingErrors != nil {
		st.BindingErrors = make(map[string]string, len(c.st.BindingErrors))
		for key, value := range c.st.BindingErrors {
			st.BindingErrors[key] = value
		}
	}
	return st
}

func (c *ChannelCoreChild) run(ctx context.Context) {
	defer close(c.done)
	minBackoff := c.cfg.RestartBackoffMin
	if minBackoff <= 0 {
		minBackoff = defaultChildBackoffMin
	}
	maxBackoff := c.cfg.RestartBackoffMax
	if maxBackoff <= 0 {
		maxBackoff = defaultChildBackoffMax
	}
	if maxBackoff < minBackoff {
		maxBackoff = minBackoff
	}
	readyReset := c.cfg.RestartReadyReset
	if readyReset <= 0 {
		readyReset = defaultChildReadyReset
	}
	backoff := minBackoff
	for ctx.Err() == nil {
		err := c.runOnce(ctx)
		if ctx.Err() != nil {
			return
		}
		readyFor := c.readyDuration()
		c.recordExit(err)
		c.setError(err)
		if c.cfg.Log != nil {
			c.cfg.Log("channel-core child exited home=%s err=%v", c.reg.Home, err)
		}
		if readyFor >= readyReset {
			backoff = minBackoff
		}
		delay := jitteredBackoff(backoff, maxBackoff)
		c.setNextRetry(delay)
		t := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
		c.clearNextRetry()
		if backoff < maxBackoff {
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
		}
	}
}

func (c *ChannelCoreChild) runOnce(ctx context.Context) (runErr error) {
	proved := time.Now()
	proof, interpreter, err := c.cfg.Framework.Prove()
	if err != nil {
		refusal := ProofRefusal(PhaseWorkerStart, err)
		c.setNode(c.cfg.Framework.Node, "", refusal.Error(), false)
		return refusal
	}
	if c.cfg.Log != nil {
		c.cfg.Log("framework proved at %s in %s home=%s digest=%s", PhaseWorkerStart, time.Since(proved), c.reg.Home, proof.Digest)
	}
	node := interpreter.Path
	bundle, err := c.runner.executableSnapshot()
	if err != nil {
		c.setNode(node, "", err.Error(), false)
		return err
	}
	defer func() {
		if closeErr := bundle.close(); closeErr != nil {
			runErr = errors.Join(runErr, closeErr)
			if c.cfg.Log != nil {
				c.cfg.Log("private runner cleanup failed: %v", closeErr)
			} else {
				log.Printf("private runner cleanup failed: %v", closeErr)
			}
		}
	}()
	childCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(childCtx, node, bundle.Path)
	cmd.Env = childenv.WithoutFrozenSelectors(os.Environ())
	configureChildProcess(cmd)
	pipes, err := openChildPipes()
	if err != nil {
		return err
	}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = pipes.stdinReader, pipes.stdoutWriter, pipes.stderrWriter
	grace := c.cfg.ShutdownTimeout
	if grace <= 0 {
		grace = 5 * time.Second
	}
	cmd.WaitDelay = grace
	writerCtx, stopWriter := context.WithCancel(context.Background())
	defer stopWriter()
	writerDone := make(chan struct{})
	writerErrors := make(chan error, 1)
	// Cancel never waits on an unbounded pipe write. Interrupt any current write,
	// allow the sole encoder a bounded shutdown attempt, then request termination.
	cmd.Cancel = func() error {
		_ = pipes.stdinWriter.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
		stopWriter()
		<-writerDone
		return terminateChildProcess(cmd)
	}
	if err := cmd.Start(); err != nil {
		pipes.closeAll()
		c.setNode(node, bundle.Path, err.Error(), false)
		return err
	}
	pipes.closeChildEnds()
	c.mu.Lock()
	// Retain only groups whose absence has not yet been established. This is
	// local ownership accounting, not a scan for processes from an old daemon.
	retained := c.ownedProcessGroups[:0]
	for _, pgid := range c.ownedProcessGroups {
		gone, err := managedProcessGroupGone(pgid)
		if err != nil || !gone {
			retained = append(retained, pgid)
		}
	}
	c.ownedProcessGroups = append(retained, cmd.Process.Pid)
	c.mu.Unlock()
	c.setNode(node, bundle.Path, "", false)
	receipts := workerReceipts{pending: make(map[uint64]workerReceipt)}
	go func() {
		defer close(writerDone)
		enc := json.NewEncoder(pipes.stdinWriter)
		err := enc.Encode(c.initLine())
		for err == nil && writerCtx.Err() == nil {
			var line childLine
			select {
			case <-writerCtx.Done():
				continue
			case line = <-c.ctl:
			default:
				select {
				case <-writerCtx.Done():
					continue
				case line = <-c.ctl:
				case line = <-c.in:
				}
			}
			if !line.delivery.active() {
				continue
			}
			if line.delivery.finish != nil {
				line.Ticket = receipts.add(line)
			}
			err = enc.Encode(line)
		}
		if writerCtx.Err() != nil {
			_ = pipes.stdinWriter.SetWriteDeadline(time.Now().Add(100 * time.Millisecond))
			_ = enc.Encode(childLine{Type: "shutdown"})
		} else if err != nil {
			writerErrors <- err
		}
	}()
	doneRead := make(chan struct{})
	fatal := make(chan error, 1)
	go c.readStatus(pipes.stdoutReader, doneRead, childStatusOptions{Fatal: fatal, Receipts: &receipts})
	doneStderr := make(chan struct{})
	go func() { defer close(doneStderr); c.readStderr(pipes.stderrReader) }()
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()
	// Command's WaitDelay kills the direct child. Independently kill its group
	// at the same deadline so descendants cannot survive or retain output pipes.
	groupDone := make(chan struct{})
	stopGroupWatch := make(chan struct{})
	go func() {
		defer close(groupDone)
		select {
		case <-childCtx.Done():
		case <-stopGroupWatch:
			return
		}
		timer := time.NewTimer(grace)
		defer timer.Stop()
		select {
		case <-timer.C:
			killChildProcessGroup(cmd)
		case <-stopGroupWatch:
		}
	}()
	finish := func(err error) error {
		close(stopGroupWatch)
		<-groupDone
		killChildProcessGroup(cmd)
		stopWriter()
		_ = pipes.stdinWriter.Close()
		<-writerDone
		waitForReaderEOF(doneRead, 2*time.Second)
		waitForReaderEOF(doneStderr, 2*time.Second)
		pipes.closeParentEnds()
		<-doneRead
		<-doneStderr
		receipts.failPending()
		if c.cfg.OnReceiptVersion != nil {
			c.cfg.OnReceiptVersion(0)
		}
		c.setRunning(false)
		return err
	}
	select {
	case <-ctx.Done():
		cancel()
		<-waitCh
		return finish(ctx.Err())
	case err := <-fatal:
		cancel()
		<-waitCh
		return finish(err)
	case err := <-writerErrors:
		cancel()
		<-waitCh
		return finish(err)
	case err := <-waitCh:
		if err == nil {
			err = errors.New("channel-core child exited")
		}
		return finish(err)
	}
}

func (c *ChannelCoreChild) initLine() initLine {
	bindings := []childBinding{}
	for _, b := range c.reg.ReceiveBindings() {
		teamID := b.TeamID
		bindings = append(bindings, childBinding{BindingID: bindingID(b), IdentityHome: b.IdentityHome, TeamID: teamID,
			DeliveryStorePath: c.runner.deliveryStorePath(b.IdentityHome, teamID), PinStorePath: c.cfg.PinStorePath})
	}
	c.mu.Lock()
	paused := c.paused
	c.mu.Unlock()
	return initLine{Type: "init", Home: c.reg.Home, Node: c.cfg.Framework.Node, Launcher: c.cfg.Framework.Launcher, AWCommand: c.cfg.AWCommand, Paused: paused, Bindings: bindings, UserAgent: awid.DefaultUserAgent()}
}

type childStatusOptions struct {
	Fatal    chan<- error
	Receipts *workerReceipts
}

func (c *ChannelCoreChild) readStatus(r io.Reader, done chan<- struct{}, options childStatusOptions) {
	defer close(done)
	c.readChildLines(r, func(data []byte) {
		var line childStatusLine
		if err := json.Unmarshal(data, &line); err != nil {
			// Count malformed protocol output without retaining possibly sensitive text
			// or interrupting delivery of the next well-formed child status.
			c.mu.Lock()
			c.st.InvalidOutputLines++
			c.mu.Unlock()
			return
		}
		if line.Type == "receipt" {
			if line.ReceiptVersion == wakeReceiptVersion && options.Receipts != nil {
				options.Receipts.accept(line.BindingID, line.Ticket, line.Result)
			}
			return
		}
		if line.Ready && c.cfg.OnReceiptVersion != nil {
			c.cfg.OnReceiptVersion(line.ReceiptVersion)
		}
		if line.Fatal && options.Fatal != nil {
			detail := line.LastError
			if detail == "" {
				detail = "channel-core child reported fatal"
			}
			select {
			case options.Fatal <- errors.New(detail):
			default:
			}
		}
		now := time.Now().UTC()
		var livenessState string
		var livenessError string
		c.mu.Lock()
		if line.LastError != "" {
			c.st.LastError = line.LastError
		}
		if line.LastInputAt != "" {
			if t, err := time.Parse(time.RFC3339Nano, line.LastInputAt); err == nil {
				c.st.LastInputAt = t
				c.st.LastSuccessAt = t
			}
		}
		if line.Ready {
			if !c.st.Running || c.readyAt.IsZero() {
				c.readyAt = time.Now().UTC()
			}
			c.st.Running = true
			c.st.NextRetryAt = time.Time{}
		}
		if line.AmbientQueued != nil {
			c.st.AmbientQueued = *line.AmbientQueued
		}
		if line.AmbientDropped != nil {
			c.st.AmbientDropped = *line.AmbientDropped
		}
		if line.Paused != nil {
			c.st.Paused = *line.Paused
		}
		if line.ReadinessState != "" {
			c.st.ReadinessState = line.ReadinessState
			livenessState = line.ReadinessState
		}
		if line.ReadinessError != nil {
			c.st.ReadinessError = *line.ReadinessError
			livenessError = *line.ReadinessError
		}
		if line.ReadinessPaused != nil {
			c.st.ReadinessPaused = *line.ReadinessPaused
		}
		if line.ReadinessWaiting != "" {
			c.st.ReadinessWaiting = line.ReadinessWaiting
		}
		if line.TraceStage != "" {
			c.st.TraceStage = line.TraceStage
			c.st.TraceBindingID = line.BindingID
			c.st.TraceMessageID = line.TraceMessageID
			c.st.TraceSessionID = line.TraceSessionID
			if line.BindingID != "" && line.TraceStage == "lane_job_completed" && c.st.BindingErrors != nil {
				delete(c.st.BindingErrors, line.BindingID)
			}
		}
		if line.BindingID != "" && line.Error != "" {
			if c.st.BindingErrors == nil {
				c.st.BindingErrors = map[string]string{}
			}
			c.st.BindingErrors[line.BindingID] = line.Error
		}
		c.mu.Unlock()
		if c.cfg.OnLiveness != nil && (livenessState != "" || livenessError != "") {
			c.cfg.OnLiveness(now, livenessState, livenessError)
		}
		if line.TraceStage == "notification_accepted" && c.cfg.OnInputAccepted != nil {
			c.cfg.OnInputAccepted(line.BindingID)
		}
		if line.RequestSnapshot && c.cfg.OnSnapshotRequest != nil {
			c.cfg.OnSnapshotRequest(line.BindingID, line.SnapshotImmediate)
		}
		if line.Inactive != "" && c.cfg.OnInactive != nil {
			c.cfg.OnInactive(line.Inactive)
		}
	})
}

func waitForReaderEOF(done <-chan struct{}, timeout time.Duration) {
	if timeout <= 0 {
		<-done
		return
	}
	t := time.NewTimer(timeout)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
	}
}

func (c *ChannelCoreChild) readStderr(r io.Reader) {
	c.readChildLines(r, func(data []byte) {
		line := string(data)
		c.mu.Lock()
		c.lastStderr = line
		c.mu.Unlock()
		if c.cfg.Log != nil {
			c.cfg.Log("channel-core child stderr home=%s: %s", c.reg.Home, line)
		}
	})
}

// readChildLines bounds memory per record while continuing to drain an
// oversized record. A scanner stops on overflow and can wedge the child writer.
func (c *ChannelCoreChild) readChildLines(r io.Reader, consume func([]byte)) {
	const maxLine = 1024 * 1024
	reader := bufio.NewReaderSize(r, 32*1024)
	var line []byte
	dropping := false
	for {
		part, err := reader.ReadSlice('\n')
		if !dropping {
			if len(line)+len(part) > maxLine {
				dropping = true
				line = nil
				c.mu.Lock()
				c.st.LastError = "channel-core child output line exceeds 1 MiB; discarded"
				c.mu.Unlock()
				if c.cfg.Log != nil {
					c.cfg.Log("channel-core child output line exceeds 1 MiB home=%s; discarded", c.reg.Home)
				}
			} else {
				line = append(line, part...)
			}
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if !dropping && len(line) > 0 {
			consume([]byte(strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r")))
		}
		line = line[:0]
		dropping = false
		if err != nil {
			if err != io.EOF {
				c.mu.Lock()
				c.st.LastError = "channel-core child output read: " + err.Error()
				c.mu.Unlock()
			}
			return
		}
	}
}

func (c *ChannelCoreChild) setNode(node, bundle, err string, running bool) {
	c.mu.Lock()
	c.st.NodePath = node
	c.st.BundlePath = bundle
	c.st.LastError = err
	c.st.LastRunAt = time.Now().UTC()
	c.st.Running = running
	c.st.NextRetryAt = time.Time{}
	if err == "" {
		c.resetPerRunLocked()
	}
	c.mu.Unlock()
}

func (c *ChannelCoreChild) resetPerRunLocked() {
	c.st.AmbientQueued = 0
	c.st.AmbientDropped = 0
	c.st.ReadinessState = ""
	c.st.ReadinessError = ""
	c.st.ReadinessPaused = false
	c.st.ReadinessWaiting = ""
	c.st.TraceStage = ""
	c.st.TraceBindingID = ""
	c.st.TraceMessageID = ""
	c.st.TraceSessionID = ""
	c.readyAt = time.Time{}
	c.lastStderr = ""
}

func jitteredBackoff(base, cap time.Duration) time.Duration {
	base = min(base, cap)
	if base <= 0 {
		return 0
	}
	// Shift the 20% jitter range below the cap when necessary, rather than
	// flattening every capped retry to the same deadline.
	spread := base / 5
	if spread <= 0 {
		return base
	}
	lower := min(base, cap-spread)
	return lower + time.Duration(rand.Int63n(int64(spread)+1))
}

func (c *ChannelCoreChild) readyDuration() time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.readyAt.IsZero() {
		return 0
	}
	return time.Since(c.readyAt)
}

func (c *ChannelCoreChild) recordExit(err error) {
	if err == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.st.RestartCount++
	text := err.Error()
	if c.lastStderr != "" {
		text += "; stderr: " + c.lastStderr
	}
	c.st.LastExit = text
}
func (c *ChannelCoreChild) setNextRetry(delay time.Duration) {
	c.mu.Lock()
	c.st.NextRetryAt = time.Now().Add(delay).UTC()
	c.mu.Unlock()
}
func (c *ChannelCoreChild) clearNextRetry() {
	c.mu.Lock()
	c.st.NextRetryAt = time.Time{}
	c.mu.Unlock()
}
func (c *ChannelCoreChild) setRunning(running bool) {
	c.mu.Lock()
	c.st.Running = running
	c.mu.Unlock()
}
func (c *ChannelCoreChild) setError(err error) {
	if err == nil {
		return
	}
	c.mu.Lock()
	c.st.LastError = err.Error()
	c.st.Running = false
	c.mu.Unlock()
}

func bindingID(b ReceiveIdentity) string { return b.IdentityHome + "|" + b.TeamID }

// deliveryStorePath is a binding's delivered IDs file, in the store's
// delivered/ directory and never in the identity home, named by a hash of the
// full binding so no two bindings share one.
func (r *ChannelCoreRunner) deliveryStorePath(identityHome, teamID string) string {
	key, _ := json.Marshal([]string{identityHome, teamID})
	sum := sha256.Sum256(key)
	return filepath.Join(r.store.Dir(), "delivered", hex.EncodeToString(sum[:])+".json")
}

func agentEventForChannelCore(ev awid.AgentEvent) map[string]any {
	typ := string(ev.Type)
	if ev.Type == awid.AgentEventActionableMail {
		typ = "mail_message"
	}
	if ev.Type == awid.AgentEventActionableChat {
		typ = "chat_message"
	}
	out := map[string]any{"type": typ}
	put := func(k, v string) {
		if strings.TrimSpace(v) != "" {
			out[k] = v
		}
	}
	put("agent_id", ev.AgentID)
	put("team_id", ev.TeamID)
	put("wake_mode", ev.WakeMode)
	put("channel", ev.Channel)
	put("message_id", ev.MessageID)
	put("conversation_id", ev.ConversationID)
	put("from_alias", ev.FromAlias)
	put("from_stable_id", ev.FromStableID)
	put("from_did", ev.FromDID)
	put("from_address", ev.FromAddress)
	put("session_id", ev.SessionID)
	put("subject", ev.Subject)
	put("content_mode", ev.ContentMode)
	put("task_id", ev.TaskID)
	put("title", ev.Title)
	put("status", ev.Status)
	put("signal_id", ev.SignalID)
	put("event_id", ev.EventID)
	put("app_id", ev.AppID)
	put("app_event_type", ev.AppEventType)
	put("resource_ref", ev.ResourceRef)
	put("delivery_intent", ev.DeliveryIntent)
	put("producer_delivery_intent", ev.ProducerIntent)
	put("text", ev.Text)
	if ev.MessageVersion != 0 {
		out["message_version"] = ev.MessageVersion
	}
	if ev.Encrypted {
		out["encrypted"] = ev.Encrypted
	}
	if ev.UnreadCount != 0 {
		out["unread_count"] = ev.UnreadCount
	}
	if ev.SenderWaiting {
		out["sender_waiting"] = ev.SenderWaiting
	}
	if ev.Payload != nil {
		out["payload"] = ev.Payload
	}
	return out
}
