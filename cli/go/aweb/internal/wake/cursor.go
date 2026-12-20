package wake

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/atomicfile"
)

const (
	wakeReceiptVersion   = 1
	maxPendingWakeEvents = 256
	maxWakeCursorBytes   = 8192
)

// CursorStream binds an opener to the resolved credential and endpoint before
// the broker selects a bookmark.
type CursorStream struct {
	Identity string
	Team     string
	Service  string
	Open     func(context.Context, time.Time, *string) (awid.EventSource, error)
}

func wakeCursorFile(storeDir, identityHome string, source CursorStream) string {
	scope, _ := json.Marshal([]string{identityHome, source.Identity, source.Team, source.Service})
	return filepath.Join(storeDir, "event-cursors", fmt.Sprintf("%x", sha256.Sum256(scope)))
}

func checkWakeCursorFile(path string) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := checkWakeControlDirectory(dir, true); err != nil {
		return err
	}
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || !ownedByWakeUser(info) || info.Mode().Perm() != 0o600 {
		return fmt.Errorf("unsafe wake cursor file %s", path)
	}
	return nil
}

func readWakeCursor(path string) (string, error) {
	if err := checkWakeCursorFile(path); err != nil {
		return "", err
	}
	file, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer file.Close()
	raw, err := awid.ReadAllBounded(file, maxWakeCursorBytes)
	return string(raw), err
}

func writeWakeCursor(path, cursor string) error {
	if err := checkWakeCursorFile(path); err != nil {
		return err
	}
	options := atomicfile.Options{Mode: 0o600}
	if wakeBeforeCommit != nil {
		options.BeforeCommit = func() { wakeBeforeCommit(path) }
	}
	return options.Write(path, []byte(cursor))
}

type wakeDelivery struct {
	ctx    context.Context
	finish func(bool)
}

func (delivery wakeDelivery) active() bool {
	return delivery.finish == nil || delivery.ctx.Err() == nil
}

func (delivery wakeDelivery) complete(applied bool) {
	if delivery.finish != nil {
		delivery.finish(applied)
	}
}

type wakeCursorFrame struct {
	cursor    string
	remaining int
}

type wakeCursorAttempt struct {
	ctx    context.Context
	cancel context.CancelFunc
	file   string
	retry  func()
	log    func(string, ...any)

	mu      sync.Mutex
	last    string
	pending []*wakeCursorFrame
	changed chan struct{}
	failed  bool
}

func newWakeCursorAttempt(ctx context.Context, file string, retry func(), log func(string, ...any)) (*wakeCursorAttempt, error) {
	cursor, err := readWakeCursor(file)
	if err != nil {
		return nil, fmt.Errorf("read wake cursor: %w", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	return &wakeCursorAttempt{
		ctx: ctx, cancel: cancel, file: file, retry: retry, log: log,
		last: cursor, changed: make(chan struct{}, 1),
	}, nil
}

func (attempt *wakeCursorAttempt) wait(ctx context.Context, bound int) bool {
	for {
		attempt.mu.Lock()
		failed, ready := attempt.failed, len(attempt.pending) < bound
		attempt.mu.Unlock()
		if failed || ctx.Err() != nil {
			return false
		}
		if ready {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-attempt.changed:
		}
	}
}

func (attempt *wakeCursorAttempt) enqueue(cursor string, targets int) wakeDelivery {
	frame := &wakeCursorFrame{cursor: cursor, remaining: targets}
	attempt.mu.Lock()
	attempt.pending = append(attempt.pending, frame)
	failed := attempt.advanceLocked()
	attempt.mu.Unlock()
	if failed {
		attempt.retry()
	}
	return wakeDelivery{
		ctx: attempt.ctx,
		finish: func(applied bool) {
			attempt.mu.Lock()
			if attempt.ctx.Err() != nil || attempt.failed {
				attempt.mu.Unlock()
				return
			}
			if !applied {
				attempt.failed = true
			} else {
				frame.remaining--
				attempt.advanceLocked()
			}
			failed := attempt.failed
			attempt.signal()
			attempt.mu.Unlock()
			if failed {
				attempt.retry()
			}
		},
	}
}

// advanceLocked keeps later receipts behind the first incomplete frame.
func (attempt *wakeCursorAttempt) advanceLocked() bool {
	if attempt.failed || attempt.ctx.Err() != nil {
		return false
	}
	last := attempt.last
	for len(attempt.pending) != 0 && attempt.pending[0].remaining == 0 {
		if cursor := attempt.pending[0].cursor; cursor != "" {
			last = cursor
		}
		attempt.pending[0] = nil
		attempt.pending = attempt.pending[1:]
	}
	if last == attempt.last {
		return false
	}
	if err := writeWakeCursor(attempt.file, last); err != nil {
		attempt.log("could not retain applied wake cursor: %v", err)
		attempt.failed = true
		return true
	}
	attempt.last = last
	return false
}

func (attempt *wakeCursorAttempt) signal() {
	select {
	case attempt.changed <- struct{}{}:
	default:
	}
}

func (attempt *wakeCursorAttempt) close() {
	attempt.mu.Lock()
	attempt.cancel()
	clear(attempt.pending)
	attempt.pending = nil
	attempt.signal()
	attempt.mu.Unlock()
}

// workerReceipts only accepts responses from the process that was handed the
// ticket. Each tracked line keeps its event binding and prefix completion.
type workerReceipts struct {
	mu      sync.Mutex
	next    uint64
	pending map[uint64]workerReceipt
}

type workerReceipt struct {
	line childLine
	stop func() bool
}

func (receipts *workerReceipts) add(line childLine) uint64 {
	receipts.mu.Lock()
	defer receipts.mu.Unlock()
	receipts.next++
	ticket := receipts.next
	receipts.pending[ticket] = workerReceipt{
		line: line,
		stop: context.AfterFunc(line.delivery.ctx, func() {
			receipts.mu.Lock()
			delete(receipts.pending, ticket)
			receipts.mu.Unlock()
		}),
	}
	return ticket
}

func (receipts *workerReceipts) accept(binding string, ticket uint64, result string) {
	if result != "applied" && result != "failed" {
		return
	}
	receipts.mu.Lock()
	receipt, ok := receipts.pending[ticket]
	if ok && receipt.line.BindingID == binding {
		delete(receipts.pending, ticket)
	} else {
		ok = false
	}
	receipts.mu.Unlock()
	if ok {
		receipt.stop()
		receipt.line.delivery.complete(result == "applied")
	}
}

func (receipts *workerReceipts) failPending() {
	receipts.mu.Lock()
	pending := receipts.pending
	receipts.pending = nil
	receipts.mu.Unlock()
	for _, receipt := range pending {
		receipt.stop()
		receipt.line.delivery.complete(false)
	}
}
