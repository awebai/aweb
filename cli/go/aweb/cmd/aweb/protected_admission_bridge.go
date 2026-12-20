package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"time"

	"github.com/awebai/aw/aweb/awid"
)

// One goroutine owns the pipe. It drains the reply for an abandoned call
// before writing the next request, so a late reply cannot cross calls.
type protectedAdmissionBridge struct {
	calls  chan protectedBridgeCall
	closed chan struct{}
	err    error
}

type protectedBridgeCall struct {
	ctx        context.Context
	operation  string
	parameters any
	deadline   time.Time
	reply      chan protectedBridgeReply
}

type protectedBridgeReply struct {
	Result json.RawMessage
	Error  string
}

func newProtectedAdmissionBridge(ctx context.Context, requests io.Writer, replies io.Reader) *protectedAdmissionBridge {
	bridge := &protectedAdmissionBridge{calls: make(chan protectedBridgeCall), closed: make(chan struct{})}
	go bridge.exchange(ctx, json.NewEncoder(requests), json.NewDecoder(replies))
	return bridge
}

func (b *protectedAdmissionBridge) exchange(ctx context.Context, requests *json.Encoder, replies *json.Decoder) {
	defer close(b.closed)
	for {
		select {
		case <-ctx.Done():
			b.err = ctx.Err()
			return
		case call := <-b.calls:
			// The deadline may have passed while this call waited its turn.
			if call.ctx.Err() != nil {
				continue
			}
			if err := requests.Encode(map[string]any{
				"operation": call.operation, "parameters": call.parameters, "deadline": call.deadline,
			}); err != nil {
				b.err = err
				return
			}
			var reply protectedBridgeReply
			if err := replies.Decode(&reply); err != nil {
				b.err = err
				return
			}
			call.reply <- reply
		}
	}
}

func (b *protectedAdmissionBridge) call(ctx context.Context, operation string, parameters any, out any) error {
	deadline, ok := ctx.Deadline()
	if !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, awid.APITimeout())
		defer cancel()
		deadline, _ = ctx.Deadline()
	}
	call := protectedBridgeCall{
		ctx: ctx, operation: operation, parameters: parameters, deadline: deadline.UTC(),
		reply: make(chan protectedBridgeReply, 1),
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-b.closed:
		return b.err
	case b.calls <- call:
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-b.closed:
		return b.err
	case reply := <-call.reply:
		if err := ctx.Err(); err != nil {
			return err
		}
		if reply.Error != "" {
			return fmt.Errorf("protected admission %s: %s", operation, reply.Error)
		}
		if out != nil {
			if err := json.Unmarshal(reply.Result, out); err != nil {
				return err
			}
		}
		return ctx.Err()
	}
}
