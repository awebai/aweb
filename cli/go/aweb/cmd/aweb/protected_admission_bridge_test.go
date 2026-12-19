package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"testing"
	"time"
)

func TestProtectedAdmissionBridgeKeepsAnAbandonedReplyWithItsRequest(t *testing.T) {
	worker, holder := net.Pipe()
	defer worker.Close()
	defer holder.Close()
	if err := holder.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	bridge := newProtectedAdmissionBridge(ctx, worker, worker)
	requests, replies := json.NewDecoder(holder), json.NewEncoder(holder)

	first, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	original, _ := first.Deadline()
	firstDone := make(chan error, 1)
	go func() {
		firstDone <- bridge.call(first, "first", nil, nil)
	}()
	var message struct {
		Operation string
		Deadline  time.Time
	}
	if err := requests.Decode(&message); err != nil || message.Operation != "first" || !message.Deadline.Equal(original) {
		t.Fatalf("first request: %+v: %v", message, err)
	}
	select {
	case err := <-firstDone:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("first call: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("the bridge waited for an unanswered expired call")
	}

	queued, cancelQueued := context.WithTimeout(ctx, 25*time.Millisecond)
	defer cancelQueued()
	if err := bridge.call(queued, "expired while queued", nil, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("queued call: %v", err)
	}

	next, cancelNext := context.WithTimeout(ctx, time.Second)
	defer cancelNext()
	nextDone := make(chan error, 1)
	var got string
	go func() {
		nextDone <- bridge.call(next, "next", nil, &got)
	}()
	if err := replies.Encode(map[string]string{"result": "late first reply"}); err != nil {
		t.Fatal(err)
	}
	if err := requests.Decode(&message); err != nil || message.Operation != "next" {
		t.Fatalf("the next written request: %+v: %v", message, err)
	}
	if err := replies.Encode(map[string]string{"result": "exact next reply"}); err != nil {
		t.Fatal(err)
	}
	if err := <-nextDone; err != nil || got != "exact next reply" {
		t.Fatalf("next call got %q: %v", got, err)
	}
}
