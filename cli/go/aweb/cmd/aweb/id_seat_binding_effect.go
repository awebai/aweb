package main

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/awebai/aw/aweb/awid"
)

// The expected-binding file of a guarded exchange effect (seat-binding r4
// §4): one closed EffectInput naming the binding, the seat's key, one
// operation with its attempt and closed arguments, the prior artifact it
// continues and, where the operation reads it, the person's G5 membership.
// One reader serves every guarded exchange command; each command compares
// its own parsed flags with the arguments.

// seatBindingMaxTextBytes is r4 §3's bound on a Text argument.
const seatBindingMaxTextBytes = 512

type seatBindingEffect struct {
	operation  string
	binding    seatBinding
	seat       seatBindingSeat
	attemptKey string
	arguments  map[string]any
	membership *seatBindingRef
	// intent is the sha256 of the file's exact bytes.
	intent string
}

// stamp is the effect's attempt as an exchange record keeps it.
func (e seatBindingEffect) stamp() *awid.IDEffectStamp {
	return &awid.IDEffectStamp{BindingID: e.binding.BindingID, AttemptKey: e.attemptKey, IntentSHA256: e.intent}
}

// seatBindingExchangeOperation is an operation's closed effect form: its
// argument reader, and whether it carries the membership Ref.
type seatBindingExchangeOperation struct {
	arguments  func(any) (map[string]any, error)
	membership bool
}

var seatBindingExchangeOperations = map[string]seatBindingExchangeOperation{
	"invite":  {arguments: inviteEffectArguments, membership: true},
	"request": {arguments: requestEffectArguments},
}

func inviteEffectArguments(value any) (map[string]any, error) {
	f := newSeatBindingFields(value, "input.call.arguments", "kind", "recipient", "expires_seconds")
	kind := f.oneOf("kind", "agent")
	recipient := f.text("recipient", seatBindingMaxTextBytes)
	expires := f.integer("expires_seconds")
	if f.err == nil && (expires < 1 || expires > 604800) {
		f.refuse("expires_seconds", "must be from 1 to 604800")
	}
	if f.err != nil {
		return nil, f.err
	}
	return map[string]any{"kind": kind, "recipient": recipient, "expires_seconds": expires}, nil
}

// readSeatBindingEffect reads path as the effect of operation.
func readSeatBindingEffect(path, operation string) (seatBindingEffect, error) {
	form, ok := seatBindingExchangeOperations[operation]
	if !ok {
		return seatBindingEffect{}, seatBindingInputRefusal("operation %s is not guarded by this client", operation)
	}
	raw, object, err := readSeatBindingFile(path)
	if err != nil {
		return seatBindingEffect{}, err
	}
	if object["mode"] != "effect" {
		return seatBindingEffect{}, seatBindingInputRefusal("mode %q is not effect", object["mode"])
	}
	if err := closedMembers(object, "input", "surface", "mode", "binding", "seat", "call", "prior", "membership"); err != nil {
		return seatBindingEffect{}, err
	}
	if err := checkSeatBindingSurface(object["surface"]); err != nil {
		return seatBindingEffect{}, err
	}
	seat := newSeatBindingFields(object["seat"], "input.seat", "did_key")
	key := seat.didKey("did_key", false)
	if seat.err != nil {
		return seatBindingEffect{}, seat.err
	}
	call := newSeatBindingFields(object["call"], "input.call", "operation", "attempt_key", "arguments")
	call.oneOf("operation", operation)
	attemptKey := call.text("attempt_key", 36)
	if attemptKey != "" && !seatBindingUUIDPattern.MatchString(attemptKey) {
		call.refuse("attempt_key", "must be a canonical lowercase UUID")
	}
	if call.err != nil {
		return seatBindingEffect{}, call.err
	}
	arguments, err := form.arguments(call.object["arguments"])
	if err != nil {
		return seatBindingEffect{}, err
	}
	if object["prior"] != nil {
		return seatBindingEffect{}, seatBindingInputRefusal("input.prior must be null for %s", operation)
	}
	binding, err := seatBindingFrom(object["binding"], "binding", false)
	if err != nil {
		return seatBindingEffect{}, err
	}
	effect := seatBindingEffect{
		operation: operation, binding: binding, seat: seatBindingSeat{DIDKey: key},
		attemptKey: attemptKey, arguments: arguments,
	}
	if form.membership {
		membership, err := seatBindingRefFrom(object["membership"], "membership")
		if err != nil {
			return seatBindingEffect{}, err
		}
		effect.membership = &membership
	} else if object["membership"] != nil {
		return seatBindingEffect{}, seatBindingInputRefusal("input.membership must be null for %s", operation)
	}
	sum := sha256.Sum256(raw)
	effect.intent = hex.EncodeToString(sum[:])
	return effect, nil
}

// sameAttempt reports whether a retained stamp is this effect's attempt; a
// stamp of this binding under another attempt or intent refuses.
func (e seatBindingEffect) sameAttempt(retained *awid.IDEffectStamp, where string) (bool, error) {
	if retained == nil || retained.BindingID != e.binding.BindingID {
		return false, nil
	}
	if retained.AttemptKey != e.attemptKey || retained.IntentSHA256 != e.intent {
		return false, seatBindingMismatch("%s already holds binding %s's %s under attempt %s; it is kept, and only that attempt continues it", where, e.binding.BindingID, e.operation, retained.AttemptKey)
	}
	return true, nil
}
