package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"github.com/awebai/aw/aweb/awconfig"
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
	// prior is the request the operation continues, for the operations
	// after the request.
	prior *seatBindingRequestPrior
	// admission is the Admission the activation operations continue.
	admission *seatBindingAdmission
	// intent is the sha256 of the file's exact bytes.
	intent string
}

// seatBindingRequestPrior is r4 §4's request prior: the request's ID and
// its published file.
type seatBindingRequestPrior struct {
	RequestID string
	File      seatBindingRef
}

// stamp is the effect's attempt as an exchange record keeps it.
func (e seatBindingEffect) stamp() *awid.IDEffectStamp {
	return &awid.IDEffectStamp{BindingID: e.binding.BindingID, AttemptKey: e.attemptKey, IntentSHA256: e.intent}
}

// seatBindingExchangeOperation is an operation's closed effect form: its
// argument reader, whether it carries the membership Ref, and whether it
// continues a request.
type seatBindingExchangeOperation struct {
	arguments  func(any) (map[string]any, error)
	membership bool
	prior      bool
	// admissionPrior marks an activation operation, whose prior is the
	// seat's Admission.
	admissionPrior bool
}

var seatBindingExchangeOperations = map[string]seatBindingExchangeOperation{
	"invite":  {arguments: inviteEffectArguments, membership: true},
	"request": {arguments: requestEffectArguments},
	"receive": {arguments: receiveEffectArguments, prior: true},
	"approve": {arguments: approveEffectArguments, membership: true, prior: true},
	"import":  {arguments: importEffectArguments, prior: true},
	"admit":   {arguments: admitEffectArguments, membership: true},
	"accept":  {arguments: hostedAcceptEffectArguments, membership: true},
	"fetch":   {arguments: fetchEffectArguments, admissionPrior: true},
	"connect": {arguments: connectEffectArguments, admissionPrior: true},
	"wake":    {arguments: wakeEffectArguments, admissionPrior: true},
}

func receiveEffectArguments(value any) (map[string]any, error) {
	if err := closedMembers(value, "input.call.arguments", "request_file"); err != nil {
		return nil, err
	}
	file, err := seatBindingRefFrom(value.(map[string]any)["request_file"], "input.call.arguments.request_file")
	if err != nil {
		return nil, err
	}
	return map[string]any{"request_file": file}, nil
}

func requestPriorFrom(value any) (*seatBindingRequestPrior, error) {
	f := newSeatBindingFields(value, "input.prior", "request_id", "request_file")
	requestID := f.text("request_id", seatBindingMaxIDBytes)
	if f.err != nil {
		return nil, f.err
	}
	file, err := seatBindingRefFrom(f.object["request_file"], "input.prior.request_file")
	if err != nil {
		return nil, err
	}
	return &seatBindingRequestPrior{RequestID: requestID, File: file}, nil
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
	var prior *seatBindingRequestPrior
	var admission *seatBindingAdmission
	if form.prior {
		if prior, err = requestPriorFrom(object["prior"]); err != nil {
			return seatBindingEffect{}, err
		}
		if file, ok := arguments["request_file"]; ok && file != prior.File {
			return seatBindingEffect{}, seatBindingInputRefusal("input.call.arguments.request_file is not input.prior.request_file")
		}
	} else if form.admissionPrior {
		if admission, err = seatBindingAdmissionFrom(object["prior"]); err != nil {
			return seatBindingEffect{}, err
		}
	} else if object["prior"] != nil {
		return seatBindingEffect{}, seatBindingInputRefusal("input.prior must be null for %s", operation)
	}
	binding, err := seatBindingFrom(object["binding"], "binding", false)
	if err != nil {
		return seatBindingEffect{}, err
	}
	effect := seatBindingEffect{
		operation: operation, binding: binding, seat: seatBindingSeat{DIDKey: key},
		attemptKey: attemptKey, arguments: arguments, prior: prior, admission: admission,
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
// stamp of this binding under another attempt or intent refuses, and so
// does a stamp that is not whole, which is never taken for another binding.
func (e seatBindingEffect) sameAttempt(retained *awid.IDEffectStamp, where string) (bool, error) {
	if retained == nil {
		return false, nil
	}
	if err := checkStamp(retained, where); err != nil {
		return false, err
	}
	if retained.BindingID != e.binding.BindingID {
		return false, nil
	}
	if retained.AttemptKey != e.attemptKey || retained.IntentSHA256 != e.intent {
		return false, seatBindingMismatch("%s already holds binding %s's %s under attempt %s; it is kept, and only that attempt continues it", where, e.binding.BindingID, e.operation, retained.AttemptKey)
	}
	return true, nil
}

// readRefBytes reads the file ref names under the expected-binding file
// policy, at most max bytes, and requires its exact digest.
func readRefBytes(ref seatBindingRef, max int, what string) ([]byte, error) {
	raw, err := readSeatBindingFileBytes(ref.Path, max)
	if err != nil {
		return nil, seatBindingInputRefusal("read the %s: %v", what, err)
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != ref.SHA256 {
		return nil, seatBindingInputRefusal("the %s %s is not the referenced digest %s", what, ref.Path, ref.SHA256)
	}
	return raw, nil
}

// checkStamp requires a present stamp to be whole: canonical binding and
// attempt UUIDs and a 64-hex intent digest.
func checkStamp(s *awid.IDEffectStamp, where string) error {
	if !seatBindingUUIDPattern.MatchString(s.BindingID) || !seatBindingUUIDPattern.MatchString(s.AttemptKey) || !seatBindingHashPattern.MatchString(s.IntentSHA256) {
		return seatBindingMismatch("%s holds an attempt stamp that is not whole; it is kept as it is", where)
	}
	return nil
}

// stampedFor reports whether a present, whole stamp names binding.
func stampedFor(s *awid.IDEffectStamp, bindingID, where string) (bool, error) {
	if s == nil {
		return false, nil
	}
	if err := checkStamp(s, where); err != nil {
		return false, err
	}
	return s.BindingID == bindingID, nil
}

// guardedLockRefusal is a guarded effect's answer when its home is held by
// another run: temporary, with nothing kept, and the same file to run again
// once that run ends. Every other error passes as it is.
func guardedLockRefusal(err error) error {
	if errors.Is(err, awconfig.ErrLockUnavailable) {
		return seatBindingUnavailable("%v; nothing was kept: run the same expected-binding file again once that run ends", err)
	}
	return err
}
