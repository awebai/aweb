//go:build permanent_foreground_fixture && unix

package main

import (
	"context"
	"encoding/json"
	"io"
	"path/filepath"
	"strings"

	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/personlocal"
)

// permanentForegroundOwner belongs to one foreground process. A new retire
// reopens the authorized resident and reconciles a native resident-owned intent.
type permanentForegroundOwner struct {
	native   permanentRunOwner
	person   personlocal.Selection
	spawn    bool
	agents   string
	prepared *permanentRunBinding
	run      *permanentRunRequest
}

func newPermanentForegroundOwner(ctx context.Context, native permanentRunOwner, agents string, spawn bool) (*permanentForegroundOwner, error) {
	person, err := personlocal.Selected()
	if err != nil {
		return nil, err
	}
	if native.actorDID == "" || native.actorDID != person.ID || native.lookup == nil {
		return nil, refuse("permanent_owner_unavailable", "The current selected person has no protected selection for this operation.")
	}
	o := &permanentForegroundOwner{native: native, person: person, spawn: spawn, agents: agents}
	o.native.authorizeActor = o.authorize
	if err := o.authorize(ctx); err != nil {
		return nil, err
	}
	return o, nil
}

func (o *permanentForegroundOwner) authorize(ctx context.Context) error {
	current, err := personlocal.Selected()
	if err != nil || current != o.person {
		return refuse("selected_person_mismatch", "The selected person changed during the permanent run operation.")
	}
	signer, err := founderauth.OpenSelectedPerson(ctx, current.ID, current.Domain)
	if err != nil {
		return err
	}
	defer signer.Close()
	verified, err := resolveInvitedPerson(ctx, o.native.resolver, current.ID, current.Domain)
	if err != nil {
		return err
	}
	if signer.DIDKey != verified.didKey {
		return refuse("permanent_owner_mismatch", "The retained person does not hold the verified current key.")
	}
	// Opening and checking custody can take I/O. Refuse a crossed selection.
	current, err = personlocal.Selected()
	if err != nil || current != o.person {
		return refuse("selected_person_mismatch", "The selected person changed during the permanent run operation.")
	}
	return nil
}

func (o *permanentForegroundOwner) serve(ctx context.Context, op string, raw []byte, output io.Writer) error {
	if err := o.authorize(ctx); err != nil {
		return err
	}
	var answer any
	switch op {
	case "prepare":
		if !o.spawn || o.prepared != nil {
			return wrongPermanentForegroundOperation()
		}
		var request permanentRunDeclaration
		if err := decodePermanentRun(raw, &request); err != nil {
			return err
		}
		binding, err := o.native.prepare(ctx, request)
		if err != nil {
			return err
		}
		if err := o.authorize(ctx); err != nil {
			return err
		}
		o.prepared = &binding
		answer = struct {
			Binding permanentRunBinding `json:"binding"`
		}{binding}
	case "mint":
		var request permanentRunMint
		if err := decodePermanentRun(raw, &request); err != nil {
			return err
		}
		if !o.spawn || o.prepared == nil || request.Binding != *o.prepared {
			return wrongPermanentForegroundOperation()
		}
		if err := o.selectRun(request.permanentRunRequest); err != nil {
			return err
		}
		result, err := o.native.mint(ctx, request)
		if err != nil {
			return err
		}
		answer = result
	case "release":
		var request permanentRunRelease
		if err := decodePermanentRun(raw, &request); err != nil {
			return err
		}
		if o.spawn && o.run == nil {
			return wrongPermanentForegroundOperation()
		}
		if err := o.selectRun(request.permanentRunRequest); err != nil {
			return err
		}
		result, err := o.native.release(ctx, request)
		if err != nil {
			return err
		}
		answer = result
	default:
		return wrongPermanentForegroundOperation()
	}
	return json.NewEncoder(output).Encode(answer)
}

func (o *permanentForegroundOwner) selectRun(run permanentRunRequest) error {
	if err := run.validate(); err != nil {
		return err
	}
	rel, err := filepath.Rel(o.agents, run.RuntimeHome)
	if err != nil || !filepath.IsLocal(rel) || rel == "." || !strings.Contains(rel, string(filepath.Separator)) {
		return wrongPermanentForegroundOperation()
	}
	if o.run != nil && *o.run != run {
		return wrongPermanentForegroundOperation()
	}
	if o.run == nil {
		o.run = &run
	}
	return nil
}

func wrongPermanentForegroundOperation() error {
	return refuse("permanent_foreground_scope", "The protected foreground invocation cannot authorize this operation or run.")
}
