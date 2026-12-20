package main

import (
	"context"
	"encoding/json"
	"path/filepath"
)

type permanentForegroundExchange struct {
	verb, target string
	open         func(context.Context, string) (permanentRunOwner, error)
	prepared     *permanentRunBinding
	minted       *permanentRunRequest
}

// Use the factory only after checking the invocation scope. The owner then
// rechecks the original person, resident and exact operation.
func (e *permanentForegroundExchange) run(ctx context.Context, operation string, raw json.RawMessage) (any, error) {
	switch operation {
	case "prepare":
		var declaration permanentRunDeclaration
		if err := decodePermanentRun(raw, &declaration); err != nil {
			return nil, err
		}
		if e.verb != "spawn" || e.target != declaration.Soul || e.prepared != nil {
			return nil, invalidForegroundOperation()
		}
		owner, err := e.open(ctx, operation)
		if err != nil {
			return nil, err
		}
		binding, err := owner.prepare(ctx, declaration)
		if err != nil {
			return nil, err
		}
		e.prepared = &binding
		return struct {
			Binding permanentRunBinding `json:"binding"`
		}{binding}, nil
	case "mint":
		var request permanentRunMint
		if err := decodePermanentRun(raw, &request); err != nil {
			return nil, err
		}
		if err := request.validate(); err != nil {
			return nil, err
		}
		if e.verb != "spawn" || e.prepared == nil || request.Binding != *e.prepared || e.minted != nil ||
			request.GrantHome != request.grantHome() {
			return nil, invalidForegroundOperation()
		}
		owner, err := e.open(ctx, operation)
		if err != nil {
			return nil, err
		}
		// Record the attempted tuple before the call. A lost mint answer
		// must not move this invocation onto a different run.
		e.minted = &request.permanentRunRequest
		return owner.mint(ctx, request)
	case "release":
		var request permanentRunRelease
		if err := decodePermanentRun(raw, &request); err != nil {
			return nil, err
		}
		if err := request.validate(); err != nil {
			return nil, err
		}
		if !e.allowsRelease(request.permanentRunRequest) {
			return nil, invalidForegroundOperation()
		}
		if e.verb == "retire" {
			e.minted = &request.permanentRunRequest
		}
		owner, err := e.open(ctx, operation)
		if err != nil {
			return nil, err
		}
		return owner.release(ctx, request)
	default:
		return nil, invalidForegroundOperation()
	}
}

func (e *permanentForegroundExchange) allowsRelease(request permanentRunRequest) bool {
	if e.minted != nil {
		return *e.minted == request
	}
	return e.verb == "retire" && filepath.Base(request.RuntimeHome) == e.target
}

func invalidForegroundOperation() error {
	return refuse("permanent_owner_scope_mismatch", "This private operation does not match the verified foreground invocation.")
}
