package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/internal/pathpreflight"
)

// hostedJoinContext is what a hosted team join pins, one per invitation:
// before sign-in, the service, the signed-in address, the branch (an
// existing ID or a new one) and the chosen person's ID, key, domain and
// custody; after inspection, the invitation's target and the digest of the
// acceptance's exact bytes. A resume must present the same; nothing in it is
// replaced.
type hostedJoinContext struct {
	V          int                `json:"v"`
	Origin     string             `json:"origin"`
	Address    string             `json:"address"`
	Branch     string             `json:"branch"` // "existing" or "new"
	Subject    *hostedJoinSubject `json:"subject"`
	Target     *hostedJoinTarget  `json:"target,omitempty"`
	Acceptance string             `json:"acceptance_sha256,omitempty"`
}

type hostedJoinSubject struct {
	ID  string `json:"did_aw"`
	Key string `json:"did_key"`
	// Domain is an existing person's. A new person's is the one the pinned
	// origin's service issues IDs under, which their sign-in keeps.
	Domain string `json:"domain"`
	// Custody is where the person's key is held: their record directory for
	// an existing person, the sign-in's protected home for a new one.
	Custody string `json:"custody"`
}

type hostedJoinTarget struct {
	InviteID string `json:"invite_id"`
	TeamID   string `json:"team_id"`
	Name     string `json:"name"`
}

// hostedJoin is one command's hold on an invitation's join: the
// invitation's lock, held until Close, and its pinned context, if any.
type hostedJoin struct {
	store   awconfig.RecoveryFile
	path    string
	pinned  *hostedJoinContext
	release func()
}

// openHostedJoin takes token's join for this command. The token is a bearer
// secret: only its digest names the join's directory, and it is never
// written. A join another command holds refuses as join_in_progress.
func openHostedJoin(token string) (*hostedJoin, error) {
	sum := sha256.Sum256([]byte(token))
	dir, err := awconfig.PathInUserState("hosted-join", hex.EncodeToString(sum[:]))
	if err != nil {
		return nil, err
	}
	if err := pathpreflight.PreflightDir(dir, "hosted join", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	lock, err := awconfig.TryLockExclusive(filepath.Join(dir, "join.lock"))
	if err != nil {
		return nil, refuse("join_in_progress", "another command is joining this invitation; let it finish, then run the join again")
	}
	join := &hostedJoin{store: awconfig.RecoveryFile{Home: awconfig.IdentityHome{Root: dir, Source: awconfig.IdentityHomeFlag}, Name: "join.json"}, release: func() { lock.Close() }}
	if join.path, err = join.store.Path(); err != nil {
		join.Close()
		return nil, err
	}
	raw, err := join.store.ReadBounded(8192)
	if errors.Is(err, os.ErrNotExist) {
		return join, nil
	}
	if err != nil {
		join.Close()
		return nil, err
	}
	var pinned hostedJoinContext
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&pinned); err != nil || pinned.V != 1 || pinned.Subject == nil {
		join.Close()
		return nil, refuse("join_context_invalid", "the retained join for this invitation is unreadable; nothing was replaced")
	}
	join.pinned = &pinned
	return join, nil
}

// Close releases the invitation for another command; it is safe to call
// more than once.
func (j *hostedJoin) Close() {
	if j.release != nil {
		j.release()
		j.release = nil
	}
}

// Pinned is the intent a previous command pinned, or nil for a fresh one.
func (j *hostedJoin) Pinned() *hostedJoinContext { return j.pinned }

// Pin records want as the invitation's intent the first time, and
// afterwards accepts only the same address, branch, person, key and
// custody, refusing a change as join_subject_changed.
func (j *hostedJoin) Pin(want hostedJoinContext) error {
	want.V = 1
	if j.pinned == nil {
		want.Target, want.Acceptance = nil, ""
		if err := j.save(want); err != nil {
			return err
		}
		j.pinned = &want
		return nil
	}
	if want.Origin != j.pinned.Origin || want.Address != j.pinned.Address || want.Branch != j.pinned.Branch ||
		want.Subject == nil || *want.Subject != *j.pinned.Subject {
		return refuse("join_subject_changed", "this invitation's join was started for another address, person, key or custody; nothing was replaced. Resume it with its original selection")
	}
	return nil
}

// RecordAcceptance records the inspected target and the digest of the
// acceptance's exact bytes the first time, and afterwards accepts only the
// same, refusing a change as join_acceptance_changed.
func (j *hostedJoin) RecordAcceptance(target hostedJoinTarget, body []byte) error {
	if j.pinned == nil {
		return refuse("join_context_invalid", "pin the join's person before its acceptance")
	}
	sum := sha256.Sum256(body)
	digest := hex.EncodeToString(sum[:])
	if j.pinned.Target == nil {
		next := *j.pinned
		next.Target, next.Acceptance = &target, digest
		if err := j.save(next); err != nil {
			return err
		}
		j.pinned = &next
		return nil
	}
	if *j.pinned.Target != target || j.pinned.Acceptance != digest {
		return refuse("join_acceptance_changed", "this invitation's acceptance was started for another team, name or request; nothing was replaced. Resume it with the original person and invitation")
	}
	return nil
}

// ReleaseAcceptance forgets the recorded acceptance, which the service
// refused without recording it: another may be sent for the invitation.
func (j *hostedJoin) ReleaseAcceptance() error {
	if j.pinned == nil || j.pinned.Target == nil {
		return nil
	}
	next := *j.pinned
	next.Target, next.Acceptance = nil, ""
	if err := j.save(next); err != nil {
		return err
	}
	j.pinned = &next
	return nil
}

func (j *hostedJoin) save(context hostedJoinContext) error {
	raw, err := json.Marshal(context)
	if err != nil {
		return err
	}
	return j.store.Write(raw)
}
