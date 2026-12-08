package main

// The guarded local create (seat-binding r4 §4, the create row): `id create
// --local --expected-binding-file F --json` creates a seat's key only for
// the binding and attempt F names, after before_create's checks, and binds
// that attempt in the seat home before the key exists. The same attempt run
// again, whatever happened to its answer, recovers the same key; a home this
// attempt did not make, or made for another binding or attempt, refuses and
// is kept as it is. It creates a local identity only: no certificate,
// registration, admission, connect or wake. The closed forms are in
// docs/design/aweb-cli.md, "The guarded local create".

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// seatBindingCreateEffect is one parsed create effect file.
type seatBindingCreateEffect struct {
	binding    seatBinding
	membership seatBindingRef
	attemptKey string
}

// guardedCreateRecord is the seat home's retained create attempt
// (standinghome.SeatCreateFile): written, intended, before the key exists,
// and done, naming the key, before success is answered.
type guardedCreateRecord struct {
	Version      int    `json:"version"`
	BindingID    string `json:"binding_id"`
	AttemptKey   string `json:"attempt_key"`
	SeatHome     string `json:"seat_home"`
	IntentSHA256 string `json:"intent_sha256"`
	State        string `json:"state"`
	DIDKey       string `json:"did_key,omitempty"`
}

const (
	guardedCreateVersion       = 1
	guardedCreateIntended      = "intended"
	guardedCreateDone          = "done"
	maxGuardedCreateRecord     = 4096
	guardedCreateChecksTimeout = time.Minute
)

type guardedCreateSeat struct {
	DIDKey string `json:"did_key"`
}

// guardedCreateOK is the create effect's answer.
type guardedCreateOK struct {
	Surface      seatBindingSurface `json:"surface"`
	Mode         string             `json:"mode"`
	Operation    string             `json:"operation"`
	BindingID    string             `json:"binding_id"`
	AttemptKey   string             `json:"attempt_key"`
	IntentSHA256 string             `json:"intent_sha256"`
	Status       string             `json:"status"`
	Seat         guardedCreateSeat  `json:"seat"`
}

// Tests interrupt initialization before its intent exists as well as the
// retained attempt's later phases. The lock hook runs while create is held.
var afterGuardedCreateMarker, afterGuardedCreateLock func() error

// Each runs once its step's effect is durable; a test sets one to interrupt
// the create there.
var afterGuardedCreateIntent, afterGuardedCreateKey, afterGuardedCreateIdentity func() error

// readSeatBindingCreateEffect reads a create effect file under the
// expected-binding file policy, and returns it with the file's exact bytes,
// which are the attempt's intent.
func readSeatBindingCreateEffect(path string) (seatBindingCreateEffect, []byte, error) {
	raw, object, err := readSeatBindingFile(path)
	if err != nil {
		return seatBindingCreateEffect{}, nil, err
	}
	if object["mode"] != "effect" {
		return seatBindingCreateEffect{}, nil, seatBindingInputRefusal("mode %q is not effect", object["mode"])
	}
	if err := closedMembers(object, "input", "surface", "mode", "binding", "seat", "call", "prior", "membership"); err != nil {
		return seatBindingCreateEffect{}, nil, err
	}
	if err := checkSeatBindingSurface(object["surface"]); err != nil {
		return seatBindingCreateEffect{}, nil, err
	}
	if object["seat"] != nil {
		return seatBindingCreateEffect{}, nil, seatBindingInputRefusal("input.seat must be null for create")
	}
	if object["prior"] != nil {
		return seatBindingCreateEffect{}, nil, seatBindingInputRefusal("input.prior must be null for create")
	}
	call := newSeatBindingFields(object["call"], "input.call", "operation", "attempt_key", "arguments")
	call.oneOf("operation", "create")
	attemptKey := call.text("attempt_key", 36)
	if attemptKey != "" && !seatBindingUUIDPattern.MatchString(attemptKey) {
		call.refuse("attempt_key", "must be a canonical lowercase UUID")
	}
	if call.err != nil {
		return seatBindingCreateEffect{}, nil, call.err
	}
	if err := closedMembers(call.object["arguments"], "input.call.arguments"); err != nil {
		return seatBindingCreateEffect{}, nil, err
	}
	binding, err := seatBindingFrom(object["binding"], "binding", false)
	if err != nil {
		return seatBindingCreateEffect{}, nil, err
	}
	membership, err := seatBindingRefFrom(object["membership"], "membership")
	if err != nil {
		return seatBindingCreateEffect{}, nil, err
	}
	return seatBindingCreateEffect{binding: binding, membership: membership, attemptKey: attemptKey}, raw, nil
}

// runGuardedLocalCreate is `id create --local --expected-binding-file F`.
func runGuardedLocalCreate(cmd *cobra.Command, file string) error {
	if flag := cmd.Flag("json"); flag == nil || flag.Value.String() != "true" {
		return usage("--expected-binding-file answers only as JSON: pass --json")
	}
	effect, raw, err := readSeatBindingCreateEffect(file)
	if err != nil {
		return err
	}
	home, err := creatableHome(cmd)
	if err != nil {
		return err
	}
	result, err := executeGuardedLocalCreate(cmd.Context(), home, effect, raw, teamServiceResolver)
	if err != nil {
		return err
	}
	out, err := json.Marshal(result)
	if err != nil {
		return err
	}
	_, err = cmd.OutOrStdout().Write(append(out, '\n'))
	return err
}

// executeGuardedLocalCreate creates, resumes or answers again the create
// attempt effect names, in home, which must be its bound seat home. raw is
// the effect file's exact bytes.
func executeGuardedLocalCreate(ctx context.Context, home standinghome.Home, effect seatBindingCreateEffect, raw []byte, resolver awid.TXTResolver) (guardedCreateOK, error) {
	b := effect.binding
	bound, err := standinghome.Resolve("", &b.SeatHome)
	if err != nil {
		return guardedCreateOK{}, seatBindingMismatch("seat home %s: %v", b.SeatHome, err)
	}
	if bound.Root != home.Root {
		return guardedCreateOK{}, seatBindingMismatch("--identity-home %s is not the bound seat home %s", home.Root, bound.Root)
	}
	sum := sha256.Sum256(raw)
	want := guardedCreateRecord{
		Version: guardedCreateVersion, BindingID: b.BindingID, AttemptKey: effect.attemptKey,
		SeatHome: home.Root, IntentSHA256: hex.EncodeToString(sum[:]), State: guardedCreateIntended,
	}
	answer := func(status, didKey string) guardedCreateOK {
		return guardedCreateOK{
			Surface: seatBindingSurface{Name: seatBindingSurfaceName, Version: seatBindingSurfaceVersion},
			Mode:    "effect", Operation: "create", BindingID: want.BindingID, AttemptKey: want.AttemptKey,
			IntentSHA256: want.IntentSHA256, Status: status, Seat: guardedCreateSeat{DIDKey: didKey},
		}
	}

	retained, err := readGuardedCreateRecord(home.Root)
	if err != nil {
		return guardedCreateOK{}, err
	}
	switch {
	case retained == nil:
		if err := checkGuardedCreateInitialization(home.Root); err != nil {
			return guardedCreateOK{}, err
		}
	case retained != nil && !retained.sameAttempt(want):
		return guardedCreateOK{}, retained.otherAttempt()
	case retained != nil && retained.State == guardedCreateDone:
		didKey, err := guardedCreatedKey(home.Root, retained)
		if err != nil {
			return guardedCreateOK{}, err
		}
		return answer("already_exists", didKey), nil
	}

	// Repeat the complete authority checks for a fresh home, a keyless
	// initialization prefix, or this attempt's unfinished home. An inert
	// marker/lock is not evidence of a previous attempt or a signing identity.
	checkCtx, cancel := context.WithTimeout(ctx, guardedCreateChecksTimeout)
	defer cancel()
	machine, err := checkSeatBindingMachine(checkCtx, b.Issuer, b.Person, resolver)
	if err != nil {
		return guardedCreateOK{}, err
	}
	team, err := checkSeatBindingTeam(checkCtx, b.Team, resolver)
	if err != nil {
		return guardedCreateOK{}, err
	}
	if _, err := checkSeatBindingCreatable(checkCtx, b, machine, team, effect.membership, resolver); err != nil {
		return guardedCreateOK{}, err
	}
	if err := checkCtx.Err(); err != nil {
		return guardedCreateOK{}, seatBindingUnavailable("seat create checks did not finish within their deadline; retry with the same expected-binding file: %v", err)
	}

	root := home.Root
	statePath := filepath.Join(root, standinghome.CreateAttemptFile)
	if err := standinghome.WriteMarker(root); err != nil {
		return guardedCreateOK{}, err
	}
	if err := runHook(afterGuardedCreateMarker); err != nil {
		return guardedCreateOK{}, err
	}
	lock, err := awconfig.TryLockExclusive(statePath + ".lock")
	if err != nil {
		return guardedCreateOK{}, seatBindingUnavailable("another create of seat home %s is running, or its lock is unavailable: %v", root, err)
	}
	defer lock.Close()
	if err := runHook(afterGuardedCreateLock); err != nil {
		return guardedCreateOK{}, err
	}
	// The attempt, recorded under the home lock before its key exists: in a
	// home that holds nothing else, or the same attempt's own.
	status := "resumed"
	var done string
	if err := withGuardedCreateHomeLock(home, func() error {
		current, err := readGuardedCreateRecord(root)
		if err != nil {
			return err
		}
		if current != nil {
			if !current.sameAttempt(want) {
				return current.otherAttempt()
			}
			if current.State == guardedCreateDone {
				done, err = guardedCreatedKey(root, current)
			}
			return err
		}
		if err := checkGuardedCreateInitialization(root); err != nil {
			return err
		}
		if err := removeStagingFiles(root); err != nil {
			return err
		}
		status = "created"
		return writeGuardedCreateRecord(root, want)
	}); err != nil {
		return guardedCreateOK{}, err
	}
	if done != "" {
		return answer("already_exists", done), nil
	}
	if err := runHook(afterGuardedCreateIntent); err != nil {
		return guardedCreateOK{}, err
	}

	// The key, installed by the local create's own writer. A home whose
	// identity this attempt already wrote keeps its key.
	var key ed25519.PrivateKey
	if err := withGuardedCreateHomeLock(home, func() error {
		if _, err := os.Lstat(filepath.Join(root, "identity.yaml")); err == nil {
			didKey, ok := keyOnlyIdentity(root, true)
			if !ok {
				return seatBindingMismatch("seat home %s holds an identity this attempt did not complete; it is kept as it is", root)
			}
			key, err = awid.LoadSigningKey(filepath.Join(root, "signing.key"))
			if err == nil && awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)) != didKey {
				err = errors.New("the seat's key is not its identity's")
			}
			return err
		}
		var err error
		key, _, err = unaddressedKey(root, unaddressedCreate{Guarded: true}, statePath)
		return err
	}); err != nil {
		return guardedCreateOK{}, err
	}
	didKey := awid.ComputeDIDKey(key.Public().(ed25519.PublicKey))
	if err := runHook(afterGuardedCreateKey); err != nil {
		return guardedCreateOK{}, err
	}

	if err := withGuardedCreateHomeLock(home, func() error {
		if _, err := os.Lstat(filepath.Join(root, "identity.yaml")); err == nil {
			return nil
		}
		return standinghome.WriteIdentity(home, keyOnlyIdentityRecord(didKey), "")
	}); err != nil {
		return guardedCreateOK{}, err
	}
	if err := runHook(afterGuardedCreateIdentity); err != nil {
		return guardedCreateOK{}, err
	}

	// Done, naming the key, before success is answered; then the local
	// create's own record goes, as it does when that create finishes.
	if err := withGuardedCreateHomeLock(home, func() error {
		finished := want
		finished.State, finished.DIDKey = guardedCreateDone, didKey
		if err := writeGuardedCreateRecord(root, finished); err != nil {
			return err
		}
		if err := os.Remove(statePath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}); err != nil {
		return guardedCreateOK{}, err
	}
	return answer(status, didKey), nil
}

// checkGuardedCreateInitialization recognizes only a keyless initialization
// prefix, never an unrecorded identity or an unguarded create attempt. It is
// read before authority checks and repeated under both locks before binding
// the intent. Generic before_create still requires a fresh home.
func checkGuardedCreateInitialization(root string) error {
	if _, err := standinghome.Resolve("", &root); err != nil {
		return seatBindingMismatch("seat home %s is not a valid keyless initialization: %v; keep it for inspection", root, err)
	}
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return seatBindingUnavailable("read seat home %s before initialization: %v", root, err)
	}
	for _, entry := range entries {
		path := filepath.Join(root, entry.Name())
		if entry.Name() == standinghome.MarkerFile || entry.Name() == standinghome.CreateAttemptFile+".lock" {
			info, err := os.Lstat(path)
			if err == nil && info.Mode().IsRegular() {
				continue
			}
		} else if staging, err := standinghome.IsStagingFile(path); err == nil && staging {
			continue
		}
		return seatBindingMismatch("seat home %s holds %s without this attempt's intent; keep it for inspection instead of adopting it", root, entry.Name())
	}
	return nil
}

// withGuardedCreateHomeLock preserves the temporary refusal in every guarded
// phase without changing the common home-lock owner or ordinary commands.
func withGuardedCreateHomeLock(home standinghome.Home, write func() error) error {
	err := withHomeLock(home, write)
	if errors.Is(err, awconfig.ErrLockUnavailable) {
		return seatBindingUnavailable("seat home %s is in use; retry this create with the same expected-binding file", home.Root)
	}
	return err
}

func runHook(hook func() error) error {
	if hook == nil {
		return nil
	}
	return hook()
}

func (r guardedCreateRecord) sameAttempt(want guardedCreateRecord) bool {
	return r.BindingID == want.BindingID && r.AttemptKey == want.AttemptKey &&
		r.SeatHome == want.SeatHome && r.IntentSHA256 == want.IntentSHA256
}

func (r guardedCreateRecord) otherAttempt() error {
	return seatBindingMismatch("seat home %s holds create attempt %s of binding %s, with another intent than this file; it is kept as it is", r.SeatHome, r.AttemptKey, r.BindingID)
}

// guardedCreatedKey is the key a done attempt created, when the home still
// holds exactly that local identity.
func guardedCreatedKey(root string, r *guardedCreateRecord) (string, error) {
	didKey, ok := keyOnlyIdentity(root, true)
	if !ok || didKey != r.DIDKey {
		return "", seatBindingMismatch("seat home %s no longer holds the local identity %s its create attempt made; it is kept as it is", root, r.DIDKey)
	}
	return didKey, nil
}

func guardedCreateRecordFile(root string) awconfig.RecoveryFile {
	return awconfig.RecoveryFile{Home: awconfig.IdentityHome{Root: root}, Name: standinghome.SeatCreateFile}
}

// readGuardedCreateRecord is root's retained create attempt, or nil when it
// holds none. A record that cannot be read is not an absent one.
func readGuardedCreateRecord(root string) (*guardedCreateRecord, error) {
	raw, err := guardedCreateRecordFile(root).ReadBounded(maxGuardedCreateRecord)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, seatBindingUnavailable("read seat home %s's create attempt: %v", root, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var r guardedCreateRecord
	if err := dec.Decode(&r); err != nil || r.Version != guardedCreateVersion ||
		(r.State != guardedCreateIntended && r.State != guardedCreateDone) || (r.State == guardedCreateDone) == (r.DIDKey == "") {
		return nil, seatBindingMismatch("seat home %s's create attempt record is not valid; it is kept as it is", root)
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, seatBindingMismatch("seat home %s's create attempt record must contain one JSON document; it is kept as it is", root)
	}
	return &r, nil
}

func writeGuardedCreateRecord(root string, r guardedCreateRecord) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return guardedCreateRecordFile(root).Write(append(raw, '\n'))
}
