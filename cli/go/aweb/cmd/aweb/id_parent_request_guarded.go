package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// The guarded request (seat-binding r4 §4, the request row): this binding's
// seat signs its request against the bound machine's invitation once. The
// attempt and the exact signed request are kept together, stamped on the
// outgoing record (effects.request) under the requester's lock, before the
// request file is published. The same attempt publishes those kept bytes
// again where the file is absent, and stops for inspection where the file
// holds anything else; another attempt for this binding refuses. Nothing is
// signed again.

// afterGuardedRequestChecks, when set by a test, runs after a new request's
// checks and before it is signed and kept.
var afterGuardedRequestChecks func()

type guardedRequestOutput struct {
	idParentRequestOutput
	BindingID    string `json:"binding_id"`
	AttemptKey   string `json:"attempt_key"`
	IntentSHA256 string `json:"intent_sha256"`
	Status       string `json:"status"`
}

func requestEffectArguments(value any) (map[string]any, error) {
	f := newSeatBindingFields(value, "input.call.arguments", "domain", "invitation_id", "parent", "out")
	domain := f.domain("domain")
	invitation := f.text("invitation_id", seatBindingMaxIDBytes)
	parent := f.registeredID("parent")
	out := f.path("out")
	if f.err != nil {
		return nil, f.err
	}
	return map[string]any{"domain": domain, "invitation_id": invitation, "parent": parent, "out": out}, nil
}

// runGuardedRequest is `id parent request --expected-binding-file F`.
func runGuardedRequest(cmd *cobra.Command, file, domain, invitationID, parent, out string) error {
	if flag := cmd.Flag("json"); flag == nil || flag.Value.String() != "true" {
		return usage("--expected-binding-file answers only as JSON: pass --json")
	}
	for _, name := range []string{"human", "human-domain", "root-parent"} {
		if flag := cmd.Flag(name); flag != nil && flag.Changed {
			return usage("--%s does not take --expected-binding-file: the guarded request is the seat's, to its machine", name)
		}
	}
	effect, err := readSeatBindingEffect(file, "request")
	if err != nil {
		return err
	}
	a := effect.arguments
	if domain != a["domain"] || invitationID != a["invitation_id"] || parent != a["parent"] || out != a["out"] {
		return seatBindingMismatch("--domain, --invitation-id, --parent and --out are not the effect's arguments")
	}
	home, err := selectedHome(cmd)
	if err != nil {
		return err
	}
	result, err := executeGuardedRequest(home, effect)
	if err != nil {
		return guardedLockRefusal(err)
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return err
	}
	_, err = cmd.OutOrStdout().Write(append(raw, '\n'))
	return err
}

func executeGuardedRequest(home standinghome.Home, effect seatBindingEffect) (guardedRequestOutput, error) {
	b, a := effect.binding, effect.arguments
	bound, err := standinghome.Resolve("", &b.SeatHome)
	if err != nil || bound.Root != home.Root {
		return guardedRequestOutput{}, seatBindingMismatch("the request is the bound seat's, in %s, not %s's", b.SeatHome, home.Root)
	}
	if a["parent"] != b.Issuer.ID || a["domain"] != b.Issuer.Domain {
		return guardedRequestOutput{}, seatBindingMismatch("the request is to the bound machine %s in %s", b.Issuer.ID, b.Issuer.Domain)
	}
	if _, err := bindingSeat(b, effect.seat); err != nil {
		return guardedRequestOutput{}, err
	}
	out := a["out"].(string)
	store := awconfig.IDRequestFileStore{Dir: awconfig.IdentityRequestsDir(home.Root)}
	answer := func(raw []byte, status string) (guardedRequestOutput, error) {
		if err := publishRequest(out, raw); err != nil {
			return guardedRequestOutput{}, err
		}
		summary, err := requestSummary(raw)
		if err != nil {
			return guardedRequestOutput{}, err
		}
		return guardedRequestOutput{idParentRequestOutput: summary, BindingID: b.BindingID, AttemptKey: effect.attemptKey, IntentSHA256: effect.intent, Status: status}, nil
	}
	kept, err := keptRequest(effect, store)
	if err != nil {
		return guardedRequestOutput{}, err
	}
	if kept != nil {
		return answer([]byte(kept.Request), "replayed")
	}

	if err := checkSeatCreated(b, effect.seat); err != nil {
		return guardedRequestOutput{}, err
	}
	if _, err := os.Lstat(out); !errors.Is(err, os.ErrNotExist) {
		return guardedRequestOutput{}, usage("refusing to overwrite %s", out)
	}
	if afterGuardedRequestChecks != nil {
		afterGuardedRequestChecks()
	}
	status := "done"
	_, raw, err := executeIDParentRequest(home, idParentRequestInput{
		InvitationID: a["invitation_id"].(string), Parent: a["parent"].(string), Domain: a["domain"].(string),
		Retain: func(store awconfig.IDRequestFileStore, request *awconfig.IDOutgoingRequest) (*awconfig.IDOutgoingRequest, error) {
			kept, err := keptRequest(effect, store)
			if err != nil || kept != nil {
				status = "replayed"
				return kept, err
			}
			request.Effects = &awconfig.IDRequestEffects{Request: effect.stamp()}
			return nil, nil
		},
	})
	if err != nil {
		return guardedRequestOutput{}, err
	}
	return answer(raw, status)
}

// keptRequest is the outgoing request store keeps for effect's binding, read
// from every record: nil when there is none, the record when exactly one is
// this attempt's, and a refusal for another attempt, a stamp that is not
// whole, two records of the attempt, or a store that cannot all be read.
func keptRequest(effect seatBindingEffect, store awconfig.IDRequestFileStore) (*awconfig.IDOutgoingRequest, error) {
	return keptRequestFor(effect, store, func(e *awconfig.IDRequestEffects) *awid.IDEffectStamp { return e.Request })
}

// keptRequestFor is keptRequest for the operation stampOf selects.
func keptRequestFor(effect seatBindingEffect, store awconfig.IDRequestFileStore, stampOf func(*awconfig.IDRequestEffects) *awid.IDEffectStamp) (*awconfig.IDOutgoingRequest, error) {
	requests, err := store.Requests()
	if err != nil {
		return nil, seatBindingMismatch("the seat's outgoing requests cannot all be read: %v", err)
	}
	var kept *awconfig.IDOutgoingRequest
	for _, request := range requests {
		if request.Effects == nil {
			continue
		}
		same, err := effect.sameAttempt(stampOf(request.Effects), "request "+request.RequestID)
		if err != nil {
			return nil, err
		}
		if same && kept != nil {
			return nil, seatBindingMismatch("requests %s and %s both hold binding %s's %s attempt; they are kept as they are", kept.RequestID, request.RequestID, effect.binding.BindingID, effect.operation)
		}
		if same {
			kept = request
		}
	}
	return kept, nil
}

// requestSummary is request's answer for the signed request raw.
func requestSummary(raw []byte) (idParentRequestOutput, error) {
	request, err := awid.DecodeIDCertificateRequest(raw)
	if err != nil {
		return idParentRequestOutput{}, err
	}
	fingerprint, err := awid.IDKeyFingerprint(request.SubjectKey())
	if err != nil {
		return idParentRequestOutput{}, err
	}
	return idParentRequestOutput{
		RequestID: request.RequestID(), InvitationID: request.InvitationID(),
		ID: request.ID(), Kind: string(request.Kind()), Fingerprint: fingerprint,
	}, nil
}

// publishRequest makes path hold exactly raw: written exclusively and
// synced, with its directory, where it is absent; left as it is where it
// already holds raw. Anything else at path, a file cut short by an
// interrupted write included, stops for inspection and is never
// overwritten.
func publishRequest(path string, raw []byte) error {
	existing, err := os.ReadFile(path)
	switch {
	case err == nil && bytes.Equal(existing, raw):
		return nil
	case err == nil:
		return seatBindingMismatch("%s does not hold this attempt's kept request; it is left as it is: inspect it, and remove it only if it is not a request you sent, to publish the kept request again", path)
	case !errors.Is(err, os.ErrNotExist):
		return seatBindingUnavailable("read %s: %v", path, err)
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return seatBindingUnavailable("publish %s: %v", path, err)
	}
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return seatBindingUnavailable("publish %s: %v", path, err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return seatBindingUnavailable("publish %s: %v", path, err)
	}
	if err := f.Close(); err != nil {
		return seatBindingUnavailable("publish %s: %v", path, err)
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return seatBindingUnavailable("publish %s: %v", path, err)
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return seatBindingUnavailable("publish %s: %v", path, err)
	}
	return nil
}
