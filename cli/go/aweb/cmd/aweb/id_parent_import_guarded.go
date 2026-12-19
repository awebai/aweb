package main

import (
	"context"
	"encoding/json"
	"reflect"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// The guarded import (seat-binding r4 §4, the import row): this binding's
// seat installs the bound machine's response once. Under the home lock the
// attempt (effects.import) and the exact response are kept on the
// still-outstanding outgoing request before the chain is installed or the
// identity pinned; then the chain goes in through the credential owner, the
// identity is pinned at the bound registry, and the request is marked
// imported with the stamp kept. Only that attempt resumes an import an
// interruption left unfinished; another attempt refuses even when the
// response and an installed chain are the same, a chain that is not the
// response's refuses, and the same attempt answers a finished import again
// from the record alone.

// afterGuardedImportChecks, when set by a test, runs after the guarded
// import's own checks and before the home lock.
var afterGuardedImportChecks func()

type guardedImportOutput struct {
	idParentImportOutput
	BindingID    string `json:"binding_id"`
	AttemptKey   string `json:"attempt_key"`
	IntentSHA256 string `json:"intent_sha256"`
	Status       string `json:"status"`
}

func importEffectArguments(value any) (map[string]any, error) {
	f := newSeatBindingFields(value, "input.call.arguments", "response_file", "domain", "registry_url")
	domain := f.domain("domain")
	registry := f.registryURL("registry_url")
	if f.err != nil {
		return nil, f.err
	}
	file, err := seatBindingRefFrom(f.object["response_file"], "input.call.arguments.response_file")
	if err != nil {
		return nil, err
	}
	return map[string]any{"response_file": file, "domain": domain, "registry_url": registry}, nil
}

// runGuardedImport is `id parent import RESPONSE --expected-binding-file F`.
func runGuardedImport(cmd *cobra.Command, file, response, domain, registry string) error {
	if flag := cmd.Flag("json"); flag == nil || flag.Value.String() != "true" {
		return usage("--expected-binding-file answers only as JSON: pass --json")
	}
	for _, name := range []string{"human", "human-domain"} {
		if flag := cmd.Flag(name); flag != nil && flag.Changed {
			return usage("--%s does not take --expected-binding-file: the guarded import is the seat's", name)
		}
	}
	effect, err := readSeatBindingEffect(file, "import")
	if err != nil {
		return err
	}
	a := effect.arguments
	if response != a["response_file"].(seatBindingRef).Path || domain != a["domain"] || registry != a["registry_url"] {
		return seatBindingMismatch("RESPONSE, --domain and --registry are not the effect's arguments")
	}
	home, err := selectedHome(cmd)
	if err != nil {
		return err
	}
	result, err := executeGuardedImport(cmd.Context(), home, effect, teamServiceResolver)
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

func executeGuardedImport(ctx context.Context, home standinghome.Home, effect seatBindingEffect, resolver awid.TXTResolver) (guardedImportOutput, error) {
	b, a := effect.binding, effect.arguments
	bound, err := standinghome.Resolve("", &b.SeatHome)
	if err != nil || bound.Root != home.Root {
		return guardedImportOutput{}, seatBindingMismatch("the import is the bound seat's, in %s, not %s's", b.SeatHome, home.Root)
	}
	if a["domain"] != b.Issuer.Domain || a["registry_url"] != b.Issuer.RegistryURL {
		return guardedImportOutput{}, seatBindingMismatch("the import is from the bound machine's domain %s, pinned at its registry %s", b.Issuer.Domain, b.Issuer.RegistryURL)
	}
	self, err := bindingSeat(b, effect.seat)
	if err != nil {
		return guardedImportOutput{}, err
	}
	raw, err := readRefBytes(a["response_file"].(seatBindingRef), awid.IDCertificateRequestMaxBytes, "response file")
	if err != nil {
		return guardedImportOutput{}, err
	}
	response, err := awid.DecodeIDCertificateResponse(raw)
	if err != nil {
		return guardedImportOutput{}, seatBindingInputRefusal("the response file is not a certificate response: %v", err)
	}
	if response.RequestID() != effect.prior.RequestID {
		return guardedImportOutput{}, seatBindingMismatch("the response answers request %s, not %s", response.RequestID(), effect.prior.RequestID)
	}
	request, err := readRefBytes(effect.prior.File, awid.IDCertificateRequestMaxBytes, "request file")
	if err != nil {
		return guardedImportOutput{}, err
	}
	store := awconfig.IDRequestFileStore{Dir: awconfig.IdentityRequestsDir(home.Root)}
	// importable checks the kept request as this binding's, and reports
	// whether this attempt is already kept on it.
	importable := func(current *awconfig.IDOutgoingRequest) (bool, error) {
		if current == nil || current.Request != string(request) {
			return false, seatBindingMismatch("the seat keeps no request %s with the effect's bytes", effect.prior.RequestID)
		}
		if current.Effects == nil {
			return false, seatBindingMismatch("request %s was not made for binding %s", effect.prior.RequestID, b.BindingID)
		}
		if made, err := stampedFor(current.Effects.Request, b.BindingID, "request "+current.RequestID); err != nil || !made {
			if err != nil {
				return false, err
			}
			return false, seatBindingMismatch("request %s was not made for binding %s", effect.prior.RequestID, b.BindingID)
		}
		elsewhere, err := keptRequestFor(effect, store, func(e *awconfig.IDRequestEffects) *awid.IDEffectStamp { return e.Import })
		if err != nil {
			return false, err
		}
		if elsewhere != nil && elsewhere.RequestID != current.RequestID {
			return false, seatBindingMismatch("request %s holds binding %s's import attempt, not the bound request %s", elsewhere.RequestID, b.BindingID, current.RequestID)
		}
		same, err := effect.sameAttempt(current.Effects.Import, "request "+current.RequestID)
		if err != nil {
			return false, err
		}
		if !same && (current.State != awconfig.IDRequestOutstanding || current.Response != "") {
			return false, seatBindingMismatch("request %s is %s without this binding's attempt", effect.prior.RequestID, current.State)
		}
		if current.Response != "" && current.Response != string(raw) {
			return false, seatBindingMismatch("request %s keeps another response", effect.prior.RequestID)
		}
		return same, nil
	}
	answer := func(out idParentImportOutput, status string) guardedImportOutput {
		return guardedImportOutput{idParentImportOutput: out, BindingID: b.BindingID, AttemptKey: effect.attemptKey, IntentSHA256: effect.intent, Status: status}
	}
	current, err := store.Request(effect.prior.RequestID)
	if err != nil {
		return guardedImportOutput{}, seatBindingMismatch("the seat's request %s cannot be read: %v", effect.prior.RequestID, err)
	}
	same, err := importable(current)
	if err != nil {
		return guardedImportOutput{}, err
	}
	if same && current.State == awconfig.IDRequestImported {
		return answer(idParentImportOutput{RequestID: current.RequestID, ID: self.id, Registration: current.Registration, RegisteredAt: current.RegisteredAt}, "replayed"), nil
	}
	// A chain in the seat is only ever this response's, left by this
	// attempt's own unfinished import.
	if self.chain != nil && (!same || !reflect.DeepEqual(self.chain, response.Chain().Bundle())) {
		return guardedImportOutput{}, seatBindingMismatch("seat home %s holds a chain that is not this attempt's response", home.Root)
	}
	if afterGuardedImportChecks != nil {
		afterGuardedImportChecks()
	}
	out, err := executeIDParentImportWith(ctx, home, raw, idParentImportInput{Domain: b.Issuer.Domain, Registry: b.Issuer.RegistryURL, Resolver: resolver}, &idParentImportGuard{
		Decide: func(current *awconfig.IDOutgoingRequest) error {
			_, err := importable(current)
			return err
		},
		Stamp:   effect.stamp(),
		Creator: b.Issuer.ID,
	})
	if err != nil {
		return guardedImportOutput{}, err
	}
	return answer(out, "done"), nil
}
