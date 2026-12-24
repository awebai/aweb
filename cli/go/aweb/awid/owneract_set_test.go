package awid

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	"github.com/awebai/aw/aweb/internal/canonicaljson"
	"github.com/awebai/aw/aweb/internal/strictjson"
)

// The hook-binding.activate-set vector is generated here, by the aweb
// client only; the released client's owner-act vector stays frozen.
const ownerActSetVectorPath = "../../../../docs/vectors/owner-act-set-v1.json"

const ownerSecondInstall = "9a1c3e5f-2b4d-4f60-8a1b-c2d3e4f5a6b7"

// secondInstallBinding is a binding of another installation at the same
// coordination server, as logs beside secrets.
func secondInstallBinding() map[string]any {
	return map[string]any{
		"binding_id": "c5e7a9b1-3d5f-4a7c-9e1b-2d4f6a8c0e2a", "installation_id": ownerSecondInstall, "generation": int64(1),
		"app_id": "logs", "origin": ownerLogsAud, "digest": ownerManifest, "kind": "production",
		"catalog_id": "aweb.hooks", "catalog_version": int64(1), "hook": "post-governance-hook",
		"reads": []any{"query"},
	}
}

// oneInstallSet and twoInstallSet are in ascending binding_id order.
func oneInstallSet() []map[string]any {
	return []map[string]any{productionSubject(), registrationSubject()}
}

func twoInstallSet() []map[string]any {
	return []map[string]any{productionSubject(), registrationSubject(), secondInstallBinding()}
}

func mustSetSubject(t *testing.T, bindings []map[string]any) map[string]any {
	t.Helper()
	subject, err := HookBindingSetSubject(bindings)
	if err != nil {
		t.Fatal(err)
	}
	return subject
}

func setActs() []string { return append(append([]string{}, CoreOwnerActs...), CoreSetOwnerActs...) }

func withBinding(bindings []map[string]any, i int, key string, value any) []map[string]any {
	out := make([]map[string]any, len(bindings))
	for j, b := range bindings {
		copied := map[string]any{}
		for k, v := range b {
			copied[k] = v
		}
		out[j] = copied
	}
	if value == nil {
		delete(out[i], key)
	} else {
		out[i][key] = value
	}
	return out
}

func buildOwnerActSetVector(t *testing.T) map[string]any {
	sign := func(act map[string]any) (string, string) {
		signing, signature, err := SignOwnerAct(ownerKey(ownerTeamSeed), act)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(signing), signature
	}
	verify := func(acts []string, bindings []map[string]any) map[string]any {
		return ownerOptions(ownerCoreAud, acts, mustSetSubject(t, bindings))
	}

	var positives, negatives, subjectCases []map[string]any
	for i, p := range []struct {
		name     string
		bindings []map[string]any
	}{
		{"one_installation", oneInstallSet()},
		{"two_installations", twoInstallSet()},
		{"single_binding", []map[string]any{registrationSubject()}},
	} {
		act := ownerAct("hook-binding.activate-set", ownerCoreAud, mustSetSubject(t, p.bindings), nonceFor(100+i))
		signing, signature := sign(act)
		positives = append(positives, map[string]any{
			"name": p.name, "bindings": p.bindings, "act": act,
			"signing_bytes_b64url": signing, "signature_b64": signature, "verify": verify(setActs(), p.bindings),
		})
	}

	signed := ownerAct("hook-binding.activate-set", ownerCoreAud, mustSetSubject(t, twoInstallSet()), nonceFor(110))
	signing, signature := sign(signed)
	for _, n := range []struct {
		name, err string
		acts      []string
		stored    []map[string]any
	}{
		// The verifier builds the expected subject from its own stored rows;
		// any difference from the signed set is one refusal.
		{"stored_binding_changed", "subject_mismatch", setActs(), withBinding(twoInstallSet(), 1, "generation", int64(3))},
		{"stored_has_another_binding", "subject_mismatch", setActs(), append(twoInstallSet(), map[string]any{
			"binding_id": "f0e1d2c3-b4a5-4968-8776-655443322110", "installation_id": ownerSecondInstall, "generation": int64(1),
			"app_id": "logs", "origin": ownerLogsAud, "digest": ownerManifest, "kind": "production",
			"catalog_id": "aweb.hooks", "catalog_version": int64(1), "hook": "post-mutation-hook", "reads": []any{},
		})},
		{"stored_lacks_a_binding", "subject_mismatch", setActs(), oneInstallSet()},
		{"vocabulary_without_set_act", "act_not_allowed", CoreOwnerActs, twoInstallSet()},
	} {
		negatives = append(negatives, map[string]any{
			"name": n.name, "error": n.err, "act": signed, "stored_bindings": n.stored,
			"signing_bytes_b64url": signing, "signature_b64": signature, "verify": verify(n.acts, n.stored),
		})
	}

	// Subjects a signer must not produce: each is refused before signing.
	base := mustSetSubject(t, twoInstallSet())
	for i, n := range []struct {
		name, err string
		subject   map[string]any
	}{
		{"installation_ids_out_of_order", "invalid_value", ownerSet(base, "installation_ids", []any{ownerSecondInstall, ownerInstall})},
		{"installation_ids_empty", "invalid_value", ownerSet(base, "installation_ids", []any{})},
		{"installation_ids_repeat", "invalid_value", ownerSet(base, "installation_ids", []any{ownerInstall, ownerInstall})},
		{"binding_count_zero", "invalid_value", ownerSet(base, "binding_count", int64(0))},
		{"binding_count_over_bound", "invalid_value", ownerSet(base, "binding_count", int64(MaxOwnerActSetBindings+1))},
		{"bindings_sha256_uppercase", "invalid_value", ownerSet(base, "bindings_sha256", "ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789")},
		{"missing_bindings_sha256", "missing_field", ownerSet(base, "bindings_sha256", nil)},
		{"extra_member", "unknown_field", ownerSet(base, "binding_id", ownerBinding)},
	} {
		act := ownerAct("hook-binding.activate-set", ownerCoreAud, n.subject, nonceFor(120+i))
		subjectCases = append(subjectCases, map[string]any{"name": n.name, "error": n.err, "act": act})
	}

	var setCases []map[string]any
	for _, c := range []struct {
		name, err string
		bindings  []map[string]any
	}{
		{"empty", "invalid_value", []map[string]any{}},
		{"out_of_order", "invalid_value", []map[string]any{registrationSubject(), productionSubject()}},
		{"repeat", "invalid_value", []map[string]any{registrationSubject(), registrationSubject()}},
		{"binding_missing_field", "missing_field", withBinding(oneInstallSet(), 0, "hook", nil)},
		{"binding_unsorted_scopes", "invalid_value", withBinding(oneInstallSet(), 1, "scopes", []any{"logs:read", "logs:ingest"})},
	} {
		setCases = append(setCases, map[string]any{"name": c.name, "error": c.err, "bindings": c.bindings})
	}

	return map[string]any{
		"name":   "owner-act-set-v1",
		"status": "proposed (aweb-adyx.49, hook-binding.activate-set)",
		"scheme": map[string]any{
			"act":             "hook-binding.activate-set, an aweb.owner-act/1 act; signing, signature and verification as owner-act-v1",
			"subject":         "installation_ids (distinct UUIDs, ascending), binding_count (1 to 256), bindings_sha256",
			"bindings_sha256": "lowercase hex SHA-256 of the canonical JSON array of the bindings' full hook-binding subjects, in ascending binding_id order with no repeat",
			"verifier":        "builds the expected subject from every pending binding of the listed installations, with the same function, and applies all or none",
			"authority":       "cli/go/aweb/awid/owneract.go HookBindingSetSubject; regenerated byte for byte by owneract_set_test.go",
		},
		"positive_cases":   positives,
		"negative_cases":   negatives,
		"subject_refusals": subjectCases,
		"set_refusals":     setCases,
	}
}

// OWNERACT_SET_WRITE_VECTOR=1 rewrites the set vector from the definitions above.
func TestWriteOwnerActSetVector(t *testing.T) {
	if os.Getenv("OWNERACT_SET_WRITE_VECTOR") != "1" {
		t.Skip("set OWNERACT_SET_WRITE_VECTOR=1 to rewrite the owner-act set vector")
	}
	data, err := json.MarshalIndent(buildOwnerActSetVector(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(ownerActSetVectorPath, append(data, '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestOwnerActSetVectorRegeneratesByteForByte(t *testing.T) {
	committed, err := os.ReadFile(ownerActSetVectorPath)
	if err != nil {
		t.Fatal(err)
	}
	rebuilt, err := json.MarshalIndent(buildOwnerActSetVector(t), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(committed, append(rebuilt, '\n')) {
		t.Fatal("committed owner-act set vector differs from the regenerated one; rewrite only for a reviewed change")
	}
}

func TestOwnerActSetVectorCases(t *testing.T) {
	var vector struct {
		Positive []struct {
			Name      string           `json:"name"`
			Bindings  []map[string]any `json:"bindings"`
			Signing   string           `json:"signing_bytes_b64url"`
			Signature string           `json:"signature_b64"`
			Verify    ownerVerifyCase  `json:"verify"`
		} `json:"positive_cases"`
		Negative []struct {
			Name      string           `json:"name"`
			Stored    []map[string]any `json:"stored_bindings"`
			Signing   string           `json:"signing_bytes_b64url"`
			Signature string           `json:"signature_b64"`
			Verify    ownerVerifyCase  `json:"verify"`
			Error     string           `json:"error"`
		} `json:"negative_cases"`
		Subject []struct {
			Name  string         `json:"name"`
			Act   map[string]any `json:"act"`
			Error string         `json:"error"`
		} `json:"subject_refusals"`
		Set []struct {
			Name     string           `json:"name"`
			Bindings []map[string]any `json:"bindings"`
			Error    string           `json:"error"`
		} `json:"set_refusals"`
	}
	data, err := os.ReadFile(ownerActSetVectorPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &vector); err != nil {
		t.Fatal(err)
	}
	if len(vector.Positive) == 0 || len(vector.Negative) == 0 || len(vector.Subject) == 0 || len(vector.Set) == 0 {
		t.Fatal("vector has no cases")
	}
	strict := func(t *testing.T, value any) any {
		raw, _ := json.Marshal(value)
		parsed, err := strictjson.ParseStrict(raw)
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	bindingsOf := func(t *testing.T, raw []map[string]any) []map[string]any {
		out := make([]map[string]any, len(raw))
		for i, b := range raw {
			out[i] = strict(t, b).(map[string]any)
		}
		return out
	}
	for _, c := range vector.Positive {
		t.Run(c.Name, func(t *testing.T) {
			subject, err := HookBindingSetSubject(bindingsOf(t, c.Bindings))
			if err != nil {
				t.Fatal(err)
			}
			options := c.Verify.options(t)
			same, err := strictjson.EqualValues(canonicaljson.Comparison{Expected: options.ExpectedSubject, Actual: subject})
			if err != nil || !same {
				t.Fatalf("the bindings do not build the case's expected subject: %v", err)
			}
			signing, _ := base64.RawURLEncoding.DecodeString(c.Signing)
			if _, err := VerifyOwnerAct(signing, c.Signature, options); err != nil {
				t.Fatal(err)
			}
		})
	}
	for _, c := range vector.Negative {
		t.Run(c.Name, func(t *testing.T) {
			options := c.Verify.options(t)
			stored, err := HookBindingSetSubject(bindingsOf(t, c.Stored))
			if err != nil {
				t.Fatal(err)
			}
			same, err := strictjson.EqualValues(canonicaljson.Comparison{Expected: options.ExpectedSubject, Actual: stored})
			if err != nil || !same {
				t.Fatalf("the stored bindings do not build the case's expected subject: %v", err)
			}
			signing, _ := base64.RawURLEncoding.DecodeString(c.Signing)
			_, err = VerifyOwnerAct(signing, c.Signature, options)
			if strictjson.Code(err) != c.Error {
				t.Fatalf("got %v, want %s", err, c.Error)
			}
		})
	}
	for _, c := range vector.Subject {
		t.Run(c.Name, func(t *testing.T) {
			_, err := OwnerActSigningBytes(strict(t, c.Act).(map[string]any))
			if strictjson.Code(err) != c.Error {
				t.Fatalf("got %v, want %s", err, c.Error)
			}
		})
	}
	for _, c := range vector.Set {
		t.Run(c.Name, func(t *testing.T) {
			_, err := HookBindingSetSubject(bindingsOf(t, c.Bindings))
			if strictjson.Code(err) != c.Error {
				t.Fatalf("got %v, want %s", err, c.Error)
			}
		})
	}
}
