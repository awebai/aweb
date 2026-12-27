package awid

import (
	"encoding/json"
	"time"
)

// IDChainVerdict is the typed result of current ID-chain verification. A valid
// identity with no HumanID is an agent without verified human ancestry. Nil
// IdentityValid means there was no definitive identity verdict, not validity.
// It grants neither authentication nor team membership.
type IDChainVerdict struct {
	Outcome       IDChainOutcome
	HumanID       *string
	IdentityValid *bool
	Kind          *IDCertificateKind
	Refusal       IDRefusal
	// EndedAt is, for the sender of a message received before it
	// (CheckIDAsReceived), since when the ID no longer stands; zero while it does.
	EndedAt    time.Time
	diagnostic string
}

// ended reports whether the ID, a person above it or its namespace's root ended.
func (verdict IDChainVerdict) ended() bool {
	return verdict.Refusal == IDRefusalRevoked || verdict.Refusal == IDRefusalRootReplaced
}

// Diagnostic names the failed snapshot rule for optional debug output. It is
// never part of the wire verdict and contains no carrier-supplied response text.
func (verdict IDChainVerdict) Diagnostic() string { return verdict.diagnostic }

// Legacy preserves the released IDChainResult fields and their exact JSON
// meanings. New callers can use CheckIDChain without changing the wire profile.
func (verdict IDChainVerdict) Legacy() IDChainResult {
	result := IDChainResult{
		Outcome: string(verdict.Outcome), HumanID: verdict.HumanID,
		IdentityValid: verdict.IdentityValid, Reason: string(verdict.Refusal),
	}
	if verdict.Kind != nil {
		kind := string(*verdict.Kind)
		result.Kind = &kind
	}
	if verdict.Refusal == "" && verdict.IdentityValid != nil && *verdict.IdentityValid {
		result.Reason = "verified"
	}
	return result
}

// MarshalJSON retains the released result profile, including nulls and reason.
func (verdict IDChainVerdict) MarshalJSON() ([]byte, error) {
	return json.Marshal(verdict.Legacy())
}
