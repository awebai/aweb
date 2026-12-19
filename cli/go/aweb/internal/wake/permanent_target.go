package wake

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
)

// The durable target uses the native writer's closed kernel receipt schema.
// Decoding it supplies structural evidence, never owner authorization.
type storedPermanentTarget struct {
	Binding struct {
		Organization     string `json:"organization"`
		TeamID           string `json:"team_id"`
		Name             string `json:"name"`
		Soul             string `json:"soul"`
		OwnerDID         string `json:"owner_did_aw"`
		Address          string `json:"address"`
		ResidentDID      string `json:"did_aw"`
		DefinitionCommit string `json:"definition_commit"`
		RegistryURL      string `json:"registry_url"`
		ServiceURL       string `json:"service_url"`
	} `json:"binding"`
	RunID       string `json:"run_id"`
	RuntimeHome string `json:"runtime_home"`
	GrantHome   string `json:"grant_home"`
	GrantID     string `json:"grant_id"`
	StateDir    string `json:"wake_state_dir"`
	Kind        string `json:"kind"`
	Version     int    `json:"v"`
	Client      struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
	} `json:"client"`
}

// CheckPermanentOutcomeTarget checks the same receipt for history, reuse and
// replay, including fields that are unrelated to the captured receiver key.
func CheckPermanentOutcomeTarget(raw json.RawMessage, stateDir, home, runID, grantID, teamID string) error {
	refusal := errors.New("the retained permanent wake target has ambiguous or mismatched authority")
	var target storedPermanentTarget
	if json.Unmarshal(raw, &target) != nil {
		return refusal
	}
	canonical, err := json.Marshal(target)
	if err != nil || !bytes.Equal(raw, canonical) {
		return refusal
	}
	if target.Kind != "permanent-run" || target.Version != 1 || target.StateDir != stateDir || target.RuntimeHome != home ||
		target.RunID != runID || target.GrantID != grantID || target.Binding.TeamID != teamID ||
		target.GrantHome != filepath.Join(home, permanentGrantHome) {
		return refusal
	}
	for _, path := range []string{target.StateDir, target.Client.Path} {
		if !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return refusal
		}
	}
	digest, err := hex.DecodeString(target.Client.SHA256)
	if err != nil || len(digest) != 32 || strings.ToLower(target.Client.SHA256) != target.Client.SHA256 {
		return refusal
	}
	b := target.Binding
	for _, field := range []string{b.Organization, b.TeamID, b.Name, b.Soul, b.OwnerDID, b.Address, b.ResidentDID, b.DefinitionCommit, b.RegistryURL, b.ServiceURL} {
		if field == "" || strings.TrimSpace(field) != field {
			return refusal
		}
	}
	return nil
}
