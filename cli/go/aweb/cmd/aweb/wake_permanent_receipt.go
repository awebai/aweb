package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/internal/pathpreflight"
)

const permanentWakeRecordLimit = 1024 * 1024

// This is a locator from the kernel's durable capability receipt. A resident
// owner must still verify it against the committed run and current grant.
type permanentWakeReceipt struct {
	permanentRunRequest
	GrantHome string `json:"grant_home"`
	GrantID   string `json:"grant_id"`
	StateDir  string `json:"wake_state_dir"`
	Kind      string `json:"kind"`
	Version   int    `json:"v"`
	Client    struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
	} `json:"client"`
}

func readPermanentWakeReceipt(home string, retiring bool) (permanentWakeReceipt, error) {
	return readPermanentWakeIntent(home, retiring, false)
}

func readPermanentWakeIntent(home string, retiring, missingGrant bool) (permanentWakeReceipt, error) {
	if !filepath.IsAbs(home) || filepath.Clean(home) != home || home == string(filepath.Separator) {
		return permanentWakeReceipt{}, errors.New("permanent wake needs the exact canonical runtime home")
	}
	if err := pathpreflight.RejectSymlinkedExistingComponents(home, "permanent runtime home", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return permanentWakeReceipt{}, err
	}

	// The kernel publishes the final receipt before removing the marker.
	// Read the marker first so that replacement does not look like absence.
	pending, hasPending, err := readPermanentWakeRecord(home, ".oats-rollback-incomplete.json", true, retiring, missingGrant)
	if err != nil {
		return permanentWakeReceipt{}, err
	}
	final, hasFinal, err := readPermanentWakeRecord(home, "instance.json", false, retiring, missingGrant)
	if err != nil {
		return permanentWakeReceipt{}, err
	}
	switch {
	case hasFinal && hasPending && final != pending:
		return permanentWakeReceipt{}, errors.New("the prelaunch and final permanent wake receipts disagree")
	case hasFinal:
		return final, nil
	case hasPending:
		return pending, nil
	default:
		return permanentWakeReceipt{}, errors.New("the kernel has no committed permanent wake receipt for this home")
	}
}

func readPermanentWakeRecord(home, name string, prelaunch, retiring, missingGrant bool) (permanentWakeReceipt, bool, error) {
	var receipt permanentWakeReceipt
	raw, err := readSeatBindingFileBytes(filepath.Join(home, name), permanentWakeRecordLimit)
	if errors.Is(err, os.ErrNotExist) {
		return receipt, false, nil
	}
	if err != nil {
		return receipt, false, fmt.Errorf("read %s: %w", name, err)
	}
	record, err := wakeReceiptObject(raw)
	if err != nil {
		return receipt, false, fmt.Errorf("read %s: %w", name, err)
	}
	capabilityMeta := record["capabilityMeta"]
	if prelaunch {
		cleanup, err := wakeReceiptObject(record["cleanup"])
		if err != nil {
			return receipt, false, fmt.Errorf("read the prelaunch cleanup record: %w", err)
		}
		capabilityMeta = cleanup["capabilityMeta"]
	}
	members, err := wakeReceiptObject(capabilityMeta)
	if err != nil {
		return receipt, false, err
	}
	message, exists := members["aweb.messaging"]
	if !exists {
		if !prelaunch && permanentWakeFieldString(record, "repo") != "" && permanentWakeWorkMode(permanentWakeFieldString(record, "work")) {
			return receipt, false, errors.New("the complete instance record does not contain its permanent wake receipt")
		}
		return receipt, false, nil
	}
	claims, err := wakeReceiptObject(message)
	if err != nil {
		return receipt, false, err
	}
	receiptFields := []string{"kind", "v", "binding", "run_id", "runtime_home", "grant_home", "grant_id", "wake_state_dir", "client"}
	for key := range claims {
		if slices.Contains(receiptFields, strings.ToLower(key)) && !slices.Contains(receiptFields, key) {
			return receipt, false, errors.New("the permanent wake receipt uses a noncanonical member")
		}
	}
	if err := json.Unmarshal(message, &receipt); err != nil {
		return receipt, false, err
	}
	if receipt.Kind != "permanent-run" {
		return receipt, false, errors.New("the selected messaging receipt does not identify a permanent run")
	}
	if prelaunch {
		var instance string
		var owner struct {
			PID          int    `json:"pid"`
			ProcessStart string `json:"processStart"`
			StartedAt    string `json:"startedAt"`
		}
		if json.Unmarshal(record["instance"], &instance) != nil || instance != filepath.Base(home) {
			return receipt, false, errors.New("the permanent wake marker names another instance")
		}
		if record["inProgress"] == nil && retiring {
			if err := validateRetainedWakeCleanup(record); err != nil {
				return receipt, false, err
			}
		} else {
			if _, err := wakeReceiptObject(record["inProgress"]); err != nil {
				return receipt, false, errors.New("the permanent wake marker has no spawn owner")
			}
			if json.Unmarshal(record["inProgress"], &owner) != nil ||
				owner.PID <= 0 || owner.ProcessStart == "" || owner.StartedAt == "" {
				return receipt, false, errors.New("the permanent wake marker has no matching in-progress spawn")
			}
		}
	}
	binding, err := wakeReceiptObject(claims["binding"])
	if err != nil {
		return receipt, false, err
	}
	for _, field := range []string{"organization", "team_id", "name", "soul", "owner_did_aw", "address", "did_aw", "definition_commit", "registry_url", "service_url"} {
		var value string
		if json.Unmarshal(binding[field], &value) != nil || value == "" || strings.TrimSpace(value) != value {
			return receipt, false, fmt.Errorf("the permanent wake receipt needs an exact binding %s", field)
		}
	}
	if len(binding) != 10 {
		return receipt, false, errors.New("the permanent wake receipt names unsupported binding fields")
	}
	client, err := wakeReceiptObject(claims["client"])
	if err != nil || len(client) != 2 || client["path"] == nil || client["sha256"] == nil {
		return receipt, false, errors.New("the permanent wake receipt has an invalid native client binding")
	}
	digest, err := hex.DecodeString(receipt.Client.SHA256)
	validGrant := permanentRunUUID.MatchString(receipt.GrantID)
	if missingGrant {
		validGrant = claims["grant_id"] == nil
	}
	if receipt.Version != 1 || receipt.RuntimeHome != home || receipt.GrantHome != receipt.grantHome() ||
		!validGrant || receipt.validate() != nil ||
		!filepath.IsAbs(receipt.StateDir) || filepath.Clean(receipt.StateDir) != receipt.StateDir ||
		!filepath.IsAbs(receipt.Client.Path) || filepath.Clean(receipt.Client.Path) != receipt.Client.Path ||
		err != nil || len(digest) != 32 || strings.ToLower(receipt.Client.SHA256) != receipt.Client.SHA256 {
		return receipt, false, errors.New("the permanent wake receipt does not bind the exact run, grant and native client")
	}
	return receipt, true, nil
}

// The kernel replaces an in-progress marker after failed compensation.
// Qualify its cleanup obligation for retirement only, without granting that
// marker authority to start or restore a wake receiver.
func validateRetainedWakeCleanup(record map[string]json.RawMessage) error {
	invalid := errors.New("the permanent wake marker has no valid retained messaging cleanup")
	var created time.Time
	if json.Unmarshal(record["createdAt"], &created) != nil || created.IsZero() {
		return invalid
	}
	cleanup, err := exactWakeFields(record["cleanup"], "version", "repo", "work", "branch", "capabilityMeta", "capabilityRuntime", "outstanding")
	if err != nil {
		return invalid
	}
	work := permanentWakeFieldString(cleanup, "work")
	var version int
	branch := permanentWakeFieldString(cleanup, "branch")
	if json.Unmarshal(cleanup["version"], &version) != nil || version != 1 ||
		permanentWakeFieldString(cleanup, "repo") == "" || !permanentWakeWorkMode(work) ||
		((work == "worktree" || cleanup["branch"] != nil) && branch == "") {
		return invalid
	}
	outstanding, err := exactWakeFields(cleanup["outstanding"], "hooks", "git", "directory", "orphanedWork")
	if err != nil {
		return invalid
	}
	for field, mode := range map[string]string{"directory": "directory", "orphanedWork": "worktree"} {
		if raw := outstanding[field]; raw != nil {
			var value bool
			if json.Unmarshal(raw, &value) != nil || !value || work != mode {
				return invalid
			}
		}
	}
	var hooks, git []string
	if json.Unmarshal(outstanding["hooks"], &hooks) != nil || !slices.Contains(hooks, "aweb.messaging") ||
		json.Unmarshal(outstanding["git"], &git) != nil || git == nil || (len(git) != 0 && work != "worktree") {
		return invalid
	}
	var runtime []json.RawMessage
	if json.Unmarshal(cleanup["capabilityRuntime"], &runtime) != nil {
		return invalid
	}
	known := make(map[string]bool, len(runtime))
	for _, raw := range runtime {
		capability, err := exactWakeFields(raw, "id")
		id := permanentWakeFieldString(capability, "id")
		if err != nil || id == "" || known[id] {
			return invalid
		}
		known[id] = true
	}
	for _, hook := range hooks {
		if !known[hook] {
			return invalid
		}
	}
	for _, step := range git {
		if step != "worktree" && step != "branch" {
			return invalid
		}
	}
	return nil
}

func permanentWakeWorkMode(work string) bool {
	return slices.Contains([]string{"worktree", "checkout", "attached", "workspace", "directory"}, work)
}

func permanentWakeFieldString(fields map[string]json.RawMessage, key string) string {
	var value string
	if json.Unmarshal(fields[key], &value) != nil || strings.TrimSpace(value) == "" {
		return ""
	}
	return value
}

// Preserve extension fields in the kernel record while refusing aliases or
// duplicate spellings of fields this broker uses to qualify authority.
func exactWakeFields(raw json.RawMessage, known ...string) (map[string]json.RawMessage, error) {
	fields, err := wakeReceiptObject(raw)
	if err != nil {
		return nil, err
	}
	for key := range fields {
		for _, member := range known {
			if key != member && strings.EqualFold(key, member) {
				return nil, errors.New("the retained cleanup uses a noncanonical member")
			}
		}
	}
	return fields, nil
}

// Read one object at the claimed level, without imposing the private wake
// schema on unrelated kernel metadata or allowing an ambiguous duplicate key.
func wakeReceiptObject(raw []byte) (map[string]json.RawMessage, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return nil, errors.New("permanent wake receipt part must be a JSON object")
	}
	fields := map[string]json.RawMessage{}
	for d.More() {
		token, err := d.Token()
		key, ok := token.(string)
		if err != nil || !ok || fields[key] != nil {
			return nil, errors.New("permanent wake receipt has an invalid or repeated member")
		}
		var value json.RawMessage
		if err := d.Decode(&value); err != nil {
			return nil, err
		}
		fields[key] = value
	}
	if _, err := d.Token(); err != nil {
		return nil, err
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("permanent wake receipt must contain one object")
	}
	return fields, nil
}
