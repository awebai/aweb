package main

// aw's unaddressed identity creation (cli/go/cmd/aw/id_create_unaddressed.go
// at 8a93651be7), copied for the standing home. It differs from aw only where
// the standing home does: the home is marked first and its marker is the
// creation's own; the registry client is the standing one, which refuses the
// frozen registry and trusts only the named one; and identity.yaml is written
// under the standing-home lock. B10 uses --no-address for a machine's did:aw
// and --local for a seat's did:key (docs/design/aweb-cli.md §3).

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// identityExists is aw's identity_exists refusal (cmd/aw/id_create_unaddressed.go:46-48):
// a home that holds an identity, something this creation did not write, or a
// creation for another registry. Like aw's coded error, it exits 1.
func identityExists(format string, args ...any) error {
	return &refusal{code: "identity_exists", message: fmt.Sprintf(format, args...), exit: 1}
}

// unaddressedCreationState marks a creation in progress and the registry it
// registers at. It holds no key material: the key is the home's signing.key,
// installed before anything is sent.
type unaddressedCreationState struct {
	Version     int    `json:"version"`
	RegistryURL string `json:"registry_url"`
}

// afterUnaddressedRegistration runs once the did:aw is registered and read
// back, before the identity is written; a test sets it to change the home in
// that window.
var afterUnaddressedRegistration func() error

// unaddressedCreate is one creation at RegistryURL, or, with no Registry, of
// a local identity.
type unaddressedCreate struct {
	RegistryURL string
	Registry    *awid.RegistryClient
	// Guarded is a guarded local create's: the home also holds its retained
	// attempt (SeatCreateFile), written before the creation's own record.
	Guarded bool
}

// newUnaddressedCreate is a --no-address creation at the operator's named
// registry, refused before anything is written when it is the frozen one.
func newUnaddressedCreate(resolver awid.TXTResolver, registryURL string) (unaddressedCreate, error) {
	client, err := registrysel.Client(resolver, registryURL)
	if err != nil {
		return unaddressedCreate{}, err
	}
	return unaddressedCreate{RegistryURL: registryURL, Registry: client}, nil
}

// executeUnaddressedCreate creates, or completes an interrupted creation of,
// the identity in home. A home that holds a complete identity, a key it did
// not create here, a creation for another registry or anything else refuses
// before anything is sent.
func executeUnaddressedCreate(ctx context.Context, home standinghome.Home, c unaddressedCreate) (map[string]any, error) {
	root := home.Root
	statePath := filepath.Join(root, standinghome.CreateAttemptFile)
	local := c.Registry == nil
	existing := func() map[string]any {
		if didKey, ok := keyOnlyIdentity(root, false); local && ok {
			return map[string]any{"status": "already_exists", "did_key": didKey, "identity_home": root}
		}
		return nil
	}
	if result := existing(); result != nil {
		return result, nil
	}
	// Checked before the home is marked and the lock taken as well as under
	// the lock, so a refused home is left exactly as it was.
	if _, err := unaddressedHomeRefusal(root, c, statePath); err != nil {
		return nil, err
	}
	if err := standinghome.WriteMarker(root); err != nil {
		return nil, err
	}
	lock, err := awconfig.TryLockExclusive(statePath + ".lock")
	if err != nil {
		return nil, fmt.Errorf("identity creation already in progress in %s, or its lock is unavailable: %w", root, err)
	}
	defer lock.Close()
	if result := existing(); result != nil {
		return result, nil
	}
	// The creation record and the key are home records: they are read and
	// written under the exclusive standing-home lock, which is released before
	// the registry request (B9 §3.1).
	var key ed25519.PrivateKey
	var resumed bool
	if err := withHomeLock(home, func() error {
		// First, under the lock, the shared writer's staging leftovers go; a
		// kill inside a write leaves one, and nothing reads it (B9 §3.1).
		if err := removeStagingFiles(root); err != nil {
			return err
		}
		var err error
		key, resumed, err = unaddressedKey(root, c, statePath)
		return err
	}); err != nil {
		return nil, err
	}
	public := key.Public().(ed25519.PublicKey)
	didKey := awid.ComputeDIDKey(public)
	status := "created"
	if resumed {
		status = "resumed"
	}
	result := map[string]any{"status": status, "did_key": didKey, "identity_home": root}
	identity := keyOnlyIdentityRecord(didKey)
	if !local {
		stableID := awid.ComputeStableID(public)
		if err := registerUnaddressedIdentity(ctx, c, key, didKey, stableID); err != nil {
			return nil, err
		}
		if afterUnaddressedRegistration != nil {
			if err := afterUnaddressedRegistration(); err != nil {
				return nil, err
			}
		}
		identity.StableID, identity.IdentityScope = stableID, awid.IdentityModeGlobal
		identity.RegistryURL, identity.RegistryStatus = c.RegistryURL, "registered"
		result["did_aw"], result["registry_url"] = stableID, c.RegistryURL
	}
	// No lock on the home's records was held across the registry request, so
	// the facts the identity relies on are rechecked under the standing-home
	// lock it is written with. The operator named this registry, so it is the
	// identity's pin.
	if err := withHomeLock(home, func() error {
		if _, err := os.Lstat(filepath.Join(root, "identity.yaml")); err == nil {
			return identityExists("%s already holds an identity; it is used as it is", root)
		}
		current, err := awid.LoadSigningKey(filepath.Join(root, "signing.key"))
		if err != nil || !current.Equal(key) {
			return fmt.Errorf("%s's signing.key is no longer the key this creation registered; keep the home for inspection", root)
		}
		if err := standinghome.WriteIdentity(home, identity, c.RegistryURL); err != nil {
			return err
		}
		return os.Remove(statePath)
	}); err != nil {
		return nil, err
	}
	if !local {
		// The identity's own encryption key, as every new self-custodial
		// identity has (docs/identity.md), made and published by the steps
		// of `aweb id encryption-key setup`. A publication that fails is
		// reported, not fatal, as in the addressed create: the key is kept,
		// and setup, or a machine's act loop, publishes it.
		assertion, err := prepareRegistryEncryptionKey(ctx, home, key, didKey, identity.StableID, c.Registry, c.RegistryURL)
		if assertion == nil {
			return nil, err
		}
		result["encryption_key_id"] = assertion.EncryptionKeyID
		if err != nil {
			result["registry_error"] = fmt.Sprintf("encryption key publish pending: %v", err)
		}
	}
	return result, nil
}

// keyOnlyIdentityRecord is the identity.yaml of a local identity: a
// self-custodial did:key registered nowhere.
func keyOnlyIdentityRecord(didKey string) *awconfig.WorktreeIdentity {
	return &awconfig.WorktreeIdentity{DID: didKey, Custody: awid.CustodySelf, IdentityScope: awid.IdentityModeLocal,
		CreatedAt: time.Now().UTC().Format(time.RFC3339)}
}

// registerUnaddressedIdentity registers stableID's mapping to didKey at
// c.RegistryURL and confirms it there.
func registerUnaddressedIdentity(ctx context.Context, c unaddressedCreate, key ed25519.PrivateKey, didKey, stableID string) error {
	// An earlier run may already have registered it; the read-back decides.
	err := c.Registry.RegisterIdentitySigned(ctx, c.RegistryURL, didKey, stableID, awid.KeySigner(key))
	var registered *awid.AlreadyRegisteredError
	if err != nil && !errors.As(err, &registered) {
		return fmt.Errorf("register %s at %s: %w", stableID, c.RegistryURL, err)
	}
	// The registry's own answer, not the registration's, confirms the mapping:
	// one held for another key completes nothing and leaves the creation
	// resumable.
	resolution, err := c.Registry.ResolveKeyAt(ctx, c.RegistryURL, stableID)
	if err != nil {
		return fmt.Errorf("read back %s at %s: %w", stableID, c.RegistryURL, err)
	}
	if resolution.DIDAW != stableID || resolution.CurrentDIDKey != didKey {
		return fmt.Errorf("%s reads back at %s with key %s, not this identity's", stableID, c.RegistryURL, resolution.CurrentDIDKey)
	}
	return nil
}

// removeStagingFiles removes root's top-level staging files: the shared
// atomic writer's regular .tmp.<digits> files and nothing else. The caller
// holds the standing-home lock.
func removeStagingFiles(root string) error {
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		path := filepath.Join(root, entry.Name())
		staging, err := standinghome.IsStagingFile(path)
		if err != nil {
			return err
		}
		if staging {
			if err := os.Remove(path); err != nil {
				return err
			}
		}
	}
	return nil
}

// ownedByCreation reports whether name in root is the standing home's own:
// its marker, or a staging file the shared atomic writer left behind.
func ownedByCreation(root, name string) bool {
	if name == standinghome.MarkerFile {
		return true
	}
	staging, err := standinghome.IsStagingFile(filepath.Join(root, name))
	return err == nil && staging
}

// keyOnlyIdentity is the did:key of the complete local identity root holds,
// when root holds exactly that: its identity file, its key, the creation lock
// and the home's own files, and nothing else. A guarded create's home may
// also hold its retained attempt and the local create's own record.
func keyOnlyIdentity(root string, guarded bool) (string, bool) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return "", false
	}
	for _, entry := range entries {
		switch entry.Name() {
		case "identity.yaml", "signing.key", standinghome.CreateAttemptFile + ".lock":
		case standinghome.SeatCreateFile, standinghome.CreateAttemptFile:
			if !guarded {
				return "", false
			}
		default:
			if !ownedByCreation(root, entry.Name()) {
				return "", false
			}
		}
	}
	if info, err := os.Lstat(filepath.Join(root, "identity.yaml")); err != nil || !info.Mode().IsRegular() {
		return "", false
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(root, "identity.yaml"))
	if err != nil || identity.Custody != awid.CustodySelf || identity.IdentityScope != awid.IdentityModeLocal ||
		identity.StableID != "" || identity.Address != "" || identity.RegistryURL != "" {
		return "", false
	}
	key, err := awid.LoadSigningKey(filepath.Join(root, "signing.key"))
	if err != nil || awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)) != identity.DID {
		return "", false
	}
	return identity.DID, true
}

// unaddressedHomeRefusal refuses a home that holds an identity, anything this
// creation did not write, or a creation for another registry. It reports
// whether the home holds an interrupted creation to resume.
func unaddressedHomeRefusal(root string, c unaddressedCreate, statePath string) (bool, error) {
	if _, err := os.Lstat(filepath.Join(root, "identity.yaml")); err == nil {
		return false, identityExists("%s already holds an identity; it is used as it is", root)
	}
	raw, err := (awconfig.RecoveryFile{Home: awconfig.IdentityHome{Root: filepath.Dir(statePath)}, Name: filepath.Base(statePath)}).Read()
	resumed := err == nil
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	// The home holds nothing this creation did not write: its lock, and once
	// marked, its state and key.
	owned := map[string]bool{standinghome.CreateAttemptFile + ".lock": true, standinghome.SeatCreateFile: c.Guarded}
	if resumed {
		owned[standinghome.CreateAttemptFile], owned["signing.key"] = true, true
	}
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, entry := range entries {
		if !owned[entry.Name()] && !ownedByCreation(root, entry.Name()) {
			return false, identityExists("%s holds %s, which this creation did not write; an identity is created only in its own home", root, entry.Name())
		}
	}
	if !resumed {
		return false, nil
	}
	var state unaddressedCreationState
	if json.Unmarshal(raw, &state) != nil || state.Version != 1 {
		return false, errors.New("the interrupted identity creation's state is not valid; keep the home for inspection")
	}
	if state.RegistryURL != c.RegistryURL {
		return false, identityExists("%s holds a creation for registry %s, not %s", root, state.RegistryURL, c.RegistryURL)
	}
	return true, nil
}

// unaddressedKey is the key of the creation in root. A fresh creation is
// marked first and its key installed next; an interrupted one resumes with
// its installed key, or, killed before the key was installed (when nothing
// can have been registered), installs a fresh one. It reports whether the
// creation was resumed.
func unaddressedKey(root string, c unaddressedCreate, statePath string) (ed25519.PrivateKey, bool, error) {
	resumed, err := unaddressedHomeRefusal(root, c, statePath)
	if err != nil {
		return nil, false, err
	}
	if !resumed {
		data, err := json.Marshal(unaddressedCreationState{Version: 1, RegistryURL: c.RegistryURL})
		if err != nil {
			return nil, false, err
		}
		if err := (awconfig.RecoveryFile{Home: awconfig.IdentityHome{Root: filepath.Dir(statePath)}, Name: filepath.Base(statePath)}).Write(data); err != nil {
			return nil, false, err
		}
	}
	keyPath := filepath.Join(root, "signing.key")
	key, err := awid.LoadSigningKey(keyPath)
	if errors.Is(err, os.ErrNotExist) {
		_, key, err = awid.GenerateKeypair()
		if err != nil {
			return nil, false, err
		}
		return key, resumed, awid.SaveSigningKeyExclusive(keyPath, key)
	}
	return key, resumed, err
}

// addressedCreateFlags name an address, which an unaddressed creation does not
// take.
var addressedCreateFlags = []string{"name", "domain"}

func refuseCreateFlags(cmd *cobra.Command, mode, what string, flags []string) error {
	for _, flag := range flags {
		if cmd.Flags().Changed(flag) {
			return usage("%s creates %s; --%s does not apply", mode, what, flag)
		}
	}
	return nil
}

// unaddressedFlagsRefusal refuses a --no-address creation without an explicit
// identity home and registry, or combined with a flag that names an address.
func unaddressedFlagsRefusal(cmd *cobra.Command, explicitHome bool) error {
	flags := append([]string{"local"}, addressedCreateFlags...)
	if err := refuseCreateFlags(cmd, "--no-address", "an identity with no address", flags); err != nil {
		return err
	}
	if registry, _ := cmd.Flags().GetString("registry"); strings.TrimSpace(registry) == "" {
		return usage("--no-address requires --registry: the registry origin its did:aw is registered at")
	}
	if !explicitHome {
		return usage("--no-address requires an explicit --identity-home for the new identity")
	}
	return nil
}

// localFlagsRefusal refuses a --local creation without an explicit identity
// home, or combined with a registry or a flag that names an address.
func localFlagsRefusal(cmd *cobra.Command, explicitHome bool) error {
	flags := append([]string{"registry", "no-address"}, addressedCreateFlags...)
	if err := refuseCreateFlags(cmd, "--local", "a key-only identity registered nowhere", flags); err != nil {
		return err
	}
	if !explicitHome {
		return usage("--local requires an explicit --identity-home for the new identity")
	}
	return nil
}

// runUnaddressedCreate runs a --no-address creation, or a --local one when
// local.
func runUnaddressedCreate(cmd *cobra.Command, local bool, registry string) error {
	flag := cmd.Flag("identity-home")
	explicitHome := flag != nil && flag.Changed
	refusal := unaddressedFlagsRefusal
	if local {
		refusal = localFlagsRefusal
	}
	if err := refusal(cmd, explicitHome); err != nil {
		return err
	}
	home, err := creatableHome(cmd)
	if err != nil {
		return err
	}
	var create unaddressedCreate
	if !local {
		registryURL, err := awid.CanonicalServerOrigin(strings.TrimSpace(registry))
		if err != nil {
			return usage("--registry: %v", err)
		}
		if create, err = newUnaddressedCreate(&awid.NetTXTResolver{}, registryURL); err != nil {
			return err
		}
	}
	result, err := executeUnaddressedCreate(cmd.Context(), home, create)
	if err != nil {
		return err
	}
	sayHoldsKey(cmd.ErrOrStderr(), home.Root)
	return printOutput(cmd, result, func(any) string {
		if local {
			return fmt.Sprintf("Local identity %s with key %s, registered nowhere, in %s\n", result["status"], result["did_key"], home.Root)
		}
		return fmt.Sprintf("Identity %s %s with key %s at %s, with no address, in %s\n", result["did_aw"], result["status"], result["did_key"], create.RegistryURL, home.Root)
	})
}
