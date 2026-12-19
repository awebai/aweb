//go:build permanent_run_fixture && unix

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/wake"
	"github.com/spf13/cobra"
)

const permanentWakeFixtureEnabled = true

func permanentWakeFixtureOptions(cmd *cobra.Command) *bool {
	selected := cmd.Flags().Bool("permanent-fixture-owner", false, "Run the private disposable broker with an owner descriptor on FD 3")
	_ = cmd.Flags().MarkHidden("permanent-fixture-owner")
	return selected
}

func configurePermanentWakeFixture(cfg *wake.Config, stateDir string) error {
	storeFile := os.NewFile(4, "permanent wake fixture store")
	if storeFile != nil {
		defer storeFile.Close()
	}
	selectedStore, err := retainedPermanentWakeStore(stateDir, storeFile)
	if err != nil {
		return err
	}
	if err := wake.CheckPermanentHistory(stateDir); err != nil {
		return err
	}
	file := os.NewFile(3, "permanent wake fixture owner")
	if file == nil {
		return fmt.Errorf("permanent wake fixture needs its verified owner descriptor on FD 3")
	}
	defer file.Close()
	selection, err := readPermanentFixtureOwner(file)
	if err != nil {
		return err
	}
	live, err := newPermanentFixtureWakeCheck(file)
	if err != nil {
		return err
	}
	historical, err := newPermanentFixtureWakeOutcomeCheck(file)
	if err != nil {
		return err
	}
	reconcileMint, err := newPermanentFixtureWakeMintReconcile(file)
	if err != nil {
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	executable, err = filepath.EvalSymlinks(executable)
	if err != nil {
		return err
	}
	binary, err := os.Open(executable)
	if err != nil {
		return err
	}
	defer binary.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, binary); err != nil {
		return err
	}
	digest := hex.EncodeToString(hash.Sum(nil))
	checkStore := func() error {
		current, err := privatePermanentWakeStore(stateDir)
		if err != nil {
			return err
		}
		if !os.SameFile(selectedStore, current) {
			return fmt.Errorf("the selected private permanent wake store was replaced")
		}
		return wake.CheckPermanentHistory(stateDir)
	}
	check := func(ctx context.Context, reg wake.Registration, receipt permanentWakeReceipt) (standinghome.GrantSeat, error) {
		if err := checkStore(); err != nil {
			return standinghome.GrantSeat{}, err
		}
		if err := checkPermanentWakePair(reg, receipt, executable, digest, stateDir); err != nil {
			return standinghome.GrantSeat{}, err
		}
		return live(ctx, receipt.wakeTarget())
	}
	cfg.AuthorizePermanentReceive = func(ctx context.Context, reg wake.Registration, retiring bool) (wake.PermanentReceive, error) {
		ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		receipt, err := readPermanentWakeReceipt(reg.Home, retiring)
		if err != nil {
			return wake.PermanentReceive{}, err
		}
		seat, err := check(ctx, reg, receipt)
		if err != nil {
			return wake.PermanentReceive{}, err
		}
		original, err := json.Marshal(receipt)
		if err != nil {
			return wake.PermanentReceive{}, err
		}
		proof := wake.PermanentReceive{
			SubjectID: seat.Grant.Subject.DIDAW, SubjectKey: seat.Grant.Subject.DIDKey, Address: seat.Grant.Subject.Address,
			SessionKey: awid.ComputeDIDKey(seat.SessionKey.Public().(ed25519.PublicKey)), Service: seat.Service.Base,
			TXTZone: selection.Zone, GrantID: seat.Grant.GrantID, Target: original,
		}
		proof.Open = func(ctx context.Context, deadline time.Time) (awid.EventSource, error) {
			current, err := readPermanentWakeReceipt(reg.Home, false)
			if err != nil {
				return nil, err
			}
			if current != receipt {
				return nil, fmt.Errorf("the permanent wake receipt changed since registration")
			}
			verified, err := check(ctx, reg, current)
			if err != nil {
				return nil, err
			}
			client, err := aweb.NewWithGrant(verified.Service.Base, verified.SessionKey, verified.Grant.GrantID)
			if err != nil {
				return nil, err
			}
			return client.EventStream(ctx, deadline)
		}
		return proof, nil
	}
	cfg.AuthorizePermanentOutcome = func(ctx context.Context, reg wake.Registration, target json.RawMessage) error {
		if err := reg.ValidatePermanentReceiver(); err != nil {
			return err
		}
		if err := wake.CheckPermanentOutcomeTarget(target, stateDir, reg.Home, reg.Permanent.RunID, reg.Permanent.GrantID, reg.ReceiveIdentities[0].TeamID); err != nil {
			return err
		}
		var original permanentWakeReceipt
		if err := json.Unmarshal(target, &original); err != nil {
			return err
		}
		if err := checkStore(); err != nil {
			return err
		}
		if err := checkPermanentWakePair(reg, original, executable, digest, stateDir); err != nil {
			return err
		}
		current, err := readPermanentWakeReceipt(reg.Home, true)
		if err != nil {
			return err
		}
		if current != original {
			return fmt.Errorf("the retained permanent wake receipt changed since this receiver completed")
		}
		ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		return historical(ctx, original.wakeTarget())
	}
	cfg.RecoverPermanentMint = func(ctx context.Context, target wake.PermanentRecoveryTarget) (wake.PermanentMintRecovery, error) {
		var proof wake.PermanentMintRecovery
		if err := checkStore(); err != nil {
			return proof, err
		}
		receipt, err := readPermanentWakeIntent(target.Home, true, true)
		if err != nil {
			return proof, err
		}
		if receipt.RunID != target.RunID || receipt.StateDir != stateDir ||
			receipt.Client.Path != executable || receipt.Client.SHA256 != digest {
			return proof, fmt.Errorf("permanent wake recovery needs its original run, paired client and retained store")
		}
		ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		resolution, err := reconcileMint(ctx, permanentRunMint{permanentRunRequest: receipt.permanentRunRequest, GrantHome: receipt.GrantHome})
		if err != nil {
			return proof, err
		}
		if resolution.RunID != target.RunID {
			return proof, fmt.Errorf("permanent wake mint reconciliation returned another run")
		}
		switch {
		case resolution.Status == "committed" && permanentRunUUID.MatchString(resolution.GrantID):
			receipt.GrantID = resolution.GrantID
		case resolution.Status == "sealed_pre_dispatch" && resolution.GrantID == "":
			proof.Sealed = true
		default:
			return proof, fmt.Errorf("permanent wake mint reconciliation remains pending")
		}
		proof.GrantID, proof.TeamID = receipt.GrantID, receipt.Binding.TeamID
		proof.Target, err = json.Marshal(receipt)
		if err == nil {
			err = checkStore()
		}
		return proof, err
	}
	return nil
}

func (r permanentWakeReceipt) wakeTarget() permanentRunWakeTarget {
	return permanentRunWakeTarget{permanentRunRequest: r.permanentRunRequest, GrantHome: r.GrantHome, GrantID: r.GrantID}
}

func checkPermanentWakePair(reg wake.Registration, receipt permanentWakeReceipt, executable, digest, stateDir string) error {
	if err := reg.ValidatePermanentReceiver(); err != nil {
		return err
	}
	if receipt.Client.Path != executable || receipt.Client.SHA256 != digest || receipt.StateDir != stateDir ||
		receipt.RuntimeHome != reg.Home || receipt.RunID != reg.Permanent.RunID || receipt.GrantID != reg.Permanent.GrantID ||
		receipt.GrantHome != reg.PrimaryIdentityHome || receipt.Binding.TeamID != reg.ReceiveIdentities[0].TeamID {
		return fmt.Errorf("permanent wake receiver does not match the exact committed run and paired native client")
	}
	return nil
}

func retainedPermanentWakeStore(path string, file *os.File) (os.FileInfo, error) {
	if file == nil {
		return nil, fmt.Errorf("permanent wake needs the original private store descriptor on FD 4")
	}
	retained, err := file.Stat()
	if err != nil || !retained.IsDir() {
		return nil, fmt.Errorf("permanent wake needs the original private store directory on FD 4")
	}
	current, err := privatePermanentWakeStore(path)
	if err != nil {
		return nil, err
	}
	if !os.SameFile(retained, current) {
		return nil, fmt.Errorf("the selected permanent wake store is not the original retained directory")
	}
	return retained, nil
}

func privatePermanentWakeStore(path string) (os.FileInfo, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("permanent wake needs its existing canonical private store")
	}
	canonical, err := filepath.EvalSymlinks(path)
	if err != nil || canonical != path {
		return nil, fmt.Errorf("permanent wake needs its existing canonical private store")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.IsDir() || info.Mode().Perm()&0o077 != 0 || st.Uid != uint32(os.Geteuid()) {
		return nil, fmt.Errorf("the selected permanent wake store must be an owner-only directory")
	}
	return info, nil
}
