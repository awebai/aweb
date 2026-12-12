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

func configurePermanentWakeFixture(cfg *wake.Config) error {
	file := os.NewFile(3, "permanent wake fixture owner")
	if file == nil {
		return fmt.Errorf("permanent wake fixture needs its verified owner descriptor on FD 3")
	}
	defer file.Close()
	live, err := newPermanentFixtureWakeCheck(file)
	if err != nil {
		return err
	}
	historical, err := newPermanentFixtureWakeOutcomeCheck(file)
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
	check := func(ctx context.Context, reg wake.Registration, receipt permanentWakeReceipt) (standinghome.GrantSeat, error) {
		if err := checkPermanentWakePair(reg, receipt, executable, digest); err != nil {
			return standinghome.GrantSeat{}, err
		}
		return live(ctx, receipt.wakeTarget())
	}
	cfg.AuthorizePermanentReceive = func(ctx context.Context, reg wake.Registration) (wake.PermanentReceive, error) {
		ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		receipt, err := readPermanentWakeReceipt(reg.Home)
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
			Registry: seat.Service.Registry, GrantID: seat.Grant.GrantID, Target: original,
		}
		proof.Open = func(ctx context.Context, deadline time.Time) (awid.EventSource, error) {
			current, err := readPermanentWakeReceipt(reg.Home)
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
		var original permanentWakeReceipt
		if err := json.Unmarshal(target, &original); err != nil {
			return err
		}
		if err := checkPermanentWakePair(reg, original, executable, digest); err != nil {
			return err
		}
		ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		return historical(ctx, original.wakeTarget())
	}
	return nil
}

func (r permanentWakeReceipt) wakeTarget() permanentRunWakeTarget {
	return permanentRunWakeTarget{permanentRunRequest: r.permanentRunRequest, GrantHome: r.GrantHome, GrantID: r.GrantID}
}

func checkPermanentWakePair(reg wake.Registration, receipt permanentWakeReceipt, executable, digest string) error {
	if err := reg.ValidatePermanentReceiver(); err != nil {
		return err
	}
	if receipt.Client.Path != executable || receipt.Client.SHA256 != digest ||
		receipt.RuntimeHome != reg.Home || receipt.RunID != reg.Permanent.RunID || receipt.GrantID != reg.Permanent.GrantID ||
		receipt.GrantHome != reg.PrimaryIdentityHome || receipt.Binding.TeamID != reg.ReceiveIdentities[0].TeamID {
		return fmt.Errorf("permanent wake receiver does not match the exact committed run and paired native client")
	}
	return nil
}
