package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// rebindingResolver is the stack's real DNS resolver; after its first
// successful lookup it runs change once, inside the command's network gap.
type rebindingResolver struct {
	base   awid.TXTResolver
	once   sync.Once
	change func()
	done   bool
}

func (r *rebindingResolver) LookupTXT(ctx context.Context, name string) ([]string, error) {
	rows, err := r.base.LookupTXT(ctx, name)
	if err == nil {
		r.once.Do(func() { r.change(); r.done = true })
	}
	return rows, err
}

// rebindTo returns a change that, holding home's lock as a concurrent writer
// would, replaces home's signing key and identity record with other's.
func rebindTo(t *testing.T, home, other standinghome.Home) func() {
	t.Helper()
	key, err := os.ReadFile(filepath.Join(other.Root, "signing.key"))
	if err != nil {
		t.Fatal(err)
	}
	record, err := os.ReadFile(filepath.Join(other.Root, standinghome.IdentityFile))
	if err != nil {
		t.Fatal(err)
	}
	return func() {
		if err := withHomeLock(home, func() error {
			if err := os.WriteFile(filepath.Join(home.Root, "signing.key"), key, 0o600); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(home.Root, standinghome.IdentityFile), record, 0o600)
		}); err != nil {
			t.Fatal(err)
		}
	}
}

// Import binds to the subject the home held when it started: if another
// writer rebinds the home while import reads registry evidence, import
// refuses, installs no chain and leaves the new subject's record and empty
// pin as they are.
func TestImportRefusesAHomeReboundDuringItsEvidence(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	machine := newRegisteredMachine(t, ctx)
	resolver := machine.Stack.TXTResolver()
	seat, _, requested := requestedSeat(t, ctx, machine)
	response, err := executeIDChildApprove(ctx, issuerSelection{Home: resolvedHome(t, machine.Home)}, requested.RequestID, resolver)
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	replacement, replacementDID := localSeat(t, ctx)
	rebinding := &rebindingResolver{base: resolver, change: rebindTo(t, seat, replacement)}

	out, err := executeIDParentImport(ctx, seat, response, idParentImportInput{Domain: machine.Domain, Registry: machine.Stack.RegistryURL, Resolver: rebinding})
	if !rebinding.done {
		t.Fatal("import made no registry lookup, so the home was never rebound")
	}
	if err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("import into a rebound home: %+v, %v", out, err)
	}
	if chain, err := standinghome.LoadInstalledChain(seat.Root); err != nil || chain != nil {
		t.Fatalf("import installed a chain for the former subject (%v)", err)
	}
	current, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(seat.Root, standinghome.IdentityFile))
	if err != nil {
		t.Fatal(err)
	}
	if current.DID != replacementDID || current.RegistryURL != "" {
		t.Fatalf("import rewrote the new subject's record: did %s, registry %q", current.DID, current.RegistryURL)
	}
}

// Approve signs with the issuer the home held when it started: if another
// writer rebinds the issuer's home while approve reads its own chain
// evidence, approve refuses and the request stays pending, unsigned.
func TestApproveRefusesAnIssuerReboundDuringItsEvidence(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	machine := newRegisteredMachine(t, ctx)
	resolver := machine.Stack.TXTResolver()
	machineHome := resolvedHome(t, machine.Home)
	_, _, requested := requestedSeat(t, ctx, machine)
	replacement, _ := localSeat(t, ctx)
	rebinding := &rebindingResolver{base: resolver, change: rebindTo(t, machineHome, replacement)}

	response, err := executeIDChildApprove(ctx, issuerSelection{Home: machineHome}, requested.RequestID, rebinding)
	if !rebinding.done {
		t.Fatal("approve made no registry lookup, so the home was never rebound")
	}
	if err == nil || !strings.Contains(err.Error(), "changed") || response != nil {
		t.Fatalf("approve by a rebound issuer: %d response bytes, %v", len(response), err)
	}
	inv, err := awid.FindIDInvitationForRequest(awconfig.IDInvitationFileStore{Dir: awconfig.IdentityInvitationsDir(machineHome.Root)}, requested.RequestID)
	if err != nil || inv == nil || inv.Request.State != awid.IDRequestPending {
		t.Fatalf("the request after a refused approve: %+v (%v), want pending", inv, err)
	}
}

// Every exchange writer rechecks, under the lock it writes under, that the
// home still holds the identity it selected: the same key, the same record
// with its registry pin, and the same installed chain. A change to any one
// of them refuses.
func TestExchangeWritersRefuseAHomeThatNoLongerHoldsTheirSelection(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	machine := newRegisteredMachine(t, ctx)
	replacement, _ := localSeat(t, ctx)
	identityPath := func(home standinghome.Home) string { return filepath.Join(home.Root, standinghome.IdentityFile) }

	for _, tc := range []struct {
		name   string
		change func(t *testing.T, home standinghome.Home)
	}{
		{"another identity's key and record", func(t *testing.T, home standinghome.Home) { rebindTo(t, home, replacement)() }},
		{"the same identity with another registry pin", func(t *testing.T, home standinghome.Home) {
			record, err := awconfig.LoadWorktreeIdentityFrom(identityPath(home))
			if err != nil {
				t.Fatal(err)
			}
			record.RegistryURL = "https://registry.elsewhere.test"
			if err := awconfig.SaveWorktreeIdentityTo(identityPath(home), record); err != nil {
				t.Fatal(err)
			}
		}},
		{"the same identity without its installed chain", func(t *testing.T, home standinghome.Home) {
			if err := os.Remove(filepath.Join(home.Root, standinghome.InstalledChainFile)); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := copiedHome(t, machine.Home)
			self, err := loadStandingIdentity(home, nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := withHomeLock(home, self.unchanged); err != nil {
				t.Fatalf("an unchanged home: %v", err)
			}
			tc.change(t, home)
			if err := withHomeLock(home, self.unchanged); err == nil || !strings.Contains(err.Error(), "changed") {
				t.Fatalf("after %s: %v", tc.name, err)
			}
		})
	}
}

// copiedHome is a standing home holding a copy of root's files.
func copiedHome(t *testing.T, root string) standinghome.Home {
	t.Helper()
	dst := filepath.Join(canonicalDir(t), "copy")
	if err := os.CopyFS(dst, os.DirFS(root)); err != nil {
		t.Fatal(err)
	}
	return resolvedHome(t, dst)
}
