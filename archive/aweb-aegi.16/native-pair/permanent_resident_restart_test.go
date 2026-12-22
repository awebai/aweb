package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/atomicfile"
	"github.com/awebai/aw/aweb/internal/localcustody"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

const locatorOwnerProcessEnv = "AWEB_TEST_LOCATOR_OWNER_PROCESS"

// This format and its reader are only in the disposable owner process. There
// is no installed selector, process entry point or worker access to it.
type disposableResidentLocator struct {
	Version int    `json:"version"`
	Subject string `json:"resident_did_aw"`
	Team    string `json:"team_id"`
	Owner   string `json:"owner_did_aw"`
	Home    string `json:"standing_home"`
}

type disposableResidentStartup struct {
	File, Zone, Subject, Team, Owner string
	AdoptHome                        string
}

func TestDisposableResidentOwnerProcess(t *testing.T) {
	if os.Getenv(locatorOwnerProcessEnv) != "1" {
		return
	}
	var start disposableResidentStartup
	decoder := json.NewDecoder(io.LimitReader(os.Stdin, 16*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&start); err != nil {
		t.Fatal(err)
	}
	net.DefaultResolver = zoneResolver(start.Zone)
	if err := localcustody.Check(filepath.Dir(start.File), true); err != nil {
		t.Fatal(err)
	}
	if start.AdoptHome != "" {
		next := disposableResidentLocator{Version: 1, Subject: start.Subject, Team: start.Team, Owner: start.Owner, Home: start.AdoptHome}
		if err := adoptDisposableResident(t.Context(), start.File, next); err != nil {
			t.Fatal(err)
		}
	}
	record, err := readDisposableResident(start.File)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := openDisposableResident(t.Context(), start, record)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintf(os.Stdout, "owner selected %s %s %s\n", signed.Identity.StableID, signed.Team, signed.Certificate.CertificateID)
}

func readDisposableResident(path string) (disposableResidentLocator, error) {
	if err := localcustody.Check(path, false); err != nil {
		return disposableResidentLocator{}, err
	}
	raw, err := readSeatBindingPrivateFileBytes(path, 16*1024)
	if err != nil {
		return disposableResidentLocator{}, err
	}
	fields, err := parseSeatBindingObject(raw, "disposable owner locator")
	if err != nil {
		return disposableResidentLocator{}, err
	}
	if err := closedMembers(fields, "disposable owner locator", "version", "resident_did_aw", "team_id", "owner_did_aw", "standing_home"); err != nil {
		return disposableResidentLocator{}, err
	}
	var record disposableResidentLocator
	if err := json.Unmarshal(raw, &record); err != nil || record.Version != 1 {
		return disposableResidentLocator{}, errors.New("unsupported disposable owner locator")
	}
	return record, nil
}

func openDisposableResident(ctx context.Context, start disposableResidentStartup, record disposableResidentLocator) (standinghome.SignedService, error) {
	if record.Subject != start.Subject || record.Team != start.Team || record.Owner != start.Owner {
		return standinghome.SignedService{}, errors.New("the retained locator selects a different resident, team or owner")
	}
	if err := localcustody.Check(record.Home, true); err != nil {
		return standinghome.SignedService{}, err
	}
	home, err := standinghome.Resolve("", &record.Home)
	if err != nil {
		return standinghome.SignedService{}, err
	}
	key := permanentResidentKey{identity: start.Subject, team: start.Team}
	lookup := func(request permanentResidentKey) (permanentResidentLocator, bool) {
		return permanentResidentLocator{home: home, owner: record.Owner}, request == key
	}
	return resolvePermanentResident(ctx, lookup, key, start.Owner, &awid.NetTXTResolver{})
}

func adoptDisposableResident(ctx context.Context, path string, next disposableResidentLocator) error {
	current, err := readDisposableResident(path)
	if err == nil && current != next {
		return errors.New("a different resident selection is already retained")
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	want := disposableResidentStartup{Subject: next.Subject, Team: next.Team, Owner: next.Owner}
	if _, err := openDisposableResident(ctx, want, next); err != nil {
		return err
	}
	if current == next {
		return nil
	}
	data, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if err := atomicfile.WriteExclusive(path, append(data, '\n'), 0o600); errors.Is(err, os.ErrExist) {
		current, readErr := readDisposableResident(path)
		if readErr == nil && current == next {
			return nil
		}
		return errors.New("a different resident selection is already retained")
	} else {
		return err
	}
}

func runDisposableOwner(t *testing.T, ctx context.Context, start disposableResidentStartup) (string, error) {
	t.Helper()
	client, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	input, err := json.Marshal(start)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, client, "-test.run=^TestDisposableResidentOwnerProcess$")
	cmd.Env = append(os.Environ(), locatorOwnerProcessEnv+"=1")
	cmd.Stdin = bytes.NewReader(input)
	output, err := cmd.CombinedOutput()
	if err == nil && strings.Contains(string(output), start.File) {
		t.Fatal("owner selection output disclosed the protected locator path")
	}
	return string(output), err
}
