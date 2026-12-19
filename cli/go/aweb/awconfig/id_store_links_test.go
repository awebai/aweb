package awconfig

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/awebai/aw/aweb/awid"
)

// linkFromOutside moves a valid record out of its store and puts a link to
// it in its place, so the record is unchanged but reached through a link.
func linkFromOutside(t *testing.T, path string) {
	t.Helper()
	outside := filepath.Join(t.TempDir(), filepath.Base(path))
	if err := os.Rename(path, outside); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, path); err != nil {
		t.Fatal(err)
	}
}

func TestIDInvitationStoreRefusesARecordReachedByALink(t *testing.T) {
	store := IDInvitationFileStore{Dir: filepath.Join(t.TempDir(), "invitations")}
	neighbour := testInvitation("10000000-0000-4000-8000-000000000001")
	linked := testInvitation("20000000-0000-4000-8000-000000000002")
	linked.Request = &awid.IDRequestRecord{RequestID: "30000000-0000-4000-8000-000000000003", Request: "{}", State: awid.IDRequestPending}
	for _, inv := range []*awid.IDInvitation{neighbour, linked} {
		if err := store.PutInvitation(inv); err != nil {
			t.Fatal(err)
		}
	}
	path, err := store.path(linked.InvitationID)
	if err != nil {
		t.Fatal(err)
	}
	linkFromOutside(t, path)

	if got, err := store.Invitation(neighbour.InvitationID); err != nil || got == nil || got.InvitationID != neighbour.InvitationID {
		t.Fatalf("the regular neighbour: %v, %v", got, err)
	}
	if got, err := store.Invitation(linked.InvitationID); err == nil {
		t.Fatalf("read a linked invitation: %+v", got)
	}
	if got, err := store.Invitations(); err == nil {
		t.Fatalf("listed a linked invitation: %+v", got)
	}
	if got, err := store.InvitationForRequest(linked.Request.RequestID); err == nil {
		t.Fatalf("looked up a linked invitation by its request: %+v", got)
	}
}

func TestIDIssuanceStoreRefusesARecordReachedByALink(t *testing.T) {
	store := IDIssuanceFileStore{Dir: filepath.Join(t.TempDir(), "id-issuance")}
	neighbour := testIssuanceEntry()
	neighbour.Resign = nil
	linked := testIssuanceEntry()
	linked.CertificateID = "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
	for _, entry := range []*awid.IDIssuanceEntry{neighbour, linked} {
		if err := store.Put(entry); err != nil {
			t.Fatal(err)
		}
	}
	path, err := store.path(linked.CertificateID)
	if err != nil {
		t.Fatal(err)
	}
	linkFromOutside(t, path)

	if got, err := store.Entry(neighbour.CertificateID); err != nil || got == nil || got.CertificateID != neighbour.CertificateID {
		t.Fatalf("the regular neighbour: %v, %v", got, err)
	}
	if got, err := store.Entry(linked.CertificateID); err == nil {
		t.Fatalf("read a linked issuance entry: %+v", got)
	}
	if got, err := store.ResignEntries(); err == nil {
		t.Fatalf("listed a linked issuance entry: %+v", got)
	}
	if got, err := store.EntryForRequest(linked.Resign.RequestID); err == nil {
		t.Fatalf("looked up a linked issuance entry by its request: %+v", got)
	}
}

func TestIDInvitationStoreRefusesALinkedStoreDirectory(t *testing.T) {
	real := IDInvitationFileStore{Dir: filepath.Join(t.TempDir(), "invitations")}
	if err := real.PutInvitation(testInvitation("10000000-0000-4000-8000-000000000001")); err != nil {
		t.Fatal(err)
	}
	store := IDInvitationFileStore{Dir: filepath.Join(t.TempDir(), "invitations")}
	if err := os.Symlink(real.Dir, store.Dir); err != nil {
		t.Fatal(err)
	}
	if got, err := store.Invitations(); err == nil {
		t.Fatalf("listed invitations through a linked store directory: %+v", got)
	}
	if got, err := store.Invitation("10000000-0000-4000-8000-000000000001"); err == nil {
		t.Fatalf("read an invitation through a linked store directory: %+v", got)
	}
	fresh := testInvitation("20000000-0000-4000-8000-000000000002")
	if err := store.PutInvitation(fresh); err == nil {
		t.Fatal("wrote an invitation through a linked store directory")
	}
	if _, err := os.Lstat(filepath.Join(real.Dir, fresh.InvitationID+".json")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the write reached the link's target: %v", err)
	}
}
