package main

// aw's person-requester tests for `id parent request` (cli/go/cmd/aw at
// 81d110e41c: id_parent_test.go:20-56 newParentRun, :84-115, :255-282;
// id_parent_local_test.go:104-122) on the request path O0 carries. Where aw
// took an invitation ID from its root harness, these use a fresh one; the
// request does not read the invitation.

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/zalando/go-keyring"
)

// parentRun is a human prepared on the request path on this machine.
type parentRun struct {
	human   idHumanInitOutput
	prompts int
}

func newParentRun(t *testing.T) *parentRun {
	t.Helper()
	keyring.MockInit()
	t.Setenv("HOME", t.TempDir())
	answers := []string{humanPassphrase, humanPassphrase}
	human, err := executeIDHumanInit(context.Background(), idHumanInitOptions{
		Domain: "example.com", HumanAtTerminal: func() error { return nil }, Keychain: awconfig.HumanKeychain{},
		Prompt: func(string) ([]byte, error) { a := answers[0]; answers = answers[1:]; return []byte(a), nil },
	})
	if err != nil || human.Status != "prepared" {
		t.Fatalf("prepare: %+v %v", human, err)
	}
	return &parentRun{human: human}
}

// person is the --human selection of the prepared human, at a terminal.
func (p *parentRun) person() *personSelection {
	return &personSelection{
		ID: p.human.ID, Domain: "example.com", Keychain: awconfig.HumanKeychain{},
		Prompt:   func(string) ([]byte, error) { p.prompts++; return []byte(humanPassphrase), nil },
		Terminal: func() error { return nil },
		Show:     &strings.Builder{},
	}
}

func (p *parentRun) requests(t *testing.T) awconfig.IDRequestFileStore {
	t.Helper()
	dir, err := awconfig.HumanRecordDir("example.com", p.human.ID)
	if err != nil {
		t.Fatal(err)
	}
	return awconfig.IDRequestFileStore{Dir: awconfig.IdentityRequestsDir(dir)}
}

func freshInvitationID(t *testing.T) string {
	t.Helper()
	id, err := newInvitationID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// The prepared human's request reaches its issuer bound to the invitation,
// and the fingerprint the human is told to pass on is the one the issuer
// confirms against (aw id_parent_test.go:58-82; the root is the test root).
func TestParentRequestBindsAtTheIssuerWithTheToldFingerprint(t *testing.T) {
	p := newParentRun(t)
	root := newNamespaceRoot(t, "example.com", newKey(t))
	inv := root.invite()
	out, raw, err := executeIDParentRequest(standinghome.Home{}, idParentRequestInput{Person: p.person(), InvitationID: inv.InvitationID, RootParent: true})
	if err != nil {
		t.Fatal(err)
	}
	if p.prompts != 1 || out.ID != p.human.ID || out.Kind != "human" {
		t.Fatalf("out=%+v prompts=%d", out, p.prompts)
	}
	outgoing, err := p.requests(t).Request(out.RequestID)
	if err != nil || outgoing == nil || outgoing.State != awconfig.IDRequestOutstanding || outgoing.Request != string(raw) || outgoing.InvitationID != inv.InvitationID {
		t.Fatalf("outgoing %+v (%v)", outgoing, err)
	}
	received, err := root.receive(raw)
	if err != nil {
		t.Fatal(err)
	}
	request, err := awid.DecodeIDCertificateRequest([]byte(received.Request.Request))
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := awid.IDKeyFingerprint(request.SubjectKey())
	if err != nil {
		t.Fatal(err)
	}
	if received.Request.RequestID != out.RequestID || fingerprint != out.Fingerprint || request.ID() != p.human.ID || received.Kind != "human" {
		t.Fatalf("issuer sees %+v, requester was told %+v", received, out)
	}
}

func TestParentRequestNamesItsInvitationAndOneParent(t *testing.T) {
	p := newParentRun(t)
	invitation := freshInvitationID(t)
	for name, call := range map[string]func() error{
		"no invitation": func() error {
			_, _, err := executeIDParentRequest(standinghome.Home{}, idParentRequestInput{Person: p.person(), RootParent: true})
			return err
		},
		"two parents": func() error {
			_, _, err := executeIDParentRequest(standinghome.Home{}, idParentRequestInput{Person: p.person(), InvitationID: invitation, Parent: "did:aw:3YDAM5ZLRKg7eHH1Zs6sSMwkga8w", RootParent: true})
			return err
		},
		"no parent": func() error {
			_, _, err := executeIDParentRequest(standinghome.Home{}, idParentRequestInput{Person: p.person(), InvitationID: invitation})
			return err
		},
		"a domain-looking parent ID": func() error {
			_, _, err := executeIDParentRequest(standinghome.Home{}, idParentRequestInput{Person: p.person(), InvitationID: invitation, Parent: "example.com"})
			return err
		},
		"a human not prepared here": func() error {
			person := p.person()
			person.ID = "did:aw:3YDAM5ZLRKg7eHH1Zs6sSMwkga8w"
			_, _, err := executeIDParentRequest(standinghome.Home{}, idParentRequestInput{Person: person, InvitationID: invitation, RootParent: true})
			return err
		},
	} {
		if err := call(); err == nil {
			t.Fatalf("%s: a request was exported", name)
		}
	}
	if entries, err := os.ReadDir(p.requests(t).Dir); !errors.Is(err, os.ErrNotExist) || len(entries) != 0 {
		t.Fatalf("a refused request was recorded: %v", entries)
	}
	if p.prompts != 0 {
		t.Fatalf("the human was asked to sign %d times", p.prompts)
	}
}

func TestParentRequestAsAHumanNeedsThatHumanPreparedForARequest(t *testing.T) {
	p := newParentRun(t)
	invitation := freshInvitationID(t)
	away := p.person()
	away.Terminal = func() error { return &awid.IDCertificateError{Code: "human_approval_required"} }
	if _, _, err := executeIDParentRequest(standinghome.Home{}, idParentRequestInput{Person: away, InvitationID: invitation, RootParent: true}); awid.IDCertificateErrorCode(err) != "human_approval_required" {
		t.Fatalf("without the human: %v", err)
	}
	rec, err := awconfig.LoadHumanRecord("example.com", p.human.ID)
	if err != nil {
		t.Fatal(err)
	}
	rec.Path = awconfig.HumanPathRoot
	if err := awconfig.SaveHumanRecord(rec); err != nil {
		t.Fatal(err)
	}
	var typed *refusal
	if _, _, err := executeIDParentRequest(standinghome.Home{}, idParentRequestInput{Person: p.person(), InvitationID: invitation, RootParent: true}); !errors.As(err, &typed) || typed.exit != 2 {
		t.Fatalf("a root-path human: %v", err)
	}
	if entries, err := os.ReadDir(p.requests(t).Dir); !errors.Is(err, os.ErrNotExist) || len(entries) != 0 {
		t.Fatalf("a refused request was recorded: %v", entries)
	}
	if p.prompts != 0 {
		t.Fatalf("the human was asked to sign %d times", p.prompts)
	}
}

func TestParentRequestLocalParentCannotAdmitHuman(t *testing.T) {
	p := newParentRun(t)
	parentPub, _, err := awid.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = executeIDParentRequest(standinghome.Home{}, idParentRequestInput{Person: p.person(), InvitationID: "11111111-1111-4111-8111-111111111111", Parent: awid.ComputeDIDKey(parentPub)})
	var typed *refusal
	if !errors.As(err, &typed) || typed.exit != 2 || !strings.Contains(err.Error(), "local did:key parent") {
		t.Fatalf("human request not refused: %v", err)
	}
	if p.prompts != 0 {
		t.Fatalf("refused human was asked to sign %d times", p.prompts)
	}
	if entries, err := os.ReadDir(p.requests(t).Dir); !os.IsNotExist(err) || len(entries) != 0 {
		t.Fatalf("refused human request recorded: %v %v", entries, err)
	}
}

// The prepared human the request signs as is the one it selected: a change
// to the prepared record during the passphrase prompt is refused before the
// signature is used, records no request, and keeps the change (the shape of
// TestApproveRefusesAPersonChangedDuringItsGaps's prompt control).
func TestParentRequestRefusesAHumanChangedDuringThePrompt(t *testing.T) {
	p := newParentRun(t)
	root := newNamespaceRoot(t, "example.com", newKey(t))
	inv := root.invite()
	prompting := p.person()
	prompting.Prompt = func(string) ([]byte, error) {
		p.prompts++
		record, err := awconfig.LoadHumanRecord("example.com", p.human.ID)
		if err != nil {
			t.Fatal(err)
		}
		record.RegistryURL = "https://registry.elsewhere.test"
		if err := awconfig.SaveHumanRecord(record); err != nil {
			t.Fatal(err)
		}
		return []byte(humanPassphrase), nil
	}
	if _, _, err := executeIDParentRequest(standinghome.Home{}, idParentRequestInput{Person: prompting, InvitationID: inv.InvitationID, RootParent: true}); err == nil || !strings.Contains(err.Error(), "changed") {
		t.Fatalf("a human changed during the passphrase prompt: %v", err)
	}
	if p.prompts != 1 {
		t.Fatalf("the human was asked %d times, not once", p.prompts)
	}
	if entries, err := os.ReadDir(p.requests(t).Dir); !errors.Is(err, os.ErrNotExist) || len(entries) != 0 {
		t.Fatalf("a refused request was recorded: %v", entries)
	}
	record, err := awconfig.LoadHumanRecord("example.com", p.human.ID)
	if err != nil || record.RegistryURL != "https://registry.elsewhere.test" {
		t.Fatalf("the concurrent change was not kept: %+v (%v)", record, err)
	}
}
