package orgcreate

import (
	"crypto/ed25519"
	"os"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A founding prepares its first team beside the admin team: its own key,
// kept with the keys of the teams the founder creates, and the founder's
// certificate of it under the same name.
func TestPrepareMakesTheFirstTeam(t *testing.T) {
	o := options(t)
	o.MemberName = "ada"
	prepared, err := Prepare(o)
	if err != nil {
		t.Fatal(err)
	}
	s := setup(t, o)
	if prepared.MainTeamID != "main:acme.example" || s.MemberName != "ada" || s.AdminCertificate.Alias != "ada" || s.MainCertificate.Alias != "ada" || s.MainCertificate.Team != "main:acme.example" {
		t.Fatalf("prepared %+v, %+v", prepared, s)
	}
	key, err := standinghome.LoadTeamKey(o.Home, o.Domain, "main")
	if err != nil || did(key) != s.MainDID {
		t.Fatalf("the first team's key: %v", err)
	}
	if distinct := map[string]bool{s.ControllerDID: true, s.FounderDID: true, s.AdminDID: true, s.MainDID: true}; len(distinct) != 4 {
		t.Fatalf("shared keys: %v", distinct)
	}
	if err := awid.VerifyTeamCertificate(s.MainCertificate, key.Public().(ed25519.PublicKey)); err != nil {
		t.Fatal(err)
	}
	again := o
	again.MemberName = ""
	if _, err := Prepare(again); err != nil {
		t.Fatalf("the same founding again: %v", err)
	}
	again.MemberName = "bob"
	_, err = Prepare(again)
	code(t, err, "founder_setup_conflict")
	// A name that cannot be one is refused, and so is one with a capital:
	// it is never changed into the name it would be in lower case (ada,
	// which this founding has).
	for _, name := range []string{"ada byron", "Ada"} {
		again.MemberName = name
		_, err = Prepare(again)
		code(t, err, "member_name_invalid")
	}
}

// The first team cannot share another role's key.
func TestFirstTeamKeyIsItsOwn(t *testing.T) {
	first := options(t)
	if _, err := Prepare(first); err != nil {
		t.Fatal(err)
	}
	s := setup(t, first)
	o := options(t)
	o.ControllerKey = s.ControllerKey
	key, err := loadKey(s.ControllerKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(o.Home, 0700); err != nil {
		t.Fatal(err)
	}
	if err := standinghome.CreateTeamKey(o.Home, o.Domain, "main", key); err != nil {
		t.Fatal(err)
	}
	_, err = Prepare(o)
	code(t, err, "signer_roles_conflict")
}

func TestMemberName(t *testing.T) {
	for person, want := range map[string]string{
		"ada": "ada", "Ada.Byron": "ada-byron", "ada+work": "ada-work", "_ada_": "ada",
		"": "founder", "...": "founder", "\u00e1\u00e1": "founder", strings.Repeat("a", 80): strings.Repeat("a", 64),
	} {
		if got := MemberName(person); got != want {
			t.Errorf("%q is %q, want %q", person, got, want)
		}
	}
}
