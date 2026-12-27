package main

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/termtext"
)

// A member's name is one line and one column wherever a command prints it: a
// line break, a tab or another control character in it is shown as an escape,
// so the text has the lines and the words that a plain name gives.
func TestAMembersNameIsOneLineAndOneColumn(t *testing.T) {
	const plain = "dev-1-more"
	// These three are written to stderr as they are; the others pass the
	// terminal filter, as printOutput and the refusals write them.
	unfiltered := map[string]bool{"the holder of an app's role": true, "signing as": true, "sending as": true}
	printed := map[string]func(t *testing.T, name string) string{
		"team members": func(_ *testing.T, name string) string {
			return formatTeamMembers(teamMembersOutput{TeamID: "main:acme.com", Members: []teamMemberItem{
				{Alias: name, MemberAddress: "acme.com/" + name, MemberDIDAW: "did:aw:one", CertificateID: "cert-" + name, IssuedAt: "2026-12-01T00:00:00Z"},
				{Alias: "zoe", MemberDIDAW: "did:aw:two", CertificateID: "cert-zoe"},
			}})
		},
		"team list": func(_ *testing.T, name string) string {
			return formatTeamList(teamListOutput{Memberships: []teamListItem{{TeamID: "main:acme.com", Alias: name, Active: true}}})
		},
		"remove-member": func(_ *testing.T, name string) string {
			return formatTeamRemoveMember(teamRemoveMemberOutput{
				Status: "revoked", TeamID: "main:acme.com", CertificateID: "cert-bob",
				Agents:       []teamRemovedMember{{Alias: name, CertificateID: "cert-agent", Status: "revoked"}},
				Unattributed: []teamRemovedMember{{Alias: name, CertificateID: "cert-seat", Reason: "a local member: its certificate names no ID"}},
				Removal:      removalPartial,
			})
		},
		"team remove, no such member": func(t *testing.T, name string) string {
			_, err := memberNamed([]awid.RegistryCertificate{{CertificateID: "c-1", Alias: name}, {CertificateID: "c-2", Alias: "zoe"}}, "dave", "")
			if err == nil {
				t.Fatal("dave was found")
			}
			return err.Error()
		},
		"team invite": func(_ *testing.T, name string) string {
			return formatTeamInvite(teamInviteOutput{TeamID: "main:acme.com", Alias: name, MemberDIDAW: "did:aw:one", MemberDIDKey: "did:key:one", MemberDomain: "acme.com", CertificateID: "c-1", Invitation: "invitation"})
		},
		"team join": func(_ *testing.T, name string) string {
			return formatTeamJoin(teamJoinOutput{TeamID: "main:acme.com", Alias: name})
		},
		"fetch-cert": func(_ *testing.T, name string) string {
			return formatTeamFetchCert(teamFetchCertOutput{Status: "installed", TeamID: "main:acme.com", Alias: name, CertificateID: "c-1", CertPath: "/home/x/cert"})
		},
		"the holder of an app's role": func(_ *testing.T, name string) string {
			return formatHumanRoleAct(map[string]any{}, humanRoleActRequest{Principal: "did:aw:one"}, &holderFacts{Alias: name, Address: "acme.com/one", Kind: "human"})
		},
		"signing as": func(t *testing.T, name string) string {
			var out bytes.Buffer
			session := newSelectedSigningSession(&awconfig.HumanRecord{StableID: "did:aw:one"}, founderauth.PersonSigner{
				Sign:  func([]byte, string) (string, []byte, error) { return "did:key:one", nil, nil },
				Close: func() {},
			}, &out)
			session.operation = "list the members of main:acme.com as " + name
			if _, _, err := session.sign([]byte("x"), "x"); err != nil {
				t.Fatal(err)
			}
			return out.String()
		},
		"sending as": func(t *testing.T, name string) string {
			var out bytes.Buffer
			if err := writeActingAs(&out, "Sending", standinghome.Service{Base: "https://acme.com", Team: "main:acme.com", Alias: name}); err != nil {
				t.Fatal(err)
			}
			return out.String()
		},
	}
	for command, text := range printed {
		t.Run(command, func(t *testing.T) {
			want := text(t, plain)
			if !strings.Contains(want, plain) {
				t.Fatalf("the text does not hold the name:\n%s", want)
			}
			for _, between := range []string{"\n", "\r", "\r\n", "\t", "\v", "\f", "\u0085", "\u2028", "\u2029", "\x1b[2K"} {
				name := "dev-1" + between + "more"
				got := text(t, name)
				if !unfiltered[command] {
					got = termtext.Body(got)
				}
				if strings.Count(got, "\n") != strings.Count(want, "\n") {
					t.Errorf("%q: %d lines, want %d:\n%s", name, strings.Count(got, "\n"), strings.Count(want, "\n"), got)
				}
				if words := strings.Fields(strings.ReplaceAll(want, plain, termtext.Line(name))); !slices.Equal(strings.Fields(got), words) {
					t.Errorf("%q: the words are\n%q, want\n%q", name, strings.Fields(got), words)
				}
			}
		})
	}
}

// The command that remove-member prints for a member holds its certificate as
// one word.
func TestThePrintedRemoveCommandHasTheCertificateAsOneWord(t *testing.T) {
	for certificate, word := range map[string]string{
		"cert-seat":      "cert-seat",
		"cert seat; two": "'cert seat; two'",
		"cert-seat\ntwo": "'cert-seat\\x0atwo'",
	} {
		text := formatTeamRemoveMember(teamRemoveMemberOutput{
			Status: "revoked", TeamID: "main:acme.com", CertificateID: "cert-bob",
			Unattributed: []teamRemovedMember{{Alias: "dev-1", CertificateID: certificate, Reason: "a local member: its certificate names no ID"}},
		})
		if want := "\n    aweb id team remove-member --team main --namespace acme.com --cert-id " + word + "\n"; !strings.HasSuffix(text, want) {
			t.Errorf("%q: the text does not end with %q:\n%s", certificate, want, text)
		}
	}
}
