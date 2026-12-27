package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	aweb "github.com/awebai/aw/aweb"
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
	// These are written to the terminal as they are; the others pass the
	// terminal filter, as printOutput and the refusals write them.
	unfiltered := map[string]bool{"the holder of an app's role": true, "signing as": true, "sending as": true, "the question of machine add": true,
		"sending as the agent of the directory": true, "a permanent agent is created": true, "the question of a permanent agent": true, "a permanent agent is added to the file": true,
		"the yes to a permanent agent in the browser": true, "the page of a yes": true, "the page of the yes to an apply": true,
		"the team whose mail may not be read here": true, "the page where reading is allowed": true, "the recipient whose service can read the mail": true}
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
		"connect": func(_ *testing.T, name string) string {
			return formatConnect(connectOutput{TeamID: "main:acme.com", AwebURL: "https://acme.com", Alias: name, WorkspaceID: "w-1"})
		},
		"workspace status": func(_ *testing.T, name string) string {
			return formatWorkspaceStatus(workspaceStatusOutput{SelectedTeam: "main:acme.com", ContextKind: "none", Workspace: aweb.WorkspaceInfo{Alias: name, Status: "active"}})
		},
		"workspace delete": func(_ *testing.T, name string) string {
			return formatWorkspaceDelete(workspaceRetireOutput{workspaceDeleteRecord: workspaceDeleteRecord{Alias: name, WorkspaceID: "w-1", AliasReleasedReason: "deleted"}})
		},
		"inbound-mode": func(_ *testing.T, name string) string {
			return formatInboundMode(inboundModeOutput{Alias: name, AgentID: "a-1", TeamID: "main:acme.com", Configurable: true})
		},
		"the seat of a grant": func(_ *testing.T, name string) string {
			return formatGrantSeat(grantSeatOutput{GrantID: "g-1", TeamID: "main:acme.com", Alias: name, Out: "/home/x/seat"})
		},
		"workspace status, the team": func(_ *testing.T, name string) string {
			return formatWorkspaceStatus(workspaceStatusOutput{ContextKind: "none", Workspace: aweb.WorkspaceInfo{Alias: "zoe"}, Team: []aweb.WorkspaceInfo{{Alias: name, Status: "active"}, {Alias: "ann", Status: "offline"}}})
		},
		"grant mint": func(_ *testing.T, name string) string {
			return formatGrantMint(grantMintOutput{GrantID: "g-1", TeamID: "main:acme.com", Alias: name, ExpiresAt: "2026-12-28T00:00:00Z", Out: "/home/x/seat"})
		},
		"the name in a hosted invitation": func(_ *testing.T, name string) string {
			return formatHostedInvite(hostedInviteOutput{TeamID: "main:acme.com", Address: "dev@acme.com", AliasHint: name, ExpiresAt: "2026-12-28T00:00:00Z", Invitation: "invitation"})
		},
		"the name in an agent's invitation": func(_ *testing.T, name string) string {
			return formatAgentInvite(agentInviteOutput{TeamID: "main:acme.com", SubjectID: "did:aw:one", AliasHint: name, ExpiresAt: "2026-12-28T00:00:00Z", InvitationFile: "/home/x/invitation"})
		},
		"retire, with no teammate to release the workspace": func(t *testing.T, name string) string {
			r := &retirement{ctx: t.Context()}
			_, err := r.releaseRevoked(nil, "", retirementReceipt{TeamID: "main:acme.com", Revoked: true, Delete: workspaceDeleteRecord{Alias: name}})
			if err == nil {
				t.Fatal("a computer with nobody signed in released the workspace")
			}
			return err.Error()
		},
		"retire, the workspace not yet releasable": func(t *testing.T, name string) string {
			words, ok := workspaceNotYetReleasable(&awid.APIError{StatusCode: 409, Body: `{"detail":{"code":"local_workspace_still_active"}}`}, name, "aweb retire", false, time.Now())
			if !ok {
				t.Fatal("the refusal was not read")
			}
			return words
		},
		"the question of machine add": func(_ *testing.T, name string) string {
			return machineAddQuestion(name + "@acme.com")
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
		"sending as the agent of the directory": func(t *testing.T, name string) string {
			var out bytes.Buffer
			if err := writeActingAsAgentHere(&out, "Sending", standinghome.Service{Team: "main:acme.com", Alias: name}); err != nil {
				t.Fatal(err)
			}
			return out.String()
		},
		"add-member, nobody signed for the agent": func(t *testing.T, name string) string {
			address := registeredAddress(name)
			registry := registryThatSays(t, map[string]any{"did_aw": address.DIDAW, "current_did_key": address.CurrentDIDKey})
			err := checkSignedFor(t.Context(), nil, awid.NewAWIDRegistryClient(registry.Client(), nil), registry.URL, "acme.com", &address)
			if refusalCode(err) != "agent_owner_missing" {
				t.Fatal(err)
			}
			return err.Error()
		},
		"add-member, the address of another ID": func(t *testing.T, id string) string {
			address := registeredAddress("bob")
			return addressRefused(t, address, id, address.CurrentDIDKey, "belongs to")
		},
		"add-member, an address with another key": func(t *testing.T, key string) string {
			address := registeredAddress("bob")
			wanted := address.CurrentDIDKey
			address.CurrentDIDKey = key
			return addressRefused(t, address, address.DIDAW, wanted, "resolves to did:key")
		},
		"a permanent agent is created": func(_ *testing.T, name string) string {
			return permanentAgentCreated(orgTeam{Name: name}, orgPermanentAgent{Address: "acme.com/" + name})
		},
		"the question of a permanent agent": func(_ *testing.T, name string) string {
			return makePermanentQuestion(orgPermanentAgent{Address: "acme.com/" + name})
		},
		"a permanent agent is added to the file": func(_ *testing.T, name string) string {
			return permanentAgentAdded(orgPermanentAgent{Name: name})
		},
		"the yes to a permanent agent in the browser": func(_ *testing.T, name string) string {
			return heldAgentAsks(orgPermanentAgent{Address: "acme.com/" + name})
		},
		"the page of a yes": func(t *testing.T, page string) string {
			var out bytes.Buffer
			issue := founderauth.MachineIssue{State: "pending", ApproveURL: "https://acme.com/" + page}
			// Its time is over: the page is shown, and nothing is waited for.
			if _, err := approvedInBrowser(t.Context(), issue, heldApproval{show: &out, asks: "Say yes"}); refusalCode(err) != "request_expired" {
				t.Fatal(err)
			}
			return out.String()
		},
		"the page of the yes to an apply": func(t *testing.T, page string) string {
			var out bytes.Buffer
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			if err := appliedInBrowser(ctx, &out, time.Hour, "commit", founderauth.HeldApply{ApproveURL: "https://acme.com/" + page}, nil); refusalCode(err) != "apply_pending" {
				t.Fatal(err)
			}
			return out.String()
		},
		"the team whose mail may not be read here": func(_ *testing.T, name string) string {
			return heldReadingQuestion(name+":acme.com", "https://acme.com/allow")
		},
		"the page where reading is allowed": func(_ *testing.T, page string) string {
			return heldReadingQuestion("main:acme.com", "https://acme.com/"+page)
		},
		"the recipient whose service can read the mail": func(_ *testing.T, name string) string {
			return heldPersonNotice("Note: ", "acme.com/"+name)
		},
		"a permanent agent that another team has": func(t *testing.T, name string) string {
			owner := "did:aw:one"
			declared := []orgTeam{{Name: "main"}, {Name: name, PermanentAgents: []orgPermanentAgent{{Name: name}}}}
			err := permanentAgentMaker{}.start(t.Context(), &orgDefinition{Teams: declared}, "main", orgPermanentAgent{Name: name, Soul: "planner", Owner: &owner})
			if refusalCode(err) != "permanent_agent_name_taken" {
				t.Fatal(err)
			}
			return err.Error()
		},
		"a permanent agent of another owner": func(t *testing.T, name string) string {
			owner, other := "did:aw:one", "did:aw:two"
			declared := []orgTeam{{Name: "main", PermanentAgents: []orgPermanentAgent{{Name: name, Soul: "planner", Owner: &other}}}}
			err := permanentAgentMaker{}.start(t.Context(), &orgDefinition{Teams: declared}, "main", orgPermanentAgent{Name: name, Soul: "planner", Owner: &owner})
			if refusalCode(err) != "permanent_agent_other_owner" {
				t.Fatal(err)
			}
			return err.Error()
		},
	}
	for command, text := range printed {
		t.Run(command, func(t *testing.T) {
			printsOneLine(t, func(name string) string {
				if unfiltered[command] {
					return text(t, name)
				}
				return termtext.Body(text(t, name))
			})
		})
	}
}

// registeredAddress is a registry's record of acme.com/name, with an ID and a key
// that are the same each time, so that two texts compare.
func registeredAddress(name string) awid.RegistryAddress {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	return awid.RegistryAddress{Domain: "acme.com", Name: name, DIDAW: awid.ComputeStableID(key), CurrentDIDKey: awid.ComputeDIDKey(key)}
}

// registryThatSays is a registry that gives answer to every question.
func registryThatSays(t *testing.T, answer any) *httptest.Server {
	t.Helper()
	registry := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(answer)
	}))
	t.Cleanup(registry.Close)
	t.Setenv("AWID_REGISTRY_URL", registry.URL)
	return registry
}

// addressRefused is the refusal, for the reason why, of a member with the ID id
// and the key key when the registry's record of their address is address.
func addressRefused(t *testing.T, address awid.RegistryAddress, id, key, why string) string {
	t.Helper()
	registry := registryThatSays(t, address)
	_, err := validateMemberAddressForCertificate(t.Context(), awid.NewAWIDRegistryClient(registry.Client(), nil), registry.URL, address.Domain+"/"+address.Name, id, key, nil)
	if err == nil || !strings.Contains(err.Error(), why) {
		t.Fatalf("%v, want a refusal with %q", err, why)
	}
	return err.Error()
}

// printsOneLine checks that text shows a value with a line break, a tab or
// another control character in it with the lines and the words that a plain
// value gives.
func printsOneLine(t *testing.T, text func(value string) string) {
	t.Helper()
	const plain = "dev-1-more"
	want := text(plain)
	if !strings.Contains(want, plain) {
		t.Fatalf("the text does not hold the value:\n%s", want)
	}
	for _, between := range []string{"\n", "\r", "\r\n", "\t", "\v", "\f", "\u0085", "\u2028", "\u2029", "\x1b[2K"} {
		value := "dev-1" + between + "more"
		got := text(value)
		if strings.Count(got, "\n") != strings.Count(want, "\n") {
			t.Errorf("%q: %d lines, want %d:\n%s", value, strings.Count(got, "\n"), strings.Count(want, "\n"), got)
		}
		if words := strings.Fields(strings.ReplaceAll(want, plain, termtext.Line(value))); !slices.Equal(strings.Fields(got), words) {
			t.Errorf("%q: the words are\n%q, want\n%q", value, strings.Fields(got), words)
		}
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
