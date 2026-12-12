package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

func TestDesktopLocalAgentBindingWithSelectedPeople(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	world := newFoundedWorld(t, ctx)
	founder, team, run := world.mailing(t, ctx)
	resolver := world.stack.TXTResolver()
	personRecord, err := awconfig.LoadHumanRecord(founder.Domain, founder.ID)
	if err != nil {
		t.Fatal(err)
	}
	stack := world.stack
	stack.RegistryURL = world.pin
	issuer := personWorld{Stack: stack, Domain: founder.Domain, Resolver: resolver, Person: personRecord}
	machine, machineID, _ := issuer.machineUnderPerson(t, ctx)
	seat := issuer.seatUnderMachine(t, ctx, machine, machineID)
	seatKey := didKeyOfHome(t, seat)
	certificate, err := addTeamMember(ctx, teamAddMemberRequest{
		Team: "admin", Namespace: world.domain, DID: seatKey, Name: "desktop-agent", Local: true, Registry: world.pin,
	}, resolver, founderTeamController(world.home, resolver))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := executeTeamFetchCert(ctx, seat, world.domain, "admin", certificate.CertificateID, false, resolver); err != nil {
		t.Fatal(err)
	}
	if _, err := executeWorkspaceConnect(ctx, seat, stack.ServerURL, team, resolver); err != nil {
		t.Fatal(err)
	}
	bundle, err := standinghome.LoadInstalledChain(seat.Root)
	if err != nil {
		t.Fatal(err)
	}
	seatCertificate, err := awconfig.LoadTeamCertificateForTeamFromIdentityHome(seat.Root, team)
	if err != nil {
		t.Fatal(err)
	}
	admissionFor := func(cert *awid.TeamCertificate) seatBindingAdmission {
		t.Helper()
		encoded, err := awid.EncodeTeamCertificateFile(cert)
		if err != nil {
			t.Fatal(err)
		}
		return seatBindingAdmission{
			TeamID: team, RegistryURL: world.pin, MemberDIDKey: seatKey,
			CertificateID: cert.CertificateID, CertificateSHA256: fmt.Sprintf("%x", sha256.Sum256(encoded)),
		}
	}
	activity := "idle"
	// The test supplies the visible runtime row. Its seat, chain and team
	// admission were obtained from the real disposable registry.
	launch := desktopLocalLaunch{
		id: "visible-launch", seat: seatBindingSeat{DIDKey: seatKey},
		admission: admissionFor(seatCertificate), certificate: seatCertificate, chain: bundle, activity: &activity, threads: true,
		binding: seatBinding{
			Person: founder.ID,
			Issuer: seatBindingIssuer{ID: machineID, DIDKey: didKeyOfHome(t, machine), Domain: founder.Domain, RegistryURL: world.pin},
			Team:   seatBindingTeam{ID: team, Namespace: world.domain, Name: "admin", RegistryURL: world.pin},
		},
	}
	ask := runCommandLine(t, resolver, seat.Root, "mail", "ask", "--subject", "Desktop binding", "--body", "Choose one.", "--choice", "Yes", "--team", team)
	asked := ask.thread(t)

	// CLI person flags must select actual retained custody. No keychain or
	// terminal is available to either profile during these reads.
	previousPerson := personAt
	personAt = func(p *personSelection) {
		p.Terminal = func() error { return errors.New("no terminal in the Desktop fixture") }
		p.Prompt = func(string) ([]byte, error) {
			t.Error("the CLI tried to use the keychain")
			return nil, errors.New("no keychain in the Desktop fixture")
		}
	}
	t.Cleanup(func() { personAt = previousPerson })

	scopeFor := func(s personlocal.Selection) desktopAgentScope {
		t.Helper()
		selected, err := loadHumanParent(s.Domain, s.ID)
		if err != nil {
			t.Fatal(err)
		}
		membership, err := readPersonMembership(selected, team)
		if err != nil {
			t.Fatal(err)
		}
		// The applied-organization authorization prerequisite is supplied in
		// this isolated test. The native read still authenticates the caller
		// and matches their active certificate and the seat's to the roster.
		return desktopAgentScope{
			personID: s.ID, personKey: selected.record.DIDKey, personDomain: s.Domain, personRegistry: membership.identityRegistry,
			organization: world.domain, teamID: team, registry: membership.pin, teamKey: membership.cert.TeamDIDKey, memberCertificate: membership.cert.CertificateID,
		}
	}
	read := func(s personlocal.Selection, wantThread bool) (desktopAgentScope, desktopLocalAgent) {
		t.Helper()
		scope := scopeFor(s)
		selection := noKeychain(t, s.ID, s.Domain, &bytes.Buffer{})
		bound, err := readDesktopLocalAgent(ctx, selection, scope, launch.id, launch, resolver)
		if err != nil {
			t.Fatal(err)
		}
		if bound.id != launch.id || bound.participant != seatKey || bound.participant == machineID ||
			bound.responsiblePerson != founder.ID || !bound.resolvesThreads || !reflect.DeepEqual(bound.activity, &activity) {
			t.Fatalf("incorrect launch binding: %+v", bound)
		}
		flags := []string{"--human", s.ID, "--human-domain", s.Domain, "--team", team}
		list := run(append([]string{"mail", "threads", "--state"}, flags...)...)
		var projection struct{ Conversations []threadRun }
		if list.exit != 0 || json.Unmarshal(list.stdout, &projection) != nil {
			t.Fatalf("headless person mail list: %d %s %s", list.exit, list.stdout, list.stderr)
		}
		if wantThread {
			if len(projection.Conversations) != 1 || projection.Conversations[0].ConversationID != asked.ConversationID ||
				len(projection.Conversations[0].Thread.Questions) != 1 || projection.Conversations[0].Thread.Questions[0].To != s.ID {
				t.Fatalf("the addressee did not receive the exact question: %s", list.stdout)
			}
		} else if len(projection.Conversations) != 0 {
			t.Fatalf("the other member received a thread: %s", list.stdout)
		}
		client, err := personMessaging(ctx, selection, team, "read Desktop fixture")
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		allowed, err := bound.canReadThread(ctx, client, asked.ConversationID)
		if err != nil || allowed != wantThread {
			t.Fatalf("exact participant index allowed=%v for %s: %v", allowed, s.Kind, err)
		}
		withoutThreads := bound
		withoutThreads.resolvesThreads = false
		if allowed, err := withoutThreads.canReadThread(ctx, client, asked.ConversationID); err != nil || allowed {
			t.Fatalf("not a threads launch: allowed=%v error=%v", allowed, err)
		}
		t.Logf("headless %s: caller sees the local seat; exact thread access=%v", s.Kind, allowed)
		return scope, bound
	}

	founderScope, founderBound := read(founder, true)
	founderSelection := noKeychain(t, founder.ID, founder.Domain, &bytes.Buffer{})
	for _, name := range []string{"other team", "other requested agent", "machine as participant", "other seat certificate", "unavailable chain", "other caller certificate", "other issuer registry"} {
		t.Run(name, func(t *testing.T) {
			scope, candidate, agent := founderScope, launch, launch.id
			switch name {
			case "other team":
				scope.teamID = "main:" + world.domain
			case "other requested agent":
				agent = "unrelated-launch"
			case "machine as participant":
				candidate.seat.DIDKey = machineID
			case "other seat certificate":
				candidate.admission.CertificateID = scope.memberCertificate
			case "unavailable chain":
				candidate.chain = nil
			case "other caller certificate":
				scope.memberCertificate = candidate.admission.CertificateID
			case "other issuer registry":
				scope.personRegistry = "https://another-registry.example"
			}
			bound, err := readDesktopLocalAgent(ctx, founderSelection, scope, agent, candidate, resolver)
			if err == nil || bound.participant != "" || bound.responsiblePerson != "" {
				t.Fatalf("unavailable launch leaked a binding: %+v, %v", bound, err)
			}
		})
	}

	other := signInHostedFounder(t, ctx, world)
	invited, err := inviteToTeam(ctx, teamInviteRequest{Recipient: other.ID, HumanDomain: other.Domain, Team: team, Name: "colleague"},
		resolver, founderTeamController(world.home, resolver))
	if err != nil {
		t.Fatal(err)
	}
	colleague := noKeychain(t, other.ID, other.Domain, &bytes.Buffer{})
	if _, err := executeTeamJoin(ctx, colleague, invited.Invitation, resolver); err != nil {
		t.Fatal(err)
	}
	if _, err := executePersonConnect(ctx, colleague, stack.ServerURL, team, resolver); err != nil {
		t.Fatal(err)
	}
	read(other, false)
	if bound, err := readDesktopLocalAgent(ctx, founderSelection, founderScope, launch.id, launch, resolver); err == nil ||
		!strings.Contains(err.Error(), "requires the selected person's retained custody") || bound.participant != "" {
		t.Fatalf("a changed selection must refuse without borrowing a signer: %+v, %v", bound, err)
	}

	// A verified binding for the addressee cannot be presented with the
	// colleague's authorized client, even though both can see the seat.
	client, err := personMessaging(ctx, colleague, team, "read Desktop fixture")
	if err != nil {
		t.Fatal(err)
	}
	if allowed, err := founderBound.canReadThread(ctx, client, asked.ConversationID); err != nil || allowed {
		t.Fatalf("the colleague used the founder's binding: allowed=%v error=%v", allowed, err)
	}
	client.Close()

	if err := personlocal.Choose(founder); err != nil {
		t.Fatal(err)
	}
	bad := run("mail", "threads", "--state", "--human", founder.ID, "--human-domain", other.Domain, "--team", team)
	if bad.exit == 0 || !strings.Contains(string(bad.stdout), "no terminal in the Desktop fixture") {
		t.Fatalf("wrong issuer domain did not refuse headlessly: %d %s", bad.exit, bad.stdout)
	}

	t.Run("rekey leaves the seat row unrevoked", func(t *testing.T) {
		t.Chdir(processDirectory)
		teamAuthority, err := orgcreate.OpenFounderTeamAuthority(world.home, team)
		if err != nil {
			t.Fatal(err)
		}
		oldTeamKey := didOf(teamAuthority.Key)
		teamAuthority.Close()
		controller, err := orgcreate.LoadProtectedKey(filepath.Join(world.home, "controller.key"))
		if err != nil {
			t.Fatal(err)
		}
		defer clear(controller)
		nextKey := newKey(t)
		defer clear(nextKey)
		rotateTeamKeyAtRegistry(t, stack, world.pin, world.domain, "admin", oldTeamKey, didOf(nextKey), controller)

		registry := awid.NewAWIDRegistryClient(stack.RegistryHTTPClient(t), resolver)
		if err := registry.Resolver.TrustRegistryOrigin(world.pin); err != nil {
			t.Fatal(err)
		}
		// Reissue only the caller under the new key. A new alias avoids
		// modifying any of the omitted rows and their revocation history.
		renewed, err := awid.SignTeamCertificate(nextKey, awid.TeamCertificateFields{
			Team: team, MemberDIDAW: founder.ID, MemberDIDKey: personRecord.DIDKey,
			Alias: "renewed-founder", IdentityScope: awid.IdentityModeGlobal,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := registry.RegisterCertificate(ctx, world.pin, world.domain, "admin", renewed, nextKey); err != nil {
			t.Fatal(err)
		}
		if _, err := executePersonInstallCert(ctx, founderSelection, world.domain, "admin", renewed.CertificateID, world.pin, true, resolver); err != nil {
			t.Fatal(err)
		}
		oldSeatStatus, err := registry.GetTeamCertificateStatus(ctx, world.pin, world.domain, "admin", certificate.CertificateID)
		if err != nil || oldSeatStatus.Status != "active" || oldSeatStatus.RevokedAt != nil || oldSeatStatus.TeamDIDKey != didOf(nextKey) {
			t.Fatalf("the omitted seat must still appear unrevoked under a different current key: %+v, %v", oldSeatStatus, err)
		}
		if err := registry.CheckCurrentTeamCertificate(ctx, awid.CurrentTeamCertificateCheck{RegistryURL: world.pin, Certificate: renewed}); err != nil {
			t.Fatalf("the reissued caller must pass: %v", err)
		}
		newScope := scopeFor(founder)
		bound, err := readDesktopLocalAgent(ctx, founderSelection, newScope, launch.id, launch, resolver)
		var refused *refusal
		if !errors.As(err, &refused) || refused.code != codeSeatBindingMismatch || bound.participant != "" ||
			!strings.Contains(err.Error(), "does not match the registry's") {
			t.Fatalf("a rotated-out seat was projected for the current caller: %+v, %v", bound, err)
		}
		t.Log("old seat remains active in status after rotation, but its signature is under the old key and the Desktop read refused")

		renewedSeat, err := awid.SignTeamCertificate(nextKey, awid.TeamCertificateFields{
			Team: team, MemberDIDKey: seatKey, Alias: "renewed-desktop-agent", IdentityScope: awid.IdentityModeLocal,
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := registry.RegisterCertificate(ctx, world.pin, world.domain, "admin", renewedSeat, nextKey); err != nil {
			t.Fatal(err)
		}
		updated := launch
		updated.admission, updated.certificate = admissionFor(renewedSeat), renewedSeat
		bound, err = readDesktopLocalAgent(ctx, founderSelection, newScope, launch.id, updated, resolver)
		if err != nil || bound.participant != seatKey || bound.responsiblePerson != founder.ID {
			t.Fatalf("a current seat certificate did not project the same local peer: %+v, %v", bound, err)
		}
	})
}
