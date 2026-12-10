package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/spf13/cobra"
)

// The hosted lane of `aweb id team create` (O8, aweb-adyx.33): a person who
// holds teams.create in their acting team asks the team's hosted service to
// create a team in the acting team's namespace. The service holds the new
// team's key; the person never does. Its answer that the team is registered
// is a claim until the registry confirms it (confirmHostedTeam).

type hostedTeamCreateRequest struct {
	Name        string
	DisplayName string
	Visibility  string
	// Service, when given, must be the acting team's, the one its verified
	// server record names.
	Service string
	// Team is the acting team's canonical id: the person's membership that
	// holds teams.create.
	Team string
}

type hostedTeamCreateOutput struct {
	// Status is pending (the service has the instruction, the team is not
	// registered) or registered (confirmed at the registry).
	Status        string `json:"status"`
	TeamID        string `json:"team_id"`
	InstructionID string `json:"instruction_id"`
	TeamDIDKey    string `json:"team_did_key,omitempty"`
	ServerURL     string `json:"server_url,omitempty"`
	RegistryURL   string `json:"registry_url"`
	// Connected is whether the person, who is in the team, is connected to
	// its service.
	Connected bool `json:"connected,omitempty"`
}

// hostedTeamNamePattern and the bounds below are the service's closed
// request (Pilot's table 0cd87e6d; the SDK's _team_name rule).
var hostedTeamNamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

const (
	hostedTeamNameMax        = 128
	hostedTeamDisplayNameMax = 256
	// hostedTeamCreateRecordMax bounds the retained attempt's read.
	hostedTeamCreateRecordMax = 64 << 10
)

// hostedTeamCreateBody is the closed request body, exactly
// {name, display_name, visibility}, as canonical JSON.
func hostedTeamCreateBody(req hostedTeamCreateRequest) ([]byte, error) {
	if len(req.Name) > hostedTeamNameMax || !hostedTeamNamePattern.MatchString(req.Name) {
		return nil, usage("--name must be 1 to %d of a-z, 0-9 and inner hyphens", hostedTeamNameMax)
	}
	if n := utf8.RuneCountInString(req.DisplayName); !utf8.ValidString(req.DisplayName) || n < 1 || n > hostedTeamDisplayNameMax {
		return nil, usage("--display-name must be 1 to %d characters", hostedTeamDisplayNameMax)
	}
	if req.Visibility != "private" && req.Visibility != "public" {
		return nil, usage("--visibility must be private or public")
	}
	body, err := awid.CanonicalJSONValue(map[string]any{"name": req.Name, "display_name": req.DisplayName, "visibility": req.Visibility})
	if err != nil {
		return nil, err
	}
	return []byte(body), nil
}

// hostedTeamCreateAttempt is the person's original request, kept in their
// record before it is first sent, with the instruction the service names for
// it and the number of sends started for it. Every later run of the same
// create is compared with it. Original identifies this kept original, minted
// when it is first kept: an identical request kept again after it was
// released is another original.
type hostedTeamCreateAttempt struct {
	Person        string `json:"person"`
	PersonDIDKey  string `json:"person_did_key"`
	ActingTeam    string `json:"acting_team"`
	Service       string `json:"service"`
	Registry      string `json:"registry"`
	TeamID        string `json:"team_id"`
	Request       string `json:"request"`
	InstructionID string `json:"instruction_id,omitempty"`
	Sends         int    `json:"sends"`
	Original      string `json:"original"`
}

// sameRequest reports whether a and b are the same person's same request to
// the same service, registry and acting team, whatever the service answered,
// however often it was sent and whichever kept original it is.
func (a hostedTeamCreateAttempt) sameRequest(b hostedTeamCreateAttempt) bool {
	a.InstructionID, b.InstructionID = "", ""
	a.Sends, b.Sends = 0, 0
	a.Original, b.Original = "", ""
	return a == b
}

// hostedTeamCreateRecord is where the person's record keeps domain's team
// name's create attempt.
func hostedTeamCreateRecord(dir, domain, name string) awconfig.RecoveryFile {
	return awconfig.RecoveryFile{Home: awconfig.IdentityHome{Root: dir}, Name: "team-creates/" + domain + "/" + name + ".json"}
}

func readHostedTeamCreate(record awconfig.RecoveryFile) (*hostedTeamCreateAttempt, error) {
	raw, err := record.ReadBounded(hostedTeamCreateRecordMax)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var kept hostedTeamCreateAttempt
	if err := checkExactKeys("the kept team create", raw, map[string]bool{"person": true, "person_did_key": true, "acting_team": true, "service": true, "registry": true, "team_id": true, "request": true, "instruction_id": true, "sends": true, "original": true}); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &kept); err != nil {
		return nil, fmt.Errorf("read the kept team create: %w", err)
	}
	// Every kept original counts at least the send it was kept for; one that
	// does not names no send history a release could rely on.
	if kept.Sends < 1 || kept.Original == "" {
		path, _ := record.Path()
		return nil, fmt.Errorf("the kept team create at %s records no send history; it is kept as it is, and nothing was sent", path)
	}
	return &kept, nil
}

// newKeptOriginal is a fresh identity for an original being kept.
func newKeptOriginal() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

func writeHostedTeamCreate(record awconfig.RecoveryFile, attempt hostedTeamCreateAttempt) error {
	raw, err := json.Marshal(attempt)
	if err != nil {
		return err
	}
	return record.Write(raw)
}

// hostedTeamRefusals are the service's refusals, each exactly {"code": ...}
// for its status (Pilot ba9997b4), and whether the service recorded nothing
// for the request.
var hostedTeamRefusals = map[int]map[string]struct {
	says       string
	noInstruct bool
}{
	http.StatusBadRequest:         {"malformed": {"the service refused the request as malformed; nothing was recorded", true}},
	http.StatusUnauthorized:       {"request_unauthenticated": {"the service could not authenticate the request; nothing was recorded", true}},
	http.StatusForbidden:          {"not_a_current_holder": {"the acting team does not hold teams.create, or your certificate or ID is not current there; nothing was recorded", true}},
	http.StatusConflict:           {"team_exists": {"the team name is taken in this organisation; nothing was recorded", true}, "organisation_not_active": {"the organisation is not active (creating or frozen); nothing was recorded", true}},
	http.StatusServiceUnavailable: {"evidence_unavailable": {"the service could not read its evidence; the state is unknown, so run the same command again later", false}},
}

// executeHostedTeamCreate is the hosted lane of `aweb id team create`: the
// person p, at their terminal, asks their acting team's service to create a team
// in their acting team's namespace, as their member of that team.
//
// Before their key is unlocked, the request must be the service's closed
// request for a name other than the acting team's, and their record, chain
// and membership of the acting team must be current at its pin, as for
// person connect (executePersonConnect). Their one signing session then
// reads the acting team as its member; its server record names the
// service, which is the one req gives if it gives one. Before the request is first sent, it is kept in their
// record (hostedTeamCreateRecord); a kept request with other operands is
// refused, never replaced. The request is sent once. A pending answer keeps
// the service's instruction with the request; a registered answer is
// success only when the registry confirms it (confirmHostedTeam) and the
// person, whom the service admitted, is in it on this machine
// (installCreatedTeam), and is then released. Every answer must name the kept instruction and the team
// expected in the acting team's namespace.
func executeHostedTeamCreate(ctx context.Context, p *personSelection, req hostedTeamCreateRequest, resolver awid.TXTResolver) (hostedTeamCreateOutput, error) {
	body, err := hostedTeamCreateBody(req)
	if err != nil {
		return hostedTeamCreateOutput{}, err
	}
	if strings.TrimSpace(req.Team) == "" {
		return hostedTeamCreateOutput{}, usage("--team must name the acting team, whose membership holds teams.create")
	}
	id := strings.TrimSpace(p.ID)
	personDomain := awconfig.NormalizeDomain(p.Domain)
	if id == "" || personDomain == "" {
		return hostedTeamCreateOutput{}, usage(personSelectorsRequired)
	}
	// The person's custody as selected: exactly a selected custody, which
	// needs no terminal, or the keychain at a terminal; never a fallback
	// (personCustody).
	custody, err := openPersonCustody(ctx, p)
	if err != nil {
		return hostedTeamCreateOutput{}, err
	}
	defer custody.close()
	selected, err := loadHumanParent(personDomain, id)
	if err != nil {
		return hostedTeamCreateOutput{}, err
	}
	record := selected.record
	membership, err := readPersonMembership(selected, req.Team)
	if err != nil {
		return hostedTeamCreateOutput{}, err
	}
	if req.Name == membership.team {
		return hostedTeamCreateOutput{}, usage("--name names the acting team %s; the new team needs another name", membership.teamID)
	}
	if err := checkGivenService(req.Service, record.StableID, membership); err != nil {
		return hostedTeamCreateOutput{}, err
	}
	if _, err := registrysel.CheckPin(ctx, resolver, membership.domain, membership.pin); err != nil {
		return hostedTeamCreateOutput{}, err
	}
	teamID := awid.BuildTeamID(membership.domain, req.Name)
	kept := hostedTeamCreateRecord(selected.dir, membership.domain, req.Name)

	session, err := custody.session(p, selected)
	if err != nil {
		return hostedTeamCreateOutput{}, err
	}
	session.operation = "create team " + teamID + " as " + membership.cert.Alias + " of " + membership.teamID
	session.watchSignals()
	defer session.close()
	sign := personSigner(session, personDomain, selected)
	base, err := personTeamService(ctx, resolver, req.Service, record.StableID, membership, personTeamRead(membership, record.DIDKey, sign))
	if err != nil {
		return hostedTeamCreateOutput{}, err
	}
	attempt := hostedTeamCreateAttempt{
		Person: record.StableID, PersonDIDKey: record.DIDKey, ActingTeam: membership.teamID,
		Service: base, Registry: membership.pin, TeamID: teamID, Request: string(body),
	}

	// The original request is kept before it is first sent, and each send is
	// counted in it before it starts.
	locked := func(write func() error) error {
		return humanRecordLock(selected.dir)(func() error {
			if err := personUnchanged(personDomain, selected); err != nil {
				return err
			}
			current, err := readPersonMembership(selected, membership.teamID)
			if err != nil {
				return err
			}
			if !current.same(membership) {
				return fmt.Errorf("human %s's membership of %s changed during the team create; run it again", record.StableID, membership.teamID)
			}
			return write()
		})
	}
	err = locked(func() error {
		earlier, err := readHostedTeamCreate(kept)
		if err != nil {
			return err
		}
		if earlier == nil {
			if attempt.Original, err = newKeptOriginal(); err != nil {
				return err
			}
			earlier = &attempt
		} else if !earlier.sameRequest(attempt) {
			path, _ := kept.Path()
			return refuse("team_create_changed", "an earlier create of team %s with other operands is kept at %s, and nothing was sent: run it again exactly as it was to learn its result", teamID, path)
		}
		attempt.InstructionID, attempt.Original = earlier.InstructionID, earlier.Original
		counted := *earlier
		counted.Sends++
		return writeHostedTeamCreate(kept, counted)
	})
	if err != nil {
		return hostedTeamCreateOutput{}, err
	}

	client, err := awid.NewWithInteractiveSigner(base, record.DIDKey, membership.cert, sign)
	if err != nil {
		return hostedTeamCreateOutput{}, err
	}
	if err := client.SetIDChain(selected.chain); err != nil {
		return hostedTeamCreateOutput{}, err
	}
	client.SetHTTPClient(&http.Client{Timeout: 30 * time.Second, Transport: awid.NewAPITransport()})
	status, answer, err := client.PostOrganisationTeam(ctx, body)
	if err != nil {
		return hostedTeamCreateOutput{}, withErrorClassification("team_create_unknown", fmt.Errorf("%w; the request for team %s is kept: run the same command again to learn its result", err, teamID))
	}
	unknown := withErrorClassification("team_create_unknown", fmt.Errorf("the service answered the create of team %s with HTTP %d outside its table; the request is kept: run the same command again to learn its result", teamID, status))

	// An answer naming an instruction must name the kept one, and the team
	// expected in the acting team's namespace; it is kept with the request.
	instructed := func(fields map[string]json.RawMessage, want string) (string, error) {
		var answered, instruction, answeredTeam string
		if json.Unmarshal(fields["status"], &answered) != nil || answered != want ||
			json.Unmarshal(fields["instruction_id"], &instruction) != nil || instruction == "" ||
			json.Unmarshal(fields["team_id"], &answeredTeam) != nil {
			return "", unknown
		}
		if answeredTeam != teamID {
			return "", teamCreateContradicted(teamID, fmt.Errorf("the service answered for team %q", answeredTeam))
		}
		err := locked(func() error {
			earlier, err := readHostedTeamCreate(kept)
			if err != nil {
				return err
			}
			// The answer is kept only with the original this run kept: a
			// released or replaced original, even an identical request, is
			// another run's, and its bytes stay as they are.
			if earlier == nil || earlier.Original != attempt.Original || !earlier.sameRequest(attempt) {
				return teamCreateContradicted(teamID, fmt.Errorf("the kept request changed while it was sent"))
			}
			if earlier.InstructionID != "" && earlier.InstructionID != instruction {
				return teamCreateContradicted(teamID, fmt.Errorf("the service named instruction %s, not the kept %s", instruction, earlier.InstructionID))
			}
			answered := *earlier
			answered.InstructionID = instruction
			return writeHostedTeamCreate(kept, answered)
		})
		return instruction, err
	}
	out := hostedTeamCreateOutput{TeamID: teamID, RegistryURL: membership.pin}
	switch status {
	case http.StatusAccepted:
		fields, ok := closedObject(answer, "status", "instruction_id", "team_id")
		if !ok {
			return hostedTeamCreateOutput{}, unknown
		}
		if out.InstructionID, err = instructed(fields, "unsettled"); err != nil {
			return hostedTeamCreateOutput{}, err
		}
		out.Status = "pending"
		return out, nil
	case http.StatusOK:
		fields, ok := closedObject(answer, "status", "instruction_id", "team_id", "team_did_key", "server_url")
		if !ok {
			return hostedTeamCreateOutput{}, unknown
		}
		var teamDIDKey, serverURL string
		if json.Unmarshal(fields["team_did_key"], &teamDIDKey) != nil || json.Unmarshal(fields["server_url"], &serverURL) != nil {
			return hostedTeamCreateOutput{}, unknown
		}
		if out.InstructionID, err = instructed(fields, "registered"); err != nil {
			return hostedTeamCreateOutput{}, err
		}
		if serverURL != base {
			return hostedTeamCreateOutput{}, teamCreateContradicted(teamID, fmt.Errorf("the service registered it for %s, not %s", serverURL, base))
		}
		if err := confirmHostedTeam(ctx, resolver, membership.pin, membership.domain, req.Name, teamDIDKey, base); err != nil {
			return hostedTeamCreateOutput{}, err
		}
		unchanged := func() error { return personUnchanged(personDomain, selected) }
		if err := installCreatedTeam(ctx, resolver, selected, membership, req.Name, teamDIDKey, sign, unchanged); err != nil {
			return hostedTeamCreateOutput{}, err
		}
		// Only this create's own original is released: the one it kept,
		// still the same request answered under this instruction. Another
		// completion may have released it, and a later run kept its own
		// original since.
		if err := locked(func() error {
			earlier, err := readHostedTeamCreate(kept)
			if err != nil || earlier == nil || earlier.Original != attempt.Original || !earlier.sameRequest(attempt) || earlier.InstructionID != out.InstructionID {
				return err
			}
			return kept.Remove()
		}); err != nil {
			return hostedTeamCreateOutput{}, err
		}
		out.Status, out.TeamDIDKey, out.ServerURL = "registered", teamDIDKey, base
		return out, nil
	}
	refusals, ok := hostedTeamRefusals[status]
	fields, closed := closedObject(answer, "code")
	var code string
	if !ok || !closed || json.Unmarshal(fields["code"], &code) != nil {
		return hostedTeamCreateOutput{}, unknown
	}
	known, ok := refusals[code]
	if !ok {
		return hostedTeamCreateOutput{}, unknown
	}
	// A refusal that recorded nothing proves nothing about any earlier send.
	// The original is released, so a corrected request can be made, only when
	// it is the one this run kept and this refusal answers its only send, and
	// nothing acknowledged it.
	if known.noInstruct {
		if err := locked(func() error {
			earlier, err := readHostedTeamCreate(kept)
			if err != nil || earlier == nil || earlier.Original != attempt.Original || !earlier.sameRequest(attempt) || earlier.InstructionID != "" || earlier.Sends != 1 {
				return err
			}
			return kept.Remove()
		}); err != nil {
			return hostedTeamCreateOutput{}, err
		}
	}
	return hostedTeamCreateOutput{}, refuse(code, "team %s: %s", teamID, known.says)
}

// hostedTeamCreateWait is how long the command waits for the service to make
// the team, asking again every hostedTeamCreatePoll.
var (
	hostedTeamCreateWait = 30 * time.Second
	hostedTeamCreatePoll = 2 * time.Second
)

// runHostedTeamCreate is the command line's hosted lane, as the person
// --human and --human-domain select or the one signed in here, never a home,
// in the acting team's namespace and at its registry. Unless they say
// otherwise they act as their organisation's admin team, and the team is
// private and displayed by its name.
func runHostedTeamCreate(cmd *cobra.Command, req hostedTeamCreateRequest, human, humanDomain string) error {
	if cmd.Flags().Changed("service") && strings.TrimSpace(req.Service) == "" {
		return usage("--service must name the acting team's service")
	}
	for _, name := range []string{"namespace", "registry"} {
		if cmd.Flags().Changed(name) {
			return usage("--%s is the local create's; the hosted create uses the acting team's namespace and registry", name)
		}
	}
	p, err := selectedOrNamedPerson(cmd, human, humanDomain)
	if err != nil {
		return err
	}
	if !cmd.Flags().Changed("display-name") {
		req.DisplayName = req.Name
	}
	if !cmd.Flags().Changed("visibility") {
		req.Visibility = "private"
	}
	defer askPassphraseOnce(p)()
	if req.Team = selectedTeam(cmd); req.Team == "" {
		if req.Team, err = onlyAdminTeam(p); err != nil {
			return err
		}
	}
	out, err := executeHostedTeamCreate(cmd.Context(), p, req, teamServiceResolver)
	for wait := hostedTeamCreateWait; err == nil && out.Status == "pending" && wait > 0; wait -= hostedTeamCreatePoll {
		select {
		case <-cmd.Context().Done():
			return cmd.Context().Err()
		case <-time.After(hostedTeamCreatePoll):
		}
		out, err = executeHostedTeamCreate(cmd.Context(), p, req, teamServiceResolver)
	}
	if err != nil {
		return err
	}
	if out.Status == "registered" {
		out.Connected = connectJoined(cmd.Context(), p, out.ServerURL, out.TeamID, teamServiceResolver, cmd.ErrOrStderr())
	}
	return printOutput(cmd, out, formatHostedTeamCreate)
}

// onlyAdminTeam is the one admin team p is in, which creates their
// organisation's teams.
func onlyAdminTeam(p *personSelection) (string, error) {
	selected, err := loadHumanParent(awconfig.NormalizeDomain(p.Domain), strings.TrimSpace(p.ID))
	if err != nil {
		return "", err
	}
	state, err := awconfig.LoadTeamStateFromIdentityHome(selected.dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	var teams []string
	if state != nil {
		for _, teamID := range state.AvailableTeamIDs() {
			if _, name, err := awid.ParseTeamID(teamID); err == nil && name == "admin" {
				teams = append(teams, teamID)
			}
		}
	}
	switch len(teams) {
	case 0:
		return "", usage("you are in no organisation's admin team, which makes its teams; ask somebody who is")
	case 1:
		return teams[0], nil
	}
	return "", usage("you are in several organisations' admin teams; say which makes this team, with --team: %s", strings.Join(teams, ", "))
}

func formatHostedTeamCreate(v any) string {
	out := v.(hostedTeamCreateOutput)
	if out.Status == "registered" {
		return fmt.Sprintf("Team %s is ready, and you are in it.\n", out.TeamID)
	}
	return fmt.Sprintf("Team %s is being made. Run the same command again to see whether it is ready.\n", out.TeamID)
}

// personTeamRead reads the person's team at its pin as the team's member,
// through their signing session: how a person reads their private team.
func personTeamRead(membership personMembership, didKey string, sign awid.InteractiveSigner) teamRead {
	return func(ctx context.Context, client *awid.RegistryClient, pin string) (*awid.RegistryTeam, error) {
		current, err := client.GetTeamWithSigner(ctx, pin, membership.domain, membership.team, didKey, sign)
		if friendly := friendlyTeamReadError(err, membership.teamID, true); friendly != err {
			return nil, friendly
		}
		if err != nil {
			return nil, fmt.Errorf("load AWID team %s: %w", membership.teamID, err)
		}
		return current, nil
	}
}

// confirmHostedTeam establishes, at pin and independently of the service,
// that domain's team name is registered under teamDIDKey and served by base:
// the registry's two anonymous reads, which answer for private teams too
// (docs/awid-sot.md, GET .../key-act and GET .../server). The key act must be
// the create_team act naming teamDIDKey, signed by the controller the
// namespace's _awid establishes at pin (createdTeamAct), and the team's
// server record must verify under that key and name exactly base. Evidence
// that cannot be read leaves the team team_create_unconfirmed; evidence that
// names anything else is team_create_contradicted. Neither is success.
func confirmHostedTeam(ctx context.Context, resolver awid.TXTResolver, pin, domain, name, teamDIDKey, base string) error {
	teamID := awid.BuildTeamID(domain, name)
	unconfirmed := func(what string, err error) error {
		return withErrorClassification("team_create_unconfirmed", fmt.Errorf("the registry at %s could not confirm team %s: %s: %w", pin, teamID, what, err))
	}
	authority, err := registrysel.CheckPin(ctx, resolver, domain, pin)
	if err != nil {
		return unconfirmed("the namespace's registry", err)
	}
	client := awid.NewAWIDRegistryClient(nil, resolver)
	if err := client.Resolver.TrustRegistryOrigin(pin); err != nil {
		return unconfirmed("the namespace's registry", err)
	}
	act, err := client.GetTeamKeyAct(ctx, pin, domain, name)
	if err != nil {
		return unconfirmed("its key act", err)
	}
	controller, err := client.IDNamespaceController(ctx, domain, pin, authority)
	if err != nil {
		return unconfirmed("the namespace's controller", err)
	}
	if err := createdTeamAct(*act, domain, name, teamDIDKey, controller); err != nil {
		return err
	}
	stored, err := client.GetTeamServerRecord(ctx, pin, domain, name)
	if err != nil {
		return unconfirmed("its server record", err)
	}
	verified, err := awid.VerifyTeamServerRecord(stored.Record, stored.Signature, teamID, teamDIDKey, time.Now())
	if err != nil {
		return teamCreateContradicted(teamID, fmt.Errorf("its server record does not verify under %s: %w", teamDIDKey, err))
	}
	if verified.ServerURL != base {
		return teamCreateContradicted(teamID, fmt.Errorf("its server record names %s, not %s", verified.ServerURL, base))
	}
	return nil
}

// createdTeamAct checks that act is the namespace controller's create_team
// act for domain's team name naming teamDIDKey: a rotation names a key the
// create did not, and the signer must be controller, which the caller
// established from the namespace's DNS, never a key the act or the service
// names.
func createdTeamAct(act awid.TeamKeyActRecord, domain, name, teamDIDKey, controller string) error {
	teamID := awid.BuildTeamID(domain, name)
	if act.TeamID != teamID {
		return teamCreateContradicted(teamID, fmt.Errorf("the registry served the key act of %q", act.TeamID))
	}
	if act.TeamDIDKey != teamDIDKey {
		return teamCreateContradicted(teamID, fmt.Errorf("its current key is %s, not %s", act.TeamDIDKey, teamDIDKey))
	}
	verified, err := awid.VerifyTeamKeyAct(act, domain, name, teamDIDKey)
	if err != nil {
		return teamCreateContradicted(teamID, err)
	}
	if verified.Operation != "create_team" {
		return teamCreateContradicted(teamID, fmt.Errorf("its key was set by %s, not by the team's create", verified.Operation))
	}
	if verified.SignerDIDKey != controller {
		return teamCreateContradicted(teamID, fmt.Errorf("its key act is signed by %s, not by the namespace's controller %s", verified.SignerDIDKey, controller))
	}
	return nil
}

func teamCreateContradicted(teamID string, err error) error {
	return withErrorClassification("team_create_contradicted", fmt.Errorf("the registry contradicts the service's claim for team %s: %w", teamID, err))
}
