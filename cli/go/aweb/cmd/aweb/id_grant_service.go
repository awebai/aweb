package main

// A person's grant held by a service (docs/identity.md, "A grant held by a
// service"): `aweb id grant mint --service ORIGIN --service-code CODE`. The
// service made the session key; the person registers it with their team's
// server and shares one encryption key with the service, so that the service
// can read their mail in that team until they end it.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/termtext"
	"github.com/spf13/cobra"
)

// serviceGrantScopes are all that a service is granted: it reads.
var serviceGrantScopes = []string{"contacts.read", "events.read", "mail.read"}

// serviceGrantMaxTTL is the longest a service's grant lasts, and the default.
const serviceGrantMaxTTL = 720 * time.Hour

// The two calls to the service (docs/identity.md, "The exchange with the
// service").
const (
	readGrantCode     = "/api/v1/person/grant-codes/read"
	completeGrantCode = "/api/v1/person/grant-codes/complete"
)

// The delivery of the shared key is asked again while the service has not
// answered, for serviceGrantSettles in all, serviceGrantPause apart.
var (
	serviceGrantSettles = time.Minute
	serviceGrantPause   = 2 * time.Second
)

// serviceGrantCode is what the service says its one-time code binds.
type serviceGrantCode struct {
	ConnectionID string   `json:"connection_id"`
	Origin       string   `json:"origin"`
	Account      string   `json:"account"`
	DIDAW        string   `json:"did_aw"`
	TeamID       string   `json:"team_id"`
	Scopes       []string `json:"scopes"`
	SessionKey   string   `json:"session_public_key"`
	WrapKey      string   `json:"wrap_public_key"`
	ExpiresAt    string   `json:"expires_at"`
	wrapKey      []byte
}

type serviceGrantOutput struct {
	Status    string   `json:"status"` // "granted"
	Service   string   `json:"service"`
	Account   string   `json:"account"`
	TeamID    string   `json:"team_id"`
	GrantID   string   `json:"grant_id"`
	Scopes    []string `json:"scopes"`
	ExpiresAt string   `json:"expires_at"`
	// Replaced are the earlier grants to the same service in the team, ended.
	Replaced []string `json:"replaced"`
	person   *personSelection
}

func formatServiceGrant(v any) string {
	out := v.(serviceGrantOutput)
	return fmt.Sprintf("%s can read your mail in %s until %s, or until you end it with:\n\n  %s\n", out.Service, out.TeamID, out.ExpiresAt, endGrantCommand(out.person, out.TeamID, out.GrantID))
}

// endGrantCommand is the command that ends person p's grant.
func endGrantCommand(p *personSelection, teamID, grantID string) string {
	return shellCommand("aweb", "id", "grant", "revoke", grantID, "--team", teamID, "--human", p.ID, "--human-domain", p.Domain)
}

// grantCodeRefusal is the service's refusal of a grant's code. final says that
// asking again cannot change it.
type grantCodeRefusal struct {
	*refusal
	final bool
}

func (r *grantCodeRefusal) Unwrap() error { return r.refusal }

// serviceGrantSays are the service's final refusals, in words.
var serviceGrantSays = map[string]string{
	"code_unknown":     "This code is not known at %s: it was used, it ran out, or a newer one replaced it. Get a new one on its page.",
	"wrong_identity":   "This code is for another person than you: sign in at %s with the account that is yours.",
	"grant_differs":    "%s did not find the grant it asked for, so nothing was shared.",
	"key_copy_refused": "%s could not open the key it was sent, so nothing was shared.",
}

// askGrantCode sends body to path at origin, signed as the person of request,
// and decodes the answer into out.
func askGrantCode(ctx context.Context, request *personRequest, origin, path string, body []byte, out any) error {
	target, err := url.Parse(origin + path)
	if err != nil {
		return err
	}
	status, answer, err := request.do(ctx, http.MethodPost, target, body)
	if err != nil {
		return fmt.Errorf("aweb could not reach %s: %w", origin, err)
	}
	if status == http.StatusOK {
		if _, err := awid.DecodeJSONObject(answer); err != nil {
			return refuse("grant_answer_invalid", "%s answered something this aweb does not know: %v", origin, err)
		}
		return json.Unmarshal(answer, out)
	}
	var refused struct {
		Code string `json:"code"`
	}
	_ = json.Unmarshal(answer, &refused)
	says, known := serviceGrantSays[refused.Code]
	if known {
		return &grantCodeRefusal{refusal: refuse(refused.Code, says, origin), final: true}
	}
	code := refused.Code
	if code == "" {
		code = "service_failed"
	}
	return &grantCodeRefusal{refusal: refuse(termtext.Line(code), "%s refused this (HTTP %d, %s).", origin, status, termtext.Line(code)), final: status == http.StatusUnprocessableEntity}
}

// check refuses a code that is not for this person, this service and only
// reading, before anything is signed for it.
func (c *serviceGrantCode) check(origin, personID string) error {
	differs := func(format string, args ...any) error {
		return refuse("grant_code_refused", "Nothing was granted: "+format, args...)
	}
	if at, err := awid.CanonicalRegistryServerOrigin(c.Origin); err != nil || at != origin {
		return differs("%s says its code is for %s.", origin, termtext.Line(c.Origin))
	}
	if c.DIDAW != personID {
		return refuse("wrong_identity", serviceGrantSays["wrong_identity"], origin)
	}
	scopes := slices.Clone(c.Scopes)
	slices.Sort(scopes)
	if !slices.Equal(scopes, serviceGrantScopes) {
		return differs("%s asks for %s, and a service is granted only %s.", origin, termtext.Line(strings.Join(c.Scopes, ", ")), strings.Join(serviceGrantScopes, ", "))
	}
	if _, err := awid.ExtractPublicKey(c.SessionKey); err != nil {
		return differs("the key %s sent cannot be read.", origin)
	}
	key, err := base64.RawStdEncoding.Strict().DecodeString(c.WrapKey)
	if err != nil || len(key) != 32 {
		return differs("the key %s sent cannot be read.", origin)
	}
	c.wrapKey = key
	if domain, team, err := awid.ParseTeamID(c.TeamID); err != nil || awid.BuildTeamID(domain, team) != c.TeamID {
		return differs("%s names no team.", origin)
	}
	if until, err := time.Parse(time.RFC3339Nano, c.ExpiresAt); err != nil || !until.After(time.Now()) {
		return refuse("code_unknown", serviceGrantSays["code_unknown"], origin)
	}
	return nil
}

// heldGrant is a standing grant of a person to a service.
type heldGrant struct{ service, teamID, grantID string }

// serviceOf is the service that holds grant, by the label the person's client
// wrote at the mint: the service's origin. It is empty for any other grant.
func serviceOf(grant aweb.IdentityGrantView) string {
	origin, err := awid.CanonicalRegistryServerOrigin(grant.Label)
	if err != nil || origin != grant.Label {
		return ""
	}
	return origin
}

// standingServiceGrants are the person's grants to services that are neither
// revoked nor expired, read at the server of each of their teams: the shared
// key is the person's and a grant is one team's, and the grant may have been
// made on another of their computers. A team that they are no longer in counts
// as read, with none standing: a grant ends with the certificate it was issued
// under. Their registry says so, before a server has learned it and after it
// answers them no more. unread are the teams that could not be asked, each
// with why.
func standingServiceGrants(ctx context.Context, selected *humanParent, sign awid.InteractiveSigner) (standing []heldGrant, unread []string, err error) {
	state, err := awconfig.LoadTeamStateFromIdentityHome(selected.dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	for _, kept := range state.Memberships {
		membership, err := readPersonMembership(selected, kept.TeamID)
		if err != nil {
			unread = append(unread, fmt.Sprintf("%s (%v)", kept.TeamID, err))
			continue
		}
		if err := checkMembershipActive(ctx, teamServiceResolver, teamInvitation{TeamID: membership.teamID, RegistryURL: membership.pin, CertificateID: membership.cert.CertificateID}, membership.domain, membership.team); failedWith(err, "membership_not_active") {
			continue
		}
		grants, err := func() ([]aweb.IdentityGrantView, error) {
			if membership.awebURL == "" {
				return nil, fmt.Errorf("this computer is not connected to it; connect it with `%s`",
					shellCommand("aweb", "team", "connect", "--team", kept.TeamID, "--human", selected.record.StableID, "--human-domain", selected.record.Domain))
			}
			client, err := personMailClient(selected, membership, sign)
			if err != nil {
				return nil, err
			}
			listed, err := client.ListIdentityGrants(ctx)
			if err != nil {
				return nil, err
			}
			return listed.Grants, nil
		}()
		if err != nil {
			unread = append(unread, fmt.Sprintf("%s (%v)", kept.TeamID, err))
			continue
		}
		for _, grant := range grants {
			until, err := time.Parse(time.RFC3339Nano, grant.ExpiresAt)
			if grant.RevokedAt != "" || (err == nil && !until.After(now)) {
				continue
			}
			if service := serviceOf(grant); service != "" {
				standing = append(standing, heldGrant{service: service, teamID: kept.TeamID, grantID: grant.GrantID})
			}
		}
	}
	return standing, unread, nil
}

// failedWith reports whether err is a refusal of code.
func failedWith(err error, code string) bool {
	var refused *refusal
	return errors.As(err, &refused) && refused.code == code
}

// oneServiceAtATime refuses a grant to origin while another service has the
// person's shared key, or while that cannot be told. held says that the
// person's published key is one a service has.
func oneServiceAtATime(p *personSelection, origin string, standing []heldGrant, unread []string, held bool) error {
	var ends []string
	other := ""
	for _, grant := range standing {
		if grant.service != origin {
			other = grant.service
			ends = append(ends, "  "+endGrantCommand(p, grant.teamID, grant.grantID))
		}
	}
	if other != "" {
		return refuse("another_service_reads", "%s can read your mail now, and only one service can at a time. To grant %s instead, first end that:\n\n%s", other, origin, strings.Join(ends, "\n"))
	}
	if held && len(unread) > 0 {
		return refuse("shared_key_unknown", "A service has your current mail key, and aweb could not read whether it still may read your mail: %s. Nothing was granted. Run the same command again when that can be read.", strings.Join(unread, "; "))
	}
	return nil
}

// mintServiceGrant grants the service at origin, by its one-time code, to
// read the mail of person p in the code's team.
func mintServiceGrant(ctx context.Context, p *personSelection, origin, code, operation string, ttl time.Duration) (serviceGrantOutput, error) {
	var none serviceGrantOutput
	if err := p.Terminal(); err != nil {
		return none, err
	}
	defer askPassphraseOnce(p)()
	asked, err := json.Marshal(map[string]string{"code": code})
	if err != nil {
		return none, err
	}
	var bound serviceGrantCode
	request, err := openPersonRequest(ctx, p, "ask "+origin+" what its code is for")
	if err != nil {
		return none, err
	}
	err = askGrantCode(ctx, request, origin, readGrantCode, asked, &bound)
	personID := request.selected.record.StableID
	request.close()
	if err != nil {
		return none, err
	}
	if err := bound.check(origin, personID); err != nil {
		return none, err
	}

	m, err := personMessaging(ctx, p, bound.TeamID, operation)
	if err != nil {
		return none, err
	}
	defer m.Close()
	// The one signing session of m serves its other teams and the service too.
	selected, err := loadHumanParent(awconfig.NormalizeDomain(p.Domain), personID)
	if err != nil {
		return none, err
	}
	chain, err := awid.IDChainFromBundle(selected.chain)
	if err != nil {
		return none, err
	}
	sign := personSigner(m.person, awconfig.NormalizeDomain(p.Domain), selected)
	request = &personRequest{selected: selected, session: m.person, sign: sign, chain: chain}
	standing, unread, err := standingServiceGrants(ctx, selected, sign)
	if err != nil {
		return none, err
	}
	held, err := m.personKeyIsShared(ctx)
	if err != nil {
		return none, err
	}
	if err := oneServiceAtATime(p, origin, standing, unread, held); err != nil {
		return none, err
	}

	until := time.Now().Add(ttl)
	fmt.Fprintf(p.Show, "%s, for the account %s, asks to read your mail in %s, until %s.\nThis service can read your mail in this team until you end this.\n", origin, termtext.Line(bound.Account), bound.TeamID, until.Local().Format("2 January 2006"))
	if held && len(standing) == 0 {
		// Its grants are over, or in a team this computer does not know.
		fmt.Fprintln(p.Show, "The service that had your mail key until now cannot read your new mail after this.")
	}
	if yes, err := p.Confirm("Allow it? [y/N] "); err != nil {
		return none, err
	} else if !yes {
		return none, refuse("grant_declined", "Nothing was granted.")
	}

	view, err := m.MintIdentityGrant(ctx, &aweb.IdentityGrantMintRequest{GrantDIDKey: bound.SessionKey, Scopes: serviceGrantScopes, TTLSeconds: int(ttl / time.Second), Label: origin})
	if err != nil {
		return none, err
	}
	// A key this service already has, for another of the person's teams or an
	// earlier grant in this one, is the one it gets; otherwise a new one.
	again := held && len(standing) > 0
	undo := func(cause error) error { return m.undoServiceGrant(ctx, p, view.GrantID, bound.TeamID, !again, cause) }
	var shared sharedPersonKey
	if again {
		shared, err = m.copySharedPersonKey(ctx, bound.wrapKey)
	} else {
		shared, err = m.sharePersonEncryptionKey(ctx, bound.wrapKey)
	}
	if err != nil {
		return none, undo(err)
	}
	complete, err := json.Marshal(map[string]any{"code": code, "grant_id": view.GrantID, "encryption_key_copy": shared.Copy})
	if err != nil {
		return none, undo(err)
	}
	if err := deliverSharedKey(ctx, request, origin, complete); err != nil {
		var refused *grantCodeRefusal
		if errors.As(err, &refused) && refused.final {
			return none, undo(err)
		}
		// The service may have the key: taking it back now could end a grant
		// that stands.
		return none, refuse("grant_unsettled", "%s did not say whether it has the grant: %v\nLook at its page. If it does not show the grant, end it with this and start again with a new code:\n\n  %s", origin, err, endGrantCommand(p, bound.TeamID, view.GrantID))
	}

	out := serviceGrantOutput{Status: "granted", Service: origin, Account: bound.Account, TeamID: bound.TeamID, GrantID: view.GrantID, Scopes: serviceGrantScopes, ExpiresAt: view.ExpiresAt, Replaced: []string{}, person: p}
	for _, earlier := range standing {
		if earlier.teamID != bound.TeamID {
			continue
		}
		if kind, _, err := requestGrantRevocation(ctx, m.Client, earlier.grantID, earlier.teamID); kind != revocationConfirmed {
			fmt.Fprintf(p.Show, "Your earlier grant to %s could not be ended (%v). End it with:\n\n  %s\n", origin, err, endGrantCommand(p, earlier.teamID, earlier.grantID))
			continue
		}
		out.Replaced = append(out.Replaced, earlier.grantID)
	}
	return out, nil
}

// deliverSharedKey gives the service its copy of the shared key. The same
// bytes are sent again until the service answers, or its time is up: the
// service answers a repeated delivery as the first.
func deliverSharedKey(ctx context.Context, request *personRequest, origin string, body []byte) error {
	until := time.Now().Add(serviceGrantSettles)
	for {
		var answer struct {
			State string `json:"state"`
		}
		err := askGrantCode(ctx, request, origin, completeGrantCode, body, &answer)
		if err == nil && answer.State != "active" {
			err = refuse("grant_answer_invalid", "%s answered the state %q", origin, answer.State)
		}
		var refused *grantCodeRefusal
		if err == nil || (errors.As(err, &refused) && refused.final) || time.Until(until) <= serviceGrantPause {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(serviceGrantPause):
		}
	}
}

// undoServiceGrant ends a grant the service refused or whose key could not be
// shared, and, where a new key was made for it, takes the person's mail key
// back. It is cause, with what could not be undone and how to.
func (c *messaging) undoServiceGrant(ctx context.Context, p *personSelection, grantID, teamID string, newKey bool, cause error) error {
	kind, _, err := requestGrantRevocation(ctx, c.Client, grantID, teamID)
	if kind == revocationConfirmed && newKey {
		_, err = c.reclaimPersonEncryptionKey(ctx)
	}
	if err == nil {
		return cause
	}
	refused := failed(cause)
	return refuse(refused.code, "%s\nWhat was begun could not be undone (%v). Undo it with:\n\n  %s", refused.message, err, endGrantCommand(p, teamID, grantID))
}

// mintForService is `aweb id grant mint --service-code`, run by a person.
func mintForService(cmd *cobra.Command, human, humanDomain, service, code string, ttl time.Duration) error {
	if strings.TrimSpace(service) == "" || strings.TrimSpace(code) == "" {
		return usage("--service and --service-code go together: use the line the service's page shows")
	}
	for _, flag := range []string{"scope", "label", "out", "custody-socket"} {
		if cmd.Flags().Changed(flag) {
			return usage("--%s has no part in a grant to a service: it can only read your mail, and it holds its own key", flag)
		}
	}
	if !cmd.Flags().Changed("ttl") {
		ttl = serviceGrantMaxTTL
	} else if ttl == grantNeverTTL {
		return usage("a grant to a service always ends: give --ttl a duration up to 720h")
	}
	origin, err := awid.CanonicalRegistryServerOrigin(strings.TrimSpace(service))
	if err != nil {
		return usage("--service: %v", err)
	}
	// The one-time code and the key's copy travel to it: the rule a team
	// server's address is held to.
	if _, _, err := awid.CanonicalTeamServerURL(origin); err != nil {
		return usage("--service %s is not over https: what you grant would travel where others can read it. Use %s if the service has it", origin, "https"+strings.TrimPrefix(origin, "http"))
	}
	p, err := selectedOrNamedPerson(cmd, human, humanDomain)
	if err != nil {
		return err
	}
	if p.Confirm == nil {
		p.Confirm = awid.TerminalConfirmPrompt()
	}
	out, err := mintServiceGrant(cmd.Context(), p, origin, strings.TrimSpace(code), cmd.CommandPath(), ttl)
	if err != nil {
		return err
	}
	return printOutput(cmd, out, formatServiceGrant)
}

// endedServiceGrant is what follows the end of a person's grant: when it was
// their last to a service, they take their mail key back, so that new mail is
// readable only by them (docs/identity.md, "Revoking"). said is what the
// person is told. A key that cannot be taken back yet is an error, and the
// same revoke, run again, takes it.
func (c *messaging) endedServiceGrant(ctx context.Context, p *personSelection, service string) (said string, err error) {
	held, err := c.personKeyIsShared(ctx)
	if err != nil || !held {
		return "", err
	}
	selected, err := loadHumanParent(awconfig.NormalizeDomain(p.Domain), strings.TrimSpace(p.ID))
	if err != nil {
		return "", err
	}
	standing, unread, err := standingServiceGrants(ctx, selected, personSigner(c.person, awconfig.NormalizeDomain(p.Domain), selected))
	if err != nil {
		return "", err
	}
	if len(standing) > 0 {
		return fmt.Sprintf("%s still reads your mail in %s.\n", standing[0].service, standing[0].teamID), nil
	}
	if len(unread) > 0 {
		return "", refuse("shared_key_unknown", "The grant is ended. aweb could not read whether a service still may read your mail elsewhere, so your mail key was not changed: %s. Run the same command again when that can be read.", strings.Join(unread, "; "))
	}
	if _, err := c.reclaimPersonEncryptionKey(ctx); err != nil {
		return "", fmt.Errorf("the grant is ended, but your mail key could not be changed; run the same command again: %w", err)
	}
	if service == "" {
		service = "The service"
	}
	return fmt.Sprintf("New mail is readable only by you. %s could read your mail until now, and is to delete the key it had; aweb cannot check that it did.\n", service), nil
}
