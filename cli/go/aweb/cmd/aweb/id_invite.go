package main

// `aweb id invite ADDRESS --domain D --issuer URL` is Alice's one
// authorisation of a person's ID under her organisation's issuer
// (docs/id-certificates.md, "Human issuance and pending registration";
// docs/design/aweb-cli.md, "Issue Bob an Acme ID"). Alice, a registered
// person whose ID is under D, signs one v2 identity request to D's key
// holder and presents her certificate of the team that holds issuing
// (docs/id-certificates.md, "A person's address at issuance"). The holder
// checks her standing and that the name is free, and fixes the recipient,
// the name, the domain, the human kind and the verification policy the
// issuer allows. The answer is a
// private invitation Alice gives the recipient, who runs `aweb id enroll`.
// Under the
// verified-email policy that is all Alice does; under the
// independent-comparison policy she later compares the bound key's
// fingerprint with the recipient and approves that exact request with
// `aweb id invite approve`. An invitation issues one ID and grants no team
// access.

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/signaturewire"
	"github.com/spf13/cobra"
)

const (
	idInvitePrefix        = "aw_id_invite_v1_"
	idInviteMaxBytes      = 4096
	idPolicyVerifiedEmail = "verified_email"
	idPolicyComparison    = "independent_comparison"
	issuanceInvitations   = "/v1/issuance-invitations"
)

// idInvitation is the private invitation Alice gives Bob: aw_id_invite_v1_
// followed by unpadded base64url of exactly {"v":1,"issuer","invitation_id",
// "domain","recipient","policy","verifier"}, and "team" when the inviter asked
// their computer to admit the person there. It names where to enrol and what
// the issuer fixed; it carries no authority of its own, and admits nobody.
type idInvitation struct {
	Issuer       string `json:"issuer"`
	InvitationID string `json:"invitation_id"`
	Domain       string `json:"domain"`
	Recipient    string `json:"recipient"`
	Policy       string `json:"policy"`
	Verifier     string `json:"verifier,omitempty"`
	ExpiresAt    string `json:"expires_at,omitempty"`
	// Name is the address name the issuer holds for the recipient; it is not
	// part of the invitation code.
	Name string `json:"name,omitempty"`
	// Team is where the recipient's client looks for their membership once
	// they are enrolled. The issuer is not told it.
	Team string `json:"team,omitempty"`
}

func (inv idInvitation) code() (string, error) {
	var verifier any
	if inv.Verifier != "" {
		verifier = inv.Verifier
	}
	fields := map[string]any{
		"v": 1, "issuer": inv.Issuer, "invitation_id": inv.InvitationID, "domain": inv.Domain,
		"recipient": inv.Recipient, "policy": inv.Policy, "verifier": verifier,
	}
	if inv.Team != "" {
		fields["team"] = inv.Team
	}
	raw, err := awid.CanonicalJSONValue(fields)
	if err != nil {
		return "", err
	}
	return idInvitePrefix + base64.RawURLEncoding.EncodeToString([]byte(raw)), nil
}

func invalidInvitation(format string, args ...any) *refusal {
	return refuse("invitation_invalid", "this is not an ID invitation: "+format+"; ask the person who invited you to send it again", args...)
}

// parseIDInvitation reads an invitation exactly, as one closed JSON object
// whose issuer is an https origin and whose verifier is an https base URL, an
// origin with an optional path (http only on a loopback host).
func parseIDInvitation(text string) (idInvitation, error) {
	text = strings.TrimSpace(text)
	if len(text) > idInviteMaxBytes {
		return idInvitation{}, invalidInvitation("it is longer than %d bytes", idInviteMaxBytes)
	}
	encoded, ok := strings.CutPrefix(text, idInvitePrefix)
	if !ok {
		return idInvitation{}, invalidInvitation("it does not start with %s", idInvitePrefix)
	}
	raw, err := signaturewire.DecodeURLStrict(encoded)
	if err != nil {
		return idInvitation{}, invalidInvitation("it is not unpadded base64url")
	}
	names := []string{"v", "issuer", "invitation_id", "domain", "recipient", "policy", "verifier"}
	fields, ok := closedObject(raw, names...)
	if !ok {
		if fields, ok = closedObject(raw, append(names, "team")...); !ok {
			return idInvitation{}, invalidInvitation("it is not one JSON object of exactly v, issuer, invitation_id, domain, recipient, policy and verifier, and at most team")
		}
	}
	var version int
	if err := json.Unmarshal(fields["v"], &version); err != nil || version != 1 {
		return idInvitation{}, invalidInvitation("its version is not 1")
	}
	var inv idInvitation
	for name, into := range map[string]*string{"issuer": &inv.Issuer, "invitation_id": &inv.InvitationID, "domain": &inv.Domain, "recipient": &inv.Recipient, "policy": &inv.Policy} {
		if err := json.Unmarshal(fields[name], into); err != nil || *into == "" {
			return idInvitation{}, invalidInvitation("its %s is not a non-empty string", name)
		}
	}
	if named, ok := fields["team"]; ok {
		if err := json.Unmarshal(named, &inv.Team); err != nil {
			return idInvitation{}, invalidInvitation("its team is not a string")
		}
		if domain, _, err := awid.ParseTeamID(inv.Team); err != nil || domain != inv.Domain {
			return idInvitation{}, invalidInvitation("its team %q is not one of %s", inv.Team, inv.Domain)
		}
	}
	if string(fields["verifier"]) != "null" {
		if err := json.Unmarshal(fields["verifier"], &inv.Verifier); err != nil || inv.Verifier == "" {
			return idInvitation{}, invalidInvitation("its verifier is neither null nor a base URL")
		}
	}
	switch inv.Policy {
	case idPolicyVerifiedEmail:
		if inv.Verifier == "" {
			return idInvitation{}, invalidInvitation("its verified-email policy names no verifier")
		}
	case idPolicyComparison:
		if inv.Verifier != "" {
			return idInvitation{}, invalidInvitation("its comparison policy names a verifier")
		}
	default:
		return idInvitation{}, invalidInvitation("its policy %q is not one this client knows", inv.Policy)
	}
	if !invitationIDPattern.MatchString(inv.InvitationID) {
		return idInvitation{}, invalidInvitation("its invitation_id is not an invitation ID")
	}
	if inv.Domain != awconfig.NormalizeDomain(inv.Domain) {
		return idInvitation{}, invalidInvitation("its domain %q is not a normal domain", inv.Domain)
	}
	if canonical, err := awid.CanonicalServerOrigin(inv.Issuer); err != nil || canonical != inv.Issuer {
		return idInvitation{}, invalidInvitation("its issuer %q is not an origin", inv.Issuer)
	}
	if inv.Verifier != "" {
		if canonical, _, err := awid.CanonicalTeamServerURL(inv.Verifier); err != nil || canonical != inv.Verifier {
			return idInvitation{}, invalidInvitation("its verifier %q is not a base URL", inv.Verifier)
		}
	}
	return inv, nil
}

func newIDInviteCommand() *cobra.Command {
	var domain, issuer, name, policy, verifier, team, human, humanDomain string
	cmd := &cobra.Command{
		Use:   "invite ADDRESS",
		Short: "Invite a person to an ID under your organisation's domain",
		Long: "Ask --domain's key holder at --issuer to issue one person's ID, for the mailbox\n" +
			"ADDRESS, who will hold the address --domain/--name. You sign the request as the\n" +
			"registered person --human selects (in --domain unless --human-domain says\n" +
			"otherwise) and present your certificate of the team that holds issuing people:\n" +
			"the team the organisation's record gives people.issue, else its admin team. The\n" +
			"holder checks that membership and that the name is free, now and again when it\n" +
			"signs. The recipient may choose another free name when they enrol.\n\n" +
			"--policy verified-email (the default) completes when the recipient proves\n" +
			"control of ADDRESS through the verifier the issuer trusts and their own key:\n" +
			"nothing more is asked of you. --policy independent-comparison waits for you\n" +
			"to compare the recipient's key fingerprint with them, by a separate channel,\n" +
			"and approve that exact request with `aweb id invite approve`. The issuer\n" +
			"decides which policies it allows; the recipient cannot weaken the one you set.\n\n" +
			"Give the printed invitation privately to the recipient; they run\n" +
			"`aweb id enroll`. It expires after 7 days. Issuance grants no team access.\n\n" +
			"--team also has this computer admit them to that team once they have their ID\n" +
			"and address, so that their `aweb id enroll` ends in the team. It takes the\n" +
			"founder of --domain, on the computer that holds the team's key, with the wake\n" +
			"service running there, and a team with no powers over the organisation. It\n" +
			"admits one person, and nobody once the invitation expires. `aweb id invite\n" +
			"show` says whether it did, and `aweb id invite withdraw-team` stops it." + humanSigningHelp,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(humanDomain) == "" {
				humanDomain = domain
			}
			person, err := selectPerson(cmd, human, humanDomain)
			if err != nil {
				return err
			}
			out, err := executeIDInvite(cmd.Context(), person, idInviteRequest{
				Address: args[0], Name: name, Domain: domain, Issuer: issuer, Policy: policy, Verifier: verifier, Team: team,
			}, &awid.NetTXTResolver{})
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatIDInvite)
		},
	}
	cmd.Flags().StringVar(&domain, "domain", "", "The domain the ID is issued under")
	cmd.Flags().StringVar(&issuer, "issuer", "", "Origin of the domain's key holder")
	cmd.Flags().StringVar(&name, "name", "", "The name of the person's address under the domain")
	cmd.Flags().StringVar(&policy, "policy", "verified-email", "verified-email or independent-comparison")
	cmd.Flags().StringVar(&verifier, "verifier", "", "With verified-email: the base URL of the issuer's trusted verifier, when it trusts more than one")
	cmd.Flags().StringVar(&team, "team", "", "Admit them to this team of --domain once they are enrolled")
	addPersonFlags(cmd, &human, &humanDomain, "Invite")
	cmd.AddCommand(newIDInviteShowCommand(), newIDInviteApproveCommand(), newIDInviteWithdrawTeamCommand())
	return cmd
}

type idInviteRequest struct {
	Address  string
	Name     string
	Domain   string
	Issuer   string
	Policy   string
	Verifier string
	Team     string
}

type idInviteOutput struct {
	Status     string `json:"status"`
	Invitation string `json:"invitation"`
	idInvitation
	// ShowCommand says, on this computer, what came of the invitation.
	ShowCommand string `json:"show_command"`
}

func formatIDInvite(v any) string {
	out := v.(idInviteOutput)
	next := "They prove control of that mailbox and their own key; the issuer then signs. Nothing more is asked of you."
	if out.Policy == idPolicyComparison {
		next = "When they have enrolled, compare their key's fingerprint with them by a separate channel and run `aweb id invite approve " + out.InvitationID + " --issuer " + out.Issuer + "`."
	}
	team := "Issuance grants no team access."
	if out.Team != "" {
		team = "Then this computer admits them to " + out.Team + ", while it is on. To see whether it did, and how to stop it, run:\n\n  " + out.ShowCommand
	}
	return fmt.Sprintf("Invited %s to an ID under %s, with the address %s/%s (%s, expires %s).\nGive them this invitation privately; they run `aweb id enroll`:\n\n%s\n\n%s\n%s\n",
		out.Recipient, out.Domain, out.Domain, out.Name, strings.ReplaceAll(out.Policy, "_", " "), out.ExpiresAt, out.Invitation, next, team)
}

var idPolicies = map[string]string{"verified-email": idPolicyVerifiedEmail, "independent-comparison": idPolicyComparison}

// personRequest is a registered person's selection with its current chain,
// checked current at its registry, and the signing session it signs with:
// the person's custody (personCustody), their selected custody when the
// retained selection names exactly them, else their keychain at a terminal.
type personRequest struct {
	selected *humanParent
	session  *humanSigningSession
	sign     awid.InteractiveSigner
	chain    awid.IDChain
	domain   string
	// certificate, when set, is the team certificate the request presents.
	certificate string
	issuing     *awid.TeamCertificate
}

// issuePeople is the operation an organisation's record gives the team whose
// members may issue people; without it the admin team holds it.
const issuePeople = "people.issue"

// presentIssuingCertificate makes r present the person's installed
// certificate of the team that holds issuing people in domain's published
// organisation record.
func (r *personRequest) presentIssuingCertificate(ctx context.Context, resolver awid.TXTResolver) error {
	// The person is of the domain, so their pinned registry is the domain's.
	plan, err := orgRecordAtPin(ctx, resolver, r.domain, r.selected.record.RegistryURL)
	if err != nil {
		return err
	}
	membership, err := readPersonMembership(r.selected, awid.OrganisationTeamHolding(plan.current, issuePeople))
	if err != nil {
		return err
	}
	r.issuing = membership.cert
	r.certificate, err = awid.EncodeTeamCertificateHeader(membership.cert)
	return err
}

// orgRecordAtPin is domain's published record at pin, its registry as the
// asker already knows it, checked against the domain's _awid record.
func orgRecordAtPin(ctx context.Context, resolver awid.TXTResolver, domain, pin string) (*orgPlan, error) {
	pin = strings.TrimSpace(pin)
	client, err := registrysel.Client(resolver, pin)
	if err != nil {
		return nil, err
	}
	authority, err := registrysel.CheckPin(ctx, resolver, domain, pin)
	if err != nil {
		return nil, err
	}
	return orgRecordAt(ctx, client, authority, pin, domain)
}

// checkMayStillInvite reads at the registry that the person is current and
// holds a current certificate of the team that issues people. Its refusals
// are the registry's answer; any other error is a read that was not made.
func (r *personRequest) checkMayStillInvite(ctx context.Context, resolver awid.TXTResolver) error {
	pin := strings.TrimSpace(r.selected.record.RegistryURL)
	if err := checkPersonCurrent(ctx, resolver, r.domain, pin, r.selected); err != nil {
		var ended *personNotCurrent
		if errors.As(err, &ended) {
			return refuse("inviter_not_current", "%v", err)
		}
		return err
	}
	if err := r.presentIssuingCertificate(ctx, resolver); err != nil {
		return err
	}
	domain, team, err := awid.ParseTeamID(r.issuing.Team)
	if err != nil {
		return err
	}
	return checkMembershipActive(ctx, resolver, teamInvitation{TeamID: r.issuing.Team, RegistryURL: pin, CertificateID: r.issuing.CertificateID}, domain, team)
}

func openPersonRequest(ctx context.Context, p *personSelection, operation string) (*personRequest, error) {
	id := strings.TrimSpace(p.ID)
	personDomain := awconfig.NormalizeDomain(p.Domain)
	if id == "" || personDomain == "" {
		return nil, usage(personSelectorsRequired)
	}
	custody, err := openPersonCustody(ctx, p)
	if err != nil {
		return nil, err
	}
	return requestAs(custody, p, id, personDomain, operation)
}

// openFounderRequest is openPersonRequest for the founder whose founding is
// in home, whoever is signed in on this machine now.
func openFounderRequest(ctx context.Context, home, domain, operation string) (*personRequest, error) {
	signer, err := orgcreate.OpenFounderPerson(ctx, home, domain)
	if err != nil {
		return nil, err
	}
	// The process that asks this handles the signals that end it.
	p := &personSelection{Show: io.Discard, endsItself: true}
	return requestAs(&personCustody{selected: &signer}, p, signer.ID, domain, operation)
}

// requestAs is the person id of personDomain, signing with custody, which it
// closes.
func requestAs(custody *personCustody, p *personSelection, id, personDomain, operation string) (*personRequest, error) {
	// The session owns the custody once it exists; until then a failure
	// releases it here.
	owned := false
	defer func() {
		if !owned {
			custody.close()
		}
	}()
	selected, err := loadHumanParent(personDomain, id)
	if err != nil {
		return nil, err
	}
	chain, err := awid.IDChainFromBundle(selected.chain)
	if err != nil {
		return nil, err
	}
	session, err := custody.session(p, selected)
	if err != nil {
		return nil, err
	}
	owned = true
	session.operation = operation
	if !p.endsItself {
		session.watchSignals()
	}
	return &personRequest{selected: selected, session: session, sign: personSigner(session, personDomain, selected), chain: chain, domain: personDomain}, nil
}

func (r *personRequest) close() { r.session.close() }

// holderAnswer is one answer of a key holder: its status, its bounded body,
// and its Retry-After header as sent.
type holderAnswer struct {
	status     int
	body       []byte
	retryAfter string
}

// readHolderAnswer reads response as a holderAnswer and closes it.
func readHolderAnswer(response *http.Response) (holderAnswer, error) {
	defer response.Body.Close()
	body, err := awid.ReadAllBounded(response.Body, maxResponseBytes)
	return holderAnswer{status: response.StatusCode, body: body, retryAfter: response.Header.Get("Retry-After")}, err
}

// do sends one v2 identity request, signed by the person's current key with
// their chain, and returns the status and the bounded answer.
func (r *personRequest) do(ctx context.Context, method string, target *url.URL, body []byte) (int, []byte, error) {
	send, err := r.signed(ctx, method, target, body)
	if err != nil {
		return 0, nil, err
	}
	answer, err := send()
	return answer.status, answer.body, err
}

// signed signs that request once and returns the sending of it. Each call sends
// the same bytes and headers, so a request that is sent again is signed, and
// shown to the person, once.
func (r *personRequest) signed(ctx context.Context, method string, target *url.URL, body []byte) (func() (holderAnswer, error), error) {
	record := r.selected.record
	timestamp := time.Now().UTC().Format(time.RFC3339)
	signature, payload, err := awid.SignRequestCredentialWithSigner(record.DIDKey, r.sign, method, target, "did_aw", record.StableID, timestamp, body, nil, method+" "+target.String())
	if err != nil {
		return nil, err
	}
	header, err := r.chain.Header()
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, method, target.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Authorization", "DIDKey "+record.DIDKey+" "+signature)
	request.Header.Set(awid.HeaderIdentityID, record.StableID)
	request.Header.Set(awid.HeaderRequestTimestamp, timestamp)
	request.Header.Set(awid.HeaderSignedPayload, base64.RawURLEncoding.EncodeToString([]byte(payload)))
	request.Header.Set(awid.HeaderIDChain, header)
	if r.certificate != "" {
		request.Header.Set(awid.HeaderTeamCertificate, r.certificate)
	}
	if len(body) > 0 {
		request.Header.Set("Content-Type", "application/json")
	}
	return func() (holderAnswer, error) {
		again := request.Clone(ctx)
		again.Body = io.NopCloser(bytes.NewReader(body))
		response, err := awid.DoNoRedirect(awid.NewNoRedirectClient(), again)
		if err != nil {
			return holderAnswer{}, err
		}
		return readHolderAnswer(response)
	}, nil
}

// issuerOrigin is --issuer as a canonical origin.
func issuerOrigin(issuer string) (string, error) {
	if strings.TrimSpace(issuer) == "" {
		return "", usage("--issuer is required: the origin of the domain's key holder")
	}
	origin, err := awid.CanonicalServerOrigin(strings.TrimSpace(issuer))
	if err != nil {
		return "", usage("--issuer %q is not an origin: %v", issuer, err)
	}
	return origin, nil
}

// holderRefusal is the key holder's refusal body {"error":{"code"[,"message"]}}.
func holderRefusal(issuer string, status int, answer []byte) error {
	var body struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(answer, &body) != nil || body.Error.Code == "" {
		return refuse("issuer_failed", "%s answered with HTTP %d and no refusal code; nothing is known to be done", issuer, status)
	}
	says, ok := holderSays[body.Error.Code]
	if !ok {
		says = "the issuer refused"
	}
	if body.Error.Message != "" {
		says += ": " + body.Error.Message
	}
	return refuse(body.Error.Code, "%s (%s at %s)", says, body.Error.Code, issuer)
}

// holderSays tells the person what each issuance refusal means for them.
var holderSays = map[string]string{
	"address_invalid":               "the address is not one the issuer can verify",
	"mailbox_verifier_untrusted":    "the issuer does not trust that email verifier for this domain; use the issuer's or ask its operator",
	"human_approval_required":       "the issuer requires an approval for adding a person, so it does not take email-verified invitations",
	"status_unavailable":            "the issuer could not read current standing from the registry; nothing was done, try again",
	"person_retired":                "the inviting person is no longer a current person of the domain; nothing was signed",
	"issuing_team_required":         "the inviting person is not a current member of the team that holds issuing people; nothing was signed",
	"organisation_unpublished":      "the domain has published no organisation record, so no team holds issuing people",
	"name_invalid":                  "the name is not a lower-case address name of letters, digits, hyphens and underscores",
	"name_taken":                    "that address name is already held under the domain; choose another with --name",
	"id_not_registered":             "the ID this invitation issued is not registered yet, so it has no address",
	"not_the_subject":               "only the person this invitation issued can ask for its address",
	"not_the_inviter":               "only the person who made this invitation can see or approve it",
	"invitation_unknown":            "the issuer holds no such invitation",
	"invitation_void":               "the invitation is void: another key was presented for it; ask for a new invitation",
	"invitation_expired":            "the invitation has expired; ask for a new invitation",
	"invitation_consumed":           "the invitation has already issued an ID for another request",
	"request_conflict":              "the invitation is bound to another request from this key; use the original",
	"request_binding_mismatch":      "the request is not for this invitation's domain and parent",
	"policy_requires_comparison":    "this invitation requires the inviter to compare fingerprints; mailbox evidence cannot replace that",
	"policy_not_comparison":         "this invitation completes by verified email; there is nothing to approve",
	"id_is_an_agents":               "this key has claimed the address of an agent, so no person's ID is issued for it: enrol with another key",
	"mailbox_verification_required": "this invitation requires mailbox verification through the issuer's verifier",
	"issuer_unavailable":            "the issuer cannot sign now, and waiting will not change that; its operator has to look",
}

func executeIDInvite(ctx context.Context, p *personSelection, in idInviteRequest, resolver awid.TXTResolver) (idInviteOutput, error) {
	domain := awconfig.NormalizeDomain(in.Domain)
	if domain == "" {
		return idInviteOutput{}, usage("--domain is required: the domain the ID is issued under")
	}
	issuer, err := issuerOrigin(in.Issuer)
	if err != nil {
		return idInviteOutput{}, err
	}
	policy, ok := idPolicies[in.Policy]
	if !ok {
		return idInviteOutput{}, usage("--policy must be verified-email or independent-comparison")
	}
	if strings.TrimSpace(in.Name) == "" {
		return idInviteOutput{}, usage("--name is required: the name of the person's address under %s", domain)
	}
	body := map[string]any{"recipient": strings.TrimSpace(in.Address), "name": strings.TrimSpace(in.Name), "policy": policy}
	if strings.TrimSpace(in.Verifier) != "" {
		if policy != idPolicyVerifiedEmail {
			return idInviteOutput{}, usage("--verifier applies only to --policy verified-email")
		}
		body["verifier"] = strings.TrimSpace(in.Verifier)
	}
	if awconfig.NormalizeDomain(p.Domain) != domain {
		return idInviteOutput{}, usage("you invite as a person of %s; --human-domain %s is another domain", domain, p.Domain)
	}
	var founding, teamID string
	if strings.TrimSpace(in.Team) != "" {
		if founding, teamID, err = teamToAdmitTo(ctx, p, domain, in.Team, resolver); err != nil {
			return idInviteOutput{}, err
		}
	}
	request, err := openPersonRequest(ctx, p, "invite "+in.Address+" to an ID under "+domain)
	if err != nil {
		return idInviteOutput{}, err
	}
	defer request.close()
	if err := request.presentIssuingCertificate(ctx, resolver); err != nil {
		return idInviteOutput{}, err
	}
	raw, err := awid.CanonicalJSONValue(body)
	if err != nil {
		return idInviteOutput{}, err
	}
	target, err := url.Parse(issuer + issuanceInvitations)
	if err != nil {
		return idInviteOutput{}, err
	}
	status, answer, err := request.do(ctx, http.MethodPost, target, []byte(raw))
	if err != nil {
		return idInviteOutput{}, fmt.Errorf("send the invitation to %s: %w", issuer, err)
	}
	if status != http.StatusCreated {
		return idInviteOutput{}, holderRefusal(issuer, status, answer)
	}
	var inv idInvitation
	if err := json.Unmarshal(answer, &inv); err != nil {
		return idInviteOutput{}, refuse("issuer_failed", "%s answered the invitation with an unreadable body", issuer)
	}
	inv.Team = teamID
	if inv.Issuer != issuer || inv.Domain != domain || inv.Policy != policy {
		return idInviteOutput{}, refuse("issuer_failed", "%s answered with an invitation for %s at %s (%s), not the one asked for", issuer, inv.Domain, inv.Issuer, inv.Policy)
	}
	code, err := inv.code()
	if err != nil {
		return idInviteOutput{}, err
	}
	if _, err := parseIDInvitation(code); err != nil {
		return idInviteOutput{}, refuse("issuer_failed", "%s answered with an invitation this client cannot read back: %v", issuer, err)
	}
	if teamID != "" {
		admission := inviteAdmission{InvitationID: inv.InvitationID, Issuer: issuer, Domain: domain, TeamID: teamID, Inviter: strings.TrimSpace(p.ID), Name: inv.Name, ExpiresAt: inv.ExpiresAt, State: inviteAdmissionWaiting}
		if err := admission.keep(founding); err != nil {
			return idInviteOutput{}, fmt.Errorf("invitation %s was made and this computer could not keep that it is for %s, so do not send it; make another: %w", inv.InvitationID, teamID, err)
		}
	}
	return idInviteOutput{Status: "invited", Invitation: code, idInvitation: inv,
		ShowCommand: "aweb id invite show " + inv.InvitationID + " --issuer " + issuer + " --human " + strings.TrimSpace(p.ID) + " --human-domain " + domain}, nil
}

// idInviteShown is the holder's view of one invitation for its inviter.
type idInviteShown struct {
	idInvitation
	State string `json:"state"`
	// Address is the address the issuer registered, once it has.
	Address string `json:"address,omitempty"`
	Request *struct {
		RequestID  string `json:"request_id"`
		ID         string `json:"id"`
		SubjectKey string `json:"subject_key"`
	} `json:"request"`
}

func showIssuanceInvitation(ctx context.Context, request *personRequest, issuer, invitationID string) (idInviteShown, error) {
	target, err := url.Parse(issuer + issuanceInvitations + "/" + invitationID)
	if err != nil {
		return idInviteShown{}, err
	}
	status, answer, err := request.do(ctx, http.MethodGet, target, nil)
	if err != nil {
		return idInviteShown{}, fmt.Errorf("read the invitation at %s: %w", issuer, err)
	}
	if status != http.StatusOK {
		return idInviteShown{}, holderRefusal(issuer, status, answer)
	}
	var shown idInviteShown
	if err := json.Unmarshal(answer, &shown); err != nil || shown.InvitationID != invitationID {
		return idInviteShown{}, refuse("issuer_failed", "%s answered with an unreadable invitation", issuer)
	}
	return shown, nil
}

type idInviteShowOutput struct {
	idInviteShown
	Fingerprint string `json:"fingerprint,omitempty"`
	// Admission is what this computer was asked to do with the person.
	Admission *inviteAdmission `json:"admission,omitempty"`
}

func formatIDInviteShow(v any) string {
	out := v.(idInviteShowOutput)
	text := fmt.Sprintf("Invitation %s for %s under %s: %s (%s).\n", out.InvitationID, out.Recipient, out.Domain, out.State, strings.ReplaceAll(out.Policy, "_", " "))
	if out.Request != nil {
		text += fmt.Sprintf("Request %s from %s, key fingerprint %s.\n", out.Request.RequestID, out.Request.ID, out.Fingerprint)
	}
	if out.Address != "" {
		text += fmt.Sprintf("Their address is %s.\n", out.Address)
	}
	if a := out.Admission; a != nil {
		switch a.State {
		case inviteAdmissionAdmitted:
			chosen := ""
			if a.Address != out.Domain+"/"+a.Name {
				chosen = ", the name they chose in place of " + a.Name
			}
			text += fmt.Sprintf("This computer admitted them to %s as %s%s.\nCertificate: %s\n", a.TeamID, a.Address, chosen, a.CertificateID)
		case inviteAdmissionEnded:
			text += fmt.Sprintf("This computer admits nobody to %s on it: %s.\n", a.TeamID, a.Reason)
		default:
			text += fmt.Sprintf("This computer admits them to %s once they are enrolled. To stop that, run:\n\n  aweb id invite withdraw-team %s --domain %s --human %s\n", a.TeamID, a.InvitationID, a.Domain, a.Inviter)
		}
	}
	return text
}

func withFingerprint(shown idInviteShown) (idInviteShowOutput, error) {
	out := idInviteShowOutput{idInviteShown: shown}
	if shown.Request != nil {
		fingerprint, err := awid.IDKeyFingerprint(shown.Request.SubjectKey)
		if err != nil {
			return out, refuse("issuer_failed", "the bound request's key %q is not a key", shown.Request.SubjectKey)
		}
		out.Fingerprint = fingerprint
	}
	return out, nil
}

func newIDInviteShowCommand() *cobra.Command {
	var issuer, human, humanDomain string
	cmd := &cobra.Command{
		Use:   "show INVITATION_ID",
		Short: "Show one of your invitations and the request bound to it",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			person, err := selectPerson(cmd, human, humanDomain)
			if err != nil {
				return err
			}
			out, err := executeIDInviteShow(cmd.Context(), person, issuer, args[0], &awid.NetTXTResolver{})
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatIDInviteShow)
		},
	}
	cmd.Flags().StringVar(&issuer, "issuer", "", "Origin of the domain's key holder")
	addPersonFlags(cmd, &human, &humanDomain, "Read")
	return cmd
}

func executeIDInviteShow(ctx context.Context, p *personSelection, issuerFlag, invitationID string, resolver awid.TXTResolver) (idInviteShowOutput, error) {
	issuer, err := issuerOrigin(issuerFlag)
	if err != nil {
		return idInviteShowOutput{}, err
	}
	if !invitationIDPattern.MatchString(invitationID) {
		return idInviteShowOutput{}, usage("%q is not an invitation ID", invitationID)
	}
	request, err := openPersonRequest(ctx, p, "read invitation "+invitationID)
	if err != nil {
		return idInviteShowOutput{}, err
	}
	defer request.close()
	shown, err := showIssuanceInvitation(ctx, request, issuer, invitationID)
	if err != nil {
		return idInviteShowOutput{}, err
	}
	out, err := withFingerprint(shown)
	if home := foundingOf(p, shown.Domain); err == nil && home != "" {
		out.Admission, err = readInviteAdmission(home, invitationID)
	}
	return out, err
}

func newIDInviteApproveCommand() *cobra.Command {
	var issuer, human, humanDomain string
	cmd := &cobra.Command{
		Use:   "approve INVITATION_ID",
		Short: "Approve the exact request bound to your independent-comparison invitation",
		Long: "Show the request bound to INVITATION_ID and its key's fingerprint, and ask\n" +
			"whether it matches the fingerprint the recipient told you by a separate\n" +
			"channel. Only an affirmative answer at this terminal approves; the issuer then\n" +
			"signs that exact request. There is no non-interactive approval." + humanSigningHelp,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			person, err := selectPerson(cmd, human, humanDomain)
			if err != nil {
				return err
			}
			person.Confirm = awid.TerminalConfirmPrompt()
			out, err := executeIDInviteApprove(cmd.Context(), person, issuer, args[0], &awid.NetTXTResolver{})
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatIDInviteShow)
		},
	}
	cmd.Flags().StringVar(&issuer, "issuer", "", "Origin of the domain's key holder")
	addPersonFlags(cmd, &human, &humanDomain, "Approve")
	return cmd
}

func executeIDInviteApprove(ctx context.Context, p *personSelection, issuerFlag, invitationID string, resolver awid.TXTResolver) (idInviteShowOutput, error) {
	issuer, err := issuerOrigin(issuerFlag)
	if err != nil {
		return idInviteShowOutput{}, err
	}
	if !invitationIDPattern.MatchString(invitationID) {
		return idInviteShowOutput{}, usage("%q is not an invitation ID", invitationID)
	}
	// Approval is the inviter's own comparison of the fingerprint, which no
	// custody supplies: it needs her at a terminal before anything is signed
	// or sent, whatever custody signs for her.
	if err := p.Terminal(); err != nil {
		return idInviteShowOutput{}, fmt.Errorf("approving needs you at this terminal: %w", err)
	}
	request, err := openPersonRequest(ctx, p, "approve the request bound to invitation "+invitationID)
	if err != nil {
		return idInviteShowOutput{}, err
	}
	defer request.close()
	shown, err := showIssuanceInvitation(ctx, request, issuer, invitationID)
	if err != nil {
		return idInviteShowOutput{}, err
	}
	if shown.Policy != idPolicyComparison {
		return idInviteShowOutput{}, refuse("policy_not_comparison", "invitation %s completes by verified email; there is nothing to approve", invitationID)
	}
	if shown.Request == nil || shown.State != "pending" {
		return idInviteShowOutput{}, refuse("nothing_to_approve", "invitation %s is %s with no request waiting for your approval", invitationID, shown.State)
	}
	out, err := withFingerprint(shown)
	if err != nil {
		return idInviteShowOutput{}, err
	}
	if err := p.Terminal(); err != nil {
		return idInviteShowOutput{}, fmt.Errorf("approving needs you at this terminal: %w", err)
	}
	_, _ = fmt.Fprint(personOutput(p), formatIDInviteShow(out))
	confirmed, err := p.Confirm(fmt.Sprintf("Fingerprint %s. Does it match what %s told you? [y/N] ", out.Fingerprint, shown.Recipient))
	if err != nil {
		return idInviteShowOutput{}, err
	}
	if !confirmed {
		return idInviteShowOutput{}, refuse("human_approval_required", "not confirmed; nothing was signed and the request stays pending")
	}
	if err := request.presentIssuingCertificate(ctx, resolver); err != nil {
		return idInviteShowOutput{}, err
	}
	raw, err := awid.CanonicalJSONValue(map[string]any{"request_id": shown.Request.RequestID, "subject_key": shown.Request.SubjectKey})
	if err != nil {
		return idInviteShowOutput{}, err
	}
	target, err := url.Parse(issuer + issuanceInvitations + "/" + invitationID + "/approve")
	if err != nil {
		return idInviteShowOutput{}, err
	}
	status, answer, err := request.do(ctx, http.MethodPost, target, []byte(raw))
	if err != nil {
		return idInviteShowOutput{}, fmt.Errorf("send the approval to %s: %w", issuer, err)
	}
	if status != http.StatusOK {
		return idInviteShowOutput{}, holderRefusal(issuer, status, answer)
	}
	out.State = "issued"
	return out, nil
}
