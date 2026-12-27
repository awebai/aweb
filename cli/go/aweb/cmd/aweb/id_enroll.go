package main

// `aweb id enroll` is Bob's side of an issuance invitation
// (docs/id-certificates.md, "Human issuance and pending registration";
// docs/design/aweb-cli.md, "Issue Bob an Acme ID"). Bob pastes the private
// invitation at his terminal. His own key is the existing person key of
// `aweb id human init` for the invitation's domain, made now if he has none;
// it signs the ordinary certificate request (`aweb id parent request`) for
// that invitation, which is kept and reused on every retry. Under the
// verified-email policy Bob proves control of the invited mailbox to the
// verifier the issuer named, which signs a statement bound to that exact
// request. The issuer (the domain's key holder) checks the statement, the
// inviter's standing and the invitation, and signs; under the
// independent-comparison policy it waits for the inviter to compare Bob's key
// fingerprint and approve. Bob's client imports the answer and registers it
// with his own key (`aweb id parent import`). Only a registered ID is reported
// as success; an unreachable issuer or a pending approval leaves the original
// request pending, and running the command again resumes it. Once the ID is
// registered Bob asks the issuer, signing with that key, for the address the
// invitation names (docs/id-certificates.md, "A person's address at
// issuance"); the issuer registers it and reads it back. Enrolment grants no
// team access.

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
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/foundercli"
	"github.com/awebai/aw/aweb/internal/signaturewire"
	"github.com/awebai/aw/aweb/internal/standinghome"
	streampolicy "github.com/awebai/aw/aweb/run"
	"github.com/spf13/cobra"
)

// mailboxVerifier obtains the verifier's signed statement that the key of
// request completed an email check of the invitation's recipient. The
// command's is the client for the public verifier interface
// (interfaceVerifier).
type mailboxVerifier interface {
	Statement(ctx context.Context, inv idInvitation, person *personSelection, request []byte) ([]byte, error)
}

type idEnrollInput struct {
	// ReadInvitation reads the pasted invitation at the person's terminal.
	ReadInvitation func(question string) (string, error)
	// Human selects a person already prepared for the invitation's domain on
	// this machine; empty prepares one, or reuses the one prepared there.
	Human string
	// Name, when set, replaces the address name the invitation carries.
	Name     string
	Person   *personSelection
	Registry string
	Resolver awid.TXTResolver
	// ReadCode reads the code the verifier mailed, at the person's terminal.
	ReadCode func(question string) (string, error)
	// OwnKey is called before the person's key is made; an error stops there.
	OwnKey func() error
	// Verifier, when set, replaces the client for the public verifier
	// interface.
	Verifier mailboxVerifier
	Client   *http.Client
}

type idEnrollOutput struct {
	Status       string `json:"status"`
	WaitingFor   string `json:"waiting_for,omitempty"`
	ID           string `json:"id"`
	DIDKey       string `json:"did_key"`
	Fingerprint  string `json:"fingerprint"`
	Domain       string `json:"domain"`
	Issuer       string `json:"issuer"`
	InvitationID string `json:"invitation_id"`
	RequestID    string `json:"request_id"`
	Registration string `json:"registration,omitempty"`
	RegisteredAt string `json:"registered_at,omitempty"`
	// Address is the person's address, as the issuer read it back from the
	// registry.
	Address string `json:"address,omitempty"`
	// IssuerSigning says that the issuer answered, to the end of the wait,
	// that it has not signed yet: it was reached, and nothing is wrong.
	IssuerSigning bool `json:"issuer_signing,omitempty"`
	// Team is the team the inviter asked their computer to admit them to.
	Team *idEnrollTeam `json:"team,omitempty"`
	// KeyNotice is what losing the key means, when this run made it.
	KeyNotice string `json:"key_notice,omitempty"`
}

// atControllingTerminal asks the person at this terminal, whatever the
// command's input is: enrolling runs only with somebody there.
func atControllingTerminal(_ context.Context, question string) (string, error) {
	return awid.TerminalTextPrompt()(question)
}

type idEnrollTeam struct {
	TeamID    string `json:"team_id"`
	Joined    bool   `json:"joined"`
	Connected bool   `json:"connected"`
}

func formatIDEnroll(v any) string {
	out := v.(idEnrollOutput)
	switch {
	case out.Status == "registered":
		team := " It grants no team access."
		if t := out.Team; t != nil {
			switch {
			case t.Connected:
				team = "\nYou are in " + t.TeamID + ", and connected."
			case t.Joined:
				team = "\nYou are in " + t.TeamID + "."
			default:
				team = "\nYou are not in " + t.TeamID + " yet: the computer of the person who invited you admits you while it runs. Run `aweb id enroll` again with the same invitation, or ask them."
			}
		}
		return fmt.Sprintf("Registered your ID %s under %s with your own key (fingerprint %s).\nYour address is %s.%s\n", out.ID, out.Domain, out.Fingerprint, out.Address, team)
	case out.WaitingFor == "address" && out.IssuerSigning:
		return fmt.Sprintf("Pending: your ID %s is registered, and the issuer %s has not registered your address yet.\nRun `aweb id enroll` again with the same invitation.\n", out.ID, out.Issuer)
	case out.IssuerSigning:
		return fmt.Sprintf("Pending: the issuer %s has not signed request %s yet.\nRun `aweb id enroll` again with the same invitation; it resumes the same request.\n", out.Issuer, out.RequestID)
	case out.WaitingFor == "address":
		return fmt.Sprintf("Pending: your ID %s is registered, but the issuer %s could not be reached to register your address.\nRun `aweb id enroll` again with the same invitation.\n", out.ID, out.Issuer)
	case out.WaitingFor == "inviter_comparison":
		return fmt.Sprintf("Pending: your request %s waits for the person who invited you to compare your key's fingerprint and approve it.\nTell them this fingerprint by a separate channel: %s\nThen run `aweb id enroll` again with the same invitation.\n", out.RequestID, out.Fingerprint)
	default:
		return fmt.Sprintf("Pending: the issuer %s could not be reached or could not check current standing, so request %s was not signed.\nRun `aweb id enroll` again with the same invitation while it is valid; it resumes the same request.\n", out.Issuer, out.RequestID)
	}
}

func newIDEnrollCommand() *cobra.Command {
	var human, name, registry string
	cmd := &cobra.Command{
		Use:   "enroll",
		Short: "Obtain the ID an invitation issues to you, with your own key",
		Long: "Paste the private invitation you were sent when asked; it is read only from the\n" +
			"terminal. Your key is your own person key for the invitation's domain, made\n" +
			"now (you choose its keychain passphrase) unless --human selects one already\n" +
			"prepared on this machine. Your client signs one request for the invitation and\n" +
			"reuses it on every retry.\n\n" +
			"When the invitation asks for verified email, you prove control of the invited\n" +
			"mailbox to the verifier the issuer trusts. When it\n" +
			"asks for comparison, the person who invited you compares your key's\n" +
			"fingerprint with you and approves. The issuer then signs and your client\n" +
			"registers the ID with your own key. Then the issuer registers your address, the\n" +
			"name your inviter chose under the domain unless --name asks for another free\n" +
			"one, and this command prints it. A forwarded invitation, another mailbox or\n" +
			"another key cannot complete it. If the issuer is unavailable, approval is\n" +
			"pending or the name was taken meanwhile, run this command again. The ID grants\n" +
			"no team access.\n\n" +
			"When the person who invited you also asked for you to join a team, this command\n" +
			"waits for their computer to admit you, and then joins and connects you." + humanSigningHelp,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			person := &personSelection{Show: cmd.ErrOrStderr()}
			personAt(person)
			defer askPassphraseOnce(person)()
			keyNotice := ""
			out, err := executeIDEnroll(cmd.Context(), idEnrollInput{
				OwnKey: func() error {
					notice := foundercli.IssuedKeyNotice()
					keyNotice = notice.Loss
					return notice.Say(cmd.Context(), cmd, atControllingTerminal)
				},
				ReadInvitation: awid.TerminalTextPrompt(),
				ReadCode:       awid.TerminalTextPrompt(),
				Human:          human,
				Name:           name,
				Person:         person,
				Registry:       registry,
				Resolver:       &awid.NetTXTResolver{},
			})
			if err != nil {
				return err
			}
			out.KeyNotice = keyNotice
			return printOutput(cmd, out, formatIDEnroll)
		},
	}
	cmd.Flags().StringVar(&human, "human", "", "Enrol as this person (did:aw), already prepared for the invitation's domain")
	cmd.Flags().StringVar(&name, "name", "", "Ask for this address name instead of the one the invitation carries")
	cmd.Flags().StringVar(&registry, "registry", "", "Registry to register at when the domain's _awid record names none")
	return cmd
}

// statementPath is where the verifier's statement for one request is kept,
// beside the request, so a resumed enrolment re-presents it.
func statementPath(requests awconfig.IDRequestFileStore, requestID string) string {
	return filepath.Join(requests.Dir, requestID+".mailbox-statement")
}

func executeIDEnroll(ctx context.Context, in idEnrollInput) (idEnrollOutput, error) {
	p := in.Person
	if err := p.Terminal(); err != nil {
		return idEnrollOutput{}, fmt.Errorf("enrolling needs you at this terminal: %w", err)
	}
	pasted, err := in.ReadInvitation("Paste the invitation you were sent: ")
	if err != nil {
		return idEnrollOutput{}, fmt.Errorf("read the invitation: %w", err)
	}
	inv, err := parseIDInvitation(pasted)
	if err != nil {
		return idEnrollOutput{}, err
	}
	id := strings.TrimSpace(in.Human)
	if id == "" {
		prepared, err := executeIDHumanInit(ctx, idHumanInitOptions{
			Domain: inv.Domain, HumanAtTerminal: p.Terminal, Keychain: p.Keychain, Prompt: p.Prompt, OwnKey: in.OwnKey,
			Progress: func(line string) { fmt.Fprintln(personOutput(p), line) },
		})
		if err != nil {
			return idEnrollOutput{}, err
		}
		id = prepared.ID
	}
	p.ID, p.Domain = id, inv.Domain
	dir, err := awconfig.HumanRecordDir(inv.Domain, id)
	if err != nil {
		return idEnrollOutput{}, err
	}
	requests := awconfig.IDRequestFileStore{Dir: awconfig.IdentityRequestsDir(dir)}
	outgoing, err := requests.ForInvitation(inv.InvitationID)
	if err != nil {
		return idEnrollOutput{}, err
	}
	var raw []byte
	if outgoing == nil {
		_, raw, err = executeIDParentRequest(standinghome.Home{}, idParentRequestInput{Person: p, InvitationID: inv.InvitationID, RootParent: true, Domain: inv.Domain, Resolver: in.Resolver})
		if err != nil {
			return idEnrollOutput{}, err
		}
	} else {
		raw = []byte(outgoing.Request)
	}
	request, err := awid.DecodeIDCertificateRequest(raw)
	if err != nil {
		return idEnrollOutput{}, err
	}
	fingerprint, err := awid.IDKeyFingerprint(request.SubjectKey())
	if err != nil {
		return idEnrollOutput{}, err
	}
	out := idEnrollOutput{ID: request.ID(), DIDKey: request.SubjectKey(), Fingerprint: fingerprint, Domain: inv.Domain,
		Issuer: inv.Issuer, InvitationID: inv.InvitationID, RequestID: request.RequestID()}
	signing := newIssuerWait(personOutput(p), inv.Issuer)
	if outgoing != nil && outgoing.State == awconfig.IDRequestImported {
		return registerIssued(ctx, in, p, inv, out, []byte(outgoing.Response), signing)
	}
	var statement []byte
	if inv.Policy == idPolicyVerifiedEmail {
		statement, err = os.ReadFile(statementPath(requests, out.RequestID))
		if errors.Is(err, os.ErrNotExist) {
			if statement, err = obtainStatement(ctx, in, inv, p, requests, out.RequestID, raw); err != nil {
				return idEnrollOutput{}, err
			}
		} else if err != nil {
			return idEnrollOutput{}, err
		}
	}
	submit := func() (holderAnswer, error) {
		return signing.ask(ctx, func() (holderAnswer, error) {
			return submitIssuanceRequest(ctx, in.Client, inv, raw, statement, in.Name)
		})
	}
	asked, err := submit()
	if err == nil && asked.status == http.StatusForbidden && holderCode(asked.body) == "mailbox_statement_expired" {
		// The kept statement aged out while the request waited: verify the
		// same mailbox again for the same request, once.
		if statement, err = obtainStatement(ctx, in, inv, p, requests, out.RequestID, raw); err != nil {
			return idEnrollOutput{}, err
		}
		asked, err = submit()
	}
	if issuerAway(asked, err) {
		out.Status, out.WaitingFor, out.IssuerSigning = "pending", "issuer", issuerSigning(asked)
		return out, nil
	}
	status, answer := asked.status, asked.body
	switch status {
	case http.StatusAccepted:
		out.Status, out.WaitingFor = "pending", "inviter_comparison"
		return out, nil
	case http.StatusOK:
	default:
		if statement != nil && strings.HasPrefix(holderCode(answer), "mailbox_") {
			// The issuer refused this evidence; a later run asks the
			// verifier again rather than resending it.
			if err := os.Remove(statementPath(requests, out.RequestID)); err != nil && !errors.Is(err, os.ErrNotExist) {
				return idEnrollOutput{}, err
			}
		}
		return idEnrollOutput{}, holderRefusal(inv.Issuer, status, answer)
	}
	var issued struct {
		State    string `json:"state"`
		Response string `json:"response"`
	}
	if json.Unmarshal(answer, &issued) != nil || issued.State != "issued" {
		return idEnrollOutput{}, refuse("issuer_failed", "%s answered with an unreadable issuance", inv.Issuer)
	}
	response, err := signaturewire.DecodeURLStrict(issued.Response)
	if err != nil {
		return idEnrollOutput{}, refuse("issuer_failed", "%s answered with a response that is not unpadded base64url", inv.Issuer)
	}
	return registerIssued(ctx, in, p, inv, out, response, signing)
}

// registerIssued imports the issuer's response to Bob's request and
// registers it with his key, or finishes a registration an earlier run
// began; it answers registered only once the registration is recorded.
func registerIssued(ctx context.Context, in idEnrollInput, p *personSelection, inv idInvitation, out idEnrollOutput, response []byte, signing *issuerWait) (idEnrollOutput, error) {
	imported, err := executeIDParentImport(ctx, standinghome.Home{}, response, idParentImportInput{Domain: inv.Domain, Registry: in.Registry, Person: p, Resolver: in.Resolver})
	if err != nil {
		return idEnrollOutput{}, err
	}
	if imported.Registration != "registered" {
		out.Status, out.WaitingFor, out.Registration = "pending", "registration", imported.Registration
		return out, nil
	}
	// Import reports the registration it recorded. Bob's pinned registry
	// must still find his exact ID, key and issued certificate current.
	if err := checkEnrolledCurrent(ctx, in.Resolver, inv.Domain, out, response); err != nil {
		return idEnrollOutput{}, err
	}
	out.Registration, out.RegisteredAt = imported.Registration, imported.RegisteredAt
	return registerAddress(ctx, in, p, inv, out, signing)
}

// registerAddress asks the issuer, as the registered person out names, for
// the address of the invitation. The issuer registers it and reads it back,
// and answers the same address on every later call; an issuer that cannot be
// reached leaves the registered ID waiting for its address.
func registerAddress(ctx context.Context, in idEnrollInput, p *personSelection, inv idInvitation, out idEnrollOutput, signing *issuerWait) (idEnrollOutput, error) {
	body := map[string]any{}
	if name := strings.TrimSpace(in.Name); name != "" {
		body["name"] = name
	}
	raw, err := awid.CanonicalJSONValue(body)
	if err != nil {
		return idEnrollOutput{}, err
	}
	target, err := url.Parse(inv.Issuer + issuanceInvitations + "/" + inv.InvitationID + "/address")
	if err != nil {
		return idEnrollOutput{}, err
	}
	request, err := openPersonRequest(ctx, p, "ask "+inv.Issuer+" for your address under "+inv.Domain)
	if err != nil {
		return idEnrollOutput{}, err
	}
	defer request.close()
	send, err := request.signed(ctx, http.MethodPost, target, []byte(raw))
	if err != nil {
		return idEnrollOutput{}, err
	}
	asked, err := signing.ask(ctx, send)
	if issuerAway(asked, err) {
		out.Status, out.WaitingFor, out.IssuerSigning = "pending", "address", issuerSigning(asked)
		return out, nil
	}
	answer := asked.body
	if asked.status != http.StatusOK {
		return idEnrollOutput{}, holderRefusal(inv.Issuer, asked.status, answer)
	}
	var registered struct {
		Address string `json:"address"`
	}
	if json.Unmarshal(answer, &registered) != nil || !strings.HasPrefix(registered.Address, inv.Domain+"/") {
		return idEnrollOutput{}, refuse("issuer_failed", "%s answered with an address that is not under %s", inv.Issuer, inv.Domain)
	}
	out.Status, out.Address = "registered", registered.Address
	if inv.Team == "" {
		return out, nil
	}
	request.close()
	return joinInvitedTeam(ctx, in, p, inv, out)
}

// checkEnrolledCurrent reads, outside the person's lock, the registered
// person this enrolment made: the same key, the exact issued chain
// installed, and that chain current at the person's pinned registry.
func checkEnrolledCurrent(ctx context.Context, resolver awid.TXTResolver, domain string, out idEnrollOutput, response []byte) error {
	parent, err := loadHumanParent(domain, out.ID)
	if err != nil {
		return err
	}
	issued, err := awid.DecodeIDCertificateResponse(response)
	if err != nil {
		return err
	}
	if parent.record.DIDKey != out.DIDKey || !reflect.DeepEqual(parent.chain, issued.Chain().Bundle()) {
		return &awid.IDCertificateError{Code: "request_binding_mismatch"}
	}
	return checkPersonCurrent(ctx, resolver, domain, parent.record.RegistryURL, parent)
}

// obtainStatement asks the invitation's verifier for a statement about the
// exact request, and keeps it beside the request for a resumed enrolment.
func obtainStatement(ctx context.Context, in idEnrollInput, inv idInvitation, p *personSelection, requests awconfig.IDRequestFileStore, requestID string, raw []byte) ([]byte, error) {
	verifier := in.Verifier
	if verifier == nil {
		verifier = &interfaceVerifier{readCode: in.ReadCode, resolver: in.Resolver}
	}
	statement, err := verifier.Statement(ctx, inv, p, raw)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(statementPath(requests, requestID), statement, 0o600); err != nil {
		return nil, err
	}
	return statement, nil
}

func verifierUnavailable(inv idInvitation, format string, args ...any) *refusal {
	return refuse("mailbox_verifier_unavailable", "the verifier %s "+format+"; your request is kept, run `aweb id enroll` again", append([]any{inv.Verifier}, args...)...)
}

func holderCode(answer []byte) string {
	var body struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	_ = json.Unmarshal(answer, &body)
	return body.Error.Code
}

// submitIssuanceRequest posts Bob's exact request, with the verifier's
// statement when the policy needs one and the address name he asks for
// instead of the invitation's, to the issuer. The request carries its
// own signature; the route needs no other authentication.
func submitIssuanceRequest(ctx context.Context, client *http.Client, inv idInvitation, raw, statement []byte, name string) (holderAnswer, error) {
	body := map[string]any{"request": base64.RawURLEncoding.EncodeToString(raw)}
	if name = strings.TrimSpace(name); name != "" {
		body["name"] = name
	}
	if statement != nil {
		body["statement"] = base64.RawURLEncoding.EncodeToString(statement)
	}
	encoded, err := json.Marshal(body)
	if err != nil {
		return holderAnswer{}, err
	}
	target, err := url.Parse(inv.Issuer + issuanceInvitations + "/" + inv.InvitationID + "/request")
	if err != nil {
		return holderAnswer{}, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(encoded))
	if err != nil {
		return holderAnswer{}, err
	}
	request.Header.Set("Content-Type", "application/json")
	if client == nil {
		client = awid.NewNoRedirectClient()
	}
	response, err := awid.DoNoRedirect(client, request)
	if err != nil {
		return holderAnswer{}, err
	}
	return readHolderAnswer(response)
}

// issuerSigningLimit is how long in all a command waits for an issuer whose
// worker has not signed yet, and issuerSigningPause the least it waits
// between two asks, whatever the issuer says.
var (
	issuerSigningLimit = time.Minute
	issuerSigningPause = time.Second
)

// issuerWait is one command's wait for an issuer whose worker has not
// signed yet: who is told, of which issuer, and until when. The time starts
// at the first answer that it has not signed, when the person is told: what
// came before, such as finding the code in their mail, does not use it up.
type issuerWait struct {
	show   io.Writer
	issuer string
	until  time.Time
}

func newIssuerWait(show io.Writer, issuer string) *issuerWait {
	return &issuerWait{show: show, issuer: issuer}
}

// ask makes request, and makes it again while the issuer answers that its
// worker has not signed yet and when to come back: 503 `issuer_pending`
// with Retry-After (docs/id-certificates.md, "An issuer that signs after it
// answers"). The same request is safe to repeat. It waits what the issuer
// says each time, tells the person once, and stops when the command's
// limit has passed or ctx ends, with the issuer's last answer, which is
// still that one. Any other answer is returned at once: nothing says that
// waiting would change it.
func (w *issuerWait) ask(ctx context.Context, request func() (holderAnswer, error)) (holderAnswer, error) {
	for {
		answer, err := request()
		if err != nil || !issuerSigning(answer) {
			return answer, err
		}
		if !w.pause(ctx, answer.retryAfter) {
			return answer, nil
		}
	}
}

// pause waits what an issuer that is still signing said, retryAfter, and
// tells the person once. It reports false, and waits no more, when the
// issuer named no time, the command's limit would pass, or ctx ends.
func (w *issuerWait) pause(ctx context.Context, retryAfter string) bool {
	wait, given := streampolicy.RetryAfterWait(retryAfter, time.Now())
	if !given {
		return false
	}
	wait = max(wait, issuerSigningPause)
	if w.until.IsZero() {
		w.until = time.Now().Add(issuerSigningLimit)
		fmt.Fprintf(w.show, "Waiting for %s to sign.\n", w.issuer)
	}
	if time.Until(w.until) <= wait {
		return false
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}

// issuerSigning reports whether answer is the issuer saying that its worker
// has not signed yet.
func issuerSigning(answer holderAnswer) bool {
	return answer.status == http.StatusServiceUnavailable && holderCode(answer.body) == "issuer_pending"
}

// issuerAway reports whether an ask that ended in answer and err leaves the
// request waiting for the issuer: it could not be reached, or it answered a
// server error, its still signing after the wait included. The one server
// error that is a refusal is issuer_unavailable: the issuer says that it
// cannot sign and that coming back will not change it.
func issuerAway(answer holderAnswer, err error) bool {
	return err != nil || (answer.status >= 500 && holderCode(answer.body) != "issuer_unavailable")
}
