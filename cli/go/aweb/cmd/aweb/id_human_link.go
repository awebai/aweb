package main

// A self-held person proposes their registered ID to the dashboard account
// they are signed in to (Cloud custody-and-bootstrap.md §3.4 at 37b36bcc; the
// exchange Pilot fixed for aweb-adyx.16.5 as r2). The dashboard shows a link
// code naming its service, the account, the session's verified address and a
// fresh challenge. The person pastes it here, at their terminal, sees what
// they are proposing and confirms. Their current key then signs one ordinary
// v2 identity request to that service, through the same signing session as
// their connect and mail: no new format, and the browser's session credential
// never leaves the browser. The service records the ID only as a candidate:
// the browser that asked for the code confirms it, and only that links. This
// command never reports a link.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/signaturewire"
	"github.com/spf13/cobra"
)

const (
	idLinkCodePrefix = "aw_link_v1_"
	idLinkPath       = "/auth/id-link"
	// idLinkPending is the service's only success: it recorded the person's
	// ID as a candidate, which the browser that asked must confirm.
	idLinkPending = "confirm_in_browser"
	// idLinkCodeMaxBytes bounds a pasted code: a dashboard's code is a few
	// hundred bytes.
	idLinkCodeMaxBytes = 4096
)

func newIDHumanLinkCommand() *cobra.Command {
	var human, humanDomain string
	cmd := &cobra.Command{
		Use:   "link",
		Short: "Propose your registered human ID to the dashboard account you are signed in to",
		Long: "Propose the self-held person --human and --human-domain select to a dashboard\n" +
			"account. Ask the dashboard for a link code, then run this command and paste\n" +
			"the code when asked: it is read only from the terminal, never from the\n" +
			"command line. You see the service, the account and the address, and nothing\n" +
			"is signed or sent until you confirm. The service then holds your ID as a\n" +
			"candidate; it is linked only when you confirm it in the dashboard where you\n" +
			"asked for the code. A link grants no team access; your memberships are\n" +
			"unchanged." + humanSigningHelp,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			person, err := selectPerson(cmd, human, humanDomain)
			if err != nil {
				return err
			}
			person.Confirm = awid.TerminalConfirmPrompt()
			out, err := executePersonIDLink(cmd.Context(), person, awid.TerminalTextPrompt(), &awid.NetTXTResolver{})
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatIDLink)
		},
	}
	addPersonFlags(cmd, &human, &humanDomain, "Link")
	return cmd
}

type idLinkOutput struct {
	Status  string `json:"status"`
	Service string `json:"service"`
	Account string `json:"account"`
	Address string `json:"address"`
	DIDAW   string `json:"did_aw"`
}

func formatIDLink(v any) string {
	out := v.(idLinkOutput)
	return fmt.Sprintf("Proposed %s for account %s (%s) at %s. Nothing is linked yet: confirm it in the dashboard where you asked for this code.\n", out.DIDAW, out.Account, out.Address, out.Service)
}

// idLinkCode is the dashboard's link code: aw_link_v1_ followed by unpadded
// base64url of exactly {"v":1,"service","account","address","challenge"}.
type idLinkCode struct {
	Service   string
	Account   string
	Address   string
	Challenge string
}

func invalidLinkCode(format string, args ...any) *refusal {
	return refuse("link_code_invalid", "the link code is not the dashboard's: "+format+"; copy it again from the dashboard", args...)
}

// closedObject is raw as exactly one JSON object holding exactly names: no
// duplicate, differently cased or other key, and nothing after it
// (checkExactKeys).
func closedObject(raw []byte, names ...string) (map[string]json.RawMessage, bool) {
	allowed := map[string]bool{}
	for _, name := range names {
		allowed[name] = true
	}
	var fields map[string]json.RawMessage
	if checkExactKeys("the JSON", raw, allowed) != nil || json.Unmarshal(raw, &fields) != nil || len(fields) != len(names) {
		return nil, false
	}
	return fields, true
}

// parseIDLinkCode reads a code exactly, at most idLinkCodeMaxBytes, as one
// closed JSON object. Its service must be a bare origin, https except on a
// loopback host, and every field non-empty printable text.
func parseIDLinkCode(code string) (idLinkCode, error) {
	code = strings.TrimSpace(code)
	if len(code) > idLinkCodeMaxBytes {
		return idLinkCode{}, invalidLinkCode("it is longer than %d bytes", idLinkCodeMaxBytes)
	}
	encoded, ok := strings.CutPrefix(code, idLinkCodePrefix)
	if !ok {
		return idLinkCode{}, invalidLinkCode("it does not start with %s", idLinkCodePrefix)
	}
	raw, err := signaturewire.DecodeURLStrict(encoded)
	if err != nil {
		return idLinkCode{}, invalidLinkCode("it is not unpadded base64url")
	}
	fields, ok := closedObject(raw, "v", "service", "account", "address", "challenge")
	if !ok {
		return idLinkCode{}, invalidLinkCode("it is not one JSON object of exactly v, service, account, address and challenge")
	}
	var version int
	if err := json.Unmarshal(fields["v"], &version); err != nil || version != 1 {
		return idLinkCode{}, invalidLinkCode("its version is not 1")
	}
	var out idLinkCode
	for name, into := range map[string]*string{"service": &out.Service, "account": &out.Account, "address": &out.Address, "challenge": &out.Challenge} {
		if err := json.Unmarshal(fields[name], into); err != nil || *into == "" {
			return idLinkCode{}, invalidLinkCode("its %s is not a non-empty string", name)
		}
		for _, r := range *into {
			if !unicode.IsPrint(r) {
				return idLinkCode{}, invalidLinkCode("its %s holds a character that cannot be shown", name)
			}
		}
	}
	base, audience, err := awid.CanonicalTeamServerURL(out.Service)
	if err != nil || base != audience {
		return idLinkCode{}, invalidLinkCode("its service %q is not an https origin", out.Service)
	}
	return out, nil
}

// idLinkRefusals are the service's answers to POST /auth/id-link, each body
// exactly {"code": ...}, and what each tells the person.
var idLinkRefusals = map[int]struct{ code, says string }{
	http.StatusBadRequest:         {"malformed", "the service found the link request malformed; nothing was proposed"},
	http.StatusUnauthorized:       {"request_unauthenticated", "the service did not accept the signature of %s for this service; nothing was proposed"},
	http.StatusForbidden:          {"not_a_person", "the service did not verify %s as a current person (unregistered, revoked or replaced); nothing was proposed"},
	http.StatusNotFound:           {"challenge_unknown", "the service does not hold this link code for that account and address (it may have expired or been used); ask the dashboard for a new code"},
	http.StatusConflict:           {"id_linked_elsewhere", "%s is already linked to another account; unlink it there first"},
	http.StatusServiceUnavailable: {"evidence_unavailable", "the service could not check %s's current key in time; nothing was proposed, try again while the code is valid"},
}

// executePersonIDLink reads the link code at p's terminal, shows the person
// what they are proposing and, only on their confirmation, signs the link
// request with their current key and sends it to the code's service. The one
// success is the service's 202 confirm_in_browser: a recorded candidate,
// reported as pending. Before
// the code is asked for, the person must be at a terminal; before their key
// is unlocked, the code must be the dashboard's and their installed chain
// current as a human's at their registry.
func executePersonIDLink(ctx context.Context, p *personSelection, readCode func(string) (string, error), resolver awid.TXTResolver) (idLinkOutput, error) {
	id := strings.TrimSpace(p.ID)
	personDomain := awconfig.NormalizeDomain(p.Domain)
	if id == "" || personDomain == "" {
		return idLinkOutput{}, usage(personSelectorsRequired)
	}
	if err := p.Terminal(); err != nil {
		return idLinkOutput{}, fmt.Errorf("--human signs as %s: %w", id, err)
	}
	selected, err := loadHumanParent(personDomain, id)
	if err != nil {
		return idLinkOutput{}, err
	}
	record := selected.record
	pasted, err := readCode("Paste the link code from the dashboard: ")
	if err != nil {
		return idLinkOutput{}, fmt.Errorf("read the link code: %w", err)
	}
	code, err := parseIDLinkCode(pasted)
	if err != nil {
		return idLinkOutput{}, err
	}
	if err := checkPersonCurrent(ctx, resolver, personDomain, record.RegistryURL, selected); err != nil {
		return idLinkOutput{}, err
	}
	confirmed, err := p.Confirm(fmt.Sprintf("Propose %s for account %s (%s) at %s? You then confirm it in that dashboard; a link grants no team access. [y/N] ", record.StableID, code.Account, code.Address, code.Service))
	if err != nil {
		return idLinkOutput{}, fmt.Errorf("confirm the link: %w", err)
	}
	if !confirmed {
		return idLinkOutput{}, refuse("link_not_confirmed", "not confirmed; nothing was signed or sent")
	}
	body, err := awid.CanonicalJSONValue(map[string]any{"account": code.Account, "address": code.Address, "challenge": code.Challenge})
	if err != nil {
		return idLinkOutput{}, err
	}
	chain, err := awid.IDChainFromBundle(selected.chain)
	if err != nil {
		return idLinkOutput{}, err
	}
	target, err := url.Parse(code.Service + idLinkPath)
	if err != nil {
		return idLinkOutput{}, err
	}
	session := newHumanSigningSession(record, p.Keychain, p.Prompt, personOutput(p))
	session.operation = "link to account " + code.Account + " at " + code.Service
	session.watchSignals()
	defer session.close()
	request, err := awid.NewSignedIdentityPostRequest(ctx, awid.SignedIdentityPost{
		DIDKey: record.DIDKey, StableID: record.StableID,
		Sign: personSigner(session, personDomain, selected), Target: target, Body: []byte(body), Chain: &chain,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		return idLinkOutput{}, err
	}
	response, err := awid.DoNoRedirect(awid.NewNoRedirectClient(), request)
	if err != nil {
		return idLinkOutput{}, fmt.Errorf("send the link to %s: %w", code.Service, err)
	}
	defer response.Body.Close()
	answer, err := awid.ReadAllBounded(response.Body, maxResponseBytes)
	if err != nil {
		return idLinkOutput{}, fmt.Errorf("read the answer from %s: %w", code.Service, err)
	}
	// Every answer is exactly {"code": ...}.
	answered := ""
	if body, ok := closedObject(answer, "code"); ok {
		if json.Unmarshal(body["code"], &answered) != nil {
			answered = ""
		}
	}
	known := answered != ""
	if response.StatusCode == http.StatusAccepted && known && answered == idLinkPending {
		return idLinkOutput{Status: "pending", Service: code.Service, Account: code.Account, Address: code.Address, DIDAW: record.StableID}, nil
	}
	if refused, ok := idLinkRefusals[response.StatusCode]; ok && known && answered == refused.code {
		says := refused.says
		if strings.Contains(says, "%s") {
			says = fmt.Sprintf(says, record.StableID)
		}
		return idLinkOutput{}, refuse(refused.code, "%s (%s)", says, refused.code)
	}
	return idLinkOutput{}, refuse("link_failed", "%s answered the link with HTTP %d, not a recorded candidate; nothing is known to be proposed or linked", code.Service, response.StatusCode)
}
