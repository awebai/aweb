// Package founderauth retains the fresh self-held subject behind the hosted
// first-account journey. Email verifies an account; current ID registration is
// a separate step, and a session alone is never reported as enrolled.
package founderauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/pathpreflight"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/registryselection"
)

const DefaultOrigin = "https://dashboard.aweb.ai"

// The selection's switch command names only what differs from what
// OpenExisting and openProfile assume (personlocal.HostedDefaults).
func init() {
	personlocal.HostedDefaults.Origin = DefaultOrigin
	personlocal.HostedDefaults.Registry = orgcreate.DefaultFounderRegistry
	personlocal.HostedDefaults.Home = ProfileHome
}

// retiredScope let a sign-in issue an ID, which only an organisation does now.
const retiredScope = "cli.person_issue"

const DefaultScope = "cli.agent_invite cli.machine_add cli.org_create cli.person_bind cli.team_accept cli.team_read"

// toldScopes are the scopes a person reads about before they type the code:
// a sign-in that asks for one is refused when the service says nothing of
// what it allows.
var toldScopes = []string{"cli.agent_invite", "cli.team_accept", "cli.team_read"}

var uuid = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Cloud's attempt/session columns accept bounded opaque tokens, not UUIDs.
var sessionToken = regexp.MustCompile(`^[A-Za-z0-9_-]{22,64}$`)
var signInCode = regexp.MustCompile(`^[0-9]{8}$`)
var serviceCode = regexp.MustCompile(`^[a-z][a-z0-9_]{0,79}$`)

type Options struct {
	Origin, Address, Home  string
	Registry, IssuerDomain string
	// Domain, where a caller names it, is the domain of the person's ID that
	// the retained sign-in must hold: the selected person's.
	Domain         string
	Resolver       awid.TXTResolver
	RegistryClient *awid.RegistryClient
	Scopes         []string
	Client         *http.Client
	// signing is a command that only signs with the retained sign-in: it
	// changes nothing retained, so it runs beside others that only sign.
	signing bool
	// Show is where a sign-in tells the person the domain their organizations
	// are made under; nil is stderr.
	Show io.Writer
	// Again, set by a command that signs in on its way to something else,
	// is what the person reruns in place of aweb auth login, which cannot
	// resume it ("the same aweb join command again, with the same
	// invitation and flags"); empty, a refusal prints this sign-in's exact
	// login command (aweb-expert-reviewer's return of PR 564).
	Again string
	// OwnKey is called once, before this sign-in's own key is first put
	// forward for a person's ID; an error of it stops there, with nothing
	// asked of any organisation.
	OwnKey func(context.Context) error
	// SettingUp is called once, when WaitOrganisation begins to wait for the
	// service to set up the organization domain.
	SettingUp func(domain string)
}
type Session struct {
	ID            string   `json:"session_id"`
	AccountID     string   `json:"account_id"`
	Scopes        []string `json:"scopes"`
	Audience      string   `json:"audience"`
	ExpiresAt     string   `json:"expires_at"`
	IdleExpiresAt string   `json:"idle_expires_at"`
}
type Person struct {
	ID  string `json:"did_aw"`
	Key string `json:"did_key"`
	// Custody is who holds the person's key: "service" for a person who
	// signed up in the browser, whose key the service holds; "self" for the
	// key this sign-in bound.
	Custody string `json:"custody"`
	// Domain is the organisation that issued the person's ID. The retained
	// sign-in leaves out the service's own (state.file).
	Domain string `json:"domain,omitempty"`
}

// CustodyService marks a person whose key the service holds.
const CustodyService = "service"

type sessionAnswer struct {
	Session Session `json:"session"`
	Person  *Person `json:"person"`
}
type state struct {
	Version        int            `json:"v"`
	Origin         string         `json:"origin"`
	Address        string         `json:"address"`
	KeyPath        string         `json:"key_path"`
	Key            string         `json:"did_key"`
	ID             string         `json:"did_aw"`
	Scopes         []string       `json:"scopes"`
	AttemptID      string         `json:"attempt_id"`
	AttemptExpires string         `json:"attempt_expires"`
	Session        *Session       `json:"session"`
	AccountID      string         `json:"account_id,omitempty"`
	Person         *Person        `json:"person"`
	Request        []byte         `json:"original_request"`
	Response       []byte         `json:"original_response"`
	Chain          map[string]any `json:"chain"`
	Registered     bool           `json:"registration_verified"`
	Registry       string         `json:"registry"`
	// IssuerDomain is the domain the service makes organisations under.
	IssuerDomain string `json:"issuer_domain"`
	// Domain is the domain of the person's ID: the first organisation this
	// sign-in's key founds, from the moment its founding begins; the domain
	// the service names for a person whose key it holds; an existing
	// subject's own. Empty while the account has no ID.
	Domain  string         `json:"domain,omitempty"`
	Receipt map[string]any `json:"registration_receipt,omitempty"`
	// Subject marks a profile opened for an existing person (OpenSubject):
	// it holds no key, and the person's own custody signs.
	Subject *subjectRef `json:"subject,omitempty"`
	// Invitation and IssueSession are of a sign-in made by a client up to
	// 0.1.9, whose sign-in issued the ID, under the service's own domain.
	// This client reads neither. It keeps the invitation as it was, because
	// such a client on the same machine signs as the person only with it.
	Invitation   json.RawMessage `json:"invitation,omitempty"`
	IssueSession string          `json:"issue_session,omitempty"`
}

// file is s as the retained sign-in holds it. The domain of an ID under the
// service's own is not said: clients up to 0.1.9 know no other and refuse a
// file that names one.
func (s *state) file() state {
	kept := *s
	if kept.Domain == kept.IssuerDomain {
		kept.Domain = ""
	}
	if kept.Person != nil && kept.Person.Domain == kept.IssuerDomain {
		person := *kept.Person
		person.Domain = ""
		kept.Person = &person
	}
	return kept
}

// fromFile completes s, read from a retained sign-in, with what file and
// older clients leave out: an ID whose domain is not said is under the
// service's own. An ID that an older client asked for and never registered
// is not asked for again: no sign-in issues one now, and the person's first
// organisation, or the one that invites them, does.
func (s *state) fromFile() {
	if s.Person != nil && s.Person.Domain == "" {
		s.Person.Domain = s.IssuerDomain
	}
	if s.Domain != "" {
		return
	}
	switch {
	case s.Subject != nil:
		s.Domain = s.Subject.Domain
	case s.Registered || s.Person != nil:
		s.Domain = s.IssuerDomain
	default:
		s.Request, s.Response, s.Chain = nil, nil, nil
	}
}

type Profile struct {
	options Options
	state   *state
	store   awconfig.RecoveryFile
	key     ed25519.PrivateKey
	// sign is the existing subject's custody, borrowed for the command; nil
	// for an owned-key profile.
	sign   awid.InteractiveSigner
	unlock func()
	// client and status are the command's one reader of the registry, so
	// its checks share a status answer while that is fresh.
	readerMu sync.Mutex
	client   *awid.RegistryClient
	status   *awid.IDStatusClient
}

func (p *Profile) Close() {
	clear(p.key)
	if p.unlock != nil {
		p.unlock()
		p.unlock = nil
	}
}
func (p *Profile) Home() string { return p.store.Home.Root }
func (p *Profile) ID() string   { return p.state.ID }
func (p *Profile) Key() string  { return p.state.Key }

// Domain is the domain of the profile's person's ID; empty while the account
// has none.
func (p *Profile) Domain() string { return p.state.Domain }

// Chain is the profile's retained person chain, parsed: the issued one for
// an owned-key person, the verified current one for an existing subject.
func (p *Profile) Chain() (awid.IDChain, error) {
	return awid.IDChainFromBundle(p.state.Chain)
}
func (p *Profile) SessionID() string {
	if p.state.Session == nil {
		return ""
	}
	return p.state.Session.ID
}
func (p *Profile) save() error {
	if p.options.signing {
		return errors.New("a command that only signs does not change the retained sign-in")
	}
	raw, err := json.Marshal(p.state.file())
	if err != nil {
		return err
	}
	return p.store.Write(raw)
}

type Error struct {
	Status  int
	Code    string
	Message string
	// Login is the exact command that signs in again as the refused
	// request did: its email and each selector it was opened with, quoted.
	// Empty, the refusal prints aweb auth login EMAIL.
	Login string
	// Again replaces the command where the sign-in runs inside another
	// command (Options.Again).
	Again string
	// RetryAfter is the answer's Retry-After header, as sent.
	RetryAfter string
	// ApproveURL is the page at the service's own origin where the person
	// allows what was refused, when the service named one.
	ApproveURL string
}

// ErrNoTerminal is what a code reader answers when there is no terminal to
// type the emailed code at; the sign-in turns it into its sign_in_pending
// refusal, with its own exact command (the first-run analysis, J6).
var ErrNoTerminal = errors.New("no terminal to type the emailed code at")

// rerun is the end of a refusal whose way on is to sign in again: LEAD
// AFTER and the exact login command, or, inside another command, LEAD and
// what to rerun (Again).
func rerun(login, again, lead, after string) string {
	if again != "" {
		return lead + " " + again + after + "."
	}
	if login == "" {
		login = personlocal.AuthCommand("login", "")
	}
	return lead + " this" + after + ":\n\n  " + login
}

// wrongCode is what a person is told whose code was not the attempt's. It
// says nothing of another email: none is sent while the attempt lasts.
func wrongCode(login, again string) string {
	const said = "That code didn't match — try again with the latest code you received for this sign-in."
	if again != "" {
		return said + " " + rerun(login, again, "Run", "")
	}
	if login == "" {
		login = personlocal.AuthCommand("login", "")
	}
	return said + "\n\n  " + login
}

// keptElsewhere is what a person is told whose ID has its key on another
// computer or in their browser.
const keptElsewhere = "This email address already has an ID whose key is kept somewhere else: on another machine, or by the sign-in in your browser. Use it there; signing in here cannot make a second ID for the same address, and this cannot be changed from here yet."

// Error says the refusal to a person: what happened and the command to type,
// never the code, which --json carries (the first-run analysis, rule 7).
// The service's refusals are grouped by what the person can do (J8, J9,
// J10); the ones the analysis does not reach keep their own words.
func (e *Error) Error() string {
	if e.Status == 0 || e.Status == 202 {
		return e.Message
	}
	ended := "This sign-in has ended. " + rerun(e.Login, e.Again, "Run", " to start a new one")
	closed := "This invitation is no longer open. Ask the person who invited you for another."
	advice := map[string]string{
		"code_wrong":      wrongCode(e.Login, e.Again),
		"expired":         ended,
		"consumed":        ended,
		"session_gone":    ended,
		"no_bound_person": ended,
		// The scopes a sign-in asks for are kept with it, through a sign-out
		// and the next sign-in (retainedScopes), so signing in again does
		// not add the one this step needs.
		"scope_missing":                 "This sign-in does not allow this step. It allows only what was asked for when it was started, and signing in again keeps that, so this cannot be done with it from here yet.",
		"wrong_key":                     "This sign-in was started with another key on this machine, and only that key can finish it, so this aweb cannot. Finish it where you started it.",
		"subject_mismatch":              "This sign-in was started with another key on this machine, and only that key can finish it, so this aweb cannot. Finish it where you started it.",
		"throttled":                     "There have been too many sign-in attempts for this address. " + rerun(e.Login, e.Again, "Wait a minute, then run", ""),
		"not_a_person":                  "A currently registered human identity is required. Restore current registration before retrying.",
		"not_registered":                "The original human identity is not registered. Run the aweb org create that issues it again.",
		"account_holds_an_id":           keptElsewhere,
		"already_creating":              "You are making this organization already, under another name of yours in it, or in your browser. Finish it where you began it, or run the same command with the --member-name you gave first.",
		"founding_another_organisation": "Your ID is being issued by an organization you began on another machine or in the browser. Finish that one first, then run the same command again.",
		"request_conflict":              "You are already joining another organization or team, which gives you your ID. Finish that first, then run the same command again.",
		"invitation_unknown":            "This invitation was not sent to the email address you signed in with, or there is no such invitation. Join with the address it was sent to, or ask the person who invited you for another.",
		"invitation_expired":            closed,
		"invitation_revoked":            closed,
		"invitation_already_accepted":   "This invitation was already used. Ask the person who invited you for another.",
		"invitation_gives_no_id":        "You have no ID yet, and this invitation does not give you one: the person who invited you made it with an older aweb. Ask them to update aweb and invite you again.",
		"issuer_unavailable":            "The organization that invited you cannot give you your ID now, and waiting will not change that. Tell the person who invited you.",
		"id_bound_other":                "This ID belongs to another account. Sign in with that account's email address, in place of EMAIL:\n\n  aweb auth login EMAIL",
		"session_ended":                 ended,
		"mail_unavailable":              "The service cannot read your mail right now. Run the same command again in a minute.",
		"evidence_unavailable":          "Current registry evidence is unavailable. Retry with the same original state when the registry is available.",
		"request_unauthenticated":       "The service could not verify this exact signed request. Check the device clock, service origin and original key before retrying.",
		"malformed":                     "The service refused the request shape. Keep the original state and use a client version paired with this service.",
		"scope_unknown":                 "This version of aweb and the service do not match. Update aweb and sign in again. If aweb is up to date, the service is older than it.",
	}
	if e.Code == "reading_not_allowed" {
		if e.ApproveURL == "" {
			return "This computer may no longer read your mail there: that was taken back in your browser."
		}
		return "This computer may not read your mail there yet. You allow it in your browser, signed in as yourself:\n\n  " + e.ApproveURL + "\n\nThen run the same command again."
	}
	if message := advice[e.Code]; message != "" {
		return message
	}
	return fmt.Sprintf("aweb's service refused this request (HTTP %d, %s). This is not something you caused or can fix here. Run the same command again in a minute; if it is refused again, report that line.", e.Status, e.Code)
}
func refusal(code, message string) error { return &Error{Code: code, Message: message} }

// unreachable is a request that got no answer: the command's own wait ran
// out, or the connection failed. It keeps the transport's error.
type unreachable struct {
	text string
	err  error
}

func (e *unreachable) Error() string { return e.text }
func (e *unreachable) Unwrap() error { return e.err }
func isCode(err error, code string) bool {
	var refusal *Error
	return errors.As(err, &refusal) && refusal.Code == code
}
func ProfileHome(origin, address string) (string, error) {
	sum := sha256.Sum256([]byte(origin + "\n" + strings.ToLower(strings.TrimSpace(address))))
	return awconfig.PathInUserState("founder-auth", hex.EncodeToString(sum[:]))
}

// openProfile normalises o, prepares and locks its protected home, and
// returns the locked profile with no state read. home names the default
// home when o names none. requested reports an explicit scope request.
func openProfile(o Options, home func(Options) (string, error)) (p *Profile, requested bool, err error) {
	if o.Origin == "" {
		o.Origin = DefaultOrigin
	}
	o.Origin, err = awid.CanonicalRegistryServerOrigin(o.Origin)
	if err != nil {
		return nil, false, err
	}
	if o.Registry == "" {
		o.Registry = orgcreate.DefaultFounderRegistry
	}
	o.Registry, err = awid.CanonicalRegistryServerOrigin(o.Registry)
	if err != nil {
		return nil, false, err
	}
	if registryselection.Frozen(o.Registry) {
		return nil, false, fmt.Errorf("select a modern registry with --registry; the frozen service cannot enroll this founder")
	}
	// The issuer domain is the service's: a new sign-in learns it from the
	// service's start answer. A caller that names one requires that one.
	o.IssuerDomain = awconfig.NormalizeDomain(o.IssuerDomain)
	o.Address = strings.TrimSpace(o.Address)
	if o.Address == "" || strings.ContainsAny(o.Address, "\r\n\x00") {
		return nil, false, fmt.Errorf("supply ADDRESS, the email address receiving the sign-in code")
	}
	// No scope request means the retained selection when one exists, and the
	// founder default for a new sign-in. Additional session authority is
	// only ever an explicit request.
	requested = len(o.Scopes) > 0
	if requested {
		o.Scopes = append([]string(nil), o.Scopes...)
	} else {
		o.Scopes = append([]string(nil), strings.Fields(DefaultScope)...)
	}
	if err := checkScopes(o.Scopes); err != nil {
		return nil, false, err
	}
	if o.Home == "" {
		o.Home, err = home(o)
		if err != nil {
			return nil, false, err
		}
	}
	o.Home, err = filepath.Abs(o.Home)
	if err != nil {
		return nil, false, err
	}
	if err := pathpreflight.PreflightDir(o.Home, "hosted founder custody", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return nil, false, err
	}
	if err := orgcreate.ProtectCustodyHome(o.Home); err != nil {
		return nil, false, err
	}
	if err := os.MkdirAll(o.Home, 0700); err != nil {
		return nil, false, err
	}
	if err := orgcreate.CheckProtectedPath(o.Home, true); err != nil {
		return nil, false, err
	}
	lockPath := filepath.Join(o.Home, "login.lock")
	if err := pathpreflight.PreflightFile(lockPath, "hosted founder lock", pathpreflight.AllowTempAmbientSymlinkPrefix()); err != nil {
		return nil, false, err
	}
	take := awconfig.TryLockExclusive
	if o.signing {
		take = awconfig.TryLockShared
	}
	// Only a lock that another call holds is another invocation's. A lock
	// file that cannot be opened or locked for another reason is that error,
	// with its path.
	lock, err := take(lockPath)
	if errors.Is(err, awconfig.ErrLockUnavailable) {
		return nil, false, fmt.Errorf("another invocation owns this retained sign-in; resume it after that invocation finishes: %w", err)
	}
	if err != nil {
		// An open's error already names the file: the message names it once.
		var pathErr *os.PathError
		if errors.As(err, &pathErr) && pathErr.Path == lockPath {
			err = fmt.Errorf("%s: %w", pathErr.Op, pathErr.Err)
		}
		return nil, false, fmt.Errorf("hosted founder lock %s: %w", lockPath, err)
	}
	p = &Profile{options: o, store: awconfig.RecoveryFile{Home: awconfig.IdentityHome{Root: o.Home, Source: awconfig.IdentityHomeFlag}, Name: "login.json"}, unlock: func() { lock.Close() }}
	return p, requested, nil
}

func Open(o Options) (*Profile, error) {
	p, requested, err := openProfile(o, func(o Options) (string, error) { return ProfileHome(o.Origin, o.Address) })
	if err != nil {
		return nil, err
	}
	o = p.options
	fail := func(err error) (*Profile, error) { p.Close(); return nil, err }
	raw, err := p.store.ReadBounded(131072)
	if errors.Is(err, os.ErrNotExist) && !o.signing {
		keyPath := filepath.Join(o.Home, "signing.key")
		if _, e := os.Lstat(keyPath); errors.Is(e, os.ErrNotExist) {
			_, key, e := awid.GenerateKeypair()
			if e != nil {
				return fail(e)
			}
			e = awid.SaveSigningKeyExclusive(keyPath, key)
			clear(key)
			if e != nil {
				return fail(e)
			}
		}
		key, e := orgcreate.LoadProtectedKey(keyPath)
		if e != nil {
			return fail(e)
		}
		p.key = key
		p.state = &state{Version: 1, Origin: o.Origin, Address: o.Address, KeyPath: keyPath, Key: awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)), ID: awid.ComputeStableID(key.Public().(ed25519.PublicKey)), Scopes: o.Scopes, Registry: o.Registry, IssuerDomain: o.IssuerDomain}
		if e := p.save(); e != nil {
			return fail(e)
		}
	} else if err != nil {
		return fail(err)
	} else {
		if err := p.loadState(raw); err != nil {
			return fail(err)
		}
		s := p.state
		if s.Subject != nil || s.Version != 1 || s.Registry != o.Registry || (o.IssuerDomain != "" && s.IssuerDomain != o.IssuerDomain) || (o.Domain != "" && s.Domain != o.Domain) || s.Origin != o.Origin || !strings.EqualFold(s.Address, o.Address) || s.KeyPath != filepath.Join(o.Home, "signing.key") {
			return fail(fmt.Errorf("this protected home retains another sign-in; resume its original origin and address"))
		}
		p.key, err = orgcreate.LoadProtectedKey(s.KeyPath)
		if err != nil {
			return fail(err)
		}
		if awid.ComputeDIDKey(p.key.Public().(ed25519.PublicKey)) != s.Key || awid.ComputeStableID(p.key.Public().(ed25519.PublicKey)) != s.ID {
			return fail(fmt.Errorf("the retained person key changed; restore its original protected key"))
		}
		if err := p.retainedScopes(requested); err != nil {
			return fail(err)
		}
		if s.AccountID != "" && !uuid.MatchString(s.AccountID) {
			return fail(fmt.Errorf("the retained account selector is invalid; restore the original state"))
		}
		if s.Session != nil {
			if !uuid.MatchString(s.Session.AccountID) || (s.AccountID != "" && s.AccountID != s.Session.AccountID) {
				return fail(fmt.Errorf("the retained session and original account differ; restore the original state"))
			}
			if s.AccountID == "" {
				s.AccountID = s.Session.AccountID
				if !o.signing {
					if err := p.save(); err != nil {
						return fail(err)
					}
				}
			}
		}
	}
	return p, nil
}

// checkScopes sorts scopes in place and refuses an unsupported or repeated
// one. cli.team_accept lets a person accept a team invitation sent to their
// address, with their own key. retiredScope is in the sign-ins of clients up
// to 0.1.9, until they are signed in again (LoginSession). cli.machine_add lets
// a person whose key the service holds add a machine (aweb-aeie).
func checkScopes(scopes []string) error {
	sort.Strings(scopes)
	allowed := map[string]bool{"cli.agent_invite": true, "cli.machine_add": true, "cli.org_create": true, "cli.person_bind": true, "cli.team_accept": true, "cli.team_read": true, retiredScope: true}
	for i, scope := range scopes {
		if !allowed[scope] || (i > 0 && scope == scopes[i-1]) {
			return fmt.Errorf("unsupported or repeated hosted CLI scope %q", scope)
		}
	}
	return nil
}

// retainedScopes checks the retained scope selection against the open
// request: no request takes the retained selection, and an explicit one must
// equal it.
func (p *Profile) retainedScopes(requested bool) error {
	if !requested {
		if err := checkScopes(p.state.Scopes); err != nil {
			return fmt.Errorf("the retained scope selection is invalid; restore the original state: %w", err)
		}
		p.options.Scopes = append([]string(nil), p.state.Scopes...)
	}
	if !sameScopes(p.state.Scopes, p.options.Scopes) {
		return fmt.Errorf("this pending sign-in retains another scope selection; resume its original scopes")
	}
	return nil
}

// loadState decodes the retained login.json, refusing unknown members.
func (p *Profile) loadState(raw []byte) error {
	if err := orgcreate.CheckProtectedPath(filepath.Join(p.options.Home, "login.json"), false); err != nil {
		return err
	}
	decoded, err := decodeState(raw)
	if err != nil {
		return err
	}
	p.state = decoded
	return nil
}

// decodeState decodes a retained login.json as loadState accepts it: one
// JSON object, with no member it does not know.
func decodeState(raw []byte) (*state, error) {
	if _, err := awid.DecodeJSONObject(raw); err != nil {
		return nil, fmt.Errorf("retained founder sign-in is malformed: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	decoder.DisallowUnknownFields()
	s := &state{}
	if err := decoder.Decode(s); err != nil {
		return nil, err
	}
	s.fromFile()
	return s, nil
}
func sameScopes(a, b []string) bool {
	x := append([]string(nil), a...)
	y := append([]string(nil), b...)
	sort.Strings(x)
	sort.Strings(y)
	return strings.Join(x, " ") == strings.Join(y, " ")
}
func (p *Profile) do(ctx context.Context, method, path string, body any, withID bool, out any) error {
	req, err := p.signedRequest(ctx, method, path, body, withID)
	if err != nil {
		return err
	}
	client := p.options.Client
	if client == nil {
		client = awid.NewNoRedirectClient()
	}
	response, err := awid.DoNoRedirectWithTimeout(client, req, awid.APITimeout())
	if err != nil {
		return p.unanswered(ctx, err)
	}
	defer response.Body.Close()
	data, err := p.answered(response)
	if err != nil || out == nil {
		return err
	}
	if _, err := awid.DecodeJSONObject(data); err != nil {
		return fmt.Errorf("invalid hosted founder answer: %w", err)
	}
	return json.Unmarshal(data, out)
}

// signedRequest is the session's request, signed with its key; withID names
// the person's ID in it.
func (p *Profile) signedRequest(ctx context.Context, method, path string, body any, withID bool) (*http.Request, error) {
	if p.unlock == nil {
		return nil, fmt.Errorf("the hosted-person command has ended")
	}
	if !strings.HasPrefix(path, "/api/v1/cli/") || strings.HasPrefix(path, "//") {
		return nil, fmt.Errorf("invalid hosted founder operation path")
	}
	var raw []byte
	var err error
	if body != nil {
		raw, err = json.Marshal(body)
		if err != nil {
			return nil, err
		}
	}
	target, err := url.Parse(p.state.Origin + path)
	if err != nil {
		return nil, err
	}
	id := ""
	if withID {
		id = p.state.ID
	}
	stamp := time.Now().UTC().Format(time.RFC3339)
	var did, sig, payload string
	if p.sign != nil {
		did = p.state.Key
		sig, payload, err = awid.SignRequestCredentialWithSigner(did, p.sign, method, target, "did_aw", id, stamp, raw, nil, "hosted session request "+method+" "+path)
	} else {
		did, sig, payload, err = awid.SignRequestCredential(p.key, method, target, "did_aw", id, stamp, raw, nil)
	}
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, target.String(), bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "DIDKey "+did+" "+sig)
	req.Header.Set(awid.HeaderRequestTimestamp, stamp)
	req.Header.Set(awid.HeaderSignedPayload, base64.RawURLEncoding.EncodeToString([]byte(payload)))
	if id != "" {
		req.Header.Set(awid.HeaderIdentityID, id)
		if p.state.Chain != nil {
			header, e := awid.EncodeIDChainHeader(p.state.Chain)
			if e != nil {
				return nil, e
			}
			req.Header.Set(awid.HeaderIDChain, header)
		}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	return req, nil
}

// unanswered says why a request got no answer.
func (p *Profile) unanswered(ctx context.Context, err error) error {
	// The command's own wait running out is not the connection's fault
	// (the first-run analysis, T4b).
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return &unreachable{text: "This command stopped waiting before aweb answered (its --timeout ran out), so it did not finish. Run the same command again.", err: err}
	}
	return &unreachable{text: fmt.Sprintf("aweb could not reach %s. Check your connection, then run the same command again.\nDetail: %v", p.state.Origin, err), err: err}
}

// answered reads response whole: what the service answered, or its refusal.
func (p *Profile) answered(response *http.Response) ([]byte, error) {
	data, err := awid.ReadAllBounded(response.Body, awid.MaxResponseSize)
	if err != nil {
		return nil, err
	}
	if response.StatusCode >= 200 && response.StatusCode < 300 {
		return data, nil
	}
	var problem struct {
		Code       string `json:"code"`
		ApproveURL string `json:"approve_url"`
	}
	_ = json.Unmarshal(data, &problem)
	if !serviceCode.MatchString(problem.Code) {
		problem.Code = "request_refused"
	}
	return nil, &Error{Status: response.StatusCode, Code: awid.SanitizeErrorText(problem.Code), Login: p.login(), Again: p.options.Again, RetryAfter: response.Header.Get("Retry-After"), ApproveURL: p.ownPage(problem.ApproveURL)}
}

// ownPage is page when it is one at the service's own origin, as a person can
// open it from a terminal, and empty for anything else.
func (p *Profile) ownPage(page string) string {
	parsed, err := url.Parse(page)
	if err != nil || parsed.User != nil || !awid.SameRegistryOrigin(parsed.Scheme+"://"+parsed.Host, p.state.Origin) {
		return ""
	}
	return awid.SanitizeErrorText(parsed.String())
}

func (p *Profile) accept(answer sessionAnswer) error {
	s := answer.Session
	expires, e := time.Parse(time.RFC3339Nano, s.ExpiresAt)
	idle, f := time.Parse(time.RFC3339Nano, s.IdleExpiresAt)
	if !sessionToken.MatchString(s.ID) || !uuid.MatchString(s.AccountID) || !awid.SameRegistryOrigin(s.Audience, p.state.Origin) || !sameScopes(s.Scopes, p.state.Scopes) || e != nil || f != nil || !expires.After(time.Now()) || !idle.After(time.Now()) {
		return refusal("session_binding_invalid", "The hosted session does not match this original origin, scope or live attempt; resume the original sign-in.")
	}
	anchor := p.state.AccountID
	if anchor == "" && p.state.Session != nil {
		anchor = p.state.Session.AccountID
	}
	if anchor != "" && anchor != s.AccountID {
		return refusal("account_binding_conflict", "The retained account changed; no identity was replaced. Resume the original account.")
	}
	if person := answer.Person; person != nil {
		if !strings.HasPrefix(person.ID, "did:aw:") || !strings.HasPrefix(person.Key, "did:key:") || !awid.IDCertificateDomain(person.Domain) {
			return refusal("person_binding_conflict", "The service named a person with no valid identity or domain; nothing was selected.")
		}
		switch person.Custody {
		case CustodyService:
			// The account's person is one whose key the service holds: this
			// sign-in's own key binds nothing, and the person is read at
			// their registry before they are selected (current).
			if p.state.Registered || len(p.state.Response) > 0 || (p.state.Person != nil && (p.state.Person.ID != person.ID || p.state.Person.Custody != CustodyService)) {
				return refusal("person_binding_conflict", "This session now names another person than the one who signed in; nothing was replaced.")
			}
			// An ID asked for here that no organisation issued will not be:
			// the account has its person.
			if err := p.forgetFounderRequest(); err != nil {
				return err
			}
		case CustodySelf:
			// The person this sign-in's key became at its first organisation.
			if person.ID != p.state.ID || person.Key != p.state.Key || person.Domain != p.state.Domain {
				return refusal("person_binding_conflict", keptElsewhere)
			}
		default:
			return refusal("person_binding_conflict", "The service did not say who holds this person's key; nothing was selected.")
		}
		if p.state.Domain != "" && p.state.Domain != person.Domain {
			return refusal("person_binding_conflict", "This session names a person under another domain than this sign-in's; nothing was replaced.")
		}
		p.state.Domain = person.Domain
	} else if p.state.Person != nil && p.state.Person.Custody == CustodyService {
		// The account no longer has the person whose key the service held.
		p.state.Domain = ""
	}
	p.state.Session = &s
	p.state.AccountID = s.AccountID
	p.state.Person = answer.Person
	return p.save()
}

// login is this sign-in's exact aweb auth login command: its email, and its
// service, home and registry where they are not what the command assumes,
// each quoted, so a refusal's command reopens this sign-in and no other.
func (p *Profile) login() string {
	return personlocal.Selection{Kind: "hosted", Address: p.state.Address, Origin: p.state.Origin, Home: p.options.Home, Registry: p.state.Registry}.Command("login")
}

// rerun ends a refusal of this sign-in with how to sign in again.
func (p *Profile) rerun(lead, after string) string {
	return rerun(p.login(), p.options.Again, lead, after)
}

// needsATerminal is what a sign-in says when the emailed code cannot be
// typed where it runs (the first-run analysis, J6): one text for every way
// there is no terminal to type it at.
func (p *Profile) needsATerminal() error {
	return &Error{Status: 202, Code: "sign_in_pending", Message: "aweb needs you to type the emailed code at a terminal. " + p.rerun("Open a terminal and run", "")}
}

// LoginSession proves the email account only. The caller must finish original
// subject registration and current verification before reporting login success.
func (p *Profile) LoginSession(ctx context.Context, readCode func(context.Context) (string, error)) error {
	if p.state.Session != nil {
		if !sessionToken.MatchString(p.state.Session.ID) {
			return fmt.Errorf("retained session ID is invalid")
		}
		var current sessionAnswer
		err := p.do(ctx, http.MethodGet, "/api/v1/cli/sessions/"+p.state.Session.ID, nil, false, &current)
		if err == nil {
			return p.accept(current)
		}
		if !isCode(err, "session_gone") {
			return err
		}
		p.state.Session = nil
		if err := p.save(); err != nil {
			return err
		}
	}
	resumed := false
	// permissions is what the service says this sign-in allows, for the
	// person to read before they type the code.
	var permissions *[]string
	if p.state.AttemptID != "" {
		if !sessionToken.MatchString(p.state.AttemptID) {
			return fmt.Errorf("retained sign-in attempt ID is invalid")
		}
		var answer struct {
			State     string  `json:"state"`
			ExpiresAt string  `json:"expires_at"`
			Session   Session `json:"session"`
			Person    *Person `json:"person"`
			// Permissions is the start's, while the attempt is pending.
			Permissions *[]string `json:"permissions"`
		}
		err := p.do(ctx, http.MethodGet, "/api/v1/cli/sign-in/attempts/"+p.state.AttemptID, nil, false, &answer)
		if err == nil {
			switch answer.State {
			case "completed":
				return p.accept(sessionAnswer{answer.Session, answer.Person})
			case "pending":
				resumed, permissions = true, answer.Permissions
				if answer.ExpiresAt != "" {
					p.state.AttemptExpires = answer.ExpiresAt
				}
			default:
				return fmt.Errorf("unrecognised retained sign-in status")
			}
		} else if isCode(err, "expired") || isCode(err, "consumed") {
			p.state.AttemptID = ""
			if err := p.save(); err != nil {
				return err
			}
		} else {
			return err
		}
	}
	if p.state.AttemptID == "" {
		if slices.Contains(p.state.Scopes, retiredScope) {
			p.state.Scopes = strings.Fields(DefaultScope)
			p.options.Scopes = p.state.Scopes
		}
		var start struct {
			ID           string  `json:"attempt_id"`
			ExpiresAt    string  `json:"expires_at"`
			Digits       int     `json:"code_digits"`
			IssuerDomain *string `json:"issuer_domain"`
			// Permissions says, one string for each, what the asked scopes
			// allow that the person should read.
			Permissions *[]string `json:"permissions"`
		}
		body := map[string]any{"address": p.state.Address, "scopes": p.state.Scopes}
		if err := nameComputer(p.options.Show, body); err != nil {
			return err
		}
		if err := p.do(ctx, http.MethodPost, "/api/v1/cli/sign-in/start", body, false, &start); err != nil {
			return err
		}
		expires, err := time.Parse(time.RFC3339Nano, start.ExpiresAt)
		if !sessionToken.MatchString(start.ID) || start.Digits != 8 || err != nil || !expires.After(time.Now()) {
			return fmt.Errorf("the sign-in start answer has invalid attempt bounds")
		}
		if p.state.Subject == nil {
			if err := p.learnIssuerDomain(start.IssuerDomain); err != nil {
				return err
			}
		}
		permissions = start.Permissions
		p.state.AttemptID = start.ID
		p.state.AttemptExpires = start.ExpiresAt
		if err := p.save(); err != nil {
			return err
		}
	}
	if err := p.checkPermissions(permissions); err != nil {
		return err
	}
	if readCode == nil {
		return p.needsATerminal()
	}
	if err := p.showSignIn(permissions); err != nil {
		return err
	}
	if err := p.showCode(resumed, time.Now()); err != nil {
		return err
	}
	{
		code, err := readCode(ctx)
		if errors.Is(err, ErrNoTerminal) {
			return p.needsATerminal()
		}
		if errors.Is(err, context.DeadlineExceeded) {
			// No code came before the command stopped waiting; the attempt
			// is kept, so a rerun asks for it again.
			return refusal("sign_in_out_of_time", "No code was entered before this command stopped waiting. Signing in again asks for the code from the email again while that code is valid, or requests a new one. "+p.rerun("Run", ""))
		}
		if err != nil {
			return err
		}
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			// A code was read after the command stopped waiting; the attempt
			// is kept, so a rerun asks for it again.
			return refusal("sign_in_out_of_time", "The code was entered after this command stopped waiting, so it was not sent. Signing in again asks for the code from the email again while that code is valid, or requests a new one. "+p.rerun("Run", ""))
		}
		code = strings.TrimSpace(code)
		if !signInCode.MatchString(code) {
			return refusal("sign_in_code_malformed", "That is not an 8-digit code. "+p.rerun("Check the email, then run", ""))
		}
		var answer sessionAnswer
		err = p.do(ctx, http.MethodPost, "/api/v1/cli/sign-in/complete", map[string]any{"attempt_id": p.state.AttemptID, "code": code}, false, &answer)
		code = ""
		if err != nil {
			return err
		}
		return p.accept(answer)
	}
}

// learnIssuerDomain records named, the domain under which the service makes
// organisations, each of which issues its people's IDs. A sign-in that
// already holds one accepts only the same. The service's answer only chooses
// the domain; an organisation's _awid record and the chain it issues are
// still verified as that organisation's.
func (p *Profile) learnIssuerDomain(named *string) error {
	if named == nil || *named == "" {
		return refusal("issuer_domain_unavailable", "The service names no domain it makes organizations under, so it cannot sign this person in; the code was not asked for.")
	}
	domain := *named
	if !awid.IDCertificateDomain(domain) || !strings.Contains(domain, ".") {
		return refusal("issuer_domain_invalid", "The service's issuer domain is not a canonical domain name; the code was not asked for.")
	}
	if p.state.IssuerDomain != "" && p.state.IssuerDomain != domain {
		return refusal("issuer_domain_changed", "The service now makes organizations under another domain than this sign-in's original one; nothing was replaced.")
	}
	p.state.IssuerDomain = domain
	return nil
}

// maxPermission is the longest line of what a sign-in allows, in characters.
const maxPermission = 200

// checkPermissions checks what the service says this sign-in allows, before
// the person is asked for the code. The words are the service's, the same as
// in its email, and this client has none of its own: a line that is not
// plain text of one line is refused, and so is a sign-in that asks for one of
// toldScopes when the service says nothing, since the person would allow it
// unread.
func (p *Profile) checkPermissions(permissions *[]string) error {
	if permissions == nil || len(*permissions) == 0 {
		if slices.ContainsFunc(p.state.Scopes, func(scope string) bool { return slices.Contains(toldScopes, scope) }) {
			return refusal("permissions_unsaid", "The service did not say what this sign-in allows, so the code was not asked for and you are not signed in.")
		}
		return nil
	}
	for _, line := range *permissions {
		if strings.TrimSpace(line) == "" || !utf8.ValidString(line) || utf8.RuneCountInString(line) > maxPermission || strings.ContainsFunc(line, func(r rune) bool { return !unicode.IsPrint(r) }) {
			return refusal("permissions_invalid", "What the service says this sign-in allows cannot be shown, so the code was not asked for and you are not signed in.")
		}
	}
	return nil
}

// showSignIn shows the person, before the code is asked for, the domain
// their organizations are made under, for a sign-in that may make one, and
// what the service says the sign-in allows.
func (p *Profile) showSignIn(permissions *[]string) error {
	show := p.options.Show
	if show == nil {
		show = os.Stderr
	}
	text := ""
	if p.state.Subject == nil {
		text = fmt.Sprintf("Signing in at %s: organizations you make there are under %s.\n", p.state.Origin, p.state.IssuerDomain)
	}
	if permissions != nil {
		for _, line := range *permissions {
			text += line + "\n"
		}
	}
	_, err := io.WriteString(show, text)
	return err
}

// showCode says where the code is and what to do when none comes, the same
// to everybody: whether an email went out is not known here. While an
// attempt lasts the service makes no other, so it names when it ends.
func (p *Profile) showCode(resumed bool, now time.Time) error {
	show := p.options.Show
	if show == nil {
		show = os.Stderr
	}
	text := fmt.Sprintf("Check %s for your sign-in code.\n", p.state.Address)
	if resumed {
		text = fmt.Sprintf("You're continuing your earlier sign-in for %s. No new code was requested.\n", p.state.Address)
	}
	text += "If no code arrives, check your spam folder and wait a few minutes.\n"
	if ends, err := time.Parse(time.RFC3339Nano, p.state.AttemptExpires); err == nil {
		text += "To request another code, run this command again after " + strings.TrimSuffix(clockTime(ends, now), ".") + ".\n"
	}
	_, err := io.WriteString(show, text)
	return err
}

// clockTime is at on this computer's clock, to the next full minute, so that
// who waits for it is not early, with the day where it is not today.
func clockTime(at, now time.Time) string {
	at, now = at.Local(), now.Local()
	if whole := at.Truncate(time.Minute); !whole.Equal(at) {
		at = whole.Add(time.Minute)
	}
	said := at.Format("3:04 ") + map[bool]string{true: "a.m.", false: "p.m."}[at.Hour() < 12]
	if at.YearDay() != now.YearDay() || at.Year() != now.Year() {
		said += at.Format(" on Monday, January 2")
	}
	return said
}
func (p *Profile) Logout(ctx context.Context) error {
	if p.state.Session == nil {
		return nil
	}
	if !sessionToken.MatchString(p.state.Session.ID) {
		return fmt.Errorf("retained session ID is invalid")
	}
	if err := p.do(ctx, http.MethodDelete, "/api/v1/cli/sessions/"+p.state.Session.ID, nil, false, nil); err != nil && !isCode(err, "session_gone") && !isCode(err, "consumed") {
		return err
	}
	p.state.Session = nil
	return p.save()
}

// CustodySelf marks a person whose key this sign-in holds.
const CustodySelf = "self"

// refresh reads the live session, and what the service says of its person.
func (p *Profile) refresh(ctx context.Context) error {
	path, err := p.sessionPath("")
	if err != nil {
		return err
	}
	var current sessionAnswer
	if err := p.do(ctx, http.MethodGet, path, nil, false, &current); err != nil {
		return err
	}
	return p.accept(current)
}

// result is the sign-in's answer: the person the account has, with status,
// or the account alone.
func (p *Profile) result(status string) IdentityResult {
	out := IdentityResult{Status: status, Registry: p.state.Registry, CreationGrade: "unproved"}
	if person := p.state.Person; person != nil {
		out.ID, out.Key, out.Domain = person.ID, person.Key, person.Domain
	}
	return out
}

// StatusAccount is the status of a live sign-in whose account has no ID yet:
// the ID comes with the person's first organisation.
const StatusAccount = "signed_in"

// Status requires a live account session and, for an account with a person,
// independent current registration: neither a cached person field nor a
// stored receipt is success. An account with no ID yet is StatusAccount.
func (p *Profile) Status(ctx context.Context) (IdentityResult, error) {
	if err := p.refresh(ctx); err != nil {
		return p.result("pending"), err
	}
	if err := p.bindOwn(ctx); err != nil {
		return p.result("pending"), err
	}
	return p.current(ctx)
}

// bindOwn says to a live session that names no person who this sign-in's
// key is: the registered ID its first organisation issued. A new session of
// the account names nobody until then. It does nothing for a sign-in with no
// registered ID, or a session that names its person.
func (p *Profile) bindOwn(ctx context.Context) error {
	if !p.state.Registered || p.state.Person != nil {
		return nil
	}
	path, err := p.sessionPath("/person/bind")
	if err != nil {
		return err
	}
	var bound struct {
		Person Person `json:"person"`
	}
	if err := p.do(ctx, http.MethodPost, path, map[string]any{}, true, &bound); err != nil {
		return err
	}
	if bound.Person.ID != p.state.ID || bound.Person.Key != p.state.Key {
		return refusal("person_binding_conflict", "The account bind named another person; nothing was reported bound.")
	}
	return p.refresh(ctx)
}

// current checks the person the retained session names at their registry.
func (p *Profile) current(ctx context.Context) (IdentityResult, error) {
	out := p.result("pending")
	switch held := p.Held(); {
	case held != nil:
		c, _, err := p.registry(ctx)
		if err != nil {
			return out, err
		}
		key, err := c.ResolveKeyAt(ctx, p.state.Registry, held.ID)
		if err != nil {
			return out, err
		}
		if key.DIDAW != held.ID || key.CurrentDIDKey != held.Key {
			return out, refusal("person_binding_conflict", "The service names a person whose key at their registry is not the one it holds; nothing was selected.")
		}
	case p.state.Person != nil:
		if err := p.CurrentIdentity(ctx); err != nil {
			return out, err
		}
	default:
		out.Status = StatusAccount
		return out, nil
	}
	out.Status = "registered"
	return out, nil
}

// OpenExisting never creates custody for status, logout or a selected-person
// action. Missing local state is a recovery limitation, not a new identity.
func OpenExisting(o Options) (*Profile, error) {
	origin := o.Origin
	if origin == "" {
		origin = DefaultOrigin
	}
	var err error
	origin, err = awid.CanonicalRegistryServerOrigin(origin)
	if err != nil {
		return nil, err
	}
	derived := o.Home == ""
	if derived {
		o.Home, err = ProfileHome(origin, o.Address)
		if err != nil {
			return nil, err
		}
	}
	o.Home, err = filepath.Abs(o.Home)
	if err != nil {
		return nil, err
	}
	if err := orgcreate.CheckProtectedPath(o.Home, true); err != nil {
		// The home made from the address is absent: nobody signed in with
		// it here (aweb-aehv). A home named by --auth-home keeps its error.
		if derived && errors.Is(err, fs.ErrNotExist) {
			return nil, NotSignedInHere{Address: strings.TrimSpace(o.Address)}
		}
		return nil, err
	}
	if err := orgcreate.CheckProtectedPath(filepath.Join(o.Home, "login.json"), false); err != nil {
		return nil, err
	}
	return Open(o)
}

// NotSignedInHere is OpenExisting's refusal of an address with no sign-in
// kept on this machine: it says so, and names the command that lists the
// people who have signed in here (aweb-aehv).
type NotSignedInHere struct{ Address string }

func (e NotSignedInHere) Error() string {
	return "Nobody has signed in on this machine as " + e.Address + ". To see who has, run:\n\n  aweb auth list"
}
