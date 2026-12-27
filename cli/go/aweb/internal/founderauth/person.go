package founderauth

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/registryselection"
)

type IdentityResult struct {
	Status        string                         `json:"status"`
	ID            string                         `json:"did_aw"`
	Key           string                         `json:"did_key"`
	Domain        string                         `json:"domain"`
	Registry      string                         `json:"registry_origin"`
	CreationGrade string                         `json:"creation_grade"`
	Selection     *personlocal.SelectionAdvisory `json:"selection,omitempty"`
	// Next is the commands that give the person's organisations a directory
	// on this computer, one a line, after a sign-in that found any without.
	Next string `json:"next,omitempty"`
}

func (p *Profile) sessionPath(tail string) (string, error) {
	if p.state.Session == nil || !sessionToken.MatchString(p.state.Session.ID) {
		if p.state.Address == "" {
			return "", refusal("signed_out", "You're signed out. Replace EMAIL with your email address and run:\n\n  "+p.login())
		}
		return "", refusal("signed_out", "You're signed out. To sign in again, run:\n\n  "+p.login())
	}
	return "/api/v1/cli/sessions/" + p.state.Session.ID + tail, nil
}

// registry checks the _awid record of the person's domain against the pinned
// registry, every time, and returns the command's reader of that registry.
func (p *Profile) registry(ctx context.Context) (*awid.RegistryClient, *awid.IDStatusClient, error) {
	if p.state.Domain == "" {
		return nil, nil, &personlocal.NoIDError{Address: p.state.Address}
	}
	authority, err := registryselection.CheckPin(ctx, p.options.Resolver, p.state.Domain, p.state.Registry)
	if err != nil {
		return nil, nil, err
	}
	c, status, err := p.reader()
	if err != nil {
		return nil, nil, err
	}
	// Inherited DNS must resolve through the actual delegated-child owner.
	if _, err := c.IDNamespaceController(ctx, p.state.Domain, p.state.Registry, authority); err != nil {
		return nil, nil, err
	}
	return c, status, nil
}

// forgetStatus drops what the command has read, so the next check reads the
// registry after a write of its own.
func (p *Profile) forgetStatus() {
	p.readerMu.Lock()
	defer p.readerMu.Unlock()
	p.client, p.status = nil, nil
}

func (p *Profile) reader() (*awid.RegistryClient, *awid.IDStatusClient, error) {
	p.readerMu.Lock()
	defer p.readerMu.Unlock()
	if p.status != nil {
		return p.client, p.status, nil
	}
	c := p.options.RegistryClient
	if c == nil {
		c = awid.NewAWIDRegistryClient(nil, p.options.Resolver)
	}
	if err := c.TrustRegistryOrigin(p.state.Registry); err != nil {
		return nil, nil, err
	}
	status := awid.NewIDStatusClient(c, p.options.Resolver)
	status.Authority = func(ctx context.Context, domain string) (awid.DomainAuthority, error) {
		if domain != p.state.Domain {
			return awid.DomainAuthority{}, fmt.Errorf("unexpected identity namespace")
		}
		return registryselection.CheckPin(ctx, p.options.Resolver, domain, p.state.Registry)
	}
	status.Route = func(ctx context.Context, domain string) (string, error) {
		if _, err := status.Authority(ctx, domain); err != nil {
			return "", err
		}
		return p.state.Registry, nil
	}
	p.client, p.status = c, status
	return c, status, nil
}

// checkRequest is the retained request for this sign-in's own ID: the one an
// organisation issues, the first it founds or one that invited it, for this key, under that organisation.
func (p *Profile) checkRequest() (awid.IDCertificateRequestView, error) {
	r, err := awid.DecodeIDCertificateRequest(p.state.Request)
	if err != nil {
		return r, err
	}
	if p.state.Domain == "" || r.ID() != p.state.ID || r.SubjectKey() != p.state.Key || r.Domain() != p.state.Domain || r.Kind() != awid.IDCertificateKindHuman || r.Operation() != awid.IDCertificateRequestIssue || !uuid.MatchString(r.InvitationID()) || r.Parent().Kind() != awid.IDParentKindNamespace || r.Parent().ID() != p.state.Domain {
		return r, refusal("request_binding_conflict", "The request this machine keeps for your ID is for another key or organization than this sign-in's; nothing was changed.")
	}
	return r, nil
}

// founderRequest is ownRequest for domain, the first organisation this
// sign-in founds: no invitation is behind it, so it names a new one.
func (p *Profile) founderRequest(ctx context.Context, domain string) error {
	if len(p.state.Request) > 0 {
		if err := p.foundingElsewhere(domain); err != nil {
			return err
		}
		_, err := p.checkRequest()
		return err
	}
	invitation, err := awid.GenerateUUID4()
	if err != nil {
		return err
	}
	return p.ownRequest(ctx, domain, invitation)
}

// ownRequest makes, once, the request for this sign-in's own ID under
// domain and invitation: the person's ID is issued by that organisation's
// root, for the key this sign-in made. Every retry sends the same bytes. One
// for another invitation of the same organisation replaces a request that
// was not answered.
func (p *Profile) ownRequest(ctx context.Context, domain, invitation string) error {
	if err := p.foundingElsewhere(domain); err != nil {
		return err
	}
	if len(p.state.Request) > 0 {
		request, err := p.checkRequest()
		if err != nil || request.InvitationID() == invitation || len(p.state.Response) > 0 {
			return err
		}
	} else if p.options.OwnKey != nil {
		if err := p.options.OwnKey(ctx); err != nil {
			return err
		}
	}
	requestID, err := awid.GenerateUUID4()
	if err != nil {
		return err
	}
	raw, err := awid.SignIDCertificateRequest(map[string]any{"v": 1, "type": "aweb.id-certificate-request", "request_id": requestID, "operation": "issue", "id": p.state.ID, "domain": domain, "parent": map[string]any{"kind": "namespace", "id": domain}, "kind": "human", "subject_key": p.state.Key, "invitation_id": invitation, "old_certificate": nil}, awid.KeySigner(p.key))
	if err != nil {
		return err
	}
	p.state.Domain, p.state.Request = domain, raw
	return p.save()
}

// foundingElsewhere refuses domain while another organisation is issuing
// this sign-in's ID: one request, for one organisation, is kept. The code is
// the service's for the same refusal.
func (p *Profile) foundingElsewhere(domain string) error {
	if p.state.Domain == "" || p.state.Domain == domain {
		return nil
	}
	return refusal("founding_another_organisation", "Your ID is being issued by "+p.state.Domain+". Finish that first, with the command you ran for it.")
}

// forgetFounderRequest drops the request for an ID that no organisation
// accepted, so the person can make their first organisation under another
// name, or take their ID from another invitation.
func (p *Profile) forgetFounderRequest() error {
	if p.state.Registered || len(p.state.Response) > 0 || p.state.Person != nil {
		return nil
	}
	p.state.Domain, p.state.Request = "", nil
	return p.save()
}

// acceptResponse retains raw, the issuer's response to the original request.
func (p *Profile) acceptResponse(raw []byte) error {
	if err := p.checkResponse(raw); err != nil {
		return err
	}
	p.state.Response = append([]byte(nil), raw...)
	// Save exact bytes before registration or a completion claim.
	return p.save()
}

// checkResponse checks that raw is the response to the original request, and
// the retained one when there is one, and takes its chain.
func (p *Profile) checkResponse(raw []byte) error {
	request, err := p.checkRequest()
	if err != nil {
		return err
	}
	response, err := awid.DecodeIDCertificateResponse(raw)
	if err != nil {
		return err
	}
	leaf := response.Chain().Leaf()
	if response.RequestID() != request.RequestID() || leaf.ID() != p.state.ID || leaf.Domain() != p.state.Domain || leaf.Kind() != awid.IDCertificateKindHuman || leaf.Parent().Kind() != awid.IDParentKindNamespace || leaf.Parent().ID() != p.state.Domain || len(response.Chain().SignedCertificates()) != 1 {
		return refusal("response_binding_conflict", "The service's answer does not match the request this machine made for your ID, so it was not used. Run the same command again.")
	}
	if len(p.state.Response) > 0 && string(raw) != string(p.state.Response) {
		return refusal("response_bytes_conflict", "The issuer returned different bytes for the original request; no replacement was made. Ask the issuer to recover its original response.")
	}
	p.state.Chain = response.Chain().Bundle()
	return nil
}

var errNoRetainedApproval = errors.New("what issued this ID is not kept on this machine: it is in the sign-in directory its organization was made from")

// CurrentIdentity never accepts an import receipt, account session or saved
// success bit as evidence of current registration.
func (p *Profile) CurrentIdentity(ctx context.Context) error {
	if len(p.state.Response) == 0 {
		return errNoRetainedApproval
	}
	if err := p.checkResponse(p.state.Response); err != nil {
		return err
	}
	_, status, err := p.registry(ctx)
	if err != nil {
		return err
	}
	return p.registered(ctx, status)
}
func (p *Profile) registered(ctx context.Context, status *awid.IDStatusClient) error {
	return personlocal.CheckCurrent(ctx, status, p.state.ID, p.state.Key, p.state.Domain, p.state.Chain)
}

// registerFounder registers this sign-in's own ID from raw, the response of
// the organisation that issues it to the original request: the response is retained
// and verified against the request and the organisation's controller, the
// subject registers its own key and certificate, and current registration
// is read back. It is safe to run again. It grants no team membership.
func (p *Profile) registerFounder(ctx context.Context, raw []byte) error {
	if err := p.requireOwnedKey(); err != nil {
		return err
	}
	if err := p.acceptResponse(raw); err != nil {
		return err
	}
	c, status, err := p.registry(ctx)
	if err != nil {
		return err
	}
	domain := p.state.Domain
	err = p.registered(ctx, status)
	if errors.Is(err, personlocal.ErrUnregistered) {
		if p.state.Registered {
			return fmt.Errorf("the previously registered original is no longer current; no replacement was attempted")
		}
		request, e := p.checkRequest()
		if e != nil {
			return e
		}
		subject := awid.IDChainSubject{ID: p.state.ID, DIDKey: p.state.Key}
		evidence := status.IDChainEvidence(ctx, p.state.Chain, subject, domain)
		imported, e := awid.ImportIDCertificateResponse(request.Signed(), p.state.Response, evidence, domain)
		if e != nil {
			return e
		}
		authority, e := registryselection.CheckPin(ctx, p.options.Resolver, domain, p.state.Registry)
		if e != nil {
			return e
		}
		controller, e := c.IDNamespaceController(ctx, domain, p.state.Registry, authority)
		if e != nil {
			return e
		}
		if e := awid.VerifyIDCertificate(imported.Certificate, controller); e != nil {
			return e
		}
		e = c.RegisterIdentitySigned(ctx, p.state.Registry, p.state.Key, p.state.ID, awid.KeySigner(p.key))
		var already *awid.AlreadyRegisteredError
		if errors.As(e, &already) && already.ExistingDIDKey == p.state.Key {
			e = nil
		}
		if e != nil {
			return e
		}
		invitation := request.InvitationID()
		receipt, e := c.RegisterIDCertificateAt(ctx, p.state.Registry, p.state.Chain, awid.KeySigner(p.key), nil, &invitation)
		if e != nil {
			return e
		}
		if p.state.Receipt == nil {
			p.state.Receipt = receipt
		}
		if e := p.save(); e != nil {
			return e
		}
		// Discard the pre-registration status cache before the final current read.
		p.forgetStatus()
		_, status, e = p.registry(ctx)
		if e != nil {
			return e
		}
		err = p.registered(ctx, status)
	}
	if err != nil {
		return err
	}
	if _, err := personlocal.Publish(p.state.ID, domain, p.state.Key, p.state.Registry, awconfig.HumanPathRequest, p.state.Chain, p.state.Receipt); err != nil {
		return err
	}
	// Last: a sign-in that is registered is not registered again, so its
	// person must already be recorded on this machine.
	p.state.Registered = true
	return p.save()
}

// Selection is who this sign-in signs in: the person whose key the service
// holds, the person its own key became at its first organisation, or, with
// neither ID nor domain, the account alone.
func (p *Profile) Selection() personlocal.Selection {
	return p.state.selection(p.Home())
}

func (s *state) selection(home string) personlocal.Selection {
	selection := personlocal.Selection{Version: 1, Kind: "hosted", Home: home, Origin: s.Origin, Address: s.Address, Registry: s.Registry}
	switch {
	case s.Person != nil && s.Person.Custody == CustodyService:
		selection.ID, selection.Domain = s.Person.ID, s.Domain
	case s.Registered:
		selection.ID, selection.Domain = s.ID, s.Domain
	}
	return selection
}

// Choose makes this sign-in the one in use on this machine, by an explicit
// command: its person is checked at their registry first, and an account
// with no ID yet is chosen as it is.
func (p *Profile) Choose(ctx context.Context) error {
	if err := p.requireOwnedKey(); err != nil {
		return err
	}
	if _, err := p.current(ctx); err != nil {
		return err
	}
	if p.state.Person != nil && p.Held() == nil {
		if _, err := personlocal.MatchRecord(p.ID(), p.state.Domain, p.Key(), p.state.Registry, p.state.Chain); err != nil {
			return err
		}
	}
	return personlocal.Choose(p.Selection())
}

const firstPoll = 2 * time.Second

// nextPoll is the wait after one of interval, while the service works. The
// service's own worker runs every five seconds, so a longer wait only delays
// the person.
func nextPoll(interval time.Duration) time.Duration {
	return min(interval*2, 5*time.Second)
}
