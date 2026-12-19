package founderauth

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/registryselection"
)

// Invitation selects an already-authorised issuer slot. It is not admission
// authority, independent human evidence or an invitation to a team.
type Invitation struct {
	ID     string `json:"invitation_id"`
	Parent struct {
		Kind string `json:"kind"`
		ID   string `json:"id"`
	} `json:"parent"`
	Domain    string `json:"domain"`
	Kind      string `json:"kind"`
	ExpiresAt string `json:"expires_at"`
}
type IdentityResult struct {
	Status        string                         `json:"status"`
	ID            string                         `json:"did_aw"`
	Key           string                         `json:"did_key"`
	Domain        string                         `json:"domain"`
	Registry      string                         `json:"registry_origin"`
	CreationGrade string                         `json:"creation_grade"`
	Selection     *personlocal.SelectionAdvisory `json:"selection,omitempty"`
}

func (p *Profile) sessionPath(tail string) (string, error) {
	if p.state.Session == nil || !sessionToken.MatchString(p.state.Session.ID) {
		return "", fmt.Errorf("sign in with ADDRESS before this operation")
	}
	return "/api/v1/cli/sessions/" + p.state.Session.ID + tail, nil
}

// registry checks the issuer domain's _awid record against the pinned
// registry, every time, and returns the command's reader of that registry.
func (p *Profile) registry(ctx context.Context) (*awid.RegistryClient, *awid.IDStatusClient, error) {
	authority, err := registryselection.CheckPin(ctx, p.options.Resolver, p.state.IssuerDomain, p.state.Registry)
	if err != nil {
		return nil, nil, err
	}
	c, status, err := p.reader()
	if err != nil {
		return nil, nil, err
	}
	// Inherited DNS must resolve through the actual delegated-child owner.
	if _, err := c.IDNamespaceController(ctx, p.state.IssuerDomain, p.state.Registry, authority); err != nil {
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
		if domain != p.state.IssuerDomain {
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
func (p *Profile) checkRequest() (awid.IDCertificateRequestView, error) {
	r, err := awid.DecodeIDCertificateRequest(p.state.Request)
	if err != nil {
		return r, err
	}
	i := p.state.Invitation
	if i == nil || r.ID() != p.state.ID || r.SubjectKey() != p.state.Key || r.Domain() != p.state.IssuerDomain || r.Kind() != awid.IDCertificateKindHuman || r.Operation() != awid.IDCertificateRequestIssue || r.InvitationID() != i.ID || r.Parent().Kind() != awid.IDParentKindNamespace || r.Parent().ID() != p.state.IssuerDomain {
		return r, refusal("request_binding_conflict", "The retained enrollment request differs from this account's original subject and invitation; restore its state.")
	}
	return r, nil
}

// prepareInvitation refreshes only the same fixed slot. The service alone
// decides whether its first-presentation deadline may move; this never changes
// the saved CSR, subject, invitation ID or a known accepted instruction.
func (p *Profile) prepareInvitation(ctx context.Context) error {
	path, err := p.sessionPath("/person/prepare")
	if err != nil {
		return err
	}
	var answer struct {
		Invitation Invitation `json:"invitation"`
		Registry   string     `json:"registry_origin"`
	}
	if err := p.do(ctx, http.MethodPost, path, map[string]any{}, false, &answer); err != nil {
		return err
	}
	i := answer.Invitation
	expires, e := time.Parse(time.RFC3339Nano, i.ExpiresAt)
	if !uuid.MatchString(i.ID) || (p.state.Invitation != nil && i.ID != p.state.Invitation.ID) || i.Domain != p.state.IssuerDomain || i.Kind != "human" || i.Parent.Kind != "namespace" || i.Parent.ID != p.state.IssuerDomain || !awid.SameRegistryOrigin(answer.Registry, p.state.Registry) || e != nil || !expires.After(time.Now()) {
		return refusal("invitation_binding_invalid", "The issuer returned a different or expired first-account invitation. Keep the original key and request; no replacement was accepted. Resume the original account or contact its issuer.")
	}
	p.state.Invitation = &i
	return p.save()
}

func (p *Profile) prepareRequest(ctx context.Context) error {
	if len(p.state.Request) > 0 {
		_, err := p.checkRequest()
		return err
	}
	if err := p.prepareInvitation(ctx); err != nil {
		return err
	}
	// Independently check trust before depositing the subject's proof. The
	// service cannot choose the client's registry pin or issuer domain.
	if _, _, err := p.registry(ctx); err != nil {
		return err
	}
	i := p.state.Invitation
	requestID, err := awid.GenerateUUID4()
	if err != nil {
		return err
	}
	raw, err := awid.SignIDCertificateRequest(map[string]any{"v": 1, "type": "aweb.id-certificate-request", "request_id": requestID, "operation": "issue", "id": p.state.ID, "domain": p.state.IssuerDomain, "parent": map[string]any{"kind": "namespace", "id": p.state.IssuerDomain}, "kind": "human", "subject_key": p.state.Key, "invitation_id": i.ID, "old_certificate": nil}, awid.KeySigner(p.key))
	if err != nil {
		return err
	}
	p.state.Request = raw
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
	if response.RequestID() != request.RequestID() || leaf.ID() != p.state.ID || leaf.Domain() != p.state.IssuerDomain || leaf.Kind() != awid.IDCertificateKindHuman || leaf.Parent().Kind() != awid.IDParentKindNamespace || leaf.Parent().ID() != p.state.IssuerDomain || len(response.Chain().SignedCertificates()) != 1 {
		return refusal("response_binding_conflict", "The response does not match the exact original enrollment request; restore the original request or ask the issuer for its exact response.")
	}
	if len(p.state.Response) > 0 && string(raw) != string(p.state.Response) {
		return refusal("response_bytes_conflict", "The issuer returned different bytes for the original request; no replacement was made. Ask the issuer to recover its original response.")
	}
	p.state.Chain = response.Chain().Bundle()
	return nil
}
func (p *Profile) collectResponse(ctx context.Context) error {
	if len(p.state.Response) > 0 {
		return p.acceptResponse(p.state.Response)
	}
	path, err := p.sessionPath("/person/issue")
	if err != nil {
		return err
	}
	var answer struct {
		Response string `json:"response_b64url"`
		State    string `json:"state"`
	}
	err = p.do(ctx, http.MethodGet, path, nil, false, &answer)
	var absent *Error
	firstPresentation := errors.As(err, &absent) && absent.Status == http.StatusNotFound && absent.Code == "not_issued" && p.state.IssueSession == ""
	if isCode(err, "not_issued") || (err == nil && answer.State == "pending" && p.state.IssueSession != p.SessionID()) {
		// A later live family of the SAME account/key explicitly resumes the
		// exact pending CSR. GET stays read-only; neither request nor ID changes.
		err = p.do(ctx, http.MethodPost, path, map[string]any{"request_b64url": base64.RawURLEncoding.EncodeToString(p.state.Request)}, false, &answer)
		var expired *Error
		if firstPresentation && errors.As(err, &expired) && expired.Status == http.StatusConflict && expired.Code == "invitation_expired" {
			// The local CSR may have been saved before a crash, without ever
			// reaching the issuer. Refresh that same unbound slot once, then
			// present exactly those original bytes once. Unknown/lost answers
			// and a known pending/accepted original never enter this path.
			if err := p.prepareInvitation(ctx); err != nil {
				return err
			}
			err = p.do(ctx, http.MethodPost, path, map[string]any{"request_b64url": base64.RawURLEncoding.EncodeToString(p.state.Request)}, false, &answer)
		}
		if err == nil {
			p.state.IssueSession = p.SessionID()
			if saveErr := p.save(); saveErr != nil {
				return saveErr
			}
		}
	}
	if err != nil {
		return err
	}
	if answer.State == "pending" && answer.Response == "" {
		return &Error{Status: http.StatusAccepted, Code: "issuance_pending", Message: "The issuer has retained this exact request and is still signing it."}
	}
	if answer.Response == "" {
		return refusal("issuer_response_invalid", "The issuer returned no original response or pending state; retain this request and ask the issuer to recover it.")
	}
	// The exchange owner explicitly caps request AND response files at this
	// shared bound (id_certificate_request.go).
	if len(answer.Response) > base64.RawURLEncoding.EncodedLen(awid.IDCertificateRequestMaxBytes) {
		return fmt.Errorf("issued response exceeds the original-byte bound")
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(answer.Response)
	if err != nil {
		return fmt.Errorf("issued response is not unpadded base64url: %w", err)
	}
	return p.acceptResponse(raw)
}

var errNoRetainedApproval = errors.New("the original person approval is not retained; resume login to recover it")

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
	return p.current(ctx, status)
}
func (p *Profile) current(ctx context.Context, status *awid.IDStatusClient) error {
	return personlocal.CheckCurrent(ctx, status, p.state.ID, p.state.Key, p.state.IssuerDomain, p.state.Chain)
}

// Enroll finishes the narrow first-account producer with original artifacts
// and subject-signed registration. It grants no team membership.
func (p *Profile) Enroll(ctx context.Context) (IdentityResult, error) {
	result := IdentityResult{Status: "pending", ID: p.state.ID, Key: p.state.Key, Domain: p.state.IssuerDomain, Registry: p.state.Registry, CreationGrade: "unproved"}
	if err := p.requireOwnedKey(); err != nil {
		return result, err
	}
	if err := p.prepareRequest(ctx); err != nil {
		return result, err
	}
	if _, _, err := p.registry(ctx); err != nil {
		return result, err
	}
	if err := p.collectResponse(ctx); err != nil {
		return result, err
	}
	c, status, err := p.registry(ctx)
	if err != nil {
		return result, err
	}
	err = p.current(ctx, status)
	if errors.Is(err, personlocal.ErrUnregistered) {
		if p.state.Registered {
			return result, fmt.Errorf("the previously registered original is no longer current; no replacement was attempted")
		}
		request, e := p.checkRequest()
		if e != nil {
			return result, e
		}
		subject := awid.IDChainSubject{ID: p.state.ID, DIDKey: p.state.Key}
		evidence := status.IDChainEvidence(ctx, p.state.Chain, subject, p.state.IssuerDomain)
		imported, e := awid.ImportIDCertificateResponse(request.Signed(), p.state.Response, evidence, p.state.IssuerDomain)
		if e != nil {
			return result, e
		}
		authority, e := registryselection.CheckPin(ctx, p.options.Resolver, p.state.IssuerDomain, p.state.Registry)
		if e != nil {
			return result, e
		}
		controller, e := c.IDNamespaceController(ctx, p.state.IssuerDomain, p.state.Registry, authority)
		if e != nil {
			return result, e
		}
		if e := awid.VerifyIDCertificate(imported.Certificate, controller); e != nil {
			return result, e
		}
		e = c.RegisterIdentitySigned(ctx, p.state.Registry, p.state.Key, p.state.ID, awid.KeySigner(p.key))
		var already *awid.AlreadyRegisteredError
		if errors.As(e, &already) && already.ExistingDIDKey == p.state.Key {
			e = nil
		}
		if e != nil {
			return result, e
		}
		invitation := request.InvitationID()
		receipt, e := c.RegisterIDCertificateAt(ctx, p.state.Registry, p.state.Chain, awid.KeySigner(p.key), nil, &invitation)
		if e != nil {
			return result, e
		}
		if p.state.Receipt == nil {
			p.state.Receipt = receipt
		}
		if e := p.save(); e != nil {
			return result, e
		}
		// Discard the pre-registration status cache before the final current read.
		p.forgetStatus()
		_, status, e = p.registry(ctx)
		if e != nil {
			return result, e
		}
		err = p.current(ctx, status)
	}
	if err != nil {
		return result, err
	}
	p.state.Registered = true
	if err := p.save(); err != nil {
		return result, err
	}
	path, err := p.sessionPath("/person/bind")
	if err != nil {
		return result, err
	}
	var bound struct {
		Person Person `json:"person"`
	}
	if err := p.do(ctx, http.MethodPost, path, map[string]any{}, true, &bound); err != nil {
		return result, err
	}
	if bound.Person.ID != p.state.ID || bound.Person.Key != p.state.Key {
		return result, fmt.Errorf("the account bind returned a different person; no login success was reported")
	}
	p.state.Person = &bound.Person
	if err := p.save(); err != nil {
		return result, err
	}
	if err := p.CurrentIdentity(ctx); err != nil {
		return result, err
	}
	if _, err := personlocal.Publish(p.state.ID, p.state.IssuerDomain, p.state.Key, p.state.Registry, awconfig.HumanPathRequest, p.state.Chain, p.state.Receipt); err != nil {
		return result, err
	}
	selection, err := personlocal.SelectForCompletion(p.Selection())
	if err != nil {
		return result, err
	}
	result.Status = "registered"
	result.Selection = selection
	return result, nil
}

func (p *Profile) Selection() personlocal.Selection {
	return personlocal.Selection{Version: 1, Kind: "hosted", ID: p.ID(), Home: p.Home(), Domain: p.state.IssuerDomain, Origin: p.state.Origin, Address: p.state.Address, Registry: p.state.Registry}
}

func (p *Profile) Choose(ctx context.Context) error {
	if err := p.requireOwnedKey(); err != nil {
		return err
	}
	if err := p.CurrentIdentity(ctx); err != nil {
		return err
	}
	if _, err := personlocal.MatchRecord(p.ID(), p.state.IssuerDomain, p.Key(), p.state.Registry, p.state.Chain); err != nil {
		return err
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

// WaitEnrollment polls only the explicitly accepted pending state. Unknown
// outcomes and refusals end the invocation; another call resumes the same CSR.
func (p *Profile) WaitEnrollment(ctx context.Context, waiting func()) (IdentityResult, error) {
	answer, err := p.Enroll(ctx)
	if !isCode(err, "issuance_pending") {
		return answer, err
	}
	if waiting != nil {
		waiting()
	}
	for interval := firstPoll; ; {
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			return answer, &Error{Status: 202, Code: "issuance_pending", Message: "The original issuance request remains pending; resume auth login ADDRESS with the same protected home."}
		case <-timer.C:
		}
		// Pending GETs acquire no DNS/registry evidence. Re-enter Enroll once
		// the original response arrives, to verify current issuance/registration.
		err := p.collectResponse(ctx)
		if err == nil {
			return p.Enroll(ctx)
		}
		if !isCode(err, "issuance_pending") {
			return answer, err
		}
		interval = nextPoll(interval)
	}
}
