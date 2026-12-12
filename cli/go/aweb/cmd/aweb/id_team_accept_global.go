package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/agentinvitation"
	"github.com/awebai/aw/aweb/internal/idexchange"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

type globalAcceptRequest struct {
	file, team, namespace, name, service, subject string
}

type globalHostedAccept struct {
	request  globalAcceptRequest
	team     seatBindingTeamFacts
	agent    verifiedPermanentAgent
	prepared idexchange.AdmissionSubject
	token    awid.HostedInvitationToken
}

type globalAcceptOutput struct {
	Status        string  `json:"status"`
	Reason        string  `json:"reason,omitempty"`
	TeamID        string  `json:"team_id"`
	SubjectID     string  `json:"subject_id"`
	InvitationID  string  `json:"invite_id"`
	AdmissionID   string  `json:"admission_id,omitempty"`
	CertificateID string  `json:"certificate_id,omitempty"`
	RetryAfter    *uint64 `json:"retry_after_seconds,omitempty"`
}

func executeGlobalHostedAccept(ctx context.Context, home standinghome.Home, request globalAcceptRequest, resolver awid.TXTResolver) (globalAcceptOutput, error) {
	teamID := awid.BuildTeamID(request.namespace, request.team)
	domain, team, err := awid.ParseTeamID(teamID)
	if err != nil || domain != request.namespace || team != request.team || team == "" || domain == "" {
		return globalAcceptOutput{}, usage("select the exact canonical --team and --namespace")
	}
	agent, err := verifyPermanentAgent(ctx, home, request.subject, request.service, resolver)
	if err != nil {
		return globalAcceptOutput{}, err
	}
	_, name, err := parseAddress(agent.self.record.Address)
	if err != nil || name != request.name {
		return globalAcceptOutput{}, usage("--name must be the registered agent address's exact name")
	}
	pin, err := standinghome.AdmissionRegistry(home, teamID)
	if err != nil {
		return globalAcceptOutput{}, err
	}
	facts, err := checkSeatBindingTeam(ctx, seatBindingTeam{ID: teamID, Namespace: domain, Name: team, RegistryURL: pin,
		APIBase: request.service, Admission: "hosted", ReaderHome: home.Root}, resolver)
	if err != nil {
		return globalAcceptOutput{}, err
	}
	token, err := readHostedSeatInvitation(request.file)
	if err != nil {
		return globalAcceptOutput{}, err
	}
	if !token.MatchesService(facts.APIBase) {
		return globalAcceptOutput{}, seatBindingMismatch("the invitation locator does not match the team's verified service")
	}
	prepared, err := permanentAdmissionPreparation(agent)
	if err != nil {
		return globalAcceptOutput{}, err
	}
	run := globalHostedAccept{request: request, agent: agent, team: facts, prepared: prepared, token: token}
	kept, err := run.original()
	if err != nil {
		return globalAcceptOutput{}, err
	}
	client, err := awid.NewWithIdentity(facts.APIBase, agent.self.key, agent.self.record.DID)
	if err != nil {
		return globalAcceptOutput{}, err
	}
	if kept == nil {
		kept, err = run.begin(ctx, client)
		if err != nil {
			return globalAcceptOutput{}, err
		}
	}
	return run.accept(ctx, client, kept)
}

func permanentAdmissionPreparation(agent verifiedPermanentAgent) (idexchange.AdmissionSubject, error) {
	store := awconfig.IDRequestFileStore{Dir: awconfig.IdentityRequestsDir(agent.self.home.Root)}
	requests, err := store.Requests()
	if err != nil {
		return idexchange.AdmissionSubject{}, err
	}
	leafID, err := agent.leaf.CertificateID()
	if err != nil {
		return idexchange.AdmissionSubject{}, err
	}
	var selected *awconfig.IDOutgoingRequest
	for _, request := range requests {
		if request.State != awconfig.IDRequestImported || request.Response == "" {
			continue
		}
		response, err := awid.DecodeIDCertificateResponse([]byte(request.Response))
		if err != nil {
			return idexchange.AdmissionSubject{}, err
		}
		id, err := response.Chain().Leaf().CertificateID()
		if err != nil || id != leafID {
			continue
		}
		if selected != nil {
			return idexchange.AdmissionSubject{}, seatBindingMismatch("more than one original exchange names this registered agent leaf")
		}
		selected = request
	}
	if selected == nil {
		return idexchange.AdmissionSubject{}, seatBindingMismatch("the agent keeps no completed exchange for its original registered leaf")
	}
	return idexchange.PrepareAdmissionSubject([]byte(selected.Request), []byte(selected.Response), agent.owner, agent.evidence)
}

func (r globalHostedAccept) original() (*hostedAcceptRecord, error) {
	records, err := readHostedAcceptIndexAt(r.agent.self.home.Root, true)
	if err != nil {
		return nil, err
	}
	for _, kept := range records {
		m := kept.meta
		if m.TeamID != r.team.ID || m.SubjectID != r.request.subject {
			continue
		}
		private := kept.private()
		q, s := r.prepared.PreparationHashes()
		if m.APIBase != r.team.APIBase || m.RegistryURL != r.team.RegistryURL || m.TeamDIDKey != r.team.TeamDIDKey ||
			m.MemberDIDKey != r.agent.self.record.DID || m.SubjectAddress != r.agent.self.record.Address || m.Alias != r.request.name ||
			m.CreatorID != r.agent.owner || m.SubjectDomain != r.agent.leaf.Domain() || m.InvitationFile != r.request.file ||
			private.TokenSHA256 != hostedAcceptDigest([]byte(r.token.Encoded())) ||
			private.PreparationRequestSHA256 != hex.EncodeToString(q[:]) || private.PreparationResponseSHA256 != hex.EncodeToString(s[:]) {
			return nil, seatBindingMismatch("the retained global admission has different original coordinates; continue the original attempt")
		}
		return kept, nil
	}
	return nil, nil
}

func (r globalHostedAccept) begin(ctx context.Context, client *awid.Client) (*hostedAcceptRecord, error) {
	fields, err := readHostedInvitationInspection(ctx, client, r.token)
	if err != nil {
		return nil, err
	}
	invite, err := openHostedInvitation(fields)
	if err != nil {
		return nil, err
	}
	if invite.TeamID != r.team.ID || invite.ServerURL != r.team.APIBase || invite.SubjectID != r.request.subject ||
		invite.SubjectDIDKey != r.agent.self.record.DID || invite.CreatorID != r.agent.owner ||
		invite.SubjectIssuerDomain != r.agent.leaf.Domain() || invite.SubjectKind != string(awid.IDCertificateKindAgent) ||
		invite.IdentityScope != awid.IdentityModeGlobal || (!invite.ForHuman.Null && invite.ForHuman.Value != r.agent.owner) {
		return nil, seatBindingMismatch("the invitation does not commit the selected global agent, owner, issuer, team and service")
	}
	body, err := agentinvitation.BuildAccept(r.prepared, r.token, r.request.name)
	if err != nil {
		return nil, err
	}
	q, s := r.prepared.PreparationHashes()
	digest := hostedAcceptDigest(body.Body())
	kept := newHostedAcceptRecord(hostedAcceptMeta{
		Version: 1, BindingID: invite.InviteID, AttemptKey: invite.InviteID, IntentSHA256: digest,
		TeamID: r.team.ID, TeamDIDKey: r.team.TeamDIDKey, RegistryURL: r.team.RegistryURL, APIBase: r.team.APIBase,
		MemberDIDKey: r.agent.self.record.DID, SubjectID: r.request.subject, SubjectAddress: r.agent.self.record.Address,
		Alias: r.request.name, CreatorID: r.agent.owner, SubjectDomain: r.agent.leaf.Domain(), InvitationFile: r.request.file,
		InviteID: invite.InviteID, State: "prepared",
	}, hostedAcceptPrivate{Request: body.Body(), RequestSHA256: digest, TokenSHA256: hostedAcceptDigest([]byte(r.token.Encoded())),
		PreparationRequestSHA256: hex.EncodeToString(q[:]), PreparationResponseSHA256: hex.EncodeToString(s[:])})
	return r.retain(kept, true, func(*hostedAcceptMeta) error { return nil })
}

// retain holds the existing owner lock across original-slot selection and
// writing. Exact retry material and learned coordinates can never be replaced.
func (r globalHostedAccept) retain(candidate *hostedAcceptRecord, create bool, observe func(*hostedAcceptMeta) error) (*hostedAcceptRecord, error) {
	var result *hostedAcceptRecord
	err := withHomeLock(r.agent.self.home, func() error {
		if err := r.agent.self.unchanged(); err != nil {
			return err
		}
		token, err := readHostedSeatInvitation(r.request.file)
		if err != nil || hostedAcceptDigest([]byte(token.Encoded())) != candidate.private().TokenSHA256 {
			return seatBindingMismatch("the original invitation file changed during global acceptance")
		}
		existing, err := r.original()
		if err != nil {
			return err
		}
		if existing == nil {
			if !create {
				return seatBindingMismatch("the retained original admission is missing")
			}
			existing = candidate
		} else {
			create = false
		}
		if !sameHostedAcceptOriginal(existing, candidate) {
			return seatBindingMismatch("the original global admission attempt changed")
		}
		next := existing.meta
		if err := observe(&next); err != nil {
			return err
		}
		if existing.meta.State != "prepared" && existing.meta.State != next.State {
			return seatBindingMismatch("the original global admission already has a final disposition")
		}
		result = newHostedAcceptRecord(next, existing.private())
		if !create && next == existing.meta {
			return nil
		}
		return writeHostedAcceptRecord(r.agent.self.home.Root, result)
	})
	return result, err
}

func (r globalHostedAccept) accept(ctx context.Context, client *awid.Client, kept *hostedAcceptRecord) (globalAcceptOutput, error) {
	kept, err := r.retain(kept, false, func(*hostedAcceptMeta) error { return nil })
	if err != nil {
		return globalAcceptOutput{}, err
	}
	if kept.meta.State == "confirmed" {
		return r.install(ctx, kept)
	}
	if kept.meta.State == "refused" {
		return globalAcceptOutput{}, refuse("original_admission_refused", "the original global admission was refused and remains retained")
	}
	response, err := client.PostAgentInvitation(ctx, awid.AgentInvitationAccept, kept.private().Request)
	if err != nil {
		return r.output(kept, "pending", "transport_uncertain"), nil
	}
	decoded, err := awid.DecodeAgentAdmissionResponse(response.StatusCode(), response.Body())
	if err != nil {
		return globalAcceptOutput{}, err
	}
	fields := decoded.Fields()
	if decoded.Kind() == awid.AgentAdmissionCodeOnly {
		if fields.Code == "evidence_unavailable" {
			return r.output(kept, "pending", fields.Code), nil
		}
		return globalAcceptOutput{}, refuse(fields.Code, "the service refused the original global invitation; the native attempt is retained")
	}
	kept, err = r.retain(kept, false, func(m *hostedAcceptMeta) error {
		if fields.InviteID != m.InviteID || (m.AdmissionID != "" && m.AdmissionID != fields.AdmissionID) ||
			(m.CertificateID != "" && fields.CertificateID != "" && m.CertificateID != fields.CertificateID) {
			return seatBindingMismatch("the service changed the original invitation, admission or certificate ID")
		}
		m.AdmissionID = fields.AdmissionID
		if fields.CertificateID != "" {
			m.CertificateID = fields.CertificateID
		}
		if decoded.Kind() == awid.AgentAdmissionRefused {
			m.State = "refused"
		}
		return nil
	})
	if err != nil {
		return globalAcceptOutput{}, err
	}
	switch decoded.Kind() {
	case awid.AgentAdmissionUnsettled:
		out := r.output(kept, "pending", "unsettled")
		out.RetryAfter = &fields.RetryAfterSeconds
		return out, nil
	case awid.AgentAdmissionUnavailable:
		return r.output(kept, "pending", "unavailable"), nil
	case awid.AgentAdmissionRefused:
		return globalAcceptOutput{}, refuse("original_admission_refused", "the original global admission was refused and remains retained")
	case awid.AgentAdmissionNotCurrent:
		return r.output(kept, "not_current", fields.Code), nil
	case awid.AgentAdmissionAdmitted:
		kept, err := r.retainCertificate(kept, fields)
		if err != nil {
			return globalAcceptOutput{}, err
		}
		return r.install(ctx, kept)
	}
	return globalAcceptOutput{}, seatBindingMismatch("the service returned no supported original admission disposition")
}

func (r globalHostedAccept) retainCertificate(kept *hostedAcceptRecord, fields awid.AgentAdmissionResponseFields) (*hostedAcceptRecord, error) {
	m := kept.meta
	if fields.TeamID != m.TeamID || fields.ServerURL != m.APIBase || fields.SubjectID != m.SubjectID ||
		fields.SubjectDIDKey != m.MemberDIDKey || fields.IdentityScope != awid.IdentityModeGlobal || fields.Name != m.Alias {
		return nil, seatBindingMismatch("the claimed admission is not for the exact global subject, name, team and service")
	}
	cert, err := awid.DecodeTeamCertificateHeader(fields.TeamCert)
	if err != nil || !m.matchesCertificate(cert) {
		return nil, seatBindingMismatch("the returned certificate is not the selected agent's exact admission")
	}
	encoded, err := awid.EncodeTeamCertificateFile(cert)
	if err != nil {
		return nil, err
	}
	return r.retain(kept, false, func(m *hostedAcceptMeta) error {
		wire, digest := base64.RawURLEncoding.EncodeToString(encoded), hostedAcceptDigest(encoded)
		if m.Certificate != "" && (m.Certificate != wire || m.CertificateSHA256 != digest) {
			return seatBindingMismatch("the service changed the retained signed certificate")
		}
		m.Certificate, m.CertificateSHA256 = wire, digest
		return nil
	})
}

func (r globalHostedAccept) install(ctx context.Context, kept *hostedAcceptRecord) (globalAcceptOutput, error) {
	observed := time.Now()
	m := kept.meta
	currentAgent, err := verifyPermanentAgent(ctx, r.agent.self.home, m.SubjectID, m.APIBase, r.agent.self.resolver)
	if err != nil {
		return globalAcceptOutput{}, err
	}
	if currentAgent.owner != m.CreatorID || currentAgent.self.record.Address != m.SubjectAddress ||
		currentAgent.leaf.Domain() != m.SubjectDomain || currentAgent.self.record.DID != m.MemberDIDKey {
		return globalAcceptOutput{}, seatBindingMismatch("the global admission subject or owner changed before install")
	}
	registry, pin, err := admissionRegistry(ctx, r.agent.self.home, m.TeamID, r.agent.self.resolver)
	if err != nil {
		return globalAcceptOutput{}, err
	}
	if pin != m.RegistryURL {
		return globalAcceptOutput{}, seatBindingMismatch("the original admission's selected registry changed")
	}
	fetched, err := registry.FetchTeamCertificate(ctx, pin, r.request.namespace, r.request.team, m.CertificateID, r.agent.self.key)
	if err != nil {
		return globalAcceptOutput{}, currentCertificateRefusal(err)
	}
	encoded, err := awid.EncodeTeamCertificateFile(fetched)
	if err != nil || !m.matchesCertificate(fetched) || hostedAcceptDigest(encoded) != m.CertificateSHA256 {
		return globalAcceptOutput{}, seatBindingMismatch("the exact certificate readback does not match the retained admission")
	}
	member := certificateMember{didKey: m.MemberDIDKey, didAW: m.SubjectID, scope: awid.IdentityModeGlobal}
	_, _, err = commitExpectedTeamCertificate(r.agent.self.home, fetched, "global-invitation-accept", refuseReplacement, member, pin, func() (string, error) { return standinghome.AdmissionRegistry(r.agent.self.home, m.TeamID) }, func(raw []byte) error {
		if err := r.agent.self.unchanged(); err != nil {
			return err
		}
		current, err := r.original()
		if err != nil {
			return err
		}
		if current == nil || !sameHostedAcceptOriginal(current, kept) || current.meta.State == "refused" ||
			current.meta.CertificateSHA256 != m.CertificateSHA256 || hostedAcceptDigest(raw) != m.CertificateSHA256 {
			return seatBindingMismatch("the original admission changed before the certificate could be installed")
		}
		age := time.Since(observed).Seconds()
		if awid.StatusCacheFreshness(&age) != awid.IDStatusFresh {
			return seatBindingUnavailable("the original certificate readback expired before install")
		}
		return nil
	})
	if err != nil {
		return globalAcceptOutput{}, err
	}
	kept, err = r.retain(kept, false, func(m *hostedAcceptMeta) error { m.State = "confirmed"; return nil })
	if err != nil {
		return globalAcceptOutput{}, err
	}
	return r.output(kept, "admitted", ""), nil
}

func (r globalHostedAccept) output(kept *hostedAcceptRecord, status, reason string) globalAcceptOutput {
	return globalAcceptOutput{Status: status, Reason: reason, TeamID: r.team.ID, SubjectID: r.request.subject,
		InvitationID: kept.meta.InviteID, AdmissionID: kept.meta.AdmissionID, CertificateID: kept.meta.CertificateID}
}
