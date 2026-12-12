package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/agentinvitation"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

type hostedAcceptStamp struct {
	Surface      seatBindingSurface `json:"surface"`
	Mode         string             `json:"mode"`
	Operation    string             `json:"operation"`
	BindingID    string             `json:"binding_id"`
	AttemptKey   string             `json:"attempt_key"`
	IntentSHA256 string             `json:"intent_sha256"`
}

type hostedAcceptResultIDs struct {
	InviteID      string `json:"invite_id"`
	AdmissionID   string `json:"admission_id"`
	CertificateID string `json:"certificate_id"`
}

type hostedAcceptPending struct {
	hostedAcceptStamp
	Status            string                 `json:"status"`
	Registration      string                 `json:"registration"`
	Reason            string                 `json:"reason"`
	Result            *hostedAcceptResultIDs `json:"result"`
	RetryAfterSeconds *uint64                `json:"retry_after_seconds"`
}

type hostedAcceptNotCurrent struct {
	hostedAcceptStamp
	Status       string                `json:"status"`
	Registration string                `json:"registration"`
	Reason       string                `json:"reason"`
	Result       hostedAcceptResultIDs `json:"result"`
}

func hostedAcceptOutputStamp(e seatBindingEffect) hostedAcceptStamp {
	return hostedAcceptStamp{Surface: seatBindingSurface{Name: seatBindingSurfaceName, Version: seatBindingSurfaceVersion}, Mode: "effect", Operation: "accept", BindingID: e.binding.BindingID, AttemptKey: e.attemptKey, IntentSHA256: e.intent}
}

func hostedAcceptPendingAnswer(e seatBindingEffect, r *hostedAcceptRecord, reason string, hint *uint64) hostedAcceptPending {
	var ids *hostedAcceptResultIDs
	if r.meta.AdmissionID != "" && r.meta.CertificateID != "" {
		ids = &hostedAcceptResultIDs{r.meta.InviteID, r.meta.AdmissionID, r.meta.CertificateID}
	}
	return hostedAcceptPending{hostedAcceptStamp: hostedAcceptOutputStamp(e), Status: admissionStatusPending, Registration: registrationUnknown, Reason: reason, Result: ids, RetryAfterSeconds: hint}
}

func newTeamAcceptInvitationCmd() *cobra.Command {
	var file, team, namespace, name, service, binding, subjectID string
	cmd := &cobra.Command{Use: "accept-invitation", Short: "Accept the explicit hosted invitation using the selected agent's own key", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, _ []string) error {
		if flag := cmd.Flag("json"); flag == nil || flag.Value.String() != "true" {
			return usage("hosted acceptance answers only as JSON: pass --json")
		}
		if cmd.Flags().Changed("subject-id") {
			if cmd.Flags().Changed("expected-binding-file") || !cmd.Flags().Changed("identity-home") || !awid.RegisteredIDValid(subjectID) {
				return usage("global acceptance requires the registered --subject-id and explicit --identity-home, without --expected-binding-file")
			}
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			request := globalAcceptRequest{file: file, team: team, namespace: namespace, name: name, service: service, subject: subjectID}
			out, err := executeGlobalHostedAccept(cmd.Context(), home, request, teamServiceResolver)
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(out)
		}
		if !cmd.Flags().Changed("expected-binding-file") {
			return usage("select the local seat's --expected-binding-file or the registered agent's --subject-id")
		}
		e, err := readSeatBindingEffect(binding, "accept")
		if err != nil {
			return err
		}
		a := e.arguments
		if file != a["invitation_file"] || team != a["team"] || namespace != a["namespace"] || name != a["name"] || service != a["api_base"] {
			return seatBindingMismatch("the hosted accept flags are not its original effect's arguments")
		}
		home, err := selectedHome(cmd)
		if err != nil {
			return err
		}
		out, err := executeHostedAccept(cmd.Context(), home, e, teamServiceResolver)
		if err != nil {
			if errors.Is(err, awconfig.ErrLockUnavailable) {
				return seatBindingUnavailable("the seat home is held; keep the original hosted attempt and run the same expected-binding file once the lock is released")
			}
			return err
		}
		return json.NewEncoder(cmd.OutOrStdout()).Encode(out)
	}}
	cmd.Flags().StringVar(&file, "invitation-file", "", "The host's private complete invitation file")
	cmd.Flags().StringVar(&team, "team", "", "The bound team's name")
	cmd.Flags().StringVar(&namespace, "namespace", "", "The bound team's namespace")
	cmd.Flags().StringVar(&name, "name", "", "The local seat alias or registered agent's canonical name")
	cmd.Flags().StringVar(&service, "service", "", "The bound team's exact API base")
	cmd.Flags().StringVar(&binding, "expected-binding-file", "", "The original accept effect input")
	cmd.Flags().StringVar(&subjectID, "subject-id", "", "The exact registered agent accepting in its own standing home")
	for _, flag := range []string{"invitation-file", "team", "namespace", "name", "service"} {
		_ = cmd.MarkFlagRequired(flag)
	}
	return cmd
}

func (r *hostedAcceptRecord) boundTo(e seatBindingEffect) error {
	m, b, a := r.meta, e.binding, e.arguments
	if b.Team.Admission != "hosted" || m.BindingID != b.BindingID || m.AttemptKey != e.attemptKey || m.IntentSHA256 != e.intent || m.TeamID != b.Team.ID || !awid.SameRegistryOrigin(m.RegistryURL, b.Team.RegistryURL) || m.APIBase != b.Team.APIBase || m.MemberDIDKey != e.seat.DIDKey || m.Alias != a["name"] || m.InvitationFile != a["invitation_file"] || m.CreatorID != b.Issuer.ID || m.SubjectDomain != b.Issuer.Domain {
		return seatBindingMismatch("the original hosted admission belongs to another binding, attempt or selection; it is kept unchanged")
	}
	return nil
}

func executeHostedAccept(ctx context.Context, home standinghome.Home, e seatBindingEffect, resolver awid.TXTResolver) (any, error) {
	b, a := e.binding, e.arguments
	if b.Team.Admission != "hosted" || b.Team.AdmissionHome != "" || a["team"] != b.Team.Name || a["namespace"] != b.Team.Namespace || a["api_base"] != b.Team.APIBase {
		return nil, seatBindingMismatch("hosted acceptance must name the bound hosted team and exact service without a local team-key home")
	}
	bound, err := standinghome.Resolve("", &b.SeatHome)
	if err != nil || bound.Root != home.Root {
		return nil, seatBindingMismatch("hosted acceptance must run in the original bound seat home")
	}
	issued, err := readIssuedSeat(b, e.seat)
	if err != nil {
		return nil, err
	}
	kept, err := readHostedAcceptRecord(home.Root, b.BindingID)
	if err != nil {
		return nil, err
	}
	token, err := readHostedSeatInvitation(a["invitation_file"].(string))
	if err != nil {
		return nil, err
	}
	if !token.MatchesService(b.Team.APIBase) {
		return nil, seatBindingMismatch("the invitation locator does not match the bound service")
	}
	if kept != nil {
		if err := kept.boundTo(e); err != nil {
			return nil, err
		}
		leaf, err := kept.issuedLeaf()
		if err != nil || leaf != issued.leafID {
			return nil, seatBindingMismatch("the retained hosted request belongs to another original seat leaf")
		}
		if kept.private().TokenSHA256 != hostedAcceptDigest([]byte(token.Encoded())) {
			return nil, seatBindingMismatch("the invitation changed after the original accept was retained; keep that original attempt")
		}
	}
	// Service selection is verified before either sending a bearer or reporting
	// current membership. Hosted never borrows a team key from a local home.
	team, err := checkSeatBindingTeam(ctx, b.Team, resolver)
	if err != nil {
		return nil, err
	}
	if kept != nil && kept.meta.State == "confirmed" {
		return verifyHostedAcceptResult(ctx, home, e, issued, kept, resolver, admissionStatusAlready)
	}
	if kept != nil && kept.meta.State == "refused" {
		return nil, seatBindingMismatch("the original hosted admission was refused; keep its used invitation and ask the team owner")
	}
	client, err := awid.NewWithIdentity(b.Team.APIBase, issued.self.key, e.seat.DIDKey)
	if err != nil {
		return nil, seatBindingUnavailable("the original seat cannot prepare its possession signer")
	}
	fresh := kept == nil
	if fresh {
		machine, member, err := readSeatCreatable(b, *e.membership)
		if err != nil {
			return nil, err
		}
		read, err := readSeatEvidence(ctx, b, issued.bundle, e.seat.subject(), member, resolver)
		if err != nil {
			return nil, err
		}
		if _, err := machine.check(b.Issuer, b.Person, read.status); err != nil {
			return nil, err
		}
		membership, _, err := member.check(b, read)
		if err != nil {
			return nil, err
		}
		if membership.TeamDIDKey != team.TeamDIDKey {
			return nil, seatBindingMismatch("the person's membership and service record do not name the same current team key")
		}
		request, err := hostedAcceptPreparation(home.Root, b, e.seat)
		if err != nil {
			return nil, err
		}
		prepared, err := prepareHostedAcceptSubject(b, issued, request, read.status)
		if err != nil {
			return nil, err
		}
		inspection, err := inspectHostedAccept(ctx, client, token, b, e.seat)
		if err != nil {
			return nil, err
		}
		body, err := agentinvitation.BuildAccept(prepared, token, a["name"].(string))
		if err != nil {
			return nil, seatBindingInputRefusal("the hosted invitation requires a supported final local alias and prepared subject")
		}
		q, s := prepared.PreparationHashes()
		candidate := newHostedAcceptRecord(hostedAcceptMeta{Version: 1, BindingID: b.BindingID, AttemptKey: e.attemptKey, IntentSHA256: e.intent, TeamID: b.Team.ID, TeamDIDKey: team.TeamDIDKey, RegistryURL: b.Team.RegistryURL, APIBase: b.Team.APIBase, MemberDIDKey: e.seat.DIDKey, Alias: a["name"].(string), CreatorID: b.Issuer.ID, SubjectDomain: b.Issuer.Domain, InvitationFile: a["invitation_file"].(string), InviteID: inspection.InviteID, State: "prepared"}, hostedAcceptPrivate{Request: body.Body(), RequestSHA256: hostedAcceptDigest(body.Body()), TokenSHA256: hostedAcceptDigest([]byte(token.Encoded())), PreparationRequestSHA256: hex.EncodeToString(q[:]), PreparationResponseSHA256: hex.EncodeToString(s[:])})
		err = withHomeLock(home, func() error {
			if err := sameHostedAcceptHome(b, e.seat, issued); err != nil {
				return err
			}
			original, err := readHostedAcceptRecord(home.Root, b.BindingID)
			if err != nil {
				return err
			}
			if original != nil {
				if err := original.boundTo(e); err != nil {
					return err
				}
				if !bytes.Equal(original.private().Request, candidate.private().Request) {
					return seatBindingMismatch("another request was retained while hosted acceptance was checked")
				}
				kept = original
				return nil
			}
			current, err := hostedAcceptPreparation(home.Root, b, e.seat)
			if err != nil {
				return err
			}
			if current.Request != request.Request || current.Response != request.Response {
				return seatBindingMismatch("the original seat exchange changed before hosted acceptance was retained")
			}
			if err := writeHostedAcceptRecord(home.Root, candidate); err != nil {
				return err
			}
			kept = candidate
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	// A later invocation deliberately selects the ORIGINAL slot using retained
	// bytes. It neither rebuilds the body nor retries the transport internally.
	if err := withHomeLock(home, func() error {
		if err := sameHostedAcceptHome(b, e.seat, issued); err != nil {
			return err
		}
		current, err := readHostedSeatInvitation(a["invitation_file"].(string))
		if err != nil {
			return err
		}
		if hostedAcceptDigest([]byte(current.Encoded())) != kept.private().TokenSHA256 {
			return seatBindingMismatch("the invitation changed before its original request could be sent")
		}
		original, err := readHostedAcceptRecord(home.Root, b.BindingID)
		if err != nil {
			return err
		}
		if original == nil || !sameHostedAcceptOriginal(original, kept) {
			return seatBindingMismatch("the original hosted request changed before it could be sent; keep the original attempt")
		}
		if err := original.boundTo(e); err != nil {
			return err
		}
		kept = original
		return nil
	}); err != nil {
		return nil, err
	}
	if kept.meta.State == "confirmed" {
		return verifyHostedAcceptResult(ctx, home, e, issued, kept, resolver, admissionStatusAlready)
	}
	if kept.meta.State == "refused" {
		return nil, seatBindingMismatch("the original hosted admission was refused; keep its used invitation and ask the team owner")
	}
	response, err := client.PostAgentInvitation(ctx, awid.AgentInvitationAccept, kept.private().Request)
	if err != nil {
		return hostedAcceptPendingAnswer(e, kept, "transport_uncertain", nil), nil
	}
	decoded, err := awid.DecodeAgentAdmissionResponse(response.StatusCode(), response.Body())
	if err != nil {
		return nil, seatBindingMismatch("the hosted service returned no supported closed admission result; keep the original attempt")
	}
	fields := decoded.Fields()
	if decoded.Kind() == awid.AgentAdmissionCodeOnly {
		return hostedAcceptCodeOnlyAnswer(e, kept, fields.Code)
	}
	kept, err = retainHostedAcceptIDs(home, e, issued, kept, fields)
	if err != nil {
		return nil, err
	}
	switch decoded.Kind() {
	case awid.AgentAdmissionUnsettled:
		return hostedAcceptPendingAnswer(e, kept, "unsettled", &fields.RetryAfterSeconds), nil
	case awid.AgentAdmissionUnavailable:
		return hostedAcceptPendingAnswer(e, kept, "unavailable", nil), nil
	case awid.AgentAdmissionRefused:
		_, err = changeHostedAcceptRecord(home, e, issued, kept, func(m *hostedAcceptMeta) error {
			if m.State == "confirmed" {
				return seatBindingMismatch("a refused observation cannot replace the original confirmed admission")
			}
			m.State = "refused"
			return nil
		})
		if err != nil {
			return nil, err
		}
		return nil, seatBindingMismatch("the original hosted admission was refused; keep its used invitation and ask the team owner")
	case awid.AgentAdmissionNotCurrent:
		return hostedAcceptNotCurrentAnswer(e, kept, fields.Code), nil
	case awid.AgentAdmissionAdmitted:
		if fields.TeamID != b.Team.ID || fields.ServerURL != b.Team.APIBase || fields.SubjectID != e.seat.DIDKey || fields.SubjectDIDKey != e.seat.DIDKey || fields.IdentityScope != awid.IdentityModeLocal || fields.Alias != a["name"] || fields.Name != "" {
			return nil, seatBindingMismatch("the hosted admission claim is not for the original selected local seat, alias, team and service")
		}
		cert, err := awid.DecodeTeamCertificateHeader(fields.TeamCert)
		if err != nil || cert.Team != b.Team.ID || cert.MemberDIDKey != e.seat.DIDKey || cert.CertificateID != fields.CertificateID || cert.Alias != a["name"] || cert.IdentityScope != awid.IdentityModeLocal || cert.MemberDIDAW != "" || cert.MemberAddress != "" {
			return nil, seatBindingMismatch("the returned certificate is not the original local seat's admission")
		}
		if cert.TeamDIDKey != kept.meta.TeamDIDKey {
			return nil, seatBindingMismatch("the returned certificate names another team key than the original independently verified authority; keep this attempt and ask the team owner")
		}
		encoded, err := awid.EncodeTeamCertificateFile(cert)
		if err != nil {
			return nil, seatBindingMismatch("the original admission certificate cannot be encoded")
		}
		kept, err = changeHostedAcceptRecord(home, e, issued, kept, func(m *hostedAcceptMeta) error {
			fingerprint := hostedAcceptDigest(encoded)
			if m.Certificate != "" && (m.CertificateSHA256 != fingerprint || m.Certificate != base64.RawURLEncoding.EncodeToString(encoded)) {
				return seatBindingMismatch("the hosted service changed the original certificate artifact")
			}
			m.Certificate = base64.RawURLEncoding.EncodeToString(encoded)
			m.CertificateSHA256 = fingerprint
			return nil
		})
		if err != nil {
			return nil, err
		}
		status := admissionStatusRecovered
		if fresh {
			status = admissionStatusAdmitted
		}
		return verifyHostedAcceptResult(ctx, home, e, issued, kept, resolver, status)
	}
	return nil, errors.New("unsupported hosted admission observation")
}

func inspectHostedAccept(ctx context.Context, client *awid.Client, token awid.HostedInvitationToken, b seatBinding, seat seatBindingSeat) (awid.AgentInvitationCommitment, error) {
	fields, err := readHostedInvitationInspection(ctx, client, token)
	if err != nil {
		return awid.AgentInvitationCommitment{}, err
	}
	if err := matchHostedAcceptCommitment(fields.Commitment, b, seat); err != nil {
		return awid.AgentInvitationCommitment{}, err
	}
	return openHostedInvitation(fields)
}

func readHostedInvitationInspection(ctx context.Context, client *awid.Client, token awid.HostedInvitationToken) (awid.AgentInvitationReplyFields, error) {
	request, err := agentinvitation.BuildInspect(token)
	if err != nil {
		return awid.AgentInvitationReplyFields{}, seatBindingInputRefusal("supply one complete supported hosted invitation")
	}
	response, err := client.PostAgentInvitation(ctx, awid.AgentInvitationInspect, request.Body())
	if err != nil {
		return awid.AgentInvitationReplyFields{}, seatBindingUnavailable("the original hosted invitation could not be inspected")
	}
	reply, err := awid.DecodeAgentInvitationResponse(awid.AgentInvitationInspect, response.StatusCode(), response.Body())
	if err != nil {
		return awid.AgentInvitationReplyFields{}, seatBindingMismatch("the service returned no supported fixed-agent invitation claim")
	}
	if reply.Kind() != awid.AgentInvitationInspectClaim {
		return awid.AgentInvitationReplyFields{}, seatBindingMismatch("the service could not identify the selected fixed-agent invitation")
	}
	return reply.Fields(), nil
}

func openHostedInvitation(fields awid.AgentInvitationReplyFields) (awid.AgentInvitationCommitment, error) {
	if fields.Status != "open" {
		return awid.AgentInvitationCommitment{}, seatBindingMismatch("a new native accept requires the original open invitation; keep any earlier native attempt")
	}
	expires, err := time.Parse(time.RFC3339Nano, fields.Commitment.ExpiresAt)
	if err != nil || !time.Now().Before(expires) {
		return awid.AgentInvitationCommitment{}, seatBindingMismatch("the original invitation has expired; no acceptance was sent")
	}
	return fields.Commitment, nil
}

// A code-only refusal never clears the original request or its learned IDs.
func hostedAcceptCodeOnlyAnswer(e seatBindingEffect, kept *hostedAcceptRecord, code string) (any, error) {
	if code == "evidence_unavailable" {
		return hostedAcceptPendingAnswer(e, kept, "unavailable", nil), nil
	}
	if code == "team_not_in_service_custody" {
		return nil, seatBindingMismatch("the selected team is not in this service's custody; keep this original attempt and ask the team owner to use its controller-owned admission route")
	}
	return nil, seatBindingMismatch("the hosted service refused this original invitation; keep its attempt and check with the team owner")
}
