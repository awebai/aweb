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

// notAdmitted is refused, the refusal of a seat's accept, carrying the code
// of why the team's service did not admit the seat.
func notAdmitted(code string, refused *refusal) *refusal {
	refused.notAdmitted = code
	return refused
}

// hostedAcceptOutcome is what the seat's own record says of its accept.
type hostedAcceptOutcome struct {
	hostedAcceptStamp
	Status    string               `json:"status"`
	Code      string               `json:"code,omitempty"`
	Admission *admissionCommitment `json:"admission,omitempty"`
}

const (
	hostedOutcomeAdmitted    = "admitted"
	hostedOutcomeNotAdmitted = "not_admitted"
	hostedOutcomeUnknown     = "unknown"
)

// readHostedAcceptOutcome answers, from the bound seat's record alone and
// sending nothing, whether its accept made it a member: not_admitted when
// the seat kept no request, since a request is kept before it is sent, or
// when its record says it was refused; admitted when its record holds the
// confirmed admission; unknown whenever the record cannot say, as for a
// request sent with no answer kept.
func readHostedAcceptOutcome(home standinghome.Home, e seatBindingEffect) (hostedAcceptOutcome, error) {
	b := e.binding
	out := hostedAcceptOutcome{hostedAcceptStamp: hostedAcceptOutputStamp(e), Status: hostedOutcomeUnknown}
	if err := hostedAcceptHere(home, e); err != nil {
		return out, err
	}
	var err error
	var kept *hostedAcceptRecord
	if err := withHomeLock(home, func() error {
		kept, err = readHostedAcceptRecord(home.Root, b.BindingID)
		return err
	}); err != nil {
		return out, err
	}
	if kept == nil {
		out.Status = hostedOutcomeNotAdmitted
		return out, nil
	}
	if err := kept.boundTo(e); err != nil {
		return out, err
	}
	m := kept.meta
	switch m.State {
	case "refused":
		out.Status, out.Code = hostedOutcomeNotAdmitted, m.RefusalCode
	case "confirmed":
		out.Status = hostedOutcomeAdmitted
		out.Admission = &admissionCommitment{TeamID: m.TeamID, RegistryURL: m.RegistryURL, MemberDIDKey: m.MemberDIDKey, CertificateID: m.CertificateID, CertificateSHA256: m.CertificateSHA256}
	}
	return out, nil
}

func newTeamAcceptInvitationCmd() *cobra.Command {
	var file, team, namespace, name, service, binding, ownerAct, subjectID string
	var outcome bool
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
		if outcome {
			if ownerAct != "" {
				return usage("--outcome reads the seat's record and takes no --owner-act")
			}
			out, err := readHostedAcceptOutcome(home, e)
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(out)
		}
		out, err := executeHostedAccept(cmd.Context(), home, e, ownerAct, teamServiceResolver)
		if ownerAct != "" {
			// What the machine may say of this accept is what the seat's
			// record has settled, which is what its retire will be told.
			settled := hostedOutcomeUnknown
			if read, readErr := readHostedAcceptOutcome(home, e); readErr == nil {
				settled = read.Status
			}
			leaveSeatRefusal(ownerAct, settled, out, err, teamServiceResolver)
		}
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
	cmd.Flags().StringVar(&ownerAct, "owner-act", "", "The act this machine handed to the seat's start, when the invitation came with it")
	cmd.Flags().BoolVar(&outcome, "outcome", false, "Send nothing: answer what the seat's own record says of this accept, as admitted, not_admitted or unknown")
	cmd.Flags().StringVar(&subjectID, "subject-id", "", "The exact registered agent accepting in its own standing home")
	for _, flag := range []string{"invitation-file", "team", "namespace", "name", "service"} {
		_ = cmd.MarkFlagRequired(flag)
	}
	return cmd
}

// seatAdmissionRefused is the code of a refusal whose own code is the
// service's to read: it named an admission and refused it.
const seatAdmissionRefused = "admission_refused"

// refusal is the code of why a refused record's seat was not admitted.
func (r *hostedAcceptRecord) refusal() string {
	if r.meta.RefusalCode != "" {
		return r.meta.RefusalCode
	}
	return seatAdmissionRefused
}

func (r *hostedAcceptRecord) boundTo(e seatBindingEffect) error {
	m, b, a := r.meta, e.binding, e.arguments
	if b.Team.Admission != "hosted" || m.BindingID != b.BindingID || m.AttemptKey != e.attemptKey || m.IntentSHA256 != e.intent || m.TeamID != b.Team.ID || !awid.SameRegistryOrigin(m.RegistryURL, b.Team.RegistryURL) || m.APIBase != b.Team.APIBase || m.MemberDIDKey != e.seat.DIDKey || m.Alias != a["name"] || m.InvitationFile != a["invitation_file"] || m.CreatorID != b.Issuer.ID || m.SubjectDomain != b.Issuer.Domain {
		return seatBindingMismatch("the original hosted admission belongs to another binding, attempt or selection; it is kept unchanged")
	}
	return nil
}

// hostedAcceptHere holds unless e is the accept of the bound hosted team, at
// its exact service, and home is the seat home the binding was made for.
func hostedAcceptHere(home standinghome.Home, e seatBindingEffect) error {
	b, a := e.binding, e.arguments
	if b.Team.Admission != "hosted" || b.Team.AdmissionHome != "" || a["team"] != b.Team.Name || a["namespace"] != b.Team.Namespace || a["api_base"] != b.Team.APIBase {
		return seatBindingMismatch("hosted acceptance must name the bound hosted team and exact service without a local team-key home")
	}
	bound, err := standinghome.Resolve("", &b.SeatHome)
	if err != nil || bound.Root != home.Root {
		return seatBindingMismatch("hosted acceptance must run in the original bound seat home")
	}
	return nil
}

// ownerAct, when given, is the file of the owner's act this seat's start runs
// on (docs/machine-act.md): the invitation is then the one the service gave
// with that act, which names no seat, and the first accept carries the
// machine's statement that it is this seat's.
func executeHostedAccept(ctx context.Context, home standinghome.Home, e seatBindingEffect, ownerAct string, resolver awid.TXTResolver) (any, error) {
	b, a := e.binding, e.arguments
	if err := hostedAcceptHere(home, e); err != nil {
		return nil, err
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
		return nil, notAdmitted(kept.refusal(), seatBindingMismatch("the original hosted admission was refused; keep its used invitation and ask the team owner"))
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
		var stated *machineSeatStatement
		if ownerAct != "" {
			if stated, err = stateMachineSeat(ctx, ownerAct, token, b, e.seat, a["name"].(string), resolver); err != nil {
				return nil, err
			}
		}
		inspection, err := inspectHostedAccept(ctx, client, token, b, e.seat, a["name"].(string), stated)
		if err != nil {
			return nil, err
		}
		var body agentinvitation.Request
		if stated != nil {
			body, err = agentinvitation.BuildMachineSeatAccept(prepared, token, a["name"].(string), stated.text, stated.signature)
		} else {
			body, err = agentinvitation.BuildAccept(prepared, token, a["name"].(string))
		}
		if err != nil {
			return nil, seatBindingInputRefusal("the hosted invitation requires a supported final local alias and prepared subject")
		}
		private := hostedAcceptPrivate{Request: body.Body()}
		if stated != nil {
			private.Stated = private.Request
			if private.Request, err = withoutStatement(private.Stated); err != nil {
				return nil, seatBindingUnavailable("the original hosted admission cannot be encoded")
			}
		}
		q, s := prepared.PreparationHashes()
		private.RequestSHA256, private.TokenSHA256 = hostedAcceptDigest(private.Request), hostedAcceptDigest([]byte(token.Encoded()))
		private.PreparationRequestSHA256, private.PreparationResponseSHA256 = hex.EncodeToString(q[:]), hex.EncodeToString(s[:])
		candidate := newHostedAcceptRecord(hostedAcceptMeta{Version: 1, BindingID: b.BindingID, AttemptKey: e.attemptKey, IntentSHA256: e.intent, TeamID: b.Team.ID, TeamDIDKey: team.TeamDIDKey, RegistryURL: b.Team.RegistryURL, APIBase: b.Team.APIBase, MemberDIDKey: e.seat.DIDKey, Alias: a["name"].(string), CreatorID: b.Issuer.ID, SubjectDomain: b.Issuer.Domain, InvitationFile: a["invitation_file"].(string), InviteID: inspection.InviteID, State: "prepared"}, private)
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
				if !bytes.Equal(original.private().body(), candidate.private().body()) {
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
		return nil, notAdmitted(kept.refusal(), seatBindingMismatch("the original hosted admission was refused; keep its used invitation and ask the team owner"))
	}
	response, err := client.PostAgentInvitation(ctx, awid.AgentInvitationAccept, kept.private().body())
	if err != nil {
		return hostedAcceptPendingAnswer(e, kept, "transport_uncertain", nil), nil
	}
	decoded, err := awid.DecodeAgentAdmissionResponse(response.StatusCode(), response.Body())
	if err != nil {
		return nil, seatBindingMismatch("the hosted service returned no supported closed admission result; keep the original attempt")
	}
	fields := decoded.Fields()
	if decoded.Kind() == awid.AgentAdmissionCodeOnly {
		// A refusal with only a code, to the first send of this request, is
		// the whole of what the service did with it: the record says so,
		// and the seat was not admitted. To a later send it is no proof of
		// what an earlier one did, and the record stays as it is.
		if fresh && awid.AgentAdmissionCodeRefuses(fields.Code) {
			if kept, err = changeHostedAcceptRecord(home, e, issued, kept, func(m *hostedAcceptMeta) error {
				m.State, m.RefusalCode = "refused", fields.Code
				return nil
			}); err != nil {
				return nil, err
			}
		}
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
		return nil, notAdmitted(seatAdmissionRefused, seatBindingMismatch("the original hosted admission was refused; keep its used invitation and ask the team owner"))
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

func inspectHostedAccept(ctx context.Context, client *awid.Client, token awid.HostedInvitationToken, b seatBinding, seat seatBindingSeat, alias string, stated *machineSeatStatement) (awid.AgentInvitationCommitment, error) {
	fields, err := readHostedInvitationInspection(ctx, client, token)
	if err != nil {
		return awid.AgentInvitationCommitment{}, err
	}
	match := func() error { return matchHostedAcceptCommitment(fields.Commitment, b, seat) }
	if stated != nil {
		match = func() error { return matchMachineSeatCommitment(fields.Commitment, b, alias, stated.requestID) }
	}
	if err := match(); err != nil {
		return awid.AgentInvitationCommitment{}, err
	}
	if fields.Status == "accepted" {
		return awid.AgentInvitationCommitment{}, notAdmitted("invitation_already_accepted", seatBindingMismatch("the invitation is already accepted; a new native accept requires the original open invitation"))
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
		return awid.AgentInvitationReplyFields{}, notAdmitted(reply.Fields().Code, seatBindingMismatch("the service could not identify the selected fixed-agent invitation"))
	}
	return reply.Fields(), nil
}

func openHostedInvitation(fields awid.AgentInvitationReplyFields) (awid.AgentInvitationCommitment, error) {
	if fields.Status != "open" {
		return awid.AgentInvitationCommitment{}, seatBindingMismatch("a new native accept requires the original open invitation; keep any earlier native attempt")
	}
	expires, err := time.Parse(time.RFC3339Nano, fields.Commitment.ExpiresAt)
	if err != nil || !time.Now().Before(expires) {
		return awid.AgentInvitationCommitment{}, notAdmitted("invitation_expired", seatBindingMismatch("the original invitation has expired; no acceptance was sent"))
	}
	return fields.Commitment, nil
}

// A code-only refusal never clears the original request or its learned IDs.
func hostedAcceptCodeOnlyAnswer(e seatBindingEffect, kept *hostedAcceptRecord, code string) (any, error) {
	if !awid.AgentAdmissionCodeRefuses(code) {
		return hostedAcceptPendingAnswer(e, kept, "unavailable", nil), nil
	}
	// A machine seat's refusals, in words a person can act on. A new start by
	// the owner makes a new attempt.
	switch code {
	case "statement_stale":
		return nil, notAdmitted(code, seatBindingMismatch("the service took this machine's statement for the seat as too old (statement_stale): check this machine's clock, then have its owner start the agent again"))
	case "not_the_bound_machine":
		return nil, notAdmitted(code, seatBindingMismatch("the service does not hold this invitation for this machine and its owner's act, under the machine's current key (not_the_bound_machine): have the owner start the agent again"))
	case "name_taken":
		return nil, notAdmitted(code, seatBindingMismatch("the team already has a member of this name (name_taken): have the owner start the agent under another name"))
	case "seat_key_already_a_member":
		return nil, notAdmitted(code, seatBindingMismatch("this seat's key already holds an invitation in the team (seat_key_already_a_member): a key is one seat's; have the owner start the agent under a new name, which makes a new seat"))
	case "invitation_expired":
		return nil, notAdmitted(code, seatBindingMismatch("the invitation expired before the seat accepted it (invitation_expired): have the owner start the agent again"))
	}
	if code == "team_not_in_service_custody" {
		return nil, notAdmitted(code, seatBindingMismatch("the selected team is not in this service's custody; keep this original attempt and ask the team owner to use its controller-owned admission route"))
	}
	return nil, notAdmitted(code, seatBindingMismatch("the hosted service refused this original invitation; keep its attempt and check with the team owner"))
}
