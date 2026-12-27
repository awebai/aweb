package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
)

// hostedApplyEvery is how often the hosted service is asked how an apply
// stands.
const hostedApplyEvery = 2 * time.Second

// applyUnconfirmed is an apply whose result this aweb does not know. Another
// apply is no way to learn it: it submits the file as it is by then.
const applyUnconfirmed = "We couldn't confirm the change yet. Run aweb org plan to see whether it is in. Running aweb org apply again submits the file as it is now."

// hostedApplyRefusals says the service's refusals that an admin can act on.
var hostedApplyRefusals = map[string]string{
	"base_changed":            "another apply changed the organization meanwhile. See how aweb-org.yaml differs now with aweb org plan",
	"apply_in_progress":       "another change to the organization is not finished yet. Once it is, aweb org plan shows how aweb-org.yaml differs",
	"not_a_current_holder":    "you are not a current member of the organization's admin team",
	"request_unauthenticated": "the service could not authenticate the request",
	"organisation_not_active": "the organization is still being created, or is frozen",
	"evidence_unavailable":    "the service could not read what it needs. Run aweb org plan to see how the organization stands",
	"operation_unknown":       "aweb-org.yaml gives a team an operation that the service does not know",
	"team_not_registered":     "aweb-org.yaml names a team that the service does not hold. Create it with aweb id team create --name NAME",
	"apply_refused":           "the registry declined the change. Run aweb org plan to see how the organization stands",
	"admins_admit_moved":      "the operation admins.admit cannot move to another team yet",
}

// applyHostedOrg asks the service that holds the organisation's key to apply
// plan's record, as the person's member of the admin team. It is applied
// once the registry's own record, verified under the domain's controller,
// is plan's, whatever the service says.
func applyHostedOrg(ctx context.Context, out io.Writer, resolver awid.TXTResolver, plan *orgPlan, request orgApply, asJSON bool) error {
	p, err := request.person()
	if err != nil {
		return err
	}
	domain := plan.record["domain"].(string)
	held, _, err := heldSignIn(ctx, p.ID, p.Domain, resolver)
	if err != nil {
		return heldRefusal(err)
	}
	if held != nil {
		defer held.Close()
		show := out
		if asJSON {
			show = os.Stderr
		}
		if err := applyHeldOrg(ctx, held, show, plan); err != nil {
			return err
		}
		return confirmHostedApply(ctx, out, resolver, plan, asJSON)
	}
	custody, err := openPersonCustody(ctx, p)
	if err != nil {
		return err
	}
	defer custody.close()
	personDomain := awconfig.NormalizeDomain(p.Domain)
	selected, err := loadHumanParent(personDomain, strings.TrimSpace(p.ID))
	if err != nil {
		return err
	}
	record := selected.record
	membership, err := readPersonMembership(selected, plan.current["admin_team_id"].(string))
	if err != nil {
		return err
	}
	if _, err := registrysel.CheckPin(ctx, resolver, membership.domain, membership.pin); err != nil {
		return err
	}
	session, err := custody.session(p, selected)
	if err != nil {
		return err
	}
	session.operation = "apply aweb-org.yaml to " + domain + " as " + membership.cert.Alias + " of " + membership.teamID
	session.watchSignals()
	defer session.close()
	sign := personSigner(session, personDomain, selected)
	base, err := personTeamService(ctx, resolver, "", record.StableID, membership, personTeamRead(membership, record.DIDKey, sign))
	if err != nil {
		return err
	}
	session.operation += " at " + base
	client, err := awid.NewWithInteractiveSigner(base, record.DIDKey, membership.cert, sign)
	if err != nil {
		return err
	}
	if err := client.SetIDChain(selected.chain); err != nil {
		return err
	}
	client.SetHTTPClient(&http.Client{Timeout: 30 * time.Second, Transport: awid.NewAPITransport()})

	// The signed record carries DIDs only. Check the declared address after
	// confirmation and the custody and service reads, before the first POST.
	for _, check := range plan.permanent {
		if err := plan.recheckPermanentAgent(ctx, resolver, domain, check); err != nil {
			return err
		}
	}
	ask := map[string]any{"record": plan.record, "base": plan.current}
	instruction := ""
	for deadline := time.Now().Add(request.wait); ; {
		body, err := awid.CanonicalJSONValue(ask)
		if err != nil {
			return err
		}
		status, answer, err := client.PostOrganisationRecord(ctx, []byte(body))
		if err != nil {
			return withErrorClassification("apply_unknown", fmt.Errorf("%s\nDetail: %w", applyUnconfirmed, err))
		}
		settled, named, err := hostedApplyAnswer(domain, instruction, status, answer)
		if err != nil {
			return err
		}
		if settled {
			break
		}
		instruction = named
		ask["instruction_id"] = instruction
		if time.Now().Add(hostedApplyEvery).After(deadline) {
			if err := plan.write(out, asJSON, "pending", applyUnconfirmed); err != nil {
				return err
			}
			return &retainedResult{exit: 2, message: "apply pending"}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(hostedApplyEvery):
		}
	}
	return confirmHostedApply(ctx, out, resolver, plan, asJSON)
}

// confirmHostedApply says that plan is applied once the registry's own record is
// plan's.
func confirmHostedApply(ctx context.Context, out io.Writer, resolver awid.TXTResolver, plan *orgPlan, asJSON bool) error {
	now, err := readOrgRecord(ctx, resolver, plan.record["domain"].(string))
	if err != nil {
		return withErrorClassification("apply_unconfirmed", fmt.Errorf("The service says it applied aweb-org.yaml, and the registry could not confirm it. Once the registry answers, run aweb org plan to see whether the change is in.\nDetail: %w", err))
	}
	wanted, err := awid.CanonicalJSONValue(plan.record)
	if err != nil {
		return err
	}
	if shown, err := awid.CanonicalJSONValue(now.current); err != nil || shown != wanted {
		return refuse("apply_unconfirmed", "the service says it applied aweb-org.yaml, and the registry holds another record. Run aweb org plan to see how it differs.")
	}
	return plan.write(out, asJSON, "applied", "Applied.")
}

// hostedApplyAnswer reads the service's answer to an apply: whether it says
// the record is applied, or the instruction that will apply it, which is the
// one already named when one is.
func hostedApplyAnswer(domain, instruction string, status int, answer []byte) (settled bool, named string, err error) {
	unknown := withErrorClassification("apply_unknown", fmt.Errorf("%s\nDetail: the service gave an answer this aweb does not know (HTTP %d)", applyUnconfirmed, status))
	var said struct {
		Status        string
		Code          string
		Reason        string
		InstructionID *string `json:"instruction_id"`
	}
	if json.Unmarshal(answer, &said) != nil {
		return false, "", unknown
	}
	if said.InstructionID != nil {
		named = *said.InstructionID
		if named == "" || (instruction != "" && named != instruction) {
			return false, "", unknown
		}
	}
	if status == http.StatusOK || status == http.StatusAccepted {
		want := "applied"
		if status == http.StatusAccepted {
			want = "unsettled"
		}
		if _, ok := closedObject(answer, "status", "instruction_id"); !ok || said.Status != want || (want == "unsettled" && named == "") {
			return false, "", unknown
		}
		return want == "applied", named, nil
	}
	if !serviceCodePattern.MatchString(said.Code) || (said.Reason != "" && !serviceCodePattern.MatchString(said.Reason)) {
		return false, "", unknown
	}
	support := said.Code
	if said.Reason != "" {
		support += " (" + said.Reason + ")"
	}
	if said.Code == "apply_not_shown" {
		return false, "", refuse(said.Code, "%s\nFor support: %s", applyUnconfirmed, support)
	}
	why, ok := hostedApplyRefusals[said.Code]
	if !ok {
		why = "it gave a reason this aweb does not know. Run aweb org plan to see how the organization stands"
	}
	if !ok || said.Reason != "" {
		return false, "", refuse(said.Code, "The hosted service did not apply aweb-org.yaml to %s: %s.\nFor support: %s", domain, why, support)
	}
	return false, "", refuse(said.Code, "The hosted service did not apply aweb-org.yaml to %s: %s.", domain, why)
}
