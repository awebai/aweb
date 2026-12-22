package main

// app role and app credential replace are aw's owner acts on an app's human
// roles (cli/go/cmd/aw/app_role_cmd.go:1-485 at 4ee549559b) on the standing
// home: the team owner designates or revokes a holder of a role the app's
// manifest declares, or replaces a holder's passkey, with an
// aweb.owner-act/1 act signed by the team's controller key and delivered to
// the app's human origin. What the standing home changes:
//   - the app's pinned manifest is the selected home's, and the team and the
//     installation are read with that home's one locked reading
//     (signedTeamClient);
//   - the team's controller key and its registry are loadOwnerTeamKey's, as
//     for `hooks activate`: the home's team-keys/ or --founder-home, checked
//     against the namespace's _awid record, and a hosted team is refused;
//   - the holder's team certificate, the team's roster and the holder's ID
//     tree are read at that one registry, the team's pin, as `id team
//     remove-member` evaluates a member; aw reads its configured default
//     registry and follows the holder's address to a discovered one. A holder
//     whose ID is not at the team's registry is refused;
//   - the holder's export is required: registering the owner's own passkey
//     arrives with `app credential register`.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/idexchange"
	"github.com/spf13/cobra"
)

const ownerActDeliveryPath = "/.well-known/aweb-owner-act"

func newAppCommand() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "app",
		Short: "Act on an installed app's roles held by a team's humans",
		Long: "Roles that an app's manifest declares under owner_acts are held by human members of the team.\n" +
			"The team owner binds and unbinds holders with signed acts.",
	}
	role := &cobra.Command{Use: "role", Short: "Designate or revoke a holder of an app role, as the team owner"}
	role.AddCommand(
		humanRoleActCmd("designate", "human-role.designate", "Designate a human member as a holder of an app role",
			"Signs human-role.designate with the team's controller key. Pass the holder's export with\n"+
				"--credential and sign only after both clients show the same fingerprint."),
		humanRoleActCmd("revoke", "human-role.revoke", "End a holder's holding of an app role", ""))
	credential := &cobra.Command{Use: "credential", Short: "Replace a holder's passkey for an app role"}
	credential.AddCommand(
		humanRoleActCmd("replace", "human-credential.replace", "Replace a holder's passkey, as the team owner",
			"Signs human-credential.replace with the team's controller key. The current passkey is retired\n"+
				"at once and the replacement takes effect after the app's cooling-off period."))
	cmd.AddCommand(role, credential)
	return cmd
}

// humanRoleActFlags are one human-role act's flags.
type humanRoleActFlags struct {
	role, principal, credential, noticeContact, founderHome string
	yes                                                     bool
}

func humanRoleActCmd(verb, act, short, long string) *cobra.Command {
	var flags humanRoleActFlags
	cmd := &cobra.Command{
		Use:   verb + " <app>",
		Short: short,
		Long:  long,
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runHumanRoleAct(cmd, act, args[0], flags)
		},
	}
	cmd.Flags().StringVar(&flags.role, "role", "", "The app role, as its manifest names it")
	cmd.Flags().StringVar(&flags.principal, "principal", "", "The holder's did:aw")
	cmd.Flags().BoolVar(&flags.yes, "yes", false, "Sign what is shown without asking")
	if act != "human-role.revoke" {
		cmd.Flags().StringVar(&flags.credential, "credential", "", "The holder's export from app credential register")
		cmd.Flags().StringVar(&flags.noticeContact, "notice-contact", "", "The notice contact, for a role that declares one")
	}
	addFounderKeyFlag(cmd, &flags.founderHome)
	return cmd
}

// runHumanRoleAct signs and delivers one human-role act as the team owner.
func runHumanRoleAct(cmd *cobra.Command, act, appName string, flags humanRoleActFlags) error {
	home, err := selectedHome(cmd)
	if err != nil {
		return err
	}
	app, err := installedHolderApp(home, appName, reservedRootCommandNames(cmd.Root()))
	if err != nil {
		return err
	}
	role, err := app.role(flags.role)
	if err != nil {
		return err
	}
	principal := strings.TrimSpace(flags.principal)
	if principal == "" {
		return usage("--principal is required")
	}
	client, signed, err := signedTeamClient(commandContext(cmd), home, selectedTeam(cmd), nil)
	if err != nil {
		return err
	}
	teamID := signed.Membership.TeamID
	ctx, cancel := context.WithTimeout(commandContext(cmd), awid.APITimeout())
	defer cancel()
	owner, release, err := loadOwnerTeamKey(ctx, home, teamID, flags.founderHome, strings.Join(strings.Fields(cmd.CommandPath())[1:], " "))
	if err != nil {
		return err
	}
	defer release()
	installationID, err := app.installation(ctx, client, teamID)
	if err != nil {
		return err
	}
	request := humanRoleActRequest{
		Act: act, AppID: app.AppID, Origin: app.HumanOrigin, Role: role,
		InstallationID: installationID, Principal: principal, NoticeContact: strings.TrimSpace(flags.noticeContact),
	}
	var holder *holderFacts
	if request.bindsCredential() {
		path := strings.TrimSpace(flags.credential)
		if path == "" {
			return withErrorCode("credential_required", fmt.Errorf("--credential is required: the holder's export from app credential register"))
		}
		export, err := readHolderExport(path)
		if err != nil {
			return err
		}
		if err := export.bindsTo(holderBinding{app.AppID, app.HumanOrigin, installationID, teamID, role.Name, principal}); err != nil {
			return err
		}
		if holder, err = verifyHolderEvidence(ctx, export, teamID, owner, teamServiceResolver); err != nil {
			return err
		}
		request.Credential, request.Certificate = &export.Credential, export.Certificate
	}
	if err := request.check(); err != nil {
		return err
	}
	subject, err := request.subject()
	if err != nil {
		return err
	}
	fields, err := newOwnerAct(act, teamID, app.HumanOrigin, owner.key, subject, time.Now())
	if err != nil {
		return err
	}
	// Refuse an act a verifier would refuse before asking the owner to sign it.
	if _, err := awid.OwnerActSigningBytes(fields); err != nil {
		return err
	}
	fmt.Fprint(cmd.ErrOrStderr(), formatHumanRoleAct(fields, request, holder))
	if err := confirmOwnerAct(flags.yes); err != nil {
		return err
	}
	signing, signature, err := awid.SignOwnerAct(owner.key, fields)
	if err != nil {
		return err
	}
	result, err := deliverOwnerAct(commandContext(cmd), app.HumanOrigin, request.deliveryBody(signing, signature))
	if err != nil {
		return err
	}
	return printOutput(cmd, result, func(value any) string {
		r := value.(map[string]any)
		return fmt.Sprintf("%s for %s took effect at %s.\n", r["act"], r["principal"], r["effective_at"])
	})
}

// holderFacts are what the registry says about a holder, shown to the owner.
type holderFacts struct {
	Alias   string
	Address string
	Kind    string
}

// verifyHolderEvidence refuses to bind a holder unless its certificate is an
// active certificate of the team, signed under the team's current key and
// naming the principal, and its ID chain shows the principal's own kind is
// human. Everything is read at the team's pin, with the team's key.
func verifyHolderEvidence(ctx context.Context, e *holderCredentialExport, teamID string, owner teamController, resolver awid.TXTResolver) (*holderFacts, error) {
	notMember := func(reason string) error {
		return withErrorCode("principal_not_member", fmt.Errorf("%s is not shown to be a current member of %s: %s", e.Principal, teamID, reason))
	}
	cert, err := awid.DecodeTeamCertificateHeader(e.Certificate)
	if err != nil {
		return nil, notMember(err.Error())
	}
	if cert.Team != teamID || cert.MemberDIDAW != e.Principal {
		return nil, notMember("the certificate names another team or member")
	}
	domain, name, err := awid.ParseTeamID(teamID)
	if err != nil {
		return nil, err
	}
	team, err := owner.registry.GetTeam(ctx, owner.pin, domain, name, owner.key)
	if err != nil {
		return nil, withErrorCode("principal_status_unavailable", fmt.Errorf("team %s could not be read at its registry, so its membership is unknown; nothing was signed. Retry shortly: %w", teamID, err))
	}
	// The registry's list of active certificates, read next, stands for
	// registration.
	if _, err := awid.CheckTeamCertificate(e.Certificate, awid.TeamCertificateFacts{
		SubjectDIDKey: cert.MemberDIDKey,
		TeamDIDKey:    team.TeamDIDKey,
		Registered:    awid.RegistrationNotRequired(),
	}); err != nil {
		return nil, notMember("the certificate does not verify under the team's current key")
	}
	active, err := owner.registry.ListCertificates(ctx, owner.pin, domain, name, true, owner.key)
	if err != nil {
		return nil, withErrorCode("principal_status_unavailable", fmt.Errorf("team %s's certificates could not be listed at its registry, so its membership is unknown; nothing was signed. Retry shortly: %w", teamID, err))
	}
	current := false
	for _, c := range active {
		if c.CertificateID == cert.CertificateID && c.MemberDIDKey == cert.MemberDIDKey && c.MemberDIDAW == cert.MemberDIDAW && c.RevokedAt == "" {
			current = true
		}
	}
	if !current {
		return nil, notMember("the certificate is not an active certificate of the team")
	}
	kind, err := holderKind(ctx, e, cert, teamID, owner, resolver)
	if err != nil {
		return nil, err
	}
	return &holderFacts{Alias: cert.Alias, Address: cert.MemberAddress, Kind: kind}, nil
}

// holderKind verifies the holder's ID chain for its certified key and
// returns its kind, which must be human. The holder's enrollment and its ID
// tree's status are read at the team's pin, independently of the exported
// chain (nearestHumanOf reads a member the same way).
func holderKind(ctx context.Context, e *holderCredentialExport, cert *awid.TeamCertificate, teamID string, owner teamController, resolver awid.TXTResolver) (string, error) {
	unavailable := func(err error) error { return withErrorCode("principal_status_unavailable", err) }
	certificates, _ := e.IDChain["certificates"].([]any)
	domain := ""
	if len(certificates) > 0 {
		last, _ := certificates[len(certificates)-1].(map[string]any)
		inner, _ := last["certificate"].(map[string]any)
		domain, _ = inner["domain"].(string)
	}
	// The holder's ID is read at the team's registry only (aweb-cli.md
	// section 2.4): an ID that registry does not hold is a known limit of
	// this version, said as one, and kept apart from an outage.
	resolution, err := owner.registry.ResolveKeyAt(ctx, owner.pin, e.Principal)
	if registryHasNo(err) {
		return "", unavailable(fmt.Errorf("%s's ID is at another registry than team %s's (%s); this version designates only holders whose ID is at the team's registry, so it cannot designate them yet", e.Principal, teamID, owner.pin))
	}
	if err != nil || resolution == nil {
		return "", unavailable(fmt.Errorf("%s's ID could not be read at team %s's registry (%s); nothing was signed. Retry shortly: %v", e.Principal, teamID, owner.pin, err))
	}
	enrollment := resolution.IDTreeEnrollmentOf(e.Principal, cert.MemberDIDKey, time.Now())
	opts := idexchange.WhoOptions{
		Registry: owner.registry, TXTResolver: resolver, Status: noStatus{},
		ReceivedEnrollment: func(context.Context, string, string) awid.IDTreeEnrollmentResult { return enrollment },
	}
	if enrollment.State == "enrolled" && enrollment.Domain != nil {
		status, err := pinnedStatus(ctx, resolver, *enrollment.Domain, owner.pin)
		if err != nil {
			return "", unavailable(fmt.Errorf("the holder's ID tree's status could not be read: %w", err))
		}
		opts.Status = status
	}
	out, err := idexchange.VerifyPresentation(ctx, awid.IDChainSubject{ID: e.Principal, DIDKey: cert.MemberDIDKey}, e.IDChain, domain, opts)
	if err != nil {
		return "", unavailable(err)
	}
	if out.Outcome == "unavailable" {
		return "", unavailable(fmt.Errorf("the holder's ID chain could not be checked: %s", out.Reason))
	}
	if out.IdentityValid == nil || !*out.IdentityValid || out.Kind == nil {
		return "", withErrorCode("principal_not_human", fmt.Errorf("the holder's ID chain does not verify: %s", out.Reason))
	}
	if *out.Kind != "human" {
		return "", withErrorCode("principal_not_human", fmt.Errorf("%s is a %s, not a human", e.Principal, *out.Kind))
	}
	return *out.Kind, nil
}

func formatHumanRoleAct(fields map[string]any, r humanRoleActRequest, holder *holderFacts) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Owner act %s for team %s\n", fields["act"], fields["team_id"])
	fmt.Fprintf(&b, "  app:        %s at %s\n", r.AppID, r.Origin)
	fmt.Fprintf(&b, "  role:       %s (%s, %s)\n", r.Role.Name, r.AppID, r.Role.Label)
	fmt.Fprintf(&b, "  principal:  %s\n", r.Principal)
	if holder != nil {
		fmt.Fprintf(&b, "              alias %s, address %s, kind %s\n", holder.Alias, holder.Address, holder.Kind)
	}
	if r.Credential != nil {
		digest, _ := r.Credential.SHA256()
		fmt.Fprintf(&b, "  credential: browser passkey at %s\n", r.Credential.RPID)
		fmt.Fprintf(&b, "  fingerprint: %s\n", awid.CredentialFingerprint(digest))
	}
	if r.NoticeContact != "" {
		fmt.Fprintf(&b, "  notice contact: %s\n", r.NoticeContact)
	}
	fmt.Fprintf(&b, "  verifier:   %s\n", fields["aud"])
	fmt.Fprintf(&b, "  signer:     %s\n", fields["team_key_did"])
	return b.String()
}

// errOwnerActAppliedEarlier is the receiver's 409 applied_earlier: this
// exact act took effect on an earlier delivery. No other answer means that,
// whatever its body says.
var errOwnerActAppliedEarlier = errors.New("the app already applied this act")

// deliverOwnerAct posts a signed act to the app's human origin, with no
// team-auth and no redirect, and returns the app's answer.
func deliverOwnerAct(ctx context.Context, humanOrigin string, body map[string]any) (map[string]any, error) {
	data, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, awid.APITimeout())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, humanOrigin+ownerActDeliveryPath, bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{
		Timeout: awid.APITimeout(), Transport: awid.NewAPITransport(),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	reply, err := readAllBounded(resp.Body, maxResponseBytes)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		code := ownerActRefusalCode(reply)
		if code == "" {
			code = fmt.Sprintf("owner_act_http_%d", resp.StatusCode)
		}
		if resp.StatusCode == http.StatusConflict && code == "applied_earlier" {
			return nil, withErrorCode(code, errOwnerActAppliedEarlier)
		}
		return nil, withErrorCode(code, fmt.Errorf("%s refused the act (%d %s)", humanOrigin, resp.StatusCode, code))
	}
	var result map[string]any
	if err := json.Unmarshal(reply, &result); err != nil {
		return nil, fmt.Errorf("read the app's answer: %w", err)
	}
	return result, nil
}

// ownerActRefusalCode is the `detail` code of an app's refusal body, or ""
// (aw's handoff.RefusalCode, cli/go/internal/handoff/client.go:333-346).
func ownerActRefusalCode(body []byte) string {
	var reply struct {
		Detail any `json:"detail"`
	}
	if json.Unmarshal(body, &reply) != nil {
		return ""
	}
	code, _ := reply.Detail.(string)
	if strings.ContainsAny(code, " \n") || len(code) > 64 {
		return ""
	}
	return code
}
