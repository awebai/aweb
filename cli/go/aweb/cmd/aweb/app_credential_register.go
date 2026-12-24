package main

// app credential register is aw's holder handoff
// (cli/go/cmd/aw/app_role_cmd.go:113-206 and app_holder.go:103-196 at
// 4ee549559b): the holder creates a passkey at the app's human origin, in a
// browser this command opens, and exports the public credential with their
// team certificate and ID chain for the team owner to designate. What the
// new client changes:
//   - the holder is a person, selected as every person is (--human and
//     --human-domain, or the one signed in on this machine), at a terminal;
//     a home signs as itself and is never a human, so no home registers;
//   - a person selects no home, so --app-home names the standing home that
//     installed the app, whose pinned manifest is read and nothing written;
//   - the team, the certificate and the chain are the person's membership on
//     this machine, and the installation is read at that membership's
//     service;
//   - a handoff's refusal keeps its code under --json.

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
	"os/exec"
	"runtime"
	"strings"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/handoff"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// handoffLifetime bounds a command that waits on a browser handoff: the app
// expires a handoff after at most ten minutes.
const handoffLifetime = 11 * time.Minute

func newAppCredentialRegisterCmd() *cobra.Command {
	var role, out, appHome, human, humanDomain string
	cmd := &cobra.Command{
		Use:   "register <app>",
		Short: "Register a passkey for an app role, as the holder, and export it for the team owner",
		Long: "Opens the app's human origin in a browser, where you create a passkey, and writes the public\n" +
			"credential with your team certificate to --out (or stdout). Read its fingerprint to the team\n" +
			"owner over a channel your custodian does not control, such as in person or a call.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			p, err := selectedOrNamedPerson(cmd, human, humanDomain)
			if err != nil {
				return err
			}
			export, noticeContact, err := registerHolderCredential(cmd, p, appHome, args[0], role)
			if err != nil {
				var refusal *handoff.Error
				if errors.As(err, &refusal) {
					return withErrorCode(refusal.Code, err)
				}
				return err
			}
			digest, _ := export.Credential.SHA256()
			fmt.Fprintf(cmd.ErrOrStderr(), "Passkey registered for %s at %s.\nFingerprint: %s\n", export.Role, export.OwnerActsOrigin, awid.CredentialFingerprint(digest))
			data, err := json.MarshalIndent(export, "", "  ")
			if err != nil {
				return err
			}
			data = append(data, '\n')
			file := strings.TrimSpace(out)
			if file == "" {
				file = "FILE"
				_, err = cmd.OutOrStdout().Write(data)
			} else {
				err = os.WriteFile(out, data, 0o644)
			}
			if err != nil {
				return err
			}
			if file == "FILE" {
				fmt.Fprintln(cmd.ErrOrStderr(), "Save the export above to a file, FILE below.")
			}
			next := fmt.Sprintf("aweb app role designate %s --role %s --principal %s --credential %s", args[0], export.Role, export.Principal, file)
			if noticeContact {
				next += " --notice-contact CONTACT"
			}
			fmt.Fprintf(cmd.ErrOrStderr(), "Next, the team owner runs, in the home that installed the app:\n  %s\n", next)
			return nil
		},
	}
	cmd.Flags().StringVar(&role, "role", "", "The app role, as its manifest names it")
	cmd.Flags().StringVar(&out, "out", "", "Write the export to this file instead of stdout")
	cmd.Flags().StringVar(&appHome, "app-home", "", "The standing home that installed the app")
	addPersonFlags(cmd, &human, &humanDomain, "Register")
	return cmd
}

// holderAppHome is the standing home --app-home names, read for its
// installed app only.
func holderAppHome(named string) (standinghome.Home, error) {
	if strings.TrimSpace(named) == "" {
		return standinghome.Home{}, usage("--app-home is required: the standing home that installed the app, whose manifest names the app's origins")
	}
	wd, err := os.Getwd()
	if err != nil {
		return standinghome.Home{}, err
	}
	home, err := standinghome.Resolve(wd, &named)
	if err != nil {
		return standinghome.Home{}, err
	}
	if home.State != standinghome.StateStanding {
		return standinghome.Home{}, usage("--app-home %s is not a standing home; name the home the app was installed in with aweb plugin install", named)
	}
	return home, nil
}

// holderParty is who starts a handoff for a holding of an installed app:
// the app, the requester's team client and credentials, the holder, and the
// requester's signature on a request to the app origin.
type holderParty struct {
	app       *holderApp
	client    *aweb.Client
	signed    standinghome.SignedService
	principal string
	sign      handoff.Signer
	close     func()
}

// options are the handoff options for the party's holding of roleName
// (cli/go/cmd/aw/app_holder.go:104-141).
func (h *holderParty) options(cmd *cobra.Command, roleName string) (handoff.Options, error) {
	role, err := h.app.role(roleName)
	if err != nil {
		return handoff.Options{}, err
	}
	ctx, cancel := context.WithTimeout(commandContext(cmd), awid.APITimeout())
	defer cancel()
	installationID, err := h.app.installation(ctx, h.client, h.signed.Service.Team)
	if err != nil {
		return handoff.Options{}, err
	}
	return handoff.Options{
		Origins: handoff.Origins{App: h.app.Resolved.Manifest.App.Origin, Human: h.app.HumanOrigin},
		Scope:   handoff.Scope{InstallationID: installationID, Role: role.Name, Principal: h.principal},
		Sign:    h.sign,
		Open:    openBrowser,
		Notify:  cmd.ErrOrStderr(),
		HTTP:    &http.Client{Timeout: awid.APITimeout(), Transport: awid.NewAPITransport()},
	}, nil
}

// personHolder is the person p as their own holder, for the app appName
// installed in the standing home appHome.
func personHolder(cmd *cobra.Command, p *personSelection, appHome, appName string) (*holderParty, error) {
	home, err := holderAppHome(appHome)
	if err != nil {
		return nil, err
	}
	app, err := installedHolderApp(home, appName, reservedRootCommandNames(cmd.Root()))
	if err != nil {
		return nil, err
	}
	m, err := personMessaging(commandContext(cmd), p, selectedTeam(cmd), cmd.CommandPath())
	if err != nil {
		return nil, err
	}
	signed := m.standing.signed
	return &holderParty{app: app, client: m.Client, signed: signed, principal: signed.Identity.StableID, sign: personAppSigner(m), close: m.Close}, nil
}

// registerHolderCredential runs a credential handoff as the person p for the
// role roleName of the app installed in appHome, and returns its export and
// whether the role's designation names a notice contact.
func registerHolderCredential(cmd *cobra.Command, p *personSelection, appHome, appName, roleName string) (*holderCredentialExport, bool, error) {
	holder, err := personHolder(cmd, p, appHome, appName)
	if err != nil {
		return nil, false, err
	}
	defer holder.close()
	role, err := holder.app.role(roleName)
	if err != nil {
		return nil, false, err
	}
	signed := holder.signed
	if signed.Chain == nil {
		return nil, false, withErrorCode("id_chain_required", fmt.Errorf("%s has no installed ID chain on this machine, so it cannot show that it is a human", holder.principal))
	}
	certificate, err := awid.EncodeTeamCertificateHeader(signed.Certificate)
	if err != nil {
		return nil, false, err
	}
	opts, err := holder.options(cmd, roleName)
	if err != nil {
		return nil, false, err
	}
	ctx, cancel := context.WithTimeout(commandContext(cmd), handoffLifetime)
	defer cancel()
	credential, err := handoff.RegisterCredential(ctx, opts)
	if err != nil {
		return nil, false, err
	}
	return &holderCredentialExport{
		V: 1, Type: holderExportType, AppID: holder.app.AppID, OwnerActsOrigin: holder.app.HumanOrigin,
		InstallationID: opts.Scope.InstallationID, TeamID: signed.Service.Team, Role: opts.Scope.Role, Principal: holder.principal,
		Credential:  awid.HumanCredential{CredentialID: credential.CredentialID, PublicKey: credential.PublicKey, RPID: credential.RPID},
		Certificate: certificate, IDChain: signed.Chain,
	}, humanRoleActRequest{Role: role}.declaresNoticeContact(), nil
}

// appOriginSigner sends a request to an app origin with the team-auth v2
// headers sign gives it, following no redirect
// (cli/go/cmd/aw/app_holder.go:178-195).
func appOriginSigner(sign func(ctx context.Context, method string, target *url.URL, body []byte) (http.Header, error)) handoff.Signer {
	return func(ctx context.Context, method string, target *url.URL, body []byte) (*http.Response, error) {
		headers, err := sign(ctx, method, target, body)
		if err != nil {
			return nil, err
		}
		result, err := executeUnsignedManifestRequest(method, target, body, headers)
		if err != nil {
			return nil, err
		}
		return &http.Response{StatusCode: result.Status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(result.Body))}, nil
	}
}

// personAppSigner signs as the person of m, with their standing as their
// team requests carry it (grantapps.SignResidentRequest, for a person's
// signing session in place of a home's key).
func personAppSigner(m messaging) handoff.Signer {
	signed := m.standing.signed
	return appOriginSigner(func(ctx context.Context, method string, target *url.URL, body []byte) (http.Header, error) {
		// grantapps.SignResidentRequest' checks, before the keychain is asked.
		if signed.Certificate == nil || signed.Identity == nil {
			return nil, fmt.Errorf("the person's signing identity is required")
		}
		if strings.TrimSpace(signed.Certificate.Team) != strings.TrimSpace(signed.Service.Team) {
			return nil, fmt.Errorf("the person's team certificate is for %q, not the selected team %q", signed.Certificate.Team, signed.Service.Team)
		}
		if strings.TrimSpace(signed.Certificate.MemberDIDKey) != strings.TrimSpace(signed.Identity.DID) {
			return nil, fmt.Errorf("the person's team certificate names key %q, not their signing key %q", signed.Certificate.MemberDIDKey, signed.Identity.DID)
		}
		certificate, err := awid.EncodeTeamCertificateHeader(signed.Certificate)
		if err != nil {
			return nil, err
		}
		standing, err := awid.StandingClaims(ctx, m.standing)
		if err != nil {
			return nil, err
		}
		// The person is shown what they sign: the handoff's purpose, from the
		// signed body, or else the request itself.
		var start struct {
			Purpose string `json:"purpose"`
		}
		_ = json.Unmarshal(body, &start)
		description := fmt.Sprintf("%s %s", method, target.String())
		if purpose := strings.TrimSpace(start.Purpose); purpose != "" {
			description = fmt.Sprintf("start a %s handoff at %s", purpose, target.Host)
		}
		timestamp := time.Now().UTC().Format(time.RFC3339)
		signature, canonical, err := awid.SignRequestCredentialWithSigner(signed.Identity.DID, m.standing.sign, method, target,
			"team_id", signed.Service.Team, timestamp, body, standing, description)
		if err != nil {
			return nil, err
		}
		headers := http.Header{}
		headers.Set("Content-Type", "application/json")
		headers.Set("X-AWID-Team-Certificate", certificate)
		headers.Set("Authorization", fmt.Sprintf("DIDKey %s %s", signed.Identity.DID, signature))
		headers.Set("X-AWEB-Timestamp", timestamp)
		headers.Set("X-AWEB-Signed-Payload", base64.RawURLEncoding.EncodeToString([]byte(canonical)))
		headers.Set("X-AWEB-DID-AW", signed.Identity.StableID)
		return headers, nil
	})
}

// openBrowser opens target in the platform's browser
// (cli/go/cmd/aw/app_holder.go:171-188).
var openBrowser = func(target string) error {
	var command *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		command = exec.Command("open", target)
	case "windows":
		command = exec.Command("rundll32", "url.dll,FileProtocolHandler", target)
	default:
		command = exec.Command("xdg-open", target)
	}
	if err := command.Start(); err != nil {
		return err
	}
	go command.Wait() //nolint:errcheck // the opener's exit says nothing about the page
	return nil
}
