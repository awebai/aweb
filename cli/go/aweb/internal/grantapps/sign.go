package grantapps

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/appmanifest"
)

// Resident custody signs one installed-app tool call for a grant: aw's
// signAppRequest (cli/go/cmd/aw/custody_app.go:55-188). Custody is
// authoritative. It re-interprets the call against the resident's mint-time
// snapshot of that exact tool, chooses origin, method, path and body itself,
// and signs the ordinary team-auth v2 request with the resident's key and team
// certificate. It never signs worker-supplied bytes. The service runs the
// steps in aw's order: Verify, its own admission of the grant, Authorize, its
// replay reservation, then Request.

// Refusal is a custody refusal. Code goes on the wire; Message, when set, is
// the recovery advice sent with it.
type Refusal struct {
	Code    string
	Message string
}

func (e *Refusal) Error() string { return e.Code }

func refused(code string) error { return &Refusal{Code: code} }

// installationRefusal is aw's installationApprovalError
// (app_installation_approval.go:29-34) without its commands: the companion
// does not know the resident's command line, only that it must re-approve.
func installationRefusal(code string) error {
	return &Refusal{Code: code, Message: "The team's installation approval is missing, inactive or changed. The resident re-approves the app for the team's current installation and mints a new grant; restart the worker using that new grant seat."}
}

// Verify checks the operation and the session key's proof over the request
// digest (aw: custody_app.go:59-68).
func Verify(req *awid.AppRequestSignRequest) error {
	if req == nil {
		return refused("bad_request")
	}
	if strings.TrimSpace(req.Operation) != "sign_app_request" {
		return refused("unsupported_operation")
	}
	return awid.VerifyAppRequestCustodyProof(req)
}

// Authorize reads the admitted grant's snapshot and checks that it holds the
// app for the request's team, under the team's current installation (aw:
// custody_app.go:73-96).
func Authorize(ctx context.Context, residentHome string, client *aweb.Client, req *awid.AppRequestSignRequest) (App, error) {
	snap, err := Load(residentHome, req.GrantID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return App{}, refused("app_tool_denied")
		}
		return App{}, refused("app_tool_policy_unavailable")
	}
	if strings.TrimSpace(snap.TeamID) != strings.TrimSpace(req.TeamID) {
		return App{}, refused("grant_team_mismatch")
	}
	app, ok := snap.Apps[strings.TrimSpace(req.AppID)]
	if !ok {
		return App{}, refused("app_tool_denied")
	}
	if strings.TrimSpace(app.InstallationID) == "" {
		return App{}, installationRefusal("app_installation_required")
	}
	current, err := ActiveInstallation(ctx, client, snap.TeamID, req.AppID)
	if err != nil {
		return App{}, installationRefusal(err.Error())
	}
	if current.InstallationID != app.InstallationID {
		return App{}, installationRefusal("app_installation_changed")
	}
	return app, nil
}

// Signer adds the resident's team-auth v2 headers to the request custody
// built.
type Signer func(headers http.Header, method string, target *url.URL, body []byte) error

// Request builds and signs the request for the authorized app's tool (aw:
// custody_app.go:105-188). deniedOrigins are the coordination and registry
// origins (DeniedOrigins). The snapshot's app id was checked against the
// root command names when it was minted, so none are passed here.
func Request(app App, req *awid.AppRequestSignRequest, deniedOrigins []string, sign Signer) (*awid.AppRequestSignResponse, error) {
	var tool *appmanifest.Tool
	for i := range app.Tools {
		if strings.TrimSpace(app.Tools[i].Name) == strings.TrimSpace(req.Verb) {
			if tool != nil {
				return nil, refused("app_tool_policy_unavailable")
			}
			tool = &app.Tools[i]
		}
	}
	if tool == nil || strings.TrimSpace(tool.Auth) == "none" {
		return nil, refused("app_tool_denied")
	}
	args := req.Args
	if args == nil {
		args = map[string]any{}
	}
	for _, param := range tool.Params {
		if strings.TrimSpace(param.In) != "path" {
			continue
		}
		value, _ := args[param.Name].(string)
		if !appmanifest.SafePathParamValue(value) {
			return nil, refused("app_request_not_allowed")
		}
	}
	var rawBody []byte
	if strings.TrimSpace(req.RawBody) != "" {
		var err error
		rawBody, err = base64.StdEncoding.DecodeString(req.RawBody)
		if err != nil {
			return nil, refused("bad_request")
		}
	}
	manifest := appmanifest.Manifest{ManifestVersion: app.ManifestVersion, App: app.App, Tools: []appmanifest.Tool{*tool}}
	resolved, err := appmanifest.Resolve(manifest, nil)
	if err != nil {
		return nil, refused("app_request_not_allowed")
	}
	if err := resolved.CheckInvocationContext(tool.Name, nil); err != nil {
		return nil, refused("app_tool_denied")
	}
	spec, err := appmanifest.Interpret(appmanifest.InterpretRequest{Manifest: manifest, Verb: tool.Name, Args: args, RawBody: rawBody})
	if err != nil {
		return nil, refused("app_request_not_allowed")
	}
	// aw refuses "none" here. "team-cert" is the only signed auth a grant's
	// snapshot holds: the mint leaves identity tools out (cmd/aweb
	// app_grant.go), and custody never signs one with the resident's team
	// certificate.
	if spec.Auth != "team-cert" {
		return nil, refused("app_tool_denied")
	}
	target, err := url.Parse(spec.URL)
	if err != nil {
		return nil, refused("app_request_not_allowed")
	}
	requestOrigin, err := CanonicalOrigin(target.Scheme + "://" + target.Host)
	if err != nil {
		return nil, refused("app_request_not_allowed")
	}
	snapshotOrigin, err := CanonicalOrigin(app.App.Origin)
	if err != nil || requestOrigin != snapshotOrigin {
		return nil, refused("app_request_not_allowed")
	}
	if CanonicalOriginSet(deniedOrigins)[requestOrigin] {
		return nil, refused("app_request_not_allowed")
	}
	headers := make(http.Header)
	for k, v := range spec.Headers {
		headers.Set(k, v)
	}
	if err := sign(headers, spec.Method, target, spec.Body); err != nil {
		return nil, refused("app_request_sign_failed")
	}
	out := &awid.AppRequestSignResponse{Method: spec.Method, URL: target.String(), Body: base64.StdEncoding.EncodeToString(spec.Body), Headers: map[string]string{}}
	for k := range headers {
		out.Headers[k] = headers.Get(k)
	}
	return out, nil
}
