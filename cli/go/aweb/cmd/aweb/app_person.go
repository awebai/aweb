package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/appmanifest"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// A person calls an app of their team as themselves: `aweb <app> <verb>`
// where no home is selected (docs/app-manifest.md, "Tool invocation
// contexts"). The app is the one their team has installed, read on each call,
// and the call is planned as an agent's is (planAppCall) and signed by the
// person's own custody. A person whose key a service holds signs nothing
// here: their custody refuses it (service_custody).

// appCallingPerson is the person signed in here, when they are at the
// terminal and nothing selected home, and whether there is one. With nobody,
// the word is no app's, and the command line says so.
func appCallingPerson(home standinghome.Home, show io.Writer) (*personSelection, bool) {
	if !noHome(home) {
		return nil, false
	}
	selection, err := personlocal.Selected()
	if err != nil {
		return nil, false
	}
	p := &personSelection{ID: selection.ID, Domain: selection.Domain, Show: show}
	personAt(p)
	return p, p.Terminal() == nil
}

// executePersonApp calls the app name as p, in team or, when it is empty, in
// the team they act in, as `aweb mail` does.
func executePersonApp(ctx context.Context, p *personSelection, team string, reserved map[string]bool, name string, args []string) (*installedManifestToolResult, error) {
	m, err := personMessaging(ctx, p, team, "aweb "+name)
	if err != nil {
		return nil, err
	}
	defer m.Close()
	read, cancel := context.WithTimeout(ctx, awid.APITimeout())
	defer cancel()
	app, err := installedTeamApp(read, m.Client, m.Service.Team, name, reserved)
	if err != nil {
		if hasErrorCode(err, "app_installation_inactive") {
			return nil, withErrorCode("app_installation_inactive", fmt.Errorf("%s is not an aweb command, and team %s has no app of that name. An agent of the team installs an app with aweb plugin install", name, m.Service.Team))
		}
		return nil, err
	}
	call, err := planAppCall(name, app.Resolved, reserved, args, (*appmanifest.Resolved).CheckPersonTool, nil)
	if err != nil {
		return nil, err
	}
	if call.Help != nil {
		return &installedManifestToolResult{Status: http.StatusOK, Body: call.Help}, nil
	}
	switch call.Auth {
	case "none":
	case "identity":
		identity, timestamp := m.standing.signed.Identity, time.Now().UTC().Format(time.RFC3339)
		signature, canonical, err := awid.SignRequestCredentialWithSigner(identity.DID, m.standing.sign, call.Method, call.URL,
			"did_aw", identity.StableID, timestamp, call.Body, nil, call.Method+" "+call.URL.String())
		if err != nil {
			return nil, err
		}
		setIdentityRequestHeaders(call.Headers, identity.DID, signature, canonical, identity.StableID, call.Body, timestamp)
	default:
		signed, err := personAppHeaders(m)(ctx, call.Method, call.URL, call.Body)
		if err != nil {
			return nil, err
		}
		for key, values := range signed {
			// The manifest's own content type stands, as for an agent's call.
			if key != "Content-Type" || (len(call.Body) > 0 && strings.TrimSpace(call.Headers.Get(key)) == "") {
				call.Headers[key] = values
			}
		}
	}
	return call.send()
}
