package grantapps

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
	streampolicy "github.com/awebai/aw/aweb/run"
)

// Installation is a team's installation of an app as the service reports it
// (aw: cli/go/cmd/aw/app_events.go:86-93).
type Installation struct {
	InstallationID string `json:"installation_id"`
	Generation     int64  `json:"generation"`
	State          string `json:"state"`
	Origin         string `json:"origin"`
	Digest         string `json:"digest"`
	// ManifestVersion is the version of the manifest variant Digest names.
	ManifestVersion int      `json:"manifest_version"`
	OriginVerified  bool     `json:"origin_verified"`
	GrantedScopes   []string `json:"granted_scopes"`
}

// Unavailable is an installation the service could not report now (aw:
// app_installation_approval.go:36-44). RetryAfter holds when Hinted.
type Unavailable struct {
	RetryAfter time.Duration
	Hinted     bool
}

func (e *Unavailable) Error() string { return "app_installation_unavailable" }

// ActiveInstallation is aw's activeInstallation
// (app_installation_approval.go:58-80). There is no cache: a decision must
// observe the team's current installation.
func ActiveInstallation(ctx context.Context, client *aweb.Client, teamID, appID string) (Installation, error) {
	var current Installation
	if client == nil {
		return current, &Unavailable{}
	}
	err := client.Get(ctx, "/v1/apps/"+url.PathEscape(appID)+"/installation?team_id="+url.QueryEscape(teamID), &current)
	if err != nil {
		var apiErr *awid.APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
			return current, fmt.Errorf("app_installation_inactive")
		}
		unavailable := &Unavailable{}
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusServiceUnavailable {
			unavailable.RetryAfter, unavailable.Hinted = streampolicy.RetryAfterWait(apiErr.RetryAfter, time.Now())
		}
		return current, unavailable
	}
	if !current.active() {
		return current, fmt.Errorf("app_installation_inactive")
	}
	return current, nil
}

func (i Installation) active() bool {
	return i.State == "active" && i.OriginVerified && strings.TrimSpace(i.InstallationID) != "" && i.Generation > 0
}

// ActiveInstallations is every app that the team has installed and that is
// active now, by its ID, read from the team's service. A failure is no answer,
// never an empty one.
func ActiveInstallations(ctx context.Context, client *aweb.Client, teamID string) (map[string]Installation, error) {
	var listed struct {
		TeamID string `json:"team_id"`
		Apps   []struct {
			AppID string `json:"app_id"`
			Installation
		} `json:"apps"`
	}
	if err := client.Get(ctx, "/v1/apps/installed?team_id="+url.QueryEscape(teamID), &listed); err != nil {
		return nil, err
	}
	if listed.TeamID != teamID || listed.Apps == nil {
		return nil, errors.New("the service's answer does not list this team's apps")
	}
	active := map[string]Installation{}
	for _, app := range listed.Apps {
		if app.active() {
			active[app.AppID] = app.Installation
		}
	}
	return active, nil
}
