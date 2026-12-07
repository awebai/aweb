package main

import (
	"path/filepath"
	"strings"

	"github.com/awebai/aw/aweb/awid"
)

func hostedAcceptEffectArguments(value any) (map[string]any, error) {
	f := newSeatBindingFields(value, "input.call.arguments", "team", "namespace", "name", "api_base", "invitation_file")
	team := f.text("team", seatBindingMaxNameBytes)
	namespace := f.domain("namespace")
	name := f.text("name", seatBindingMaxNameBytes)
	base := f.text("api_base", seatBindingMaxURLBytes)
	file := f.path("invitation_file")
	if f.err != nil {
		return nil, f.err
	}
	if name != strings.TrimSpace(name) {
		return nil, seatBindingInputRefusal("input.call.arguments.name must be the final local alias without surrounding whitespace")
	}
	canonical, _, err := awid.CanonicalTeamServerURL(base)
	if err != nil || canonical != base {
		return nil, seatBindingInputRefusal("input.call.arguments.api_base must be a canonical team service URL")
	}
	return map[string]any{"team": team, "namespace": namespace, "name": name, "api_base": base, "invitation_file": file}, nil
}

// readHostedSeatInvitation never exposes bearer bytes through diagnostics. The
// framework names this private file but does not open or retain its contents.
func readHostedSeatInvitation(path string) (awid.HostedInvitationToken, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || len(path) > seatBindingMaxPathBytes {
		return awid.HostedInvitationToken{}, seatBindingInputRefusal("--invitation-file must name an absolute, clean path to the host's mode 0600 file")
	}
	raw, err := readSeatBindingPrivateFileBytes(path, awid.HostedInvitationTokenInputLimit)
	if err != nil {
		return awid.HostedInvitationToken{}, seatBindingInputRefusal("read the host's mode 0600 invitation file: %v", err)
	}
	token, err := awid.ParseHostedInvitationToken(string(raw))
	if err != nil {
		return awid.HostedInvitationToken{}, seatBindingInputRefusal("the invitation file must contain one supported complete hosted token; keep the original attempt and check the host's invitation")
	}
	return token, nil
}
