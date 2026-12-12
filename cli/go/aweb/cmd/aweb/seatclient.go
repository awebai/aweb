package main

import (
	"strings"
	"time"

	aweb "github.com/awebai/aw/aweb"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// grantSeatClient uses the grant's session key for request authentication.
// The server remains the authority for the grant's scope and freshness. The
// recorded subject is used by the SDK to verify the resident's messages.
func grantSeatClient(home standinghome.Home, team string) (*aweb.Client, standinghome.Service, error) {
	seat, err := standinghome.LoadGrantSeat(home, team)
	if err != nil {
		return nil, standinghome.Service{}, err
	}
	grant := seat.Grant
	domain, _, err := awid.ParseTeamID(seat.Service.Team)
	if err != nil {
		return nil, standinghome.Service{}, err
	}
	if grant.ExpiresAt != "never" {
		expires, err := time.Parse(time.RFC3339, strings.TrimSpace(grant.ExpiresAt))
		if err != nil {
			return nil, standinghome.Service{}, refuse("grant_freshness_unavailable", "The run grant has an invalid expiry. Mint a new grant from the resident's standing home and restart the worker.")
		}
		if !time.Now().Before(expires) {
			return nil, standinghome.Service{}, refuse("grant_expired", "The run grant expired. Mint a new grant from the resident's standing home and restart the worker.")
		}
	}
	pins, pinPath, err := loadTrustPins()
	if err != nil {
		return nil, standinghome.Service{}, err
	}
	client, err := aweb.NewWithGrant(seat.Service.Base, seat.SessionKey, strings.TrimSpace(grant.GrantID))
	if err != nil {
		return nil, standinghome.Service{}, err
	}
	subject := grant.Subject
	client.SetGrantSubject(seat.Service.Team, subject.DIDAW, subject.DIDKey, subject.Address, subject.Alias)
	client.SetE2EESenderAddress("")
	client.SetRequireRecipientBindingForDirectAddresses(strings.TrimSpace(subject.DIDAW) != "")
	// The pin was verified for the team namespace. A foreign resident's
	// address does not make that registry authoritative for its domain.
	if err := configureSenderResolution(client, pins, pinPath, seat.Service, domain); err != nil {
		return nil, standinghome.Service{}, err
	}
	return client, seat.Service, nil
}
