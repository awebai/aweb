package personlocal

import (
	"errors"
	"io/fs"
	"slices"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
)

// Organizations is the domains of the organizations this computer knows
// person is in: a founder's own, and every team their record holds a
// membership of.
func Organizations(person Selection) ([]string, error) {
	domains := []string{}
	if person.Kind == "founder" && person.Domain != "" {
		domains = append(domains, person.Domain)
	}
	if person.ID == "" {
		// An account with no ID yet is in no organisation.
		return domains, nil
	}
	dir, err := awconfig.HumanRecordDir(person.Domain, person.ID)
	if err != nil {
		return nil, err
	}
	state, err := awconfig.LoadTeamStateFromIdentityHome(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if state != nil {
		for _, membership := range state.Memberships {
			if domain, _, err := awid.ParseTeamID(membership.TeamID); err == nil {
				domains = append(domains, domain)
			}
		}
	}
	slices.Sort(domains)
	return slices.Compact(domains), nil
}
