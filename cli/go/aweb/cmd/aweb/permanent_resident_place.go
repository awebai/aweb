package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

// Where a permanent agent's own identity home is on this machine, kept by its
// did:aw, so that a schedule finds it with nobody there to name it. It is a
// place and no authority: whoever uses the home verifies that it holds this
// did:aw, and looks for no other.

type residentPlace struct {
	Home string `json:"home"`
}

func residentPlaceFile(did string) (awconfig.RecoveryFile, error) {
	if !awid.RegisteredIDValid(did) {
		return awconfig.RecoveryFile{}, usage("%q is not a permanent agent's did:aw", did)
	}
	dir, err := awconfig.PathInUserState("permanent-agents")
	if err != nil {
		return awconfig.RecoveryFile{}, err
	}
	return awconfig.RecoveryFile{Home: awconfig.IdentityHome{Root: dir, Source: awconfig.IdentityHomeFlag},
		Name: strings.ReplaceAll(did, ":", "-") + ".json"}, nil
}

// keepResidentPlace records home as the place of the agent it holds, and
// returns that agent's did:aw.
func keepResidentPlace(home standinghome.Home, resolver awid.TXTResolver) (string, error) {
	if home.State != standinghome.StateStanding || !filepath.IsAbs(home.Root) {
		return "", refuse("permanent_resident_unavailable", "%s is not a permanent agent's own home.", home.Root)
	}
	self, err := selectStandingIdentity(home, resolver)
	if err != nil {
		return "", err
	}
	if self.record.Address == "" {
		return "", refuse("permanent_resident_unavailable", "%s holds no permanent agent: its identity has no address.", home.Root)
	}
	file, err := residentPlaceFile(self.record.StableID)
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(residentPlace{Home: home.Root})
	if err != nil {
		return "", err
	}
	return self.record.StableID, file.Write(raw)
}

// keptResidentHome is the home kept for the agent did.
func keptResidentHome(did string) (standinghome.Home, error) {
	file, err := residentPlaceFile(did)
	if err != nil {
		return standinghome.Home{}, err
	}
	raw, err := file.ReadBounded(8192)
	if errors.Is(err, os.ErrNotExist) {
		return standinghome.Home{}, refuse("permanent_resident_unknown", "This machine does not know where the agent %s has its home. Start it once with aweb --identity-home HOME spawn … --permanent NAME.", did)
	}
	if err != nil {
		return standinghome.Home{}, err
	}
	var place residentPlace
	if err := json.Unmarshal(raw, &place); err != nil || !filepath.IsAbs(place.Home) {
		return standinghome.Home{}, refuse("permanent_resident_unknown", "The record of where %s has its home cannot be read.", did)
	}
	home, err := standinghome.Resolve("", &place.Home)
	if err != nil {
		return standinghome.Home{}, err
	}
	if home.State != standinghome.StateStanding {
		return standinghome.Home{}, refuse("permanent_resident_unavailable", "The home of %s is no longer at %s.", did, place.Home)
	}
	return home, nil
}
