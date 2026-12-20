package standinghome

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path/filepath"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/atomicfile"
)

// GrantRegistryFile is the grant seat's registry pin: the resident's own
// pinned registries, its team's and its identity's, copied at mint from the
// same verified reading as grant.yaml's aweb_url and team_did_key (Antares
// f6b7f388). aw's grant home records no registry; this entry sits beside
// grant.yaml, which keeps aw's format.
const GrantRegistryFile = "grant-registry.json"

const maxGrantRegistryBytes = 4096

type grantRegistry struct {
	RegistryURL         string `json:"registry_url"`
	IdentityRegistryURL string `json:"identity_registry_url"`
}

// GrantSeat is a grant seat's one locked reading: its grant, the session key
// it names, and its binding, the service and registry mint verified.
type GrantSeat struct {
	Grant      *awconfig.GrantHome
	SessionKey ed25519.PrivateKey
	Service    Service
}

// WriteGrantRegistry writes a fresh seat's registry pin: the resident's team
// registry and identity registry (Service.Registry and IdentityRegistry). Mint
// calls it in its locked write phase, before grant.yaml.
func WriteGrantRegistry(root, registry, identityRegistry string) error {
	data, err := json.Marshal(grantRegistry{RegistryURL: registry, IdentityRegistryURL: identityRegistry})
	if err != nil {
		return err
	}
	return atomicfile.WriteExclusive(filepath.Join(root, GrantRegistryFile), append(data, '\n'), 0o600)
}

// LoadGrantSeat reads home's grant seat under the shared side of the home's
// lock. team, when set, must be the grant's team. The binding is checked as a
// member's is: aweb_url stored exactly as a canonical service base, and each
// registry pin a canonical registry origin other than the frozen registry.
// The seat never reconfirms the binding: a changed team key or server record
// is met by minting the seat again from its resident.
func LoadGrantSeat(home Home, team string) (GrantSeat, error) {
	if home.State != StateGrantSeat {
		return GrantSeat{}, fmt.Errorf("no grant seat at %s", filepath.ToSlash(home.Root))
	}
	lock, err := lockHomeShared(home)
	if err != nil {
		return GrantSeat{}, err
	}
	defer lock.Close()
	grant, err := awconfig.LoadGrantHome(home.Root)
	if err != nil {
		return GrantSeat{}, err
	}
	grantTeam := strings.TrimSpace(grant.TeamID)
	if team = strings.TrimSpace(team); team != "" && team != grantTeam {
		return GrantSeat{}, fmt.Errorf("the grant seat %s is bound to team %s; --team %s conflicts", filepath.ToSlash(home.Root), grantTeam, team)
	}
	sessionKey, err := awid.LoadSigningKey(filepath.Join(home.Root, GrantSigningKeyFile))
	if err != nil {
		return GrantSeat{}, fmt.Errorf("load the grant session key of %s: %w", filepath.ToSlash(home.Root), err)
	}
	base, audience, err := awid.CanonicalTeamServerURL(grant.AwebURL)
	if err != nil {
		return GrantSeat{}, fmt.Errorf("the service binding of %s: grant.yaml aweb_url is not a canonical base: %w", filepath.ToSlash(home.Root), err)
	}
	if base != grant.AwebURL {
		return GrantSeat{}, fmt.Errorf("the service binding of %s: grant.yaml aweb_url is not stored exactly as its canonical base", filepath.ToSlash(home.Root))
	}
	registry, identityRegistry, err := ReadGrantRegistry(home.Root, grantTeam)
	if errors.Is(err, fs.ErrNotExist) {
		// Seats minted before the pin existed lack it; only a new mint writes it.
		return GrantSeat{}, fmt.Errorf("%s holds no registry pin (%s): it was minted before seats recorded one; mint the seat again from its resident", filepath.ToSlash(home.Root), GrantRegistryFile)
	}
	if err != nil {
		return GrantSeat{}, err
	}
	return GrantSeat{
		Grant:      grant,
		SessionKey: sessionKey,
		Service:    Service{Base: base, Audience: audience, Registry: registry, IdentityRegistry: identityRegistry, Team: grantTeam},
	}, nil
}

// ReadGrantRegistry reads a seat's registry pin, its team registry and its
// identity registry, before or after grant.yaml was published: a permanent
// run's mint replays it under the seat's lock (aweb-aegi.1). The pin is one
// record. A missing pin is fs.ErrNotExist.
func ReadGrantRegistry(root, team string) (registry, identityRegistry string, err error) {
	data, err := readRecord(filepath.Join(root, GrantRegistryFile), maxGrantRegistryBytes)
	if errors.Is(err, fs.ErrNotExist) {
		return "", "", err
	}
	if err != nil {
		return "", "", fmt.Errorf("read the registry pin of %s (%s): %w", filepath.ToSlash(root), GrantRegistryFile, err)
	}
	var pin grantRegistry
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&pin); err != nil {
		return "", "", fmt.Errorf("read the registry pin of %s (%s): %w", filepath.ToSlash(root), GrantRegistryFile, err)
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		return "", "", fmt.Errorf("%s must hold one registry pin record; mint the seat again from its resident", GrantRegistryFile)
	}
	home := Home{Root: root}
	if registry, err = pinnedRegistry(home, team, pin.RegistryURL); err != nil {
		return "", "", err
	}
	if identityRegistry, err = pinnedRegistry(home, "", pin.IdentityRegistryURL); err != nil {
		return "", "", err
	}
	return registry, identityRegistry, nil
}
