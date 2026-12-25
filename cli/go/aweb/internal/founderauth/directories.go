package founderauth

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"gopkg.in/yaml.v3"
)

// directoryStore is where a sign-in keeps the directory it gave each
// organisation on this computer, by domain.
func (p *Profile) directoryStore() awconfig.RecoveryFile {
	return awconfig.RecoveryFile{Home: p.store.Home, Name: "directories.json"}
}

func (p *Profile) directories() (map[string]string, error) {
	kept := map[string]string{}
	raw, err := p.directoryStore().ReadBounded(65536)
	if errors.Is(err, os.ErrNotExist) {
		return kept, nil
	}
	if err != nil {
		return nil, err
	}
	return kept, json.Unmarshal(raw, &kept)
}

// keepDirectory records that directory holds domain's aweb-org.yaml.
func (p *Profile) keepDirectory(domain, directory string) error {
	directory, err := filepath.Abs(directory)
	if err != nil {
		return err
	}
	kept, err := p.directories()
	if err != nil {
		return err
	}
	if kept[domain] == directory {
		return nil
	}
	kept[domain] = directory
	raw, err := json.Marshal(kept)
	if err != nil {
		return err
	}
	return p.directoryStore().Write(raw)
}

// directory is the one kept for domain while it still holds domain's
// aweb-org.yaml, and empty otherwise.
func (p *Profile) directory(domain string) string {
	kept, err := p.directories()
	if err != nil || kept[domain] == "" {
		return ""
	}
	raw, err := os.ReadFile(filepath.Join(kept[domain], "aweb-org.yaml"))
	var definition struct {
		Organization string `yaml:"organization"`
	}
	if err != nil || yaml.Unmarshal(raw, &definition) != nil || definition.Organization != domain {
		return ""
	}
	return kept[domain]
}

// Undirected is those of organisations, the person's at this
// sign-in's service, that this computer has no directory for, as far as it
// knows: this sign-in gave them none that is still there, and the person
// keeps no membership of them here. `aweb org create NAME` gives one.
func (p *Profile) Undirected(organisations []Organisation) ([]Organisation, error) {
	kept, err := personlocal.Organizations(p.Selection())
	if err != nil {
		return nil, err
	}
	var undirected []Organisation
	for _, o := range organisations {
		if o.Name != "" && !slices.Contains(kept, o.Domain) && p.directory(o.Domain) == "" {
			undirected = append(undirected, o)
		}
	}
	return undirected, nil
}
