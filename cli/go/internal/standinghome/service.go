package standinghome

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/awebai/aw/awconfig"
	"github.com/awebai/aw/awid"
	"github.com/awebai/aw/internal/atomicfile"
)

// ServiceFile binds the home to the one aweb service it talks to (B9 §3.1).
// Every request goes to this base; no environment variable, response or
// address domain can choose another.
const ServiceFile = "service.json"

const maxServiceBytes = 4 * 1024

// Service is a home's bound aweb service: the exact API base, mount included,
// and its origin, which is the audience a v2 request signs.
type Service struct {
	Base     string
	Audience string
}

// ServiceBinding is the outcome of BindService. Created is false when the home
// was already bound to the same base.
type ServiceBinding struct {
	Service Service
	Created bool
}

// serviceRecord ties the base to the identity and issuer it was bound for, so a
// record is never read for another home's identity.
type serviceRecord struct {
	Service  string `json:"service"`
	DIDKey   string `json:"did_key"`
	Registry string `json:"registry,omitempty"`
}

// BindService records base as the home's service for checked, the identity
// and issuer the caller verified before its network work. The caller has
// already verified base: onboarding against the team's signed server record,
// or a fixture against the service it started. base must be canonical and is
// kept exactly. Under the home lock the identity is read again, and a home
// whose identity or issuer is no longer checked's is refused with nothing
// written. The record is written once: binding the same base again answers
// from the record, and any other base is refused with the record unchanged.
// No network work happens here.
func BindService(root, base string, checked Identity) (ServiceBinding, error) {
	service, err := canonicalService(base)
	if err != nil {
		return ServiceBinding{}, fmt.Errorf("bind a service to %s: %w", filepath.ToSlash(root), err)
	}
	lock, err := awconfig.TryLockExistingExclusive(filepath.Join(root, MarkerFile))
	if err != nil {
		return ServiceBinding{}, fmt.Errorf("bind a service to %s: take the home lock: %w", filepath.ToSlash(root), err)
	}
	defer lock.Close()
	identity, err := LoadIdentity(root)
	if err != nil {
		return ServiceBinding{}, fmt.Errorf("bind a service: %w", err)
	}
	if identity.DIDKey != checked.DIDKey || identity.Registry != checked.Registry {
		return ServiceBinding{}, fmt.Errorf("bind a service to %s: its identity or issuer changed since it was checked", filepath.ToSlash(root))
	}
	data, err := json.Marshal(serviceRecord{Service: service.Base, DIDKey: identity.DIDKey, Registry: identity.Registry})
	if err != nil {
		return ServiceBinding{}, err
	}
	err = atomicfile.WriteExclusive(filepath.Join(root, ServiceFile), append(data, '\n'), 0o600)
	if err == nil {
		return ServiceBinding{Service: service, Created: true}, nil
	}
	if !errors.Is(err, os.ErrExist) {
		return ServiceBinding{}, err
	}
	bound, err := LoadService(root)
	if err != nil {
		return ServiceBinding{}, err
	}
	if bound != service {
		return ServiceBinding{}, fmt.Errorf("identity home %s is bound to the service %s, not %s", filepath.ToSlash(root), bound.Base, service.Base)
	}
	return ServiceBinding{Service: service}, nil
}

// LoadService reads the home's service through the record reader. The record
// must name this home's identity and issuer.
func LoadService(root string) (Service, error) {
	data, err := readRecord(filepath.Join(root, ServiceFile), maxServiceBytes)
	if err != nil {
		return Service{}, fmt.Errorf("read the service of %s: %w", filepath.ToSlash(root), err)
	}
	var record serviceRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return Service{}, fmt.Errorf("read the service of %s: %w", filepath.ToSlash(root), err)
	}
	service, err := canonicalService(record.Service)
	if err != nil {
		return Service{}, fmt.Errorf("read the service of %s: %w", filepath.ToSlash(root), err)
	}
	identity, err := LoadIdentity(root)
	if err != nil {
		return Service{}, err
	}
	if record.DIDKey != identity.DIDKey || record.Registry != identity.Registry {
		return Service{}, fmt.Errorf("the service of %s was bound for another identity or issuer", filepath.ToSlash(root))
	}
	return service, nil
}

func canonicalService(base string) (Service, error) {
	canonical, audience, err := awid.CanonicalTeamServerURL(base)
	if err != nil {
		return Service{}, err
	}
	return Service{Base: canonical, Audience: audience}, nil
}
