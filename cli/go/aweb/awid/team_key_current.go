package awid

import (
	"context"
	"errors"
	"fmt"
)

// TeamKeyUnprovedError is a registry's key act that does not establish its
// team's current key. A read that failed is not one: it is returned as it
// failed.
type TeamKeyUnprovedError struct {
	Err error
}

func (e *TeamKeyUnprovedError) Error() string { return e.Err.Error() }
func (e *TeamKeyUnprovedError) Unwrap() error { return e.Err }

// CurrentTeamKey is the current key of domain's team name: the one the
// latest controller-signed create or rotation at registryURL names
// (docs/awid-sot.md, GET .../key-act), once that act verifies and its signer
// is the controller authority, the domain's DNS authority, establishes for
// the namespace. It needs no member's signature, so it reads a private
// team's key too. It does not prove that the team was created under that
// key.
func (c *RegistryClient) CurrentTeamKey(ctx context.Context, registryURL, domain, name string, authority DomainAuthority) (string, error) {
	act, err := c.GetTeamKeyAct(ctx, registryURL, domain, name)
	if err != nil {
		return "", err
	}
	if act.TeamID != BuildTeamID(domain, name) {
		return "", &TeamKeyUnprovedError{Err: fmt.Errorf("the key act names team %q", act.TeamID)}
	}
	key, err := ExtractPublicKey(act.TeamDIDKey)
	if err != nil || ComputeDIDKey(key) != act.TeamDIDKey {
		return "", &TeamKeyUnprovedError{Err: errors.New("the key act has no canonical team key")}
	}
	verified, err := VerifyTeamKeyAct(*act, domain, name, act.TeamDIDKey)
	if err != nil {
		return "", &TeamKeyUnprovedError{Err: err}
	}
	controller, err := c.IDNamespaceController(ctx, domain, registryURL, authority)
	if err != nil {
		return "", err
	}
	if verified.SignerDIDKey != controller {
		return "", &TeamKeyUnprovedError{Err: errors.New("the key act signer is not the namespace's independently established controller")}
	}
	return verified.TeamDIDKey, nil
}
