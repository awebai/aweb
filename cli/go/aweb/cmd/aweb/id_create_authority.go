package main

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

type idCreateAuthority struct {
	key     ed25519.PrivateKey
	pin     string
	recheck func(*idCreatePlan) error
	close   func()
}

func selectIDCreateAuthority(home standinghome.Home, domain string, req *idCreateRequest) (idCreateAuthority, error) {
	if req.FounderHome != "" {
		return openFounderIDCreateAuthority(home, domain, *req)
	}
	controller := home
	if req.ControllerHome != "" {
		selected, err := standinghome.Resolve("", &req.ControllerHome)
		if err != nil {
			return idCreateAuthority{}, fmt.Errorf("--controller-home: %w", err)
		}
		if selected.State != standinghome.StateStanding {
			return idCreateAuthority{}, usage("--controller-home must be a separate standing home holding the prepared namespace controller")
		}
		if err := checkSeparateIDCreateHomes(home.Root, selected.Root); err != nil {
			return idCreateAuthority{}, err
		}
		controller, req.ControllerHome = selected, selected.Root
	}
	key, err := standinghome.LoadControllerKey(controller.Root, domain)
	if errors.Is(err, os.ErrNotExist) {
		return idCreateAuthority{}, fmt.Errorf("this home holds no controller for %s; run `aweb --identity-home %s id namespace prepare-controller --domain %s` and publish its record first", domain, controller.Root, domain)
	}
	if err != nil {
		return idCreateAuthority{}, err
	}
	pin, err := idCreatePin(controller, domain, req.Registry)
	if err != nil {
		clear(key)
		return idCreateAuthority{}, err
	}
	return idCreateAuthority{key: key, pin: pin, close: func() { clear(key) },
		recheck: func(plan *idCreatePlan) error { return plan.recheckController(controller.Root) }}, nil
}

func openFounderIDCreateAuthority(home standinghome.Home, domain string, req idCreateRequest) (idCreateAuthority, error) {
	if req.ControllerHome != "" || req.Registry != "" || !filepath.IsAbs(req.FounderHome) || filepath.Clean(req.FounderHome) != req.FounderHome {
		return idCreateAuthority{}, usage("--founder-home needs one absolute clean founder home without another controller or registry selector")
	}
	if err := checkSeparateIDCreateHomes(home.Root, req.FounderHome); err != nil {
		return idCreateAuthority{}, err
	}
	opened, err := openFounderNamespaceSelection(req.FounderHome, domain)
	if err != nil {
		return idCreateAuthority{}, err
	}
	if opened.Holder != nil {
		opened.Close()
		return idCreateAuthority{}, refuse("namespace_key_at_holder", "the key of %s is kept by its key holder, which does not claim an address for a permanent agent; nothing was signed", domain)
	}
	return idCreateAuthority{key: opened.Key, pin: opened.Registry, close: opened.Close,
		recheck: func(*idCreatePlan) error { return opened.Recheck() }}, nil
}

func openFounderNamespaceSelection(home, domain string) (orgcreate.FounderNamespaceAuthority, error) {
	if !filepath.IsAbs(home) || filepath.Clean(home) != home {
		return orgcreate.FounderNamespaceAuthority{}, usage("--founder-home must be an absolute clean path to the completed founding")
	}
	opened, err := orgcreate.OpenFounderNamespaceAuthority(home, domain)
	if err != nil {
		var refused *orgcreate.Error
		if errors.As(err, &refused) {
			return orgcreate.FounderNamespaceAuthority{}, refuse(refused.Code, "%s", refused.Message)
		}
	}
	return opened, err
}
