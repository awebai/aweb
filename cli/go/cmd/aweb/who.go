package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/awebai/aw/awconfig"
	"github.com/awebai/aw/awid"
	"github.com/awebai/aw/internal/standinghome"
	"github.com/spf13/cobra"
)

// whoLink is one verified certificate of the chain, root side first.
type whoLink struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
}

// whoAnswer is the standing edition's who entry: the selected identity's own
// chain, verified (docs/design/aweb-cli.md §3).
type whoAnswer struct {
	ID     string `json:"id"`
	Domain string `json:"domain"`
	awid.IDChainResult
	Chain []whoLink `json:"chain,omitempty"`
}

var errWhoNeedsRegistry = errors.New("verifying this identity's chain needs its pinned registry, which this build does not read yet")

func newWhoCmd() *cobra.Command {
	var registry string
	cmd := &cobra.Command{
		Use:   "who",
		Short: "Verify the selected identity's own chain",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			answer, err := executeWho(home, registry)
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(answer)
		},
	}
	cmd.Flags().StringVar(&registry, "registry", "", "Registry origin; it must equal the home's pinned registry")
	return cmd
}

// selectedHome resolves the standing home through the one resolver, passing
// --identity-home by presence so an empty value is refused, not ignored.
func selectedHome(cmd *cobra.Command) (standinghome.Home, error) {
	var explicit *string
	if flag := cmd.Flag("identity-home"); flag != nil && flag.Changed {
		value := flag.Value.String()
		explicit = &value
	}
	wd, err := os.Getwd()
	if err != nil {
		return standinghome.Home{}, err
	}
	home, err := standinghome.Resolve(wd, explicit)
	if err != nil {
		return standinghome.Home{}, err
	}
	if home.State != standinghome.StateStanding {
		return standinghome.Home{}, fmt.Errorf("no standing identity at %s", home.Root)
	}
	return home, nil
}

func executeWho(home standinghome.Home, registry string) (whoAnswer, error) {
	identity, err := standinghome.LoadIdentity(home.Root)
	if err != nil {
		return whoAnswer{}, err
	}
	if registry != "" && identity.Registry != "" && !awid.SameRegistryOrigin(registry, identity.Registry) {
		return whoAnswer{}, fmt.Errorf("--registry %s is not this home's pinned registry %s", registry, identity.Registry)
	}
	installed, err := awconfig.LoadInstalledIDChain(home.Root)
	if err != nil {
		return whoAnswer{}, err
	}
	id := identity.DIDKey
	if identity.DIDAW != "" {
		id = identity.DIDAW
	}
	domain := identity.Domain
	var bundle map[string]any
	if installed != nil {
		bundle = installed.Bundle
		certificates, _ := bundle["certificates"].([]any)
		if len(certificates) > 0 {
			if leaf, ok := certificates[len(certificates)-1].(map[string]any)["certificate"].(map[string]any); ok {
				if leafDomain, ok := leaf["domain"].(string); ok {
					domain = leafDomain
				}
			}
		}
	}
	subject := awid.IDChainSubject{ID: id, DIDKey: identity.DIDKey}
	// Malformed or mismatched presentations, and a chainless local key, are
	// answered before any DNS or HTTP.
	preflight := awid.VerifyIDChain(bundle, subject, nil, domain)
	if preflight.Reason != "evidence_unavailable" {
		return whoAnswer{ID: id, Domain: domain, IDChainResult: preflight}, nil
	}
	return whoAnswer{}, errWhoNeedsRegistry
}
