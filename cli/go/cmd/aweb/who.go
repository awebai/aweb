package main

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/awebai/aw/awconfig"
	"github.com/awebai/aw/awid"
	"github.com/awebai/aw/internal/idexchange"
	"github.com/awebai/aw/internal/registrysel"
	"github.com/awebai/aw/internal/standinghome"
	"github.com/spf13/cobra"
)

// whoAnswer is the standing edition's who entry: the selected identity's own
// chain, verified (docs/design/aweb-cli.md §3).
type whoAnswer struct {
	ID     string `json:"id"`
	Domain string `json:"domain"`
	awid.IDChainResult
	Chain []idexchange.WhoLink `json:"chain,omitempty"`
}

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
			answer, err := executeWho(cmd.Context(), home, registry, &awid.NetTXTResolver{})
			if err != nil {
				return err
			}
			return json.NewEncoder(cmd.OutOrStdout()).Encode(answer)
		},
	}
	cmd.Flags().StringVar(&registry, "registry", "", "Registry origin; it must equal the home's pinned registry")
	return cmd
}

// executeWho verifies the home's own installed chain. Status is read only
// from the home's pinned registry; the domain's root comes from its _awid
// DNS record. A presentation that needs no evidence is answered offline.
func executeWho(ctx context.Context, home standinghome.Home, registry string, resolver awid.TXTResolver) (whoAnswer, error) {
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, "identity.yaml"))
	if err != nil {
		return whoAnswer{}, err
	}
	if registry != "" && !awid.SameRegistryOrigin(registry, identity.RegistryURL) {
		return whoAnswer{}, fmt.Errorf("--registry %s is not this home's pinned registry %q", registry, identity.RegistryURL)
	}
	bundle, err := standinghome.LoadInstalledChain(home.Root)
	if err != nil {
		return whoAnswer{}, err
	}
	id := identity.DID
	if identity.StableID != "" {
		id = identity.StableID
	}
	// As in aw, the domain is the chain's leaf domain, else the address's.
	domain, _, _ := strings.Cut(identity.Address, "/")
	if bundle != nil {
		certificates, _ := bundle["certificates"].([]any)
		if len(certificates) > 0 {
			if leaf, ok := certificates[len(certificates)-1].(map[string]any)["certificate"].(map[string]any); ok {
				if leafDomain, ok := leaf["domain"].(string); ok {
					domain = leafDomain
				}
			}
		}
	}
	subject := awid.IDChainSubject{ID: id, DIDKey: identity.DID}
	// A presentation that needs no evidence is answered before DNS or HTTP.
	if offline := awid.VerifyIDChain(bundle, subject, nil, domain); offline.Reason != "evidence_unavailable" {
		return whoAnswer{ID: id, Domain: domain, IDChainResult: offline}, nil
	}
	opts := idexchange.WhoOptions{TXTResolver: resolver}
	if identity.RegistryURL != "" {
		// The pin is checked against the frozen registry and the domain's
		// _awid record before any registry request, enrollment included.
		if err := registrysel.CheckPin(ctx, resolver, domain, identity.RegistryURL); err != nil {
			return whoAnswer{}, err
		}
		client := awid.NewAWIDRegistryClient(nil, resolver)
		if err := client.Resolver.TrustRegistryOrigin(identity.RegistryURL); err != nil {
			return whoAnswer{}, err
		}
		opts.Registry = client
		opts.Status = idexchange.StatusAt(client, resolver, identity.RegistryURL)
		if identity.StableID != "" {
			opts.ReceivedEnrollment = func(ctx context.Context, id, key string) awid.IDTreeEnrollmentResult {
				resolution, err := client.ResolveKeyAt(ctx, identity.RegistryURL, id)
				if err != nil {
					return awid.IDTreeEnrollmentResult{State: "unknown"}
				}
				return resolution.IDTreeEnrollmentOf(id, key, time.Now())
			}
		}
	} else {
		// With no pinned registry there is no status to read: the verifier
		// answers from the presentation alone.
		opts.Status = noStatus{}
	}
	result, err := idexchange.VerifyPresentation(ctx, subject, bundle, domain, opts)
	if err != nil {
		return whoAnswer{}, err
	}
	return whoAnswer{ID: result.ID, Domain: result.Domain, IDChainResult: result.IDChainResult, Chain: result.Chain}, nil
}

// noStatus is the evidence of a home with no pinned registry: none, so a
// presentation that needs status reports it unavailable.
type noStatus struct{}

func (noStatus) IDChainEvidence(context.Context, map[string]any, awid.IDChainSubject, string) *awid.IDChainEvidence {
	return &awid.IDChainEvidence{Status: map[string]any{}, NamespaceAuthority: map[string]any{}}
}
