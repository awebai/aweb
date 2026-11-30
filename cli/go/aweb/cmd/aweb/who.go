package main

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/idexchange"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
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
	result, err := verifyOwnIdentity(ctx, identity, bundle, resolver)
	if err != nil {
		return whoAnswer{}, err
	}
	return whoAnswer{ID: result.ID, Domain: result.Domain, IDChainResult: result.IDChainResult, Chain: result.Chain}, nil
}

// verifyOwnIdentity verifies an identity's own installed chain, or its
// enrollment when it has none. Status is read only from its pinned registry,
// checked against the domain's _awid record; a presentation that needs no
// evidence is answered offline.
func verifyOwnIdentity(ctx context.Context, identity *awconfig.WorktreeIdentity, bundle map[string]any, resolver awid.TXTResolver) (idexchange.WhoResult, error) {
	id := identity.DID
	if identity.StableID != "" {
		id = identity.StableID
	}
	// As in aw, the domain is the installed chain's leaf domain; a chainless
	// global identity learns its domain from its own enrollment.
	domain := ""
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
		return idexchange.WhoResult{ID: id, Domain: domain, IDChainResult: offline}, nil
	}
	opts := idexchange.WhoOptions{TXTResolver: resolver}
	if identity.RegistryURL == "" {
		// With no pinned registry there is no status to read: the verifier
		// answers from the presentation alone.
		opts.Status = noStatus{}
	} else {
		pin := identity.RegistryURL
		if registrysel.Frozen(pin) {
			return idexchange.WhoResult{}, fmt.Errorf("the pinned registry %s is the frozen registry", pin)
		}
		client := awid.NewAWIDRegistryClient(nil, resolver)
		if err := client.Resolver.TrustRegistryOrigin(pin); err != nil {
			return idexchange.WhoResult{}, err
		}
		enroll := func(ctx context.Context, id, key string) awid.IDTreeEnrollmentResult {
			resolution, err := client.ResolveKeyAt(ctx, pin, id)
			if err != nil {
				return awid.IDTreeEnrollmentResult{State: "unknown"}
			}
			return resolution.IDTreeEnrollmentOf(id, key, time.Now())
		}
		var enrolled *awid.IDTreeEnrollmentResult
		if identity.StableID != "" && domain == "" {
			// A chainless global identity reads its own enrollment at the
			// non-frozen pin to learn its domain.
			result := enroll(ctx, id, identity.DID)
			enrolled = &result
			if result.State == "enrolled" && result.Domain != nil {
				domain = *result.Domain
			}
		}
		opts.Registry = client
		opts.Status = noStatus{}
		if domain != "" {
			// The pin is checked against the domain's _awid record before
			// any further registry request, and status reads that record.
			authority, err := registrysel.CheckPin(ctx, resolver, domain, pin)
			if err != nil {
				return idexchange.WhoResult{}, err
			}
			opts.Status = idexchange.StatusFor(client, domain, authority)
		}
		if identity.StableID != "" {
			opts.ReceivedEnrollment = func(ctx context.Context, id, key string) awid.IDTreeEnrollmentResult {
				if enrolled != nil {
					return *enrolled
				}
				return enroll(ctx, id, key)
			}
		}
	}
	return idexchange.VerifyPresentation(ctx, subject, bundle, domain, opts)
}

// noStatus is the evidence of a home with no pinned registry: none, so a
// presentation that needs status reports it unavailable.
type noStatus struct{}

func (noStatus) IDChainEvidence(context.Context, map[string]any, awid.IDChainSubject, string) *awid.IDChainEvidence {
	return &awid.IDChainEvidence{Status: map[string]any{}, NamespaceAuthority: map[string]any{}}
}
