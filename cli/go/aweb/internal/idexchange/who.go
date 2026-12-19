// Package idexchange is the clean client's identity-tree exchange and
// presentation checks (docs/id-certificates.md §5 and §6), taken from the
// frozen aw and reduced to what aweb needs. Only aweb uses it.
package idexchange

import (
	"context"
	"fmt"
	"strings"

	"github.com/awebai/aw/aweb/awid"
)

// Status reads current chain evidence for a presentation.
type Status interface {
	IDChainEvidence(context.Context, map[string]any, awid.IDChainSubject, string) *awid.IDChainEvidence
}

// WhoOptions are a caller's inputs to verifying one presentation.
type WhoOptions struct {
	// ReceivedEnrollment answers whether a did:aw is enrolled, and in which
	// domain, independently of the presented chain.
	ReceivedEnrollment func(context.Context, string, string) awid.IDTreeEnrollmentResult
	// Status, when set, replaces the registry status reader.
	Status Status
	// RegistryURL is an explicit registry origin. When it is set,
	// ResolveRegistryURL decides the origin to read status from.
	RegistryURL        string
	ResolveRegistryURL func(ctx context.Context, domain, override string) (string, error)
	// Registry is the caller's registry client, with its own trusted origins.
	Registry    *awid.RegistryClient
	TXTResolver awid.TXTResolver
}

// WhoLink is one verified certificate of the chain, root side first.
type WhoLink struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
}

// WhoResult is a verified presentation: the shared verifier's result, and
// the chain and nearest registered identity only when it verifies.
type WhoResult struct {
	ID     string
	Domain string
	awid.IDChainResult
	Chain []WhoLink
	// Registered is the chain's nearest registered identity, read from the
	// same evidence the verifier accepted; nil when the chain has none.
	Registered *awid.RegisteredIdentity
}

// VerifyPresentation verifies subject's presented chain on current status.
// Malformed or mismatched presentations are refused before DNS or HTTP.
func VerifyPresentation(ctx context.Context, subject awid.IDChainSubject, bundle map[string]any, domain string, opts WhoOptions) (WhoResult, error) {
	out := WhoResult{ID: subject.ID, Domain: domain}
	preflight := awid.VerifyIDChain(bundle, subject, nil, domain)
	if preflight.Reason != "evidence_unavailable" {
		out.IDChainResult = preflight
		return out, nil
	}
	if strings.HasPrefix(subject.ID, "did:aw:") {
		enrollment := awid.IDTreeEnrollmentResult{State: "unknown"}
		if opts.ReceivedEnrollment != nil {
			enrollment = opts.ReceivedEnrollment(ctx, subject.ID, subject.DIDKey)
		}
		switch {
		case enrollment.State == "not_enrolled":
			return WhoResult{ID: subject.ID, IDChainResult: awid.IDChainResult{Outcome: "unknown", Reason: "unregistered_identity"}}, nil
		case enrollment.State == "enrolled" && enrollment.Domain != nil:
			domain = *enrollment.Domain
			out.Domain = domain
		default:
			return WhoResult{ID: subject.ID, IDChainResult: awid.IDChainResult{Outcome: "unavailable", Reason: "evidence_unavailable"}}, nil
		}
		// The shared primitive already enforces presentation-domain agreement.
		// Supply the independently obtained enrollment domain on every global
		// presentation, not just when the sender omitted its chain.
		preflight = awid.VerifyIDChain(bundle, subject, nil, domain)
		if preflight.Reason != "evidence_unavailable" {
			out.IDChainResult = preflight
			return out, nil
		}
	}
	status := awid.NewIDStatusClient(opts.Registry, opts.TXTResolver)
	if strings.TrimSpace(opts.RegistryURL) != "" {
		registryURL, err := opts.ResolveRegistryURL(ctx, domain, opts.RegistryURL)
		if err != nil {
			return WhoResult{}, err
		}
		status = StatusAt(opts.Registry, opts.TXTResolver, registryURL)
	}
	reader := Status(status)
	if opts.Status != nil {
		reader = opts.Status
	}
	evidence := reader.IDChainEvidence(ctx, bundle, subject, domain)
	out.IDChainResult = awid.VerifyIDChain(bundle, subject, evidence, domain)
	if out.IdentityValid != nil && *out.IdentityValid {
		if registered, ok := awid.NearestRegisteredIdentity(bundle, subject, evidence, domain); ok {
			out.Registered = &registered
		}
	}
	if out.IdentityValid != nil && *out.IdentityValid && bundle != nil {
		for _, c := range bundle["certificates"].([]any) {
			certificate := c.(map[string]any)["certificate"].(map[string]any)
			out.Chain = append(out.Chain, WhoLink{ID: certificate["id"].(string), Kind: certificate["kind"].(string)})
		}
	}
	return out, nil
}

// StatusFor reads ID status for domain from the registry and the namespace
// authority that the caller has already checked, so routing and the root's
// controller come from that one record and are not looked up again.
func StatusFor(registry *awid.RegistryClient, domain string, authority awid.DomainAuthority) *awid.IDStatusClient {
	status := awid.NewIDStatusClient(registry, nil)
	status.Authority = func(_ context.Context, asked string) (awid.DomainAuthority, error) {
		if asked != domain {
			return awid.DomainAuthority{}, fmt.Errorf("status for %s was checked for %s only", asked, domain)
		}
		return authority, nil
	}
	status.Route = func(_ context.Context, asked string) (string, error) {
		if asked != domain {
			return "", fmt.Errorf("status for %s was checked for %s only", asked, domain)
		}
		return authority.RegistryURL, nil
	}
	return status
}

// StatusAt reads ID status from one registry origin.
func StatusAt(registry *awid.RegistryClient, resolver awid.TXTResolver, registryURL string) *awid.IDStatusClient {
	status := awid.NewIDStatusClient(registry, resolver)
	status.Route = func(context.Context, string) (string, error) { return registryURL, nil }
	return status
}
