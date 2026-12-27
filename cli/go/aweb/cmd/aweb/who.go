package main

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/idexchange"
	"github.com/awebai/aw/aweb/internal/personlocal"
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
	// MachineMoved is set for a local agent whose carried chain was
	// superseded because its machine, its immediate parent on this computer,
	// has been moved to another person since (machineMovedSince).
	MachineMoved bool `json:"-"`
}

// whoPerson is the person signed in on this machine, with the addresses their
// registry binds to their ID: one in each organisation that gave them one
// (docs/awid-sot.md, an ID holds zero, one or many addresses). The address
// they signed in with is a mailbox, not one of these.
type whoPerson struct {
	ID        string   `json:"id"`
	Domain    string   `json:"domain"`
	Addresses []string `json:"addresses,omitempty"`
}

func formatWhoPerson(v any) string {
	p := v.(whoPerson)
	you := "You have no address yet."
	switch len(p.Addresses) {
	case 0:
	case 1:
		you = "Your address is " + p.Addresses[0] + "."
	default:
		you = "Your addresses are " + strings.Join(p.Addresses, ", ") + "."
	}
	return fmt.Sprintf("%s\nYour ID is %s, at %s.\n\nTo be invited into a team on somebody's own domain, send them this:\n\n  %s --human-domain %s\n", you, p.ID, p.Domain, p.ID, p.Domain)
}

// executeWhoPerson is who the selected person is: their ID, and the addresses
// read for it at their recorded registry, never a discovered one
// (docs/design/aweb-cli.md §1.2).
func executeWhoPerson(ctx context.Context, person personlocal.Selection) (whoPerson, error) {
	registry, err := registrysel.Client(&awid.NetTXTResolver{}, person.Registry)
	if err != nil {
		return whoPerson{}, err
	}
	listed, err := registry.ListDIDAddressesAt(ctx, person.Registry, person.ID)
	if err != nil {
		return whoPerson{}, fmt.Errorf("read your addresses at %s: %w", person.Registry, err)
	}
	answer := whoPerson{ID: person.ID, Domain: person.Domain}
	for _, address := range listed {
		if address.DIDAW == person.ID {
			answer.Addresses = append(answer.Addresses, address.Domain+"/"+address.Name)
		}
	}
	return answer, nil
}

func newWhoCmd() *cobra.Command {
	var registry string
	var session bool
	cmd := &cobra.Command{
		Use:   "who",
		Short: "Show who an agent is and who answers for it, or who you are",
		Long: "Show who an agent is and who answers for it.\n\n" +
			"With no agent selected, show who is signed in on this machine: the ID that\n" +
			"somebody inviting you into a team on their own domain asks you for.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if session {
				if cmd.Flags().Changed("registry") {
					return usage("--session uses the run grant's recorded binding. Remove --registry and rerun.")
				}
				return runWhoSession(cmd)
			}
			if none, err := resolveHome(cmd); err == nil && noHome(none) && registry == "" {
				if person, err := personlocal.Selected(); err == nil {
					answer, err := executeWhoPerson(cmd.Context(), person)
					if err != nil {
						return err
					}
					return printOutput(cmd, answer, formatWhoPerson)
				}
			}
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
	cmd.Flags().BoolVar(&session, "session", false, "Show the run grant's recorded subject and local expiry")
	return cmd
}

// executeWho verifies the home's own installed chain. Status is read only
// from the home's pinned registry; the domain's root comes from its _awid
// DNS record. A presentation that needs no evidence is answered offline.
func executeWho(ctx context.Context, home standinghome.Home, registry string, resolver awid.TXTResolver) (whoAnswer, error) {
	return executeWhoReading(ctx, home, registry, resolver, nil)
}

// ownStatus is the status reader of a home's own chain at its pinned
// registry, for the domain's checked authority.
type ownStatus func(registry, domain string, authority awid.DomainAuthority) (idexchange.Status, error)

// executeWhoReading is executeWho whose status evidence is read through
// status, when it is not nil: a command's parent checks share their reads
// (mail_parent.go). With nil, the check has a status client of its own.
func executeWhoReading(ctx context.Context, home standinghome.Home, registry string, resolver awid.TXTResolver, status ownStatus) (whoAnswer, error) {
	identity, bundle, err := ownIdentity(home)
	if err != nil {
		return whoAnswer{}, err
	}
	if registry != "" && !awid.SameRegistryOrigin(registry, identity.RegistryURL) {
		return whoAnswer{}, fmt.Errorf("--registry %s is not this home's pinned registry %q", registry, identity.RegistryURL)
	}
	result, err := verifyOwnIdentityReading(ctx, identity, bundle, resolver, status)
	if err != nil {
		return whoAnswer{}, err
	}
	answer := whoAnswer{ID: result.ID, Domain: result.Domain, IDChainResult: result.IDChainResult, Chain: result.Chain}
	if answer.Reason == string(awid.IDRefusalSupersededCertificate) && strings.HasPrefix(answer.ID, "did:key:") {
		answer.MachineMoved = machineMovedSince(bundle)
	}
	return answer, nil
}

// codeRunWithoutCertificate is a permanent agent's session that an aweb
// started which gave it no copy of the agent's certificate.
const codeRunWithoutCertificate = "run_without_certificate"

// ownIdentity is the identity that home speaks as, with its ID chain: its own
// records, or, in the session of a permanent agent, what the run's grant
// names, as the mint copied it. Both are only a presentation, which the
// registry's current status confirms or refuses.
func ownIdentity(home standinghome.Home) (*awconfig.WorktreeIdentity, map[string]any, error) {
	if home.State == standinghome.StateGrantSeat {
		seat, err := standinghome.LoadGrantSeat(home, "")
		if err != nil {
			return nil, nil, err
		}
		chain, err := standinghome.LoadSeatChain(home.Root)
		if err != nil {
			return nil, nil, err
		}
		if chain == nil {
			return nil, nil, refuse(codeRunWithoutCertificate, "This session has no copy of its agent's certificate, so it can't tell which person the agent answers to. An earlier aweb started it: stop and start the agent once.")
		}
		subject := seat.Grant.Subject
		return &awconfig.WorktreeIdentity{DID: strings.TrimSpace(subject.DIDKey), StableID: strings.TrimSpace(subject.DIDAW),
			RegistryURL: seat.Service.IdentityRegistry}, chain, nil
	}
	identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(home.Root, "identity.yaml"))
	if err != nil {
		return nil, nil, err
	}
	bundle, err := standinghome.LoadInstalledChain(home.Root)
	return identity, bundle, err
}

// machineMovedSince reports whether bundle, a local agent's carried chain,
// names this computer's machine as its immediate parent under a person the
// machine no longer answers to: the machine was moved (aweb machine
// re-parent) after the agent started, and a restart gives the agent the
// machine's current chain. A superseded certificate above the machine is not
// this, and a restart would not fix it.
func machineMovedSince(bundle map[string]any) bool {
	carried, err := awid.IDChainFromBundle(bundle)
	if err != nil {
		return false
	}
	certificates := carried.Certificates()
	if len(certificates) < 2 {
		return false
	}
	parent := certificates[len(certificates)-2]
	root, err := machineHomePath()
	if err != nil {
		return false
	}
	installed, err := standinghome.LoadInstalledChain(root)
	if err != nil || installed == nil {
		return false
	}
	current, err := awid.IDChainFromBundle(installed)
	if err != nil {
		return false
	}
	machine := current.Leaf()
	return machine.ID() == parent.ID() && machine.Parent().ID() != parent.Parent().ID()
}

// verifyOwnIdentity verifies an identity's own installed chain, or its
// enrollment when it has none. Status is read only from its pinned registry,
// checked against the domain's _awid record; a presentation that needs no
// evidence is answered offline.
func verifyOwnIdentity(ctx context.Context, identity *awconfig.WorktreeIdentity, bundle map[string]any, resolver awid.TXTResolver) (idexchange.WhoResult, error) {
	return verifyOwnIdentityReading(ctx, identity, bundle, resolver, nil)
}

// verifyOwnIdentityReading is verifyOwnIdentity whose status evidence is read
// through status, when it is not nil.
func verifyOwnIdentityReading(ctx context.Context, identity *awconfig.WorktreeIdentity, bundle map[string]any, resolver awid.TXTResolver, status ownStatus) (idexchange.WhoResult, error) {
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
		client, err := registrysel.Client(resolver, pin)
		if err != nil {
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
			if status == nil {
				opts.Status = idexchange.StatusFor(client, domain, authority)
			} else if opts.Status, err = status(pin, domain, authority); err != nil {
				return idexchange.WhoResult{}, err
			}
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
