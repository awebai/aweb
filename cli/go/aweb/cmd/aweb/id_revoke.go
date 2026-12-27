package main

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/spf13/cobra"
)

// id revoke is the namespace root's revocation of one registered ID under its
// domain (docs/id-certificates.md, "Revocation authority and cascade";
// aweb-adyx.52), signed with the controller an own-domain founding's home
// keeps. It is aw's `id revoke --as-root` (cli/go/cmd/aw/id_revoke.go) and the
// key holder's revoke-person: the same signed request, at the ID's current
// head, with an earlier cutoff only when one is given.
func newIDRevokeCmd() *cobra.Command {
	var founderHome, domain, cutoff string
	cmd := &cobra.Command{
		Use:   "revoke <did:aw>",
		Short: "Revoke an ID of your organization, for a stolen or lost key",
		Long: "Revoke an ID of your organization when its key is stolen or lost:\n\n" +
			"  aweb id revoke did:aw:... --founder-home H --domain acme.com\n\n" +
			"You sign as your organization, with the key in the founder home that\n" +
			"`aweb org create --root-domain` made. Within a minute its teams refuse the\n" +
			"ID.\n\n" +
			"The agents under it stay members of their teams. When a key is stolen, or\n" +
			"a machine is lost or stolen, remove each of them from its team as well.\n" +
			"The first command lists the team's members with their certificates, and the\n" +
			"second removes one:\n\n" +
			"  aweb id team members --team-id main:acme.com\n" +
			"  aweb id team remove-member --team main --namespace acme.com --cert-id C --founder-home H\n\n" +
			"The revocation takes effect now. If the key was stolen earlier, --cutoff\n" +
			"names when (RFC 3339, such as 2026-10-30T08:00:00Z): an ID it registered\n" +
			"from then on is revoked with it. A later run may move the cutoff earlier,\n" +
			"never later.\n\n" +
			"Its address and its team certificates are left as they are: give the\n" +
			"person or agent a new ID, and invite that one.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if marker := agentRuntimeMarker(); marker != "" {
				return usage("an agent runtime cannot act as the namespace controller (%s is set)", marker)
			}
			target := strings.TrimSpace(args[0])
			if !strings.HasPrefix(target, "did:aw:") {
				return usage("only a registered did:aw has a portable revocation; %q is not one", target)
			}
			if strings.TrimSpace(founderHome) == "" {
				return usage("--founder-home is required: the home `aweb org create --root-domain` made, which keeps your organization's key")
			}
			if !filepath.IsAbs(founderHome) || filepath.Clean(founderHome) != founderHome {
				return usage("--founder-home must be an absolute clean path to the completed founding")
			}
			if err := founderHomeSelection(cmd); err != nil {
				return err
			}
			if strings.TrimSpace(domain) == "" {
				return usage("--domain is required: your organization's domain")
			}
			var effectiveFrom *string
			if cutoff != "" {
				wire, err := idRevokeWireTime(cutoff)
				if err != nil {
					return err
				}
				effectiveFrom = &wire
			}
			out, err := executeIDRevoke(cmd.Context(), founderHome, domain, target, effectiveFrom, teamServiceResolver)
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatIDRevoke)
		},
	}
	cmd.Flags().StringVar(&founderHome, "founder-home", "", "The founder home that aweb org create --root-domain made, which keeps your organization's key")
	cmd.Flags().StringVar(&domain, "domain", "", "Your organization's domain")
	cmd.Flags().StringVar(&cutoff, "cutoff", "", "When the key was stolen, if earlier than now (RFC 3339)")
	return cmd
}

type idRevokeOutput struct {
	ID            string `json:"id"`
	Domain        string `json:"domain"`
	RevokedAt     string `json:"revoked_at"`
	EffectiveFrom string `json:"effective_from"`
}

// executeIDRevoke revokes target as domain's root, with the controller the
// founder home keeps, at the founding's pinned registry once the domain's
// _awid record names both (verifyIDCreateRecord), against target's current
// head as that registry reports it now, so a repeat is checked against the
// same head.
func executeIDRevoke(ctx context.Context, home, domain, target string, effectiveFrom *string, resolver awid.TXTResolver) (idRevokeOutput, error) {
	domain, err := normalizeNamespaceDomain(domain)
	if err != nil {
		return idRevokeOutput{}, err
	}
	opened, err := aloneInFounderHome(ctx, func() (orgcreate.FounderNamespaceAuthority, error) {
		return orgcreate.OpenFounderNamespaceAuthority(home, domain)
	})
	if err != nil {
		var refused *orgcreate.Error
		if errors.As(err, &refused) {
			return idRevokeOutput{}, refuse(refused.Code, "%s", refused.Message)
		}
		return idRevokeOutput{}, err
	}
	defer opened.Close()
	if opened.Holder != nil {
		return idRevokeOutput{}, refuse("namespace_key_at_holder", "the key of %s is kept by its key holder, whose operator ends an ID there: aweb-key-holder revoke-person --person %s; nothing was signed", domain, target)
	}
	if err := verifyIDCreateRecord(ctx, resolver, domain, opened.DID, opened.Registry); err != nil {
		return idRevokeOutput{}, err
	}
	registry, err := registrysel.Client(resolver, opened.Registry)
	if err != nil {
		return idRevokeOutput{}, err
	}
	head, err := idRevokeHead(ctx, idStatusAt(registry, resolver, opened.Registry), domain, target)
	if err != nil {
		return idRevokeOutput{}, err
	}
	answer, err := registry.RevokeIDCertificateAt(ctx, opened.Registry, domain, target, awid.KeySigner(opened.Key), &head, effectiveFrom)
	if err != nil {
		return idRevokeOutput{}, fmt.Errorf("revoke %s: %w", target, err)
	}
	revokedAt, _ := answer["revoked_at"].(string)
	effective, _ := answer["effective_from"].(string)
	if revokedAt == "" || effective == "" {
		return idRevokeOutput{}, fmt.Errorf("revoke %s: the registry answered without revoked_at and effective_from", target)
	}
	return idRevokeOutput{ID: target, Domain: domain, RevokedAt: revokedAt, EffectiveFrom: effective}, nil
}

// idStatusAt reads identity-tree status from registryURL, the domain's
// pinned registry, and from no other.
func idStatusAt(registry *awid.RegistryClient, resolver awid.TXTResolver, registryURL string) *awid.IDStatusClient {
	status := awid.NewIDStatusClient(registry, resolver)
	status.Route = func(context.Context, string) (string, error) { return registryURL, nil }
	return status
}

// idRevokeHead is target's current certificate id in domain's status now.
func idRevokeHead(ctx context.Context, status *awid.IDStatusClient, domain, target string) (string, error) {
	answer, err := status.FetchIDCertificateStatus(ctx, domain, map[string]any{"v": 1, "domain": domain, "ids": []any{target}})
	if err != nil {
		return "", fmt.Errorf("read the status of %s: %w", target, err)
	}
	if missing, _ := answer["missing"].([]any); len(missing) > 0 {
		return "", fmt.Errorf("%s is not registered in %s, so it has no portable revocation", target, domain)
	}
	rows, _ := answer["identities"].([]any)
	for _, r := range rows {
		row, _ := r.(map[string]any)
		if row["id"] != target {
			continue
		}
		if head, _ := row["current_certificate_id"].(string); head != "" {
			return head, nil
		}
	}
	return "", fmt.Errorf("read the status of %s: %w", target, awid.ErrMalformedIDStatus)
}

// idRevokeWireTime is an RFC 3339 time as AWID's wire time: UTC with
// microseconds.
func idRevokeWireTime(value string) (string, error) {
	at, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(value))
	if err != nil {
		return "", usage("--cutoff must be an RFC 3339 time, such as 2026-10-30T08:00:00Z: %v", err)
	}
	return at.UTC().Format("2006-01-02T15:04:05.000000Z"), nil
}

func formatIDRevoke(v any) string {
	out := v.(idRevokeOutput)
	return fmt.Sprintf("Revoked:         %s\nDomain:          %s\nRevoked at:      %s\nEffective from:  %s\n",
		out.ID, out.Domain, out.RevokedAt, out.EffectiveFrom)
}
