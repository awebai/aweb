package main

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net/http"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// org set-delivery-origin is aw's id namespace set-delivery-origin (cli/go/cmd/aw/
// id_namespace_delivery_origin.go at 8a93651be7): the namespace
// controller signs the registry's update_namespace with the canonical
// origin, unless the registry already records that origin. What the
// standing home changes: the controller is the explicit home's, held to
// the namespace register's checks of the controller, its pin and the _awid
// record (checkedNamespaceController), and rechecked under the home lock
// just before the write (controllerBinding); the registry is that pin, not
// discovered. The namespace must already be registered; the set never
// registers one, and never clears an origin. The origin is what the
// namespace's addresses inherit as their delivery route; teams, members,
// team servers and identities are not touched.

type idNamespaceSetDeliveryOriginOutput struct {
	Status        string `json:"status"`
	Domain        string `json:"domain"`
	Origin        string `json:"origin"`
	ControllerDID string `json:"controller_did"`
	RegistryURL   string `json:"registry_url"`
}

type idNamespaceSetDeliveryOriginRequest struct {
	Domain      string
	Origin      string
	Registry    string
	FounderHome string
	Resolver    awid.TXTResolver
}

func newOrgSetDeliveryOriginCmd() *cobra.Command {
	var request idNamespaceSetDeliveryOriginRequest
	cmd := &cobra.Command{
		Use:   "set-delivery-origin",
		Short: "Set the aweb server an organization's addresses are delivered to",
		Long: "Set --origin as the delivery origin of the organization --domain: the aweb\n" +
			"server its addresses' mail is delivered to. The organization's key, which\n" +
			"--identity-home or --founder-home holds, signs the change on this machine,\n" +
			"and the organization's registry records it, once the domain's _awid record\n" +
			"names that key. It is the default for every address of the organization\n" +
			"that does not name its own. An origin already recorded is reported as\n" +
			"unchanged; another is replaced. The organization must be registered first;\n" +
			"the origin cannot be cleared here. It creates no ID, address or team and\n" +
			"changes no team server.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			founder, standing := cmd.Flags().Changed("founder-home"), cmd.Flags().Changed("identity-home")
			if !founder && !standing {
				return usage("setting an organization's delivery origin requires an explicit --identity-home or --founder-home")
			}
			if founder && standing {
				return usage("setting an organization's delivery origin requires exactly one explicit --identity-home or --founder-home")
			}
			var home standinghome.Home
			if founder {
				if marker := agentRuntimeMarker(); marker != "" {
					return usage("an agent runtime cannot use the organization's key (%s is set)", marker)
				}
				if strings.TrimSpace(request.FounderHome) == "" || cmd.Flags().Changed("registry") {
					return usage("--founder-home uses the completed founding's own pinned registry and needs an explicit home")
				}
			} else {
				var err error
				home, err = selectedHome(cmd)
				if err != nil {
					return err
				}
			}
			request.Resolver = &awid.NetTXTResolver{}
			out, err := executeIDNamespaceSetDeliveryOrigin(cmd.Context(), home, request)
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatIDNamespaceSetDeliveryOrigin)
		},
	}
	cmd.Flags().StringVar(&request.Domain, "namespace", "", "The organization's domain (the same as --domain)")
	cmd.Flags().StringVar(&request.Domain, "domain", "", "The organization's domain, whose key this home holds")
	cmd.Flags().StringVar(&request.Origin, "origin", "", "Canonical aweb server origin (e.g. https://aweb.acme.com)")
	cmd.Flags().StringVar(&request.FounderHome, "founder-home", "", "Use the organization's key from your own-domain founding, where it is kept")
	cmd.Flags().StringVar(&request.Registry, "registry", "", "The organization's registry URL, when you name it; it must match the saved choice")
	// --namespace is the older spelling of --domain: it works, unlisted.
	_ = cmd.Flags().MarkHidden("namespace")
	return cmd
}

// executeIDNamespaceSetDeliveryOrigin sets req's origin on req's namespace
// with home's controller, and reads the namespace back to confirm it.
func executeIDNamespaceSetDeliveryOrigin(ctx context.Context, home standinghome.Home, req idNamespaceSetDeliveryOriginRequest) (idNamespaceSetDeliveryOriginOutput, error) {
	domain, err := normalizeNamespaceDomain(req.Domain)
	if err != nil {
		return idNamespaceSetDeliveryOriginOutput{}, err
	}
	origin, err := awid.CanonicalServerOrigin(req.Origin)
	if err != nil {
		return idNamespaceSetDeliveryOriginOutput{}, usage("--origin: %v", err)
	}
	var controllerKey ed25519.PrivateKey
	// holder performs the write when the organisation's key holder keeps
	// the controller key.
	var holder *orgcreate.HolderAsker
	var controllerDID, pin string
	var recheck func() error
	if req.FounderHome != "" {
		if home.Root != "" || req.Registry != "" {
			return idNamespaceSetDeliveryOriginOutput{}, usage("--founder-home takes no other controller or registry selector")
		}
		opened, err := openFounderNamespaceSelection(req.FounderHome, domain)
		if err != nil {
			return idNamespaceSetDeliveryOriginOutput{}, err
		}
		defer opened.Close()
		controllerKey, controllerDID, pin, holder = opened.Key, opened.DID, opened.Registry, opened.Holder
		if err := verifyIDCreateRecord(ctx, req.Resolver, domain, controllerDID, pin); err != nil {
			return idNamespaceSetDeliveryOriginOutput{}, err
		}
		recheck = func() error {
			if err := opened.Recheck(); err != nil {
				return err
			}
			return verifyIDCreateRecord(ctx, req.Resolver, domain, controllerDID, pin)
		}
	} else {
		controllerKey, controllerDID, pin, err = checkedNamespaceController(ctx, home, domain, req.Registry, req.Resolver)
		if err != nil {
			return idNamespaceSetDeliveryOriginOutput{}, err
		}
		binding := controllerBinding{home: home, domain: domain, registry: req.Registry, controllerDID: controllerDID, pin: pin, operation: "the delivery origin set"}
		recheck = func() error { return binding.locked(func() error { return nil }) }
	}
	registry, err := registrysel.Client(req.Resolver, pin)
	if err != nil {
		return idNamespaceSetDeliveryOriginOutput{}, err
	}
	out := idNamespaceSetDeliveryOriginOutput{Domain: domain, Origin: origin, ControllerDID: controllerDID, RegistryURL: pin}

	current, err := registeredNamespace(ctx, registry, pin, domain, controllerDID)
	if err != nil {
		return idNamespaceSetDeliveryOriginOutput{}, err
	}
	if strings.TrimSpace(current.DefaultDeliveryOrigin) == origin {
		out.Status = "unchanged"
		return out, nil
	}

	// Check the selected controller again just before signing the write.
	if err := recheck(); err != nil {
		return idNamespaceSetDeliveryOriginOutput{}, err
	}
	if holder != nil {
		err = holder.SetDeliveryOrigin(ctx, origin)
	} else {
		_, err = registry.UpdateNamespaceDeliveryOriginAt(ctx, pin, domain, controllerKey, origin)
	}
	if err != nil {
		return idNamespaceSetDeliveryOriginOutput{}, fmt.Errorf("set delivery origin for %s at %s: %w", domain, pin, err)
	}
	updated, err := registeredNamespace(ctx, registry, pin, domain, controllerDID)
	if err != nil {
		return idNamespaceSetDeliveryOriginOutput{}, fmt.Errorf("read back namespace %s after setting its delivery origin: %w", domain, err)
	}
	if got := strings.TrimSpace(updated.DefaultDeliveryOrigin); got != origin {
		return idNamespaceSetDeliveryOriginOutput{}, fmt.Errorf("the registry at %s records delivery origin %q for %s after the update, not %s", pin, got, domain, origin)
	}
	out.Status = "updated"
	return out, nil
}

// registeredNamespace is domain as the registry at pin records it, refused
// unless the registry's answer is for domain and names controllerDID: a
// controller may hold several namespaces, so its key alone does not make
// the answer this namespace's.
func registeredNamespace(ctx context.Context, registry *awid.RegistryClient, pin, domain, controllerDID string) (*awid.RegistryNamespace, error) {
	namespace, _, err := registry.GetNamespaceAt(ctx, pin, domain)
	if code, ok := awid.HTTPStatusCode(err); ok && code == http.StatusNotFound {
		return nil, refuse("namespace_not_registered", "namespace %s is not registered at %s; register it first with `aweb id namespace register --domain %s`", domain, pin, domain)
	}
	if err != nil {
		return nil, fmt.Errorf("fetch namespace %s at %s: %w", domain, pin, err)
	}
	if answered := awconfig.NormalizeDomain(namespace.Domain); answered != domain {
		return nil, refuse("namespace_mismatch", "the registry at %s answered for namespace %q when asked for %s", pin, answered, domain)
	}
	if registered := strings.TrimSpace(namespace.ControllerDID); registered != controllerDID {
		return nil, refuse("namespace_controller_mismatch", "this home's controller for %s does not match the registered controller (local=%s, registry=%s)", domain, controllerDID, registered)
	}
	return namespace, nil
}

// formatIDNamespaceSetDeliveryOrigin is aw's.
func formatIDNamespaceSetDeliveryOrigin(v any) string {
	out := v.(idNamespaceSetDeliveryOriginOutput)
	var b strings.Builder
	switch out.Status {
	case "unchanged":
		fmt.Fprintf(&b, "Delivery origin for %s is already %s\n", out.Domain, out.Origin)
	default:
		fmt.Fprintf(&b, "Set delivery origin for %s to %s\n", out.Domain, out.Origin)
	}
	fmt.Fprintf(&b, "  controller: %s\n", out.ControllerDID)
	fmt.Fprintf(&b, "  registry:   %s\n", out.RegistryURL)
	return b.String()
}
