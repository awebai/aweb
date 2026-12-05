package main

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// id namespace set-delivery-origin is aw's (cli/go/cmd/aw/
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
	Domain   string
	Origin   string
	Registry string
	Resolver awid.TXTResolver
}

func newIDNamespaceSetDeliveryOriginCmd() *cobra.Command {
	var request idNamespaceSetDeliveryOriginRequest
	cmd := &cobra.Command{
		Use:   "set-delivery-origin",
		Short: "Set the delivery origin a namespace this home controls routes its addresses to",
		Long: "Set --origin as the delivery origin of --domain, a namespace registered to the\n" +
			"controller this home holds, at that controller's pinned registry, once the\n" +
			"domain's _awid record names that controller. The namespace's addresses inherit\n" +
			"the origin as their delivery route. An origin already recorded is reported as\n" +
			"unchanged; another is replaced. The namespace must be registered first (`aweb\n" +
			"id namespace register`); the origin cannot be cleared here. It creates no\n" +
			"identity, address or team and changes no team server.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if flag := cmd.Flag("identity-home"); flag == nil || !flag.Changed {
				return usage("setting a namespace's delivery origin requires an explicit --identity-home: the home that holds the namespace controller")
			}
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			request.Resolver = &awid.NetTXTResolver{}
			out, err := executeIDNamespaceSetDeliveryOrigin(cmd.Context(), home, request)
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatIDNamespaceSetDeliveryOrigin)
		},
	}
	cmd.Flags().StringVar(&request.Domain, "namespace", "", "Namespace domain whose controller this home holds")
	cmd.Flags().StringVar(&request.Domain, "domain", "", "Namespace domain (alias for --namespace)")
	cmd.Flags().StringVar(&request.Origin, "origin", "", "Canonical aweb server origin (e.g. https://aweb.acme.com)")
	cmd.Flags().StringVar(&request.Registry, "registry", "", "The controller's pinned registry origin, when you name it")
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
	controllerKey, controllerDID, pin, err := checkedNamespaceController(ctx, home, domain, req.Registry, req.Resolver)
	if err != nil {
		return idNamespaceSetDeliveryOriginOutput{}, err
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

	// The controller and pin this run read own the registry write it signs:
	// just before that write, they are checked again under the home lock,
	// which is released before the request (controllerBinding).
	binding := controllerBinding{home: home, domain: domain, registry: req.Registry, controllerDID: controllerDID, pin: pin, operation: "the delivery origin set"}
	if err := binding.locked(func() error { return nil }); err != nil {
		return idNamespaceSetDeliveryOriginOutput{}, err
	}
	if _, err := registry.UpdateNamespaceDeliveryOriginAt(ctx, pin, domain, controllerKey, origin); err != nil {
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
