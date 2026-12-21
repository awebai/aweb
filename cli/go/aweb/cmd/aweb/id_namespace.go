package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// id namespace prepare-controller is aw's (cli/go/cmd/aw/
// id_namespace_prepare_controller.go and resolveOrCreateControllerKey,
// id_create.go:745-800, at 8a93651be7) on the standing home. It is local
// only: it creates or shows the namespace controller key and prints the
// _awid TXT record to publish. What the standing home changes (aweb
// ae8f82db): the key and its metadata live in the home's controllers/
// directory (docs/design/aweb-cli.md §3.1), not aw's ~/.awid; the registry
// is the home's identity pin, with --registry accepted only for the same
// origin and no environment default; and the record always names that
// registry, since an omitted field reads as aw's frozen default.

type idNamespacePrepareControllerOutput struct {
	Status         string `json:"status"`
	Domain         string `json:"domain"`
	ControllerDID  string `json:"controller_did"`
	ControllerKey  string `json:"controller_key"`
	ControllerMeta string `json:"controller_meta"`
	RegistryURL    string `json:"registry_url"`
	DNSName        string `json:"dns_name"`
	DNSValue       string `json:"dns_value"`
}

// controllerNow is the clock for a new controller's created_at; a variable so
// a test can fix it.
var controllerNow = time.Now

func newIDNamespaceCommand() *cobra.Command {
	namespace := &cobra.Command{Use: "namespace", Short: "Organizations whose key this home holds"}
	namespace.AddCommand(newIDNamespacePrepareControllerCmd())
	namespace.AddCommand(newIDNamespaceRegisterCmd())
	namespace.AddCommand(newIDNamespaceSetDeliveryOriginCmd())
	return namespace
}

func newIDNamespacePrepareControllerCmd() *cobra.Command {
	var domain, registry string
	cmd := &cobra.Command{
		Use:   "prepare-controller",
		Short: "Create or show a namespace controller key and its DNS TXT value",
		Long: "Create or show a namespace controller key and DNS TXT value.\n\n" +
			"This command is deliberately local-only: it writes the namespace controller\n" +
			"key under this home's controllers/ directory and prints the _awid TXT record\n" +
			"to publish, naming this home's pinned registry. Keep the home safe and backed\n" +
			"up; losing this key means losing direct namespace controller authority unless\n" +
			"you recover via DNS. It does not call a registry, create an identity, claim an\n" +
			"address or create a team.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			home, err := creatableHome(cmd)
			if err != nil {
				return err
			}
			out, err := executeIDNamespacePrepareController(home, domain, registry)
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatIDNamespacePrepareController)
		},
	}
	cmd.Flags().StringVar(&domain, "domain", "", "Namespace domain")
	cmd.Flags().StringVar(&registry, "registry", "", "This home's pinned registry origin, when you name it")
	return cmd
}

// executeIDNamespacePrepareController creates or shows the controller key for
// domain in home, and the record that names it at the home's pinned registry.
func executeIDNamespacePrepareController(home standinghome.Home, domain, registry string) (idNamespacePrepareControllerOutput, error) {
	domain, err := normalizeNamespaceDomain(domain)
	if err != nil {
		return idNamespacePrepareControllerOutput{}, err
	}
	// A home no identity has been made in becomes a standing home here, as a
	// create makes it one: the marker is written before any key, and only
	// once the pin is known, so a refused prepare writes nothing.
	if home.State == standinghome.StateFresh {
		if _, err := controllerRegistry(home, domain, registry); err != nil {
			return idNamespacePrepareControllerOutput{}, err
		}
		if err := standinghome.WriteMarker(home.Root); err != nil {
			return idNamespacePrepareControllerOutput{}, err
		}
		home.State = standinghome.StateStanding
	}
	// The pin is read and the controller written under the home lock, as
	// every writer of the home does (docs/design/aweb-cli.md section 3.1).
	var pin, controllerDID string
	var key ed25519.PrivateKey
	var created bool
	if err := withHomeLock(home, func() error {
		var err error
		if pin, err = controllerRegistry(home, domain, registry); err != nil {
			return err
		}
		key, controllerDID, created, err = resolveOrCreateControllerKey(home.Root, domain, pin, controllerNow().UTC().Format(time.RFC3339))
		return err
	}); err != nil {
		return idNamespacePrepareControllerOutput{}, err
	}
	keyPath, err := standinghome.ControllerKeyPath(home.Root, domain)
	if err != nil {
		return idNamespacePrepareControllerOutput{}, err
	}
	metaPath, err := standinghome.ControllerMetaPath(home.Root, domain)
	if err != nil {
		return idNamespacePrepareControllerOutput{}, err
	}
	if key == nil {
		return idNamespacePrepareControllerOutput{}, fmt.Errorf("controller key for %s was not created or loaded", domain)
	}
	status := "existing"
	if created {
		status = "prepared"
	}
	return idNamespacePrepareControllerOutput{
		Status:         status,
		Domain:         domain,
		ControllerDID:  controllerDID,
		ControllerKey:  keyPath,
		ControllerMeta: metaPath,
		RegistryURL:    pin,
		DNSName:        awid.AWIDTXTName(domain),
		DNSValue:       fmt.Sprintf("awid=v1; controller=%s; registry=%s;", controllerDID, pin),
	}, nil
}

// id namespace register is the namespace registration that id create and
// team create perform first (ensureStandaloneNamespace), on its own: the
// controller this home prepared registers its namespace at the controller's
// pin, after the same read-only checks of the controller, the pin and the
// _awid record, and nothing else is created or written.

type idNamespaceRegisterOutput struct {
	Status        string `json:"status"`
	Domain        string `json:"domain"`
	ControllerDID string `json:"controller_did"`
	RegistryURL   string `json:"registry_url"`
}

type idNamespaceRegisterRequest struct {
	Domain   string
	Registry string
	Resolver awid.TXTResolver
}

func newIDNamespaceRegisterCmd() *cobra.Command {
	var request idNamespaceRegisterRequest
	cmd := &cobra.Command{
		Use:   "register",
		Short: "Register a namespace this home controls at its controller's registry",
		Long: "Register --domain at the registry this home's controller for it is pinned to\n" +
			"(prepared with `aweb id namespace prepare-controller`), once the domain's\n" +
			"_awid record names that controller. It creates no identity, claims no\n" +
			"address and creates no team. A namespace already registered to this\n" +
			"controller is reported as existing; one registered to another controller\n" +
			"is refused.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if flag := cmd.Flag("identity-home"); flag == nil || !flag.Changed {
				return usage("namespace registration requires an explicit --identity-home: the home that holds the namespace controller")
			}
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			request.Resolver = &awid.NetTXTResolver{}
			out, err := executeIDNamespaceRegister(cmd.Context(), home, request)
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatIDNamespaceRegister)
		},
	}
	cmd.Flags().StringVar(&request.Domain, "domain", "", "Namespace domain whose controller this home holds")
	cmd.Flags().StringVar(&request.Registry, "registry", "", "The controller's pinned registry origin, when you name it")
	return cmd
}

// executeIDNamespaceRegister registers req's namespace with home's controller.
func executeIDNamespaceRegister(ctx context.Context, home standinghome.Home, req idNamespaceRegisterRequest) (idNamespaceRegisterOutput, error) {
	domain, err := normalizeNamespaceDomain(req.Domain)
	if err != nil {
		return idNamespaceRegisterOutput{}, err
	}
	controllerKey, controllerDID, pin, err := checkedNamespaceController(ctx, home, domain, req.Registry, req.Resolver)
	if err != nil {
		return idNamespaceRegisterOutput{}, err
	}
	registry, err := registrysel.Client(req.Resolver, pin)
	if err != nil {
		return idNamespaceRegisterOutput{}, err
	}
	// The controller and pin this run read own the registry write it signs:
	// just before that write, they are checked again under the home lock,
	// which is released before the request (controllerBinding).
	binding := controllerBinding{home: home, domain: domain, registry: req.Registry, controllerDID: controllerDID, pin: pin, operation: "the namespace register"}
	beforeWrite := func() error { return binding.locked(func() error { return nil }) }
	outcome, err := ensureStandaloneNamespace(ctx, registry, &idCreatePlan{Domain: domain, RegistryURL: pin, ControllerDID: controllerDID}, controllerKey, beforeWrite)
	if err != nil {
		return idNamespaceRegisterOutput{}, fmt.Errorf("register namespace %s at %s: %w", domain, pin, err)
	}
	status := "existing"
	if outcome == namespaceCreated {
		status = "registered"
	}
	return idNamespaceRegisterOutput{Status: status, Domain: domain, ControllerDID: controllerDID, RegistryURL: pin}, nil
}

// checkedNamespaceController is what a run with home's namespace controller
// reads before anything is written or sent: the controller key for domain,
// its pin (idCreatePin), and that the namespace's _awid record names them
// (verifyIDCreateRecord). A missing record is refused with the record to
// publish.
func checkedNamespaceController(ctx context.Context, home standinghome.Home, domain, registry string, resolver awid.TXTResolver) (ed25519.PrivateKey, string, string, error) {
	controllerKey, err := standinghome.LoadControllerKey(home.Root, domain)
	if errors.Is(err, os.ErrNotExist) {
		return nil, "", "", refuse("controller_key_missing", "this home holds no controller for %s; run `aweb --identity-home %s id namespace prepare-controller --domain %s` and publish its record first", domain, home.Root, domain)
	}
	if err != nil {
		return nil, "", "", refuse("controller_key_missing", "read the controller for %s: %v", domain, err)
	}
	controllerDID := awid.ComputeDIDKey(controllerKey.Public().(ed25519.PublicKey))
	pin, err := idCreatePin(home, domain, registry)
	if err != nil {
		return nil, "", "", err
	}
	if err := verifyIDCreateRecord(ctx, resolver, domain, controllerDID, pin); err != nil {
		return nil, "", "", fmt.Errorf("the _awid record for %s does not name this controller and pin (%v). Publish this DNS TXT record, then rerun:\n  Name:  %s\n  Value: awid=v1; controller=%s; registry=%s;", domain, err, awid.AWIDTXTName(domain), controllerDID, pin)
	}
	return controllerKey, controllerDID, pin, nil
}

func formatIDNamespaceRegister(v any) string {
	out := v.(idNamespaceRegisterOutput)
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Status:      %s\n", out.Status))
	sb.WriteString(fmt.Sprintf("Domain:      %s\n", out.Domain))
	sb.WriteString(fmt.Sprintf("Controller:  %s\n", out.ControllerDID))
	sb.WriteString(fmt.Sprintf("Registry:    %s\n", out.RegistryURL))
	return sb.String()
}

// controllerRegistry is the pin a namespace controller in home names (aweb
// 4c7ce846): the home's identity pin when it has an identity; else the pin
// this controller's metadata already records; else --registry, which the
// operator must then give, canonical and not the frozen registry. A
// --registry other than an existing pin is refused. The environment never
// supplies it.
func controllerRegistry(home standinghome.Home, domain, registry string) (string, error) {
	explicit := ""
	if strings.TrimSpace(registry) != "" {
		origin, err := awid.CanonicalRegistryServerOrigin(registry)
		if err != nil {
			return "", fmt.Errorf("--registry: %w", err)
		}
		if registrysel.Frozen(origin) {
			return "", fmt.Errorf("--registry names the frozen registry %s, which a standing identity never uses", origin)
		}
		explicit = origin
	}
	recorded := func(pin string) (string, error) {
		if explicit != "" && !awid.SameRegistryOrigin(explicit, pin) {
			return "", fmt.Errorf("--registry names another registry than this home's pin %s", pin)
		}
		return pin, nil
	}
	if home.State == standinghome.StateStanding {
		if _, err := os.Lstat(filepath.Join(home.Root, "identity.yaml")); err == nil {
			pin, err := standinghome.IdentityRegistry(home)
			if err != nil {
				return "", err
			}
			return recorded(pin)
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", err
		}
		meta, err := standinghome.LoadControllerMeta(home.Root, domain)
		switch {
		case err == nil && strings.TrimSpace(meta.RegistryURL) != "":
			pin, err := recordedControllerPin(home.Root, domain, meta.RegistryURL)
			if err != nil {
				return "", err
			}
			return recorded(pin)
		case err != nil && !errors.Is(err, os.ErrNotExist):
			return "", err
		}
	}
	if explicit == "" {
		return "", fmt.Errorf("--registry is required: this home has no identity pin yet, so the operator names the registry once, here")
	}
	return explicit, nil
}

// recordedControllerPin is the pin a controller's metadata records, held to
// the same rule as a pin from a flag or from the identity: canonical and
// never the frozen registry. A recorded pin that fails it names the file to
// repair.
func recordedControllerPin(root, domain, registryURL string) (string, error) {
	path, err := standinghome.ControllerMetaPath(root, domain)
	if err != nil {
		return "", err
	}
	pin, err := awid.CanonicalRegistryServerOrigin(registryURL)
	if err != nil {
		return "", fmt.Errorf("the registry_url recorded in %s: %w; set it to the registry the _awid record for %s names", path, err, domain)
	}
	if registrysel.Frozen(pin) {
		return "", fmt.Errorf("%s records the frozen registry %s, which a standing identity never uses; set its registry_url to the registry the _awid record for %s names", path, pin, domain)
	}
	return pin, nil
}

// resolveOrCreateControllerKey is aw's (id_create.go:745-800) on the home's
// controllers/ directory: an existing key is shown, its metadata written if
// missing; otherwise a key is generated and written with its metadata, and
// removed again if the metadata cannot be written, so a retry starts fresh.
// aw's operator registry origin, which follows aw's command line and
// environment, is not recorded.
func resolveOrCreateControllerKey(root, domain, registryURL, createdAt string) (ed25519.PrivateKey, string, bool, error) {
	key, err := standinghome.LoadControllerKey(root, domain)
	switch {
	case err == nil:
		controllerDID := awid.ComputeDIDKey(key.Public().(ed25519.PublicKey))
		if _, err := standinghome.LoadControllerMeta(root, domain); err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return nil, "", false, err
			}
			if err := standinghome.SaveControllerMeta(root, domain, &awconfig.ControllerMeta{
				Domain: domain, ControllerDID: controllerDID, RegistryURL: registryURL, CreatedAt: createdAt,
			}); err != nil {
				return nil, "", false, err
			}
		}
		return key, controllerDID, false, nil
	case !errors.Is(err, os.ErrNotExist):
		return nil, "", false, err
	}

	pub, key, err := awid.GenerateKeypair()
	if err != nil {
		return nil, "", false, err
	}
	controllerDID := awid.ComputeDIDKey(pub)
	if err := standinghome.SaveControllerKey(root, domain, key); err != nil {
		return nil, "", false, err
	}
	if err := standinghome.SaveControllerMeta(root, domain, &awconfig.ControllerMeta{
		Domain: domain, ControllerDID: controllerDID, RegistryURL: registryURL, CreatedAt: createdAt,
	}); err != nil {
		if keyPath, pathErr := standinghome.ControllerKeyPath(root, domain); pathErr == nil {
			_ = os.Remove(keyPath)
		}
		return nil, "", false, err
	}
	return key, controllerDID, true, nil
}

// normalizeNamespaceDomain is aw's normalizeIDCreateDomain (id_create.go:828-
// 842) without aw's reserved local domain: a fully qualified name with no
// path separator.
func normalizeNamespaceDomain(value string) (string, error) {
	value = awconfig.NormalizeDomain(value)
	switch {
	case value == "":
		return "", fmt.Errorf("--domain is required")
	case strings.ContainsAny(value, "/\\"):
		return "", fmt.Errorf("--domain must not contain '/'")
	case !strings.Contains(value, ".") || value == "." || value == "..":
		return "", fmt.Errorf("--domain must be a fully qualified domain name")
	}
	return value, nil
}

// formatIDNamespacePrepareController is aw's, naming the home's directory.
func formatIDNamespacePrepareController(v any) string {
	out := v.(idNamespacePrepareControllerOutput)
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Status:      %s\n", out.Status))
	sb.WriteString(fmt.Sprintf("Domain:      %s\n", out.Domain))
	sb.WriteString(fmt.Sprintf("Controller:  %s\n", out.ControllerDID))
	sb.WriteString(fmt.Sprintf("Key:         %s\n", out.ControllerKey))
	sb.WriteString(fmt.Sprintf("Meta:        %s\n", out.ControllerMeta))
	sb.WriteString(fmt.Sprintf("Registry:    %s\n", out.RegistryURL))
	sb.WriteString("DNS TXT:\n")
	sb.WriteString(fmt.Sprintf("  Name:  %s\n", out.DNSName))
	sb.WriteString(fmt.Sprintf("  Value: %s\n", out.DNSValue))
	sb.WriteString("\nKeep this home's controllers/ key safe and backed up. It controls this namespace.\n")
	return sb.String()
}
