package main

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/awebai/aw/awconfig"
	"github.com/awebai/aw/awid"
	"github.com/awebai/aw/internal/standinghome"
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
	namespace := &cobra.Command{Use: "namespace", Short: "Namespaces this home controls"}
	namespace.AddCommand(newIDNamespacePrepareControllerCmd())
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
			home, err := selectedHome(cmd)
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
	pin, err := standinghome.IdentityRegistry(home)
	if err != nil {
		return idNamespacePrepareControllerOutput{}, err
	}
	if strings.TrimSpace(registry) != "" && !awid.SameRegistryOrigin(registry, pin) {
		return idNamespacePrepareControllerOutput{}, fmt.Errorf("--registry names another registry than this home's pin %s", pin)
	}
	key, controllerDID, created, err := resolveOrCreateControllerKey(home.Root, domain, pin, controllerNow().UTC().Format(time.RFC3339))
	if err != nil {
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
