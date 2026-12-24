package main

// `aweb id human register FILE` is aw's `aw id human register`
// (cli/go/cmd/aw/id_human_register.go at 4ec836e5ea): a person prepared on
// this machine registers, with their own key, the certificate their
// organisation's key holder prepared for them with its operator's bootstrap,
// where adding a person requires approval (key-holder/README.md). The file is checked to name this
// person and key, and its issuer is authenticated against the domain's
// registry, before the person is asked to sign anything. It differs from aw
// where the clean client does:
//   - the person is selected with --human and --human-domain and rechecked
//     under their lock at each write, as the person's parent import is;
//   - the registry is chosen by personImportRegistry and status is read
//     through pinnedStatus, which refuse the frozen registry and a registry
//     the domain's _awid record contradicts, before any registry request;
//   - the chosen registry is pinned in the still-prepared record before the
//     first registry write, so a retry registers only there.

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/spf13/cobra"
)

func newIDHumanRegisterCommand() *cobra.Command {
	var human, humanDomain, registry string
	cmd := &cobra.Command{
		Use:   "register FILE",
		Short: "Register your issued human certificate with your own key",
		Long: "Register the certificate your organisation's key holder issued you, from the\n" +
			"FILE its operator handed you. Prepare your human ID first with\n" +
			"`aweb id human init`, then run this yourself at a terminal with --human and\n" +
			"--human-domain; you unlock your keychain key with its passphrase. A file\n" +
			"naming another person or key is refused before anything is signed.\n" +
			"Running it again for the installed certificate changes nothing." + humanSigningHelp,
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			person, err := selectPerson(cmd, human, humanDomain)
			if err != nil {
				return err
			}
			raw, err := readExchangeFile(args[0])
			if err != nil {
				return err
			}
			out, err := executeIDHumanRegister(cmd.Context(), raw, idHumanRegisterInput{Person: person, Registry: registry, Resolver: &awid.NetTXTResolver{}})
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatIDHumanRegister)
		},
	}
	addPersonFlags(cmd, &human, &humanDomain, "Register")
	cmd.Flags().StringVar(&registry, "registry", "", "The registry, when the domain's _awid record names none; must agree with the record")
	return cmd
}

func formatIDHumanRegister(v any) string {
	out := v.(idHumanInitOutput)
	return fmt.Sprintf("Registered your human ID %s at %s.\n", out.ID, out.RegistryURL)
}

type idHumanRegisterInput struct {
	Person   *personSelection
	Registry string
	Resolver awid.TXTResolver
}

func executeIDHumanRegister(ctx context.Context, raw []byte, in idHumanRegisterInput) (idHumanInitOutput, error) {
	r, err := selectPersonRequester(in.Person, "", in.Resolver)
	if err != nil {
		return idHumanInitOutput{}, err
	}
	defer r.close()
	record := r.prepared.record
	chain, err := parseIssuedHumanChain(raw, record)
	if err != nil {
		return idHumanInitOutput{}, err
	}
	if record.State == awconfig.HumanRegistered {
		installed, err := awid.StrictCanonicalJSON(r.prepared.chain)
		if err != nil {
			return idHumanInitOutput{}, err
		}
		incoming, err := awid.StrictCanonicalJSON(chain)
		if err != nil {
			return idHumanInitOutput{}, err
		}
		if !bytes.Equal(installed, incoming) {
			return idHumanInitOutput{}, usage("your human ID already has another certificate; register does not replace it")
		}
		// The local record says registered; the person's pinned registry
		// must still find this exact ID, key and certificate current.
		registryURL, err := personImportRegistry(ctx, r, in.Registry)
		if err != nil {
			return idHumanInitOutput{}, err
		}
		if err := checkPersonCurrent(ctx, r.resolver, r.domain, registryURL, &humanParent{record: record, dir: r.dir, chain: r.prepared.chain}); err != nil {
			return idHumanInitOutput{}, err
		}
		return registeredHuman(record), nil
	}
	registryURL, err := personImportRegistry(ctx, r, in.Registry)
	if err != nil {
		return idHumanInitOutput{}, err
	}
	status, err := pinnedStatus(ctx, r.resolver, r.domain, registryURL)
	if err != nil {
		return idHumanInitOutput{}, err
	}
	// Authenticate the issuer before the person signs or the registry is
	// written. A pending leaf is allowed here; the registered chain is
	// verified in full below.
	leaf := chain["certificates"].([]any)[0].(map[string]any)["certificate"].(map[string]any)
	subject := awid.IDChainSubject{ID: r.id, DIDKey: r.didKey}
	expected := map[string]any{"id": r.id, "domain": r.domain, "kind": "human", "parent": leaf["parent"]}
	if _, err := awid.ImportIDCertificateChain(expected, chain, status.IDChainEvidence(ctx, chain, subject, r.domain), r.domain); err != nil {
		return idHumanInitOutput{}, fmt.Errorf("issued human certificate issuer refused before registration: %w", err)
	}
	if err := r.lock(func() error {
		if err := r.unchanged(); err != nil {
			return err
		}
		if record.RegistryURL != "" {
			return nil
		}
		pinned := *record
		pinned.RegistryURL = registryURL
		if err := awconfig.SaveHumanRecord(&pinned); err != nil {
			return err
		}
		return r.reselect()
	}); err != nil {
		return idHumanInitOutput{}, err
	}
	registry, err := registrysel.Client(r.resolver, registryURL)
	if err != nil {
		return idHumanInitOutput{}, err
	}
	err = registry.RegisterIdentitySigned(ctx, registryURL, r.didKey, r.id, r.signer("register your human key mapping at "+registryURL))
	var already *awid.AlreadyRegisteredError
	if errors.As(err, &already) && already.ExistingDIDKey == r.didKey {
		err = nil
	}
	if err != nil {
		return idHumanInitOutput{}, fmt.Errorf("register %s (run register again to retry): %w", r.id, err)
	}
	receipt, err := registry.RegisterIDCertificateAt(ctx, registryURL, chain, r.signer("register your issued human certificate at "+registryURL), nil, nil)
	if err != nil {
		return idHumanInitOutput{}, fmt.Errorf("register the certificate of %s (run register again to retry): %w", r.id, err)
	}
	after, err := pinnedStatus(ctx, r.resolver, r.domain, registryURL)
	if err != nil {
		return idHumanInitOutput{}, err
	}
	checked := awid.VerifyIDChain(chain, subject, after.IDChainEvidence(ctx, chain, subject, r.domain), r.domain)
	if checked.IdentityValid == nil || !*checked.IdentityValid || checked.Kind == nil || *checked.Kind != "human" {
		return idHumanInitOutput{}, fmt.Errorf("registered human status could not be checked: %s; run register again", checked.Reason)
	}
	registeredAt, _ := receipt["registered_at"].(string)
	if err := r.lock(func() error {
		if err := r.unchanged(); err != nil {
			return err
		}
		if err := awconfig.SaveInstalledIDChain(r.dir, chain); err != nil {
			return err
		}
		return r.reselect()
	}); err != nil {
		return idHumanInitOutput{}, err
	}
	if err := finishRegisteredPerson(r, registryURL, registeredAt); err != nil {
		return idHumanInitOutput{}, err
	}
	return registeredHuman(r.prepared.record), nil
}

func registeredHuman(record *awconfig.HumanRecord) idHumanInitOutput {
	return idHumanInitOutput{Status: "registered", ID: record.StableID, DIDKey: record.DIDKey, Domain: record.Domain, RegistryURL: record.RegistryURL, RegisteredAt: record.RegisteredAt}
}

// parseIssuedHumanChain is aw's (cli/go/cmd/aw/id_human_register.go:56-92):
// the holder's issued packet, or its pending-enrollment packet, for this
// exact person and key, as a one-certificate chain whose certificate the
// issuer it names signed. The file supplies no trust: the registry and DNS
// establish the issuer's authority.
func parseIssuedHumanChain(raw []byte, record *awconfig.HumanRecord) (map[string]any, error) {
	packet, err := awid.DecodeJSONObject(raw)
	if err != nil {
		return nil, err
	}
	var signed map[string]any
	switch packet["state"] {
	case "issued":
		if packet["person"] != record.StableID || packet["identity_key"] != record.DIDKey {
			return nil, usage("issued certificate names another person or identity key")
		}
		signed, _ = packet["certificate"].(map[string]any)
	case "enrollment_pending":
		intent, _ := packet["intent"].(map[string]any)
		body, _ := intent["intent"].(map[string]any)
		if body["person"] != record.StableID || body["identity_key"] != record.DIDKey {
			return nil, usage("enrollment intent names another person or identity key")
		}
		signed, _ = body["pending_certificate"].(map[string]any)
	default:
		return nil, usage("expected an issued certificate or pending enrollment packet")
	}
	certificate, _ := signed["certificate"].(map[string]any)
	issuer, _ := certificate["issuer_key"].(string)
	if certificate["id"] != record.StableID || certificate["domain"] != record.Domain || certificate["kind"] != "human" {
		return nil, usage("certificate does not name your human ID and domain")
	}
	if err := awid.VerifyIDCertificate(signed, issuer); err != nil {
		return nil, err
	}
	chain := map[string]any{"v": 1, "type": "aweb.id-chain", "certificates": []any{signed}}
	result := awid.VerifyIDChain(chain, awid.IDChainSubject{ID: record.StableID, DIDKey: record.DIDKey}, nil, record.Domain)
	if result.Reason != "evidence_unavailable" {
		return nil, fmt.Errorf("issued chain refused: %s", result.Reason)
	}
	return chain, nil
}
