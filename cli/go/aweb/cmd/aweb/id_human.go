package main

// `aweb id human init --domain D` is aw's first-human preparation on the
// request path (cli/go/cmd/aw/id_human.go at 81d110e41c, :128-144 without the
// --as-root branch, and :251-370): the person makes their own key, kept in
// the OS keychain under a passphrase they choose, and a prepared record that
// the namespace-parent request and import continue. Nothing is registered and
// no registry is pinned. Root issuance stays outside this client.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/foundercli"
	"github.com/spf13/cobra"
)

func newIDHumanCommand() *cobra.Command {
	human := &cobra.Command{
		Use:   "human",
		Short: "Human identities in a namespace's identity tree",
	}
	var domain string
	initCmd := &cobra.Command{
		Use:   "init",
		Short: "Prepare your human ID in a namespace",
		Long: "Prepare your human ID in --domain: your own key, kept in the OS keychain\n" +
			"encrypted under a passphrase you choose, and a record of the prepared ID.\n" +
			"Nothing is registered. Give the public ID and key to your issuer, then\n" +
			"continue with `aweb id parent request` and `aweb id parent import`.\n\n" +
			"This needs a human at an interactive terminal: it refuses without one and\n" +
			"inside an agent runtime. A rerun returns the same prepared human.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			out, err := executeIDHumanInit(cmd.Context(), idHumanInitOptions{
				Domain:          domain,
				HumanAtTerminal: humanAtTerminal,
				Keychain:        awconfig.HumanKeychain{},
				Prompt:          awid.TerminalPassphrasePrompt(),
				Progress:        func(line string) { fmt.Fprintln(cmd.ErrOrStderr(), line) },
				OwnKey: func() error {
					return foundercli.IssuedKeyNotice().Say(cmd.Context(), cmd, atControllingTerminal)
				},
			})
			if err != nil {
				return err
			}
			return printOutput(cmd, out, formatIDHumanInit)
		},
	}
	initCmd.Flags().StringVar(&domain, "domain", "", "Namespace domain")
	human.AddCommand(initCmd)
	human.AddCommand(newIDHumanLinkCommand())
	human.AddCommand(newIDHumanRegisterCommand())
	return human
}

type idHumanInitOutput struct {
	Status       string `json:"status"`
	ID           string `json:"id"`
	DIDKey       string `json:"did_key"`
	Domain       string `json:"domain"`
	RegistryURL  string `json:"registry_url"`
	RegisteredAt string `json:"registered_at"`
}

type idHumanInitOptions struct {
	Domain string
	// HumanAtTerminal says whether a human can be asked: a controlling
	// terminal is attached and the process is not an agent runtime.
	HumanAtTerminal func() error
	Keychain        awid.HumanKeyStore
	Prompt          awid.PassphrasePrompt
	Progress        func(string)
	// OwnKey is called before the person's key is made; an error stops there.
	OwnKey func() error
}

func executeIDHumanInit(ctx context.Context, opts idHumanInitOptions) (idHumanInitOutput, error) {
	progress := opts.Progress
	if progress == nil {
		progress = func(string) {}
	}
	domain, err := normalizeIDCreateDomain(opts.Domain, false)
	if err != nil {
		return idHumanInitOutput{}, err
	}
	if err := opts.HumanAtTerminal(); err != nil {
		return idHumanInitOutput{}, err
	}
	return prepareRequestedHuman(domain, opts, progress)
}

// prepareRequestedHuman prepares a human that an issuer elsewhere admits
// through the request exchange, its key in the keychain and its record
// written, and registers nothing. A rerun returns the same prepared human.
func prepareRequestedHuman(domain string, opts idHumanInitOptions, progress func(string)) (idHumanInitOutput, error) {
	rec, err := resumableHumanRecord(domain, awconfig.HumanPathRequest)
	if err != nil {
		return idHumanInitOutput{}, err
	}
	if rec != nil {
		progress(fmt.Sprintf("%s is already prepared (%s).", rec.StableID, rec.State))
	} else {
		if err := refuseQuietSecondHuman(domain); err != nil {
			return idHumanInitOutput{}, err
		}
		if opts.OwnKey != nil {
			if err := opts.OwnKey(); err != nil {
				return idHumanInitOutput{}, err
			}
		}
		if rec, err = prepareHuman(domain, awconfig.HumanPathRequest, opts); err != nil {
			return idHumanInitOutput{}, err
		}
	}
	return idHumanInitOutput{Status: "prepared", ID: rec.StableID, DIDKey: rec.DIDKey, Domain: domain}, nil
}

// refuseQuietSecondHuman refuses a new human beside a registered one.
func refuseQuietSecondHuman(domain string) error {
	existing, err := registeredHumans(domain)
	if err != nil {
		return err
	}
	if len(existing) > 0 {
		return usage("%s already has a registered human on this machine (%s)", domain, strings.Join(existing, ", "))
	}
	return nil
}

// resumableHumanRecord is the one unfinished human record of domain on path,
// if any. Two unfinished records are refused rather than guessed between.
func resumableHumanRecord(domain, path string) (*awconfig.HumanRecord, error) {
	records, err := awconfig.HumanRecords(domain)
	if err != nil {
		return nil, err
	}
	var unfinished []*awconfig.HumanRecord
	for _, rec := range records {
		if rec.State != awconfig.HumanRegistered && rec.Path == path {
			unfinished = append(unfinished, rec)
		}
	}
	switch len(unfinished) {
	case 0:
		return nil, nil
	case 1:
		return unfinished[0], nil
	}
	ids := []string{}
	for _, rec := range unfinished {
		ids = append(ids, rec.StableID)
	}
	return nil, fmt.Errorf("more than one unfinished human in %s: %s", domain, strings.Join(ids, ", "))
}

// registeredHumans are the IDs of domain's registered humans on this machine.
func registeredHumans(domain string) ([]string, error) {
	records, err := awconfig.HumanRecords(domain)
	if err != nil {
		return nil, err
	}
	ids := []string{}
	for _, rec := range records {
		if rec.State == awconfig.HumanRegistered {
			ids = append(ids, rec.StableID)
		}
	}
	return ids, nil
}

// passphraseAgain has a new passphrase typed a second time.
const passphraseAgain = "Type the passphrase again: "

// prepareHuman makes the human key, stores it in the keychain under a new
// passphrase, then writes the record that later steps resume from.
func prepareHuman(domain, path string, opts idHumanInitOptions) (*awconfig.HumanRecord, error) {
	public, key, err := awid.GenerateKeypair()
	if err != nil {
		return nil, err
	}
	defer wipeBytes(key)
	rec := &awconfig.HumanRecord{
		StableID: awid.ComputeStableID(public),
		DIDKey:   awid.ComputeDIDKey(public),
		Domain:   domain,
		State:    awconfig.HumanPrepared,
		Path:     path,
	}
	passphrase, err := opts.Prompt(fmt.Sprintf("Choose a passphrase for your human key %s (at least %d characters): ", rec.StableID, awid.HumanKeyMinPassphrase))
	defer wipeBytes(passphrase)
	if err != nil {
		return nil, err
	}
	again, err := opts.Prompt(passphraseAgain)
	defer wipeBytes(again)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(passphrase, again) {
		return nil, errors.New("the passphrases do not match; nothing was created")
	}
	if err := awid.InstallHumanKey(opts.Keychain, rec.StableID, key, passphrase); err != nil {
		return nil, err
	}
	if err := awconfig.SaveHumanRecord(rec); err != nil {
		return nil, err
	}
	return rec, nil
}

// implicitLocalDomain is aw's reserved local domain (cmd/aw/init_local.go:16).
const implicitLocalDomain = "local"

// normalizeIDCreateDomain is aw's (cmd/aw/id_create.go:828-840).
func normalizeIDCreateDomain(value string, allowReservedLocal bool) (string, error) {
	value = awconfig.NormalizeDomain(value)
	switch {
	case value == "":
		return "", usage("--domain is required")
	case strings.Contains(value, "/"):
		return "", usage("--domain must not contain '/'")
	case value == implicitLocalDomain && allowReservedLocal:
		return value, nil
	case !strings.Contains(value, "."):
		return "", usage("--domain must be a fully qualified domain name")
	}
	return value, nil
}

func formatIDHumanInit(v any) string {
	out := v.(idHumanInitOutput)
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Human:       %s\n", out.ID))
	sb.WriteString(fmt.Sprintf("Key:         %s\n", out.DIDKey))
	sb.WriteString(fmt.Sprintf("Domain:      %s\n", out.Domain))
	sb.WriteString(fmt.Sprintf("Registry:    %s\n", out.RegistryURL))
	sb.WriteString("Prepared locally; not registered at AWID.\n")
	sb.WriteString("Give this public ID and key to your issuer. For the request exchange use `aweb id parent request` and `aweb id parent import`.\n")
	return sb.String()
}
