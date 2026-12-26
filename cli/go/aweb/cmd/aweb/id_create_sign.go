package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// Whoever creates an agent signs for it (product spec v1 section 13). A
// person who creates an addressed agent with the founding's home, at their
// own terminal, is asked once and signs for it in the same act, by the
// exchange `aweb machine add` composes (personSignsFor). Decision: aweb-fable,
// 22 Dec 2026: id create signs the new agent under the person at the terminal
// with one confirmation, per product spec v1 section 13, reusing machine add's
// exchange; no new authority.

// creatingPerson is the person in use on this machine, at this terminal, or
// nil: nobody is signed in, or this is an agent's session or no terminal.
func creatingPerson(cmd *cobra.Command) *personSelection {
	selection, err := personlocal.Selected()
	if err != nil {
		return nil
	}
	person := &personSelection{ID: selection.ID, Domain: selection.Domain, Address: selection.Address, Confirm: awid.TerminalConfirmPrompt(), Show: cmd.ErrOrStderr()}
	personAt(person)
	if person.Terminal() != nil {
		return nil
	}
	return person
}

// createAndSign creates the agent name in domain with create, then has person
// sign for it. With no person, or when they answer no, the agent is created
// unsigned and the answer says how its owner signs for it. A run stopped
// during the signing is run again: it finds the agent it created and goes on.
func createAndSign(ctx context.Context, home standinghome.Home, name, domain string, create func(context.Context) (idCreateOutput, error), person *personSelection, resolver awid.TXTResolver) (idCreateOutput, error) {
	out, found, err := createdUnsigned(home, name, domain)
	if err != nil {
		return idCreateOutput{}, err
	}
	if found {
		// The person is asked to sign for D/N, so what is found here must be
		// D/N as its domain's registry holds it now.
		if err := createdIsRegistered(ctx, resolver, out); err != nil {
			return idCreateOutput{}, err
		}
	} else if out, err = create(ctx); err != nil {
		return idCreateOutput{}, err
	}
	unsigned := func(why string) (idCreateOutput, error) {
		out.Unsigned = fmt.Sprintf("%s %s, so it answers to nobody yet and no team admits it. The person who answers for it starts with %s.", out.Address, why, ownerInvite("", out.DIDAW, name))
		return out, nil
	}
	if person == nil {
		return unsigned("was created with nobody at a terminal to sign for it")
	}
	declined := false
	asking := *person
	asking.Confirm = func(question string) (bool, error) {
		yes, err := person.Confirm(question)
		declined = err == nil && !yes
		return yes, err
	}
	err = personSignsFor(ctx, home, out.DIDAW, out.DIDKey, &asking, takeResponsibility(out.Address, person.ID), resolver)
	if declined {
		return unsigned("was created, and you did not take responsibility for it")
	}
	if err != nil {
		return idCreateOutput{}, fmt.Errorf("%s is created, and signing for it did not finish: %w. Run the same command again to go on", out.Address, err)
	}
	out.HumanID = person.ID
	return out, nil
}

// takeResponsibility asks a person to sign for an agent that has its address
// already: a no leaves that as it is.
func takeResponsibility(address, person string) string {
	return asWhom(person) + fmt.Sprintf("%s already has an address. Will you take responsibility for it? [y/N] ", address)
}

// asWhom says as whom the person in use signs, where this computer has more
// than one sign-in: the one that they may have forgotten to switch from.
func asWhom(id string) string {
	signIns, err := founderauth.SignIns()
	if err != nil || !slices.ContainsFunc(signIns, func(s personlocal.Selection) bool { return s.ID != id }) {
		return ""
	}
	if name := signInName(id); name != "" {
		return "You are acting as " + name + ".\n"
	}
	return ""
}

// createdIsRegistered holds when the address found in a home resolves, at the
// registry its domain's _awid record names, to that home's identity and
// current key.
func createdIsRegistered(ctx context.Context, resolver awid.TXTResolver, found idCreateOutput) error {
	domain, name, err := parseAddress(found.Address)
	if err != nil {
		return err
	}
	registryURL, err := registrysel.DomainRegistry(ctx, resolver, domain, found.RegistryURL)
	if err != nil {
		return err
	}
	client, err := registrysel.Client(resolver, registryURL)
	if err != nil {
		return err
	}
	address, _, err := client.GetNamespaceAddressAt(ctx, registryURL, domain, name)
	if err != nil && !registryHasNo(err) {
		return fmt.Errorf("read %s at its registry: %w", found.Address, err)
	}
	if err != nil || address.DIDAW != found.DIDAW || address.CurrentDIDKey != found.DIDKey {
		return refuse("created_identity_conflict", "This directory's identity is not the one registered at %s, so nobody is asked to sign for it and nothing was signed.", found.Address)
	}
	return nil
}

// createdUnsigned is the agent an earlier run of the same create left in
// home, complete and with nobody's signature yet: the exact address, no
// creation still in progress and no installed chain.
func createdUnsigned(home standinghome.Home, name, domain string) (idCreateOutput, bool, error) {
	identityPath := filepath.Join(home.Root, "identity.yaml")
	identity, err := awconfig.LoadWorktreeIdentityFrom(identityPath)
	if errors.Is(err, fs.ErrNotExist) {
		return idCreateOutput{}, false, nil
	}
	if err != nil {
		return idCreateOutput{}, false, err
	}
	normalizedName, err := normalizeIDCreateName(name)
	if err != nil {
		return idCreateOutput{}, false, err
	}
	normalizedDomain, err := normalizeNamespaceDomain(domain)
	if err != nil {
		return idCreateOutput{}, false, err
	}
	if identity.Address != normalizedDomain+"/"+normalizedName {
		return idCreateOutput{}, false, nil
	}
	recordPath, err := idCreateRecord(home.Root).Path()
	if err != nil {
		return idCreateOutput{}, false, err
	}
	for _, path := range []string{recordPath, filepath.Join(home.Root, standinghome.InstalledChainFile)} {
		if _, err := os.Lstat(path); err == nil {
			return idCreateOutput{}, false, nil
		} else if !errors.Is(err, fs.ErrNotExist) {
			return idCreateOutput{}, false, err
		}
	}
	return idCreateOutput{
		Status: "created", Address: identity.Address, DIDAW: identity.StableID, DIDKey: identity.DID,
		IdentityPath: identityPath, SigningKeyPath: filepath.Join(home.Root, "signing.key"),
		RegistryStatus: "registered", RegistryURL: identity.RegistryURL,
	}, true, nil
}
