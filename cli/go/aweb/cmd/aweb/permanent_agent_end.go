package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

// permanentAgentEnder ends a permanent agent for good, by one yes of the
// person it answers to: `aweb retire NAME --for-good` (aweb-aeld.114). The
// order makes a lost computer harmless from the first act at the registry: its
// runs here, its ID, its memberships, its address, its entry in the file, its
// home here. Each run of the command first reads what is so, so one that was
// stopped is run again and goes on, on another computer too.
type permanentAgentEnder struct {
	resolver awid.TXTResolver
	person   func() *personSelection
	out      io.Writer
	command  []string
}

// permanentAgentEnding is what is still there of an agent.
type permanentAgentEnding struct {
	name, address, domain string
	record                *orgPlan
	// founder is the founder home here, or "" when another computer has it.
	founder string
	// did is the agent's ID, or "" for one that the file names and nobody made.
	did        string
	registered *awid.RegistryAddress
	// head is its live ID certificate, or "" for an ID that is ended, or that
	// nobody signed for.
	head         string
	certificates []awid.RegistryCertificate
	runs         []string
	home         *standinghome.Home
	// team has its entry in definition; next is the file without it, or
	// definition itself, and automations those that go with it.
	team             string
	definition, next *orgDefinition
	git              gitPlace
	automations      []string
	// apply is whether the applied record still names it, and byHand why the
	// file can't be changed or applied here.
	apply  bool
	byHand string
}

func endPermanentAgent(cmd *cobra.Command, args []string) error {
	words := slices.DeleteFunc(slices.Clone(args), func(arg string) bool { return arg == "--for-good" })
	if len(words) != 1 || strings.HasPrefix(words[0], "-") {
		return usage("aweb retire NAME --for-good takes the permanent agent's name in %s, and nothing else", orgDefinitionFile)
	}
	ctx := commandContext(cmd)
	definition, err := validOrgDefinition(ctx, cmd.ErrOrStderr(), false)
	if err != nil {
		return err
	}
	ender := permanentAgentEnder{resolver: teamServiceResolver, person: func() *personSelection { return creatingPerson(cmd) },
		out: cmd.OutOrStdout(), command: append([]string{"aweb", "retire"}, args...)}
	return ender.end(ctx, definition, words[0])
}

func (e permanentAgentEnder) end(ctx context.Context, definition *orgDefinition, name string) error {
	if marker := agentRuntimeMarker(); marker != "" {
		return refuse("person_required", "Nothing was changed: an agent cannot end a permanent agent as its person (%s is set). Your person runs this here, in a terminal of their own:\n  %s", marker, shellCommand(e.command...))
	}
	person := e.person()
	if person == nil {
		return refuse("person_required", "Nothing was changed: only you can end a permanent agent. Run this at your own terminal.")
	}
	found, err := e.find(ctx, definition, name, person.ID)
	if err != nil {
		return err
	}
	yes, err := person.Confirm(found.question(person.ID))
	if err != nil {
		return err
	}
	if !yes {
		return refuse("permanent_agent_not_ended", "Cancelled. Nothing was changed.")
	}
	return e.finish(ctx, found, person)
}

// find reads what there is of the agent name, and refuses one that isn't
// personID's to end.
func (e permanentAgentEnder) find(ctx context.Context, definition *orgDefinition, name, personID string) (*permanentAgentEnding, error) {
	domain := definition.Organization
	record, err := readOrgRecord(ctx, e.resolver, domain)
	if err != nil {
		return nil, err
	}
	if record.hosted {
		return nil, refuse("permanent_agent_hosted", "The service holds the keys of %s, so a permanent agent there isn't ended from a terminal. Nothing was changed.", domain)
	}
	f := &permanentAgentEnding{name: name, address: domain + "/" + name, domain: domain, record: record, definition: definition, next: definition}
	if founder, err := orgcreate.FounderHome(".", domain); err != nil {
		return nil, err
	} else if _, err := os.Lstat(founder); err == nil {
		f.founder = founder
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	var owner *string
	for _, team := range definition.Teams {
		for _, agent := range team.PermanentAgents {
			if agent.Name == name {
				f.team, owner = team.Name, agent.Owner
			}
		}
	}
	if f.registered, err = namespaceAddress(ctx, record.client, record.registryURL, domain, name, nil); err != nil && !registryHasNo(err) {
		return nil, fmt.Errorf("look for %s: %w", f.address, err)
	}
	if err := f.identify(ctx, e.resolver); err != nil {
		return nil, err
	}
	if f.did == "" && f.team == "" {
		return nil, refuse("permanent_agent_unknown", "Neither %s nor this computer knows a permanent agent %s of %s. Nothing was changed.", orgDefinitionFile, name, domain)
	}
	for _, team := range recordTeams(record.current) {
		for _, item := range team["permanent_agents"].([]any) {
			if agent := item.(map[string]any); f.did != "" && agent["did_aw"] == f.did {
				f.apply = true
				if by, _ := agent["owner_did_aw"].(string); by != "" {
					owner = &by
				}
			}
		}
	}
	if owner != nil && *owner != personID {
		return nil, refuse("permanent_agent_other_owner", "%s answers to %s, and you are %s. Only its owner can end it. Nothing was changed.", f.address, *owner, personID)
	}
	if f.did != "" {
		if _, f.head, err = liveMachineCertificate(ctx, record.client, record.registryURL, f.did); err != nil {
			return nil, fmt.Errorf("the registry could not say whether the ID of %s is ended, so nothing was changed: %w", f.address, err)
		}
	}
	if f.runs, err = permanentRunsHere(ctx, f.address); err != nil {
		return nil, fmt.Errorf("look for %s on this computer: %w", f.address, err)
	}
	return f, f.readFile(ctx, e.resolver)
}

// identify finds the agent's ID, its home here and its memberships: by its
// address, or, when a run that stopped has ended that already, by the home that
// this computer kept or by the certificates that its teams gave the address.
func (f *permanentAgentEnding) identify(ctx context.Context, resolver awid.TXTResolver) error {
	root, err := awconfig.PathInUserState("permanent-agents", "homes", f.domain, f.name)
	if err != nil {
		return err
	}
	made := ""
	if identity, err := awconfig.LoadWorktreeIdentityFrom(filepath.Join(root, "identity.yaml")); err == nil {
		made = identity.StableID
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var held []awid.RegistryCertificate
	if f.founder != "" {
		for teamID := range recordTeams(f.record.current) {
			controller, _, release, err := founderTeamController(f.founder, resolver)(ctx, f.domain, orgTeamName(teamID))
			if err != nil {
				return err
			}
			certificates, err := controller.registry.ListCertificates(ctx, controller.pin, f.domain, orgTeamName(teamID), false, controller.key)
			release()
			if err != nil {
				return fmt.Errorf("list the members of team %s: %w", orgTeamName(teamID), err)
			}
			held = append(held, certificates...)
		}
	}
	inRecord := func(did string) bool {
		for teamID := range recordTeams(f.record.current) {
			if recordNames(f.record.current, teamID, did) {
				return true
			}
		}
		return false
	}
	switch {
	case f.registered != nil:
		// A person, or an agent of another kind, has an address too.
		if _, err := keptResidentHome(f.registered.DIDAW); err != nil && made != f.registered.DIDAW && !inRecord(f.registered.DIDAW) {
			return refuse("permanent_agent_unknown", "%s exists, and it isn't a permanent agent that %s's applied file or this computer knows. Nothing was changed.", f.address, f.domain)
		}
		f.did = f.registered.DIDAW
	case made != "":
		f.did = made
	default:
		for _, certificate := range held {
			if certificate.MemberAddress == f.address && inRecord(certificate.MemberDIDAW) {
				f.did = certificate.MemberDIDAW
			}
		}
	}
	if f.did == "" {
		return nil
	}
	for _, certificate := range held {
		if certificate.MemberDIDAW == f.did && certificate.RevokedAt == "" {
			f.certificates = append(f.certificates, certificate)
		}
	}
	if home, err := keptResidentHome(f.did); err == nil {
		f.home = &home
	} else if made == f.did {
		home, err := standinghome.Resolve("", &root)
		if err != nil {
			return err
		}
		f.home = &home
	}
	return nil
}

// readFile reads what taking the agent out of the file changes, and whether
// that can be written and applied here.
func (f *permanentAgentEnding) readFile(ctx context.Context, resolver awid.TXTResolver) error {
	if f.team != "" {
		framework, err := foregroundFramework()
		if err != nil {
			return refuse(codeFrameworkRefused, "%v", err)
		}
		said, _, _, err := askDefinitionReader(ctx, framework, f.definition.source, "--remove-permanent-agent", f.team, f.name)
		if err != nil {
			return err
		}
		var answer struct {
			Source      *string  `json:"source"`
			Automations []string `json:"automations"`
		}
		if err := json.Unmarshal(said, &answer); err != nil {
			return refuse("definition_reader_failed", "the framework's answer about %s is malformed", orgDefinitionFile)
		}
		f.automations = answer.Automations
		if answer.Source == nil {
			f.byHand = "it is written in a way that I don't change"
			return nil
		}
		if f.next, _, err = readDefinitionBy(ctx, framework, []byte(*answer.Source)); err != nil {
			return err
		}
		if f.git, f.byHand = definitionInGit(ctx, f.definition, f.next.source); f.byHand != "" {
			return nil
		}
		if f.git.init || f.git.first {
			f.byHand = "it isn't in Git yet"
			return nil
		}
	}
	if !f.apply {
		return nil
	}
	if f.founder == "" {
		f.byHand = "your organization's key, which applies it, isn't on this computer"
		return nil
	}
	plan, err := planOrg(ctx, resolver, f.next)
	if err != nil {
		return err
	}
	if others := f.others(plan); len(others)+len(plan.uncompared) > 0 {
		f.byHand = "it has other changes that aren't applied yet"
	}
	return nil
}

// others is what plan, of the file without the agent, changes beside that.
func (f *permanentAgentEnding) others(plan *orgPlan) []string {
	own := fileChanges(f.definition, f.next)
	return slices.DeleteFunc(slices.Clone(plan.changes), func(change string) bool {
		return slices.Contains(own, change) || strings.HasPrefix(change, "remove permanent agent "+f.did+" from team ")
	})
}

func (f *permanentAgentEnding) question(personID string) string {
	said := asWhom(personID) + fmt.Sprintf("End %s for good? This can't be undone.\n", f.address)
	line := func(format string, args ...any) { said += "- " + fmt.Sprintf(format, args...) + "\n" }
	if f.did != "" {
		line("It stops working, and nobody can write to it any more.")
		line("What it wrote to others stays with them. Nobody can read its own mailbox any more, you included.")
	}
	switch {
	case len(f.runs) > 0:
		line("It is on this computer, in %s. Its notes and files are copied before that goes, and I say where to.", strings.Join(f.runs, ", "))
	case f.did != "":
		line("It has no folder here. What it has on another computer stays there: stop it there too, if you can reach it.")
	}
	if len(f.automations) > 0 {
		line("Its automations end with it: %s.", strings.Join(f.automations, ", "))
	}
	switch {
	case f.byHand != "" && (f.team != "" || f.apply):
		line("%s stays as it is: %s. Take %s out of it yourself, commit it and run aweb org apply.", orgDefinitionFile, f.byHand, f.name)
	case f.team != "" && f.apply:
		line("I take it out of %s, commit just that, and apply the file to %s.", orgDefinitionFile, f.domain)
	case f.team != "":
		line("I take it out of %s and commit just that.", orgDefinitionFile)
	case f.apply:
		line("I apply %s, which doesn't name it any more, to %s.", orgDefinitionFile, f.domain)
	}
	if f.did != "" {
		line("People who wrote to %s can't read a new agent of that name. Give a new one another name.", f.name)
	}
	return said + fmt.Sprintf("End %s for good? [y/N] ", f.name)
}

func (e permanentAgentEnder) finish(ctx context.Context, f *permanentAgentEnding, person *personSelection) error {
	again := func(what string, err error) error {
		var refused *refusal
		if errors.As(err, &refused) {
			return refuse(refused.code, "%s: %s\nRun the same command again to go on.", what, refused.message)
		}
		return fmt.Errorf("%s: %w\nRun the same command again to go on", what, err)
	}
	done := func(format string, args ...any) { fmt.Fprintf(e.out, format+"\n", args...) }

	// 1. Its runs here. One that can't be ended keeps nothing from ending the
	// ID, after which it can do nothing more; its home then stays, for the next try.
	var running error
	for _, run := range f.runs {
		kept, err := retireRunHere(ctx, run)
		if err != nil {
			running = errors.Join(running, fmt.Errorf("%s: %w", run, err))
			continue
		}
		done("Stopped %s here.", run)
		for _, path := range kept {
			done("A copy of its notes and files is in %s.", path)
		}
	}

	// 2. Its ID. From here no start and no run of it stands, on any computer.
	if f.head != "" {
		issuer, err := selectPersonIssuer(ctx, person, e.resolver)
		if err != nil {
			return again(f.address+" isn't ended", err)
		}
		_, err = f.record.client.RevokeIDCertificateAt(ctx, f.record.registryURL, f.domain, f.did, issuer.signer("end "+f.address+" for good"), &f.head, nil)
		issuer.close()
		if err != nil {
			return again(f.address+" isn't ended", err)
		}
		done("Ended the ID of %s. It can do nothing more, on any computer.", f.address)
	}
	if f.founder == "" && (f.registered != nil || f.apply) {
		return refuse("organization_key_elsewhere", "The rest needs your organization's key, which isn't on this computer: its place in its team, its address, and %s. Run the same command on the computer where you made the organization.", orgDefinitionFile)
	}

	// 3. Its memberships.
	for _, certificate := range f.certificates {
		team := orgTeamName(certificate.TeamID)
		if err := func() error {
			controller, _, release, err := founderTeamController(f.founder, e.resolver)(ctx, f.domain, team)
			if err != nil {
				return err
			}
			defer release()
			_, err = revokeTeamCertificate(ctx, controller.registry, controller.pin, f.domain, team, certificate.CertificateID, controller.key)
			return err
		}(); err != nil {
			return again(fmt.Sprintf("%s is still listed in team %s", f.name, team), err)
		}
		done("Took it out of team %s.", team)
	}

	// 4. Its address, by the ID: never one that a new agent has by now.
	if f.registered != nil {
		if err := f.freeAddress(ctx, e.resolver); err != nil {
			return again("The address "+f.address+" is still there", err)
		}
		done("The address %s is gone.", f.address)
	}

	// 5. The file.
	if f.byHand != "" && (f.team != "" || f.apply) {
		return refuse("definition_not_changed", "%s is ended, and %s still names it: %s. Take %s out of it, commit it and run aweb org apply.", f.address, orgDefinitionFile, f.byHand, f.name)
	}
	if err := e.changeFile(ctx, f, person, done); err != nil {
		return again(f.address+" is ended, but "+orgDefinitionFile+" isn't done", err)
	}

	// 6. Its home here, with its keys.
	if running != nil {
		return again(f.address+" is ended, but its folder here is still there", running)
	}
	if err := f.clearHome(done); err != nil {
		return again(f.address+" is ended, but its keys are still here", err)
	}
	done("%s is ended for good.", f.address)
	return nil
}

func (f *permanentAgentEnding) freeAddress(ctx context.Context, resolver awid.TXTResolver) error {
	opened, err := aloneInFounderHome(ctx, func() (orgcreate.FounderNamespaceAuthority, error) {
		return orgcreate.OpenFounderNamespaceAuthority(f.founder, f.domain)
	})
	if err != nil {
		return err
	}
	defer opened.Close()
	if opened.Holder != nil {
		return refuse("namespace_key_at_holder", "the key of %s is kept by its key holder, whose operator ends the address there", f.domain)
	}
	if err := verifyIDCreateRecord(ctx, resolver, f.domain, opened.DID, opened.Registry); err != nil {
		return err
	}
	return f.record.client.DeleteAddressIfMatchesAt(ctx, f.record.registryURL, f.domain, f.name, f.registered.AddressID, f.did, f.registered.CurrentDIDKey, opened.Key, "ended for good by its owner")
}

func (e permanentAgentEnder) changeFile(ctx context.Context, f *permanentAgentEnding, person *personSelection, done func(string, ...any)) error {
	if f.team != "" {
		// What the person read still has to be so.
		now, err := os.ReadFile(orgDefinitionFile)
		if err != nil {
			return err
		}
		if git, _ := definitionInGit(ctx, f.definition, f.next.source); !bytes.Equal(now, f.definition.source) || git != f.git {
			return refuse("organization_changed", "it changed while you were reading, and I left it as it is")
		}
		author, email := commitAuthor(ctx, person, f.record, f.domain)
		if err := commitDefinition(ctx, f.definition.source, f.next.source, f.git, author, email, fmt.Sprintf("End permanent agent %s of team %s", f.name, f.team)); err != nil {
			return err
		}
		done("Took %s out of %s and committed it.", f.name, orgDefinitionFile)
	}
	if !f.apply {
		return nil
	}
	plan, err := planOrg(ctx, e.resolver, f.next)
	if err != nil {
		return err
	}
	if len(f.others(plan))+len(plan.uncompared) > 0 {
		return refuse("organization_changed", "something else changed that isn't applied yet. See it with aweb org plan, and apply it with aweb org apply")
	}
	commit := definitionCommit(ctx, f.next.source)
	if commit == nil {
		return refuse("definition_not_committed", "commit it first")
	}
	if err := applyOrgPlan(ctx, io.Discard, e.resolver, f.next, plan, commit, orgApply{home: f.founder, shown: true}, false); err != nil {
		return err
	}
	done("Applied %s.", orgDefinitionFile)
	if note := pushNote(ctx, commit, "this"); note != "" {
		done("%s", note)
	}
	return nil
}

// clearHome removes the agent's own home, with its keys, where the making put
// it. One in a folder that the person named is theirs to delete.
func (f *permanentAgentEnding) clearHome(done func(string, ...any)) error {
	if f.home == nil {
		return nil
	}
	root, err := awconfig.PathInUserState("permanent-agents", "homes", f.domain, f.name)
	if err != nil {
		return err
	}
	if canonicalOrSame(f.home.Root) != canonicalOrSame(root) {
		done("Its keys are of no use any more, and they are in a folder of yours: %s. Delete it when you like.", f.home.Root)
		return nil
	}
	if err := standinghome.RemoveBeside(root); err != nil {
		return err
	}
	if err := os.RemoveAll(root); err != nil {
		return err
	}
	place, err := residentPlaceFile(f.did)
	if err != nil {
		return err
	}
	return place.Remove()
}

// permanentRunsHere are the folders in the organisation's directory that the
// permanent agent at address runs in, running or not.
func permanentRunsHere(ctx context.Context, address string) ([]string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	out, ran := runFrameworkIn(ctx, dir, "status", "--json")
	var answer struct {
		Agents []struct {
			Instances []struct {
				Instance       string `json:"instance"`
				CapabilityMeta map[string]struct {
					Binding struct {
						Address string `json:"address"`
					} `json:"binding"`
				} `json:"capabilityMeta"`
			} `json:"instances"`
		} `json:"agents"`
		Error *struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if err := json.Unmarshal(out, &answer); err != nil {
		return nil, errors.Join(ran, err)
	}
	if answer.Error != nil && answer.Error.Code == "E_NO_DEPLOYMENT" {
		return nil, nil // No agent was ever started here.
	}
	if ran != nil || answer.Error != nil {
		return nil, errors.Join(ran, fmt.Errorf("the framework's status: %s", out))
	}
	var runs []string
	for _, agent := range answer.Agents {
		for _, instance := range agent.Instances {
			if instance.CapabilityMeta["aweb.messaging"].Binding.Address == address {
				runs = append(runs, instance.Instance)
			}
		}
	}
	return runs, nil
}

// retireRunHere ends the run in the folder name here, and says where the
// framework keeps a copy of what was in it.
func retireRunHere(ctx context.Context, name string) ([]string, error) {
	dir, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	out, err := runFrameworkIn(ctx, dir, "retire", name, "--json")
	if err != nil {
		return nil, err
	}
	type recovery struct {
		Path string `json:"path"`
	}
	var receipt struct {
		WorkRecovery   *recovery  `json:"workRecovery"`
		WorkRecoveries []recovery `json:"workRecoveries"`
	}
	if err := json.Unmarshal(out, &receipt); err != nil {
		return nil, fmt.Errorf("the framework's answer is malformed: %w", err)
	}
	if receipt.WorkRecovery != nil && len(receipt.WorkRecoveries) == 0 {
		receipt.WorkRecoveries = []recovery{*receipt.WorkRecovery}
	}
	var kept []string
	for _, at := range receipt.WorkRecoveries {
		if at.Path != "" {
			kept = append(kept, at.Path)
		}
	}
	return kept, nil
}
