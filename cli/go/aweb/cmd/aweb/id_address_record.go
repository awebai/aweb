package main

import (
	"context"
	"fmt"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/localcustody"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
)

type recordAddressRequest struct {
	address, subject, namespace, team, service string
}

type recordAddressOutput struct {
	Status          string `json:"status"`
	Address         string `json:"address"`
	AddressID       string `json:"address_id"`
	SubjectID       string `json:"subject_id"`
	CurrentDIDKey   string `json:"current_did_key"`
	OwnerID         string `json:"owner_did_aw"`
	OwnerIssuer     string `json:"owner_issuer"`
	AddressRegistry string `json:"address_registry"`
	DeliveryOrigin  string `json:"delivery_origin"`
	TeamID          string `json:"team_id"`
	ServiceURL      string `json:"service_url"`
}

func newIDAddressCommand() *cobra.Command {
	address := &cobra.Command{Use: "address", Short: "Manage a standing identity's recorded address"}
	var request recordAddressRequest
	record := &cobra.Command{
		Use: "record", Short: "Verify an assigned address and record it in the selected agent's home", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if !cmd.Flags().Changed("identity-home") {
				return usage("recording an assigned address requires the agent's explicit --identity-home")
			}
			home, err := selectedHome(cmd)
			if err != nil {
				return err
			}
			out, err := executeRecordAddress(cmd.Context(), home, request, teamServiceResolver)
			if err != nil {
				return err
			}
			return printOutput(cmd, out, func(value any) string {
				result := value.(recordAddressOutput)
				return fmt.Sprintf("Status: %s\nAddress: %s\nSubject: %s\nDelivery: %s\nTeam: %s\nService: %s\n",
					result.Status, result.Address, result.SubjectID, result.DeliveryOrigin, result.TeamID, result.ServiceURL)
			})
		},
	}
	record.Flags().StringVar(&request.address, "address", "", "The assigned canonical address (domain/name)")
	record.Flags().StringVar(&request.subject, "subject-id", "", "The agent's exact registered DID")
	record.Flags().StringVar(&request.namespace, "namespace", "", "The admission team's namespace")
	record.Flags().StringVar(&request.team, "team", "", "The admission team's name")
	record.Flags().StringVar(&request.service, "service", "", "The admission team's exact signed service base")
	for _, flag := range []string{"address", "subject-id", "namespace", "team", "service"} {
		_ = record.MarkFlagRequired(flag)
	}
	address.AddCommand(record)
	return address
}

func executeRecordAddress(ctx context.Context, home standinghome.Home, request recordAddressRequest, resolver awid.TXTResolver) (recordAddressOutput, error) {
	domain, name, err := parseAddress(request.address)
	_, domainErr := normalizeNamespaceDomain(domain)
	_, nameErr := normalizeIDCreateName(name)
	if err != nil || domainErr != nil || nameErr != nil || domain+"/"+name != request.address {
		return recordAddressOutput{}, usage("--address must be an exact canonical domain/name")
	}
	teamID := awid.BuildTeamID(request.namespace, request.team)
	teamDomain, teamName, err := awid.ParseTeamID(teamID)
	if err != nil || teamDomain != request.namespace || teamName != request.team {
		return recordAddressOutput{}, usage("select the exact canonical --team and --namespace")
	}
	if !awid.RegisteredIDValid(request.subject) {
		return recordAddressOutput{}, usage("--subject-id must be the exact registered agent DID")
	}
	if _, _, err := awid.CanonicalTeamServerURL(request.service); err != nil {
		return recordAddressOutput{}, usage("--service must be the exact canonical mounted service: %v", err)
	}
	if err := localcustody.Check(home.Root, true); err != nil {
		return recordAddressOutput{}, refuse("address_record_home", "recording an address needs the agent's owner-only standing home: %v", err)
	}
	self, err := selectStandingIdentity(home, resolver)
	if err != nil {
		return recordAddressOutput{}, err
	}
	if self.record.Address != "" && self.record.Address != request.address {
		return recordAddressOutput{}, refuse("address_record_conflict", "the selected agent already records a different address")
	}
	agent, err := verifyPermanentAgentChain(ctx, self, request.subject)
	if err != nil {
		return recordAddressOutput{}, err
	}
	prepared, err := permanentAdmissionPreparation(agent)
	if err != nil {
		return recordAddressOutput{}, err
	}
	address, registry, err := readPermanentAgentAddress(ctx, self, request.address, request.service)
	if err != nil {
		return recordAddressOutput{}, err
	}
	if address.AddressID == "" {
		return recordAddressOutput{}, refuse("address_record_unavailable", "the registry did not return an address ID")
	}
	teamPin, err := standinghome.AdmissionRegistry(home, teamID)
	if err != nil {
		return recordAddressOutput{}, err
	}
	if _, err := checkSeatBindingTeam(ctx, seatBindingTeam{ID: teamID, Namespace: teamDomain, Name: teamName, RegistryURL: teamPin,
		APIBase: request.service, Admission: "hosted", ReaderHome: home.Root}, resolver); err != nil {
		return recordAddressOutput{}, err
	}
	if err := withHomeLock(home, func() error {
		if err := self.unchanged(); err != nil {
			return err
		}
		current, err := permanentAdmissionPreparation(agent)
		if err != nil {
			return err
		}
		requestHash, responseHash := prepared.PreparationHashes()
		currentRequest, currentResponse := current.PreparationHashes()
		if requestHash != currentRequest || responseHash != currentResponse {
			return refuse("address_record_conflict", "the retained owner exchange changed during address verification")
		}
		pin, err := standinghome.AdmissionRegistry(home, teamID)
		if err != nil {
			return err
		}
		if pin != teamPin {
			return refuse("address_record_conflict", "the admission team's registry changed during address verification")
		}
		if self.record.Address != "" {
			return nil
		}
		state := *self.record
		state.Address = request.address
		return standinghome.WriteIdentity(home, &state, state.RegistryOperatorOrigin)
	}); err != nil {
		return recordAddressOutput{}, err
	}
	status := "recorded"
	if self.record.Address != "" {
		status = "unchanged"
	}
	return recordAddressOutput{Status: status, Address: request.address, AddressID: address.AddressID, SubjectID: request.subject,
		CurrentDIDKey: self.record.DID, OwnerID: agent.owner, OwnerIssuer: agent.leaf.Domain(), AddressRegistry: registry,
		DeliveryOrigin: address.Delivery.Origin, TeamID: teamID, ServiceURL: request.service}, nil
}
