package main

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/internal/grantapps"
	"github.com/awebai/aw/aweb/internal/olderclient"
)

// The records in a home, in a person's record and in the wake service's
// folder, that a client reads with unknown members refused.
func TestAnOlderClientReadsTheRecordsOfAHome(t *testing.T) {
	for file, record := range map[string]any{
		"seat-create.json":                 guardedCreateRecord{},
		"admissions/BINDING.json":          admissionRecord{},
		"admissions/hosted/BINDING.json":   hostedAcceptDisk{},
		"app-approvals.json":               appApprovalCatalog{},
		"grants/GRANT/app-tools.json":      grantapps.Snapshot{},
		"grants/permanent-runs/RUN.json":   permanentRunIntent{},
		"hosted-join/INVITATION/join.json": hostedJoinContext{},
		"team-creates/DOMAIN/NAME.json":    hostedTeamCreateAttempt{},
		"machine-custody.json":             machineCustodyIndex{},
	} {
		olderclient.CheckKeys(t, file, record)
	}
}

// The request kept in a hosted admission record has its own list of members.
func TestAnOlderClientReadsAKeptRequest(t *testing.T) {
	olderclient.CheckMembers(t, "admissions/hosted/BINDING.json request", strings.Fields(hostedAcceptRequestMembers))
}

func TestAnOlderClientReadsAWakeRegistration(t *testing.T) {
	members := maps.Clone(registrationKeys)
	// Known to the decoder, but this client refuses it in a registration too.
	if refusalCode(checkRegistrationDocument([]byte(`{"presence_identities":[]}`))) == codeRegistrationUnsupported {
		delete(members, "presence_identities")
	}
	olderclient.CheckMembers(t, "registry.d/HOME.json", slices.Collect(maps.Keys(members)))
	olderclient.CheckMembers(t, "registry.d/HOME.json receive_identities", slices.Collect(maps.Keys(receiveIdentityKeys)))
}

// A client compares machine-custody.json with its own encoding, byte for byte,
// so an older one also refuses another order of the members, or an empty
// member that it leaves out. The two texts are what release 0.1.8 writes.
func TestAnOlderClientReadsTheMachineCustodyIndex(t *testing.T) {
	endpoint := permanentRunCustody{Socket: "/s", ServiceID: "service", CertificateID: "certificate"}
	for want, index := range map[string]machineCustodyIndex{
		`{"version":1,"runs":{"run":{"resident_home":"","request":{"binding":{"organization":"","team_id":"","name":"","soul":"","owner_did_aw":"","address":"","did_aw":"","definition_commit":"","registry_url":"","service_url":""},"run_id":"","runtime_home":""},"endpoint":{"socket":"","service_id":"","certificate_id":""},"device":0,"inode":0}}}`: {Version: 1, Runs: map[string]machineCustodyDependency{"run": {}}},
		`{"version":1,"drain":"drain","drain_owner":"owner","drain_lease":"1:2","runs":{"run":{"resident_home":"/r","request":{"binding":{"organization":"","team_id":"","name":"","soul":"","owner_did_aw":"","address":"","did_aw":"","definition_commit":"","registry_url":"","service_url":""},"run_id":"","runtime_home":""},"endpoint":{"socket":"/s","service_id":"service","certificate_id":"certificate"},"previous":{"socket":"/s","service_id":"service","certificate_id":"certificate"},"device":1,"inode":2}}}`: {Version: 1, Drain: "drain", DrainOwner: "owner", DrainLease: "1:2", Runs: map[string]machineCustodyDependency{
			"run": {ResidentHome: "/r", Endpoint: endpoint, Previous: &endpoint, Device: 1, Inode: 2},
		}},
	} {
		got, err := json.Marshal(index)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != want {
			t.Errorf("machine-custody.json: the clients already installed refuse this encoding.\n got %s\nwant %s", got, want)
		}
	}
}
