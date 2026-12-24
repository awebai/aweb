package main

import (
	"testing"

	"github.com/awebai/aw/aweb/internal/olderclient"
)

// The records in a home, and in a person's record, that a client reads with
// unknown members refused.
func TestAnOlderClientReadsTheRecordsOfAHome(t *testing.T) {
	for file, record := range map[string]any{
		"seat-create.json":                 guardedCreateRecord{},
		"admissions/BINDING.json":          admissionRecord{},
		"admissions/hosted/BINDING.json":   hostedAcceptDisk{},
		"app-approvals.json":               appApprovalCatalog{},
		"grants/GRANT/app-tools.json":      grantAppToolsSnapshot{},
		"grants/permanent-runs/RUN.json":   permanentRunIntent{},
		"hosted-join/INVITATION/join.json": hostedJoinContext{},
		"team-creates/DOMAIN/NAME.json":    hostedTeamCreateAttempt{},
	} {
		olderclient.CheckKeys(t, file, record)
	}
}
