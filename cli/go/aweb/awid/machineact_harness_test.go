package awid

import (
	"reflect"
	"testing"

	"github.com/awebai/aw/aweb/internal/strictjson"
)

func TestAHarnessAnswerHoldsOnlyWhatAHarnessActAnswers(t *testing.T) {
	yes := true
	from, end := int64(3), int64(9)
	sealed, err := SealMachineAct(sealTestKey(t).PublicKey().Bytes(), sealTestBinding(), []byte("text"))
	if err != nil {
		t.Fatal(err)
	}
	for name, answer := range map[string]HarnessAnswer{
		"a running sign-in":   {State: HarnessLoginRunning, LoginID: "AAAAAAAAAAAAAAAAAAAAAA", Sealed: sealed, From: &from, End: &end},
		"an ended sign-in":    {State: HarnessLoginEndedOK, SignedIn: &yes, LoginID: "AAAAAAAAAAAAAAAAAAAAAA", Sealed: sealed, From: &end, End: &end},
		"a cancelled sign-in": {State: HarnessLoginCancelled, SignedIn: &yes, LoginID: "AAAAAAAAAAAAAAAAAAAAAA"},
		"a harness's state":   {State: HarnessSigningIn},
		"a sign-out":          {State: HarnessLoginEndedFailed, Sealed: sealed},
	} {
		f := map[string]any{}
		if err := answer.fields(f); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := strictjson.Canonical(f); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if read := harnessAnswerOf(f); !reflect.DeepEqual(*read, answer) {
			t.Errorf("%s: read back %+v", name, *read)
		}
	}
	if harnessAnswerOf(map[string]any{"outcome": "started"}) != nil {
		t.Error("an answer with no harness field was read as a harness answer")
	}
	before := int64(2)
	for name, answer := range map[string]HarnessAnswer{
		"no state":                       {LoginID: "AAAAAAAAAAAAAAAAAAAAAA"},
		"a state outside the list":       {State: "stopped"},
		"a login_id of another shape":    {State: HarnessLoginRunning, LoginID: "short"},
		"a sealed body of another shape": {State: HarnessLoginRunning, Sealed: "not base64!"},
		"an end before its from":         {State: HarnessLoginRunning, Sealed: sealed, From: &from, End: &before},
		"a from with no end":             {State: HarnessLoginRunning, Sealed: sealed, From: &from},
		"offsets of no text":             {State: HarnessLoginRunning, From: &from, End: &end},
	} {
		if err := answer.fields(map[string]any{}); strictjson.Code(err) != "invalid_value" {
			t.Errorf("%s: %v, want invalid_value", name, err)
		}
	}
}
