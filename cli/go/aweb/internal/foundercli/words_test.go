package foundercli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/internal/founderauth"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/spf13/cobra"
)

// A person is told what happened and what to do next, in words, and a
// failure is left to the command's error to say, once.
func TestPeopleAreToldInWords(t *testing.T) {
	dns := orgcreate.Result{Status: "pending", Code: "dns_pending", Message: "for a program", Domain: "bobco.example",
		DNS: orgcreate.DNS{Name: "_awid.bobco.example", Value: "awid=v1; controller=did:key:zC;"}, FinishCommand: "aweb org create --root-domain bobco.example NAME"}
	for name, c := range map[string]struct {
		run  func(cmd *cobra.Command) error
		want string
		err  bool
	}{
		"signed in": {func(cmd *cobra.Command) error {
			return writeAuth(cmd, "alice@example.com", founderauth.IdentityResult{Status: "registered", ID: "did:aw:alice"}, nil)
		}, "Signed in as alice@example.com.\n", false},
		"not signed in": {func(cmd *cobra.Command) error {
			return writeAuth(cmd, "alice@example.com", founderauth.IdentityResult{Status: "pending"}, errors.New("can't reach aweb"))
		}, "", true},
		"an organisation": {func(cmd *cobra.Command) error {
			return WriteAnswer(cmd, false, orgcreate.Result{Status: "created", Name: "acme", Domain: "acme.aweb.ai", FounderID: "did:aw:alice", MainTeamID: "main:acme.aweb.ai"}, nil)
		}, "acme is ready, at acme.aweb.ai. Its settings are in aweb-org.yaml, in this directory.\n\nNext, so your agents can run on this computer:\n\n  aweb machine add\n\nThen start your first one:\n\n  aweb spawn aweb-agent\n", false},
		"an organisation on your own domain": {func(cmd *cobra.Command) error {
			return WriteAnswer(cmd, false, orgcreate.Result{Status: "created", Name: "bobco", Domain: "bobco.example", KeysDirectory: "/home/bob/keys", Service: "https://dashboard.aweb.ai/api"}, nil)
		}, "bobco is ready, at bobco.example. Its settings are in aweb-org.yaml, in this directory.\nIts keys are in /home/bob/keys. Back them up, and keep them private: whoever has them controls it.\nIf the key of one of its people or agents is stolen or lost, end that ID: run aweb id revoke ITS-ID --domain bobco.example, with that directory as --founder-home.\nIts teams are served at https://dashboard.aweb.ai/api.\n\nNext, so your agents can run on this computer:\n\n  aweb machine add\n", false},
		"an organisation whose addresses have no delivery origin": {func(cmd *cobra.Command) error {
			return WriteAnswer(cmd, false, orgcreate.Result{Status: "created", Name: "bobco", Domain: "bobco.example", KeysDirectory: "/home/bob/keys", Service: "https://dashboard.aweb.ai/api",
				DeliveryOriginCommand: "aweb org set-delivery-origin --domain bobco.example --origin https://dashboard.aweb.ai --founder-home /home/bob/keys"}, nil)
		}, "bobco is ready, at bobco.example. Its settings are in aweb-org.yaml, in this directory.\nIts keys are in /home/bob/keys. Back them up, and keep them private: whoever has them controls it.\nIf the key of one of its people or agents is stolen or lost, end that ID: run aweb id revoke ITS-ID --domain bobco.example, with that directory as --founder-home.\nIts teams are served at https://dashboard.aweb.ai/api.\n" +
			"\nMail from other servers reaches its addresses only once bobco.example names where to deliver it. To name its service, run:\n\n  aweb org set-delivery-origin --domain bobco.example --origin https://dashboard.aweb.ai --founder-home /home/bob/keys\n" +
			"\nNext, so your agents can run on this computer:\n\n  aweb machine add\n", false},
		"an organisation whose delivery origin could not be checked": {func(cmd *cobra.Command) error {
			return WriteAnswer(cmd, false, orgcreate.Result{Status: "created", Name: "bobco", Domain: "bobco.example", KeysDirectory: "/home/bob/keys", Service: "https://dashboard.aweb.ai/api",
				DeliveryOriginCommand: "aweb org set-delivery-origin --domain bobco.example --origin https://dashboard.aweb.ai --founder-home /home/bob/keys", DeliveryOriginUnchecked: true}, nil)
		}, "bobco is ready, at bobco.example. Its settings are in aweb-org.yaml, in this directory.\nIts keys are in /home/bob/keys. Back them up, and keep them private: whoever has them controls it.\nIf the key of one of its people or agents is stolen or lost, end that ID: run aweb id revoke ITS-ID --domain bobco.example, with that directory as --founder-home.\nIts teams are served at https://dashboard.aweb.ai/api.\n" +
			"\nMail from other servers reaches its addresses only once bobco.example names where to deliver it. Whether it does could not be read; if it does not, run this to name its service:\n\n  aweb org set-delivery-origin --domain bobco.example --origin https://dashboard.aweb.ai --founder-home /home/bob/keys\n" +
			"\nNext, so your agents can run on this computer:\n\n  aweb machine add\n", false},
		"an organisation that changed": {func(cmd *cobra.Command) error {
			return WriteAnswer(cmd, false, orgcreate.Result{Status: "created", Name: "bobco", Domain: "bobco.example", DefinitionMissing: true}, nil)
		}, "bobco is ready, at bobco.example. Its settings have changed since you made it: put your copy of its aweb-org.yaml in this directory.\n\nNext, so your agents can run on this computer:\n\n  aweb machine add\n", false},
		"an organisation from another computer": {func(cmd *cobra.Command) error {
			return WriteAnswer(cmd, false, orgcreate.Result{Status: "created", Name: "bobco", Domain: "bobco.example", MainTeamID: "main:bobco.example", TakenUp: true, DefinitionMissing: true}, nil)
		}, "bobco is on this computer now, at bobco.example. Its settings have changed since you made it: put your copy of its aweb-org.yaml in this directory.\n\nNext, so your agents can run on this computer:\n\n  aweb machine add\n" +
			"\nIf you lost the computer it was on, end that one before you start any agent here: its agents still work, and they still hold their names. The guide for your own domain says how, under \"If you lose this computer\".\n", false},
		"an organisation nothing serves": {func(cmd *cobra.Command) error {
			return WriteAnswer(cmd, false, orgcreate.Result{Status: "created", Name: "bobco", Domain: "bobco.example", KeysDirectory: "/home/bob/keys", FinishCommand: "aweb org create --root-domain bobco.example bobco"}, nil)
		}, "bobco is ready, at bobco.example. Its settings are in aweb-org.yaml, in this directory.\nIts keys are in /home/bob/keys. Back them up, and keep them private: whoever has them controls it.\nIf the key of one of its people or agents is stolen or lost, end that ID: run aweb id revoke ITS-ID --domain bobco.example, with that directory as --founder-home.\n\nNothing serves its teams yet, so no agent can start in them. To have a server of yours do it, run this with its address:\n\n  aweb org create --root-domain bobco.example bobco --service https://YOUR-SERVER\n", false},
		"a service it does not have": {func(cmd *cobra.Command) error {
			return WriteAnswer(cmd, false, dns, &orgcreate.Error{Code: "team_served_elsewhere", Message: "it is served elsewhere"})
		}, "", true},
		"a record to add": {func(cmd *cobra.Command) error { return WriteAnswer(cmd, false, dns, nil) },
			"Add this record to the DNS of bobco.example, where you manage the domain (often the company you bought it from):\n\n" +
				"  Type:   TXT\n  Name:   _awid.bobco.example\n  Value:  awid=v1; controller=did:key:zC;\n\n" +
				"Some of them add the domain to the name themselves; leave it off there.\n" +
				"Once it is there, which can take a while, run:\n\n  aweb org create --root-domain bobco.example NAME\n\nNAME is what to call your organisation, in lowercase letters, digits and hyphens.\n", false},
		"a record that is not there yet": {func(cmd *cobra.Command) error {
			asked := dns
			asked.Name, asked.FinishCommand = "bobco", "aweb org create --root-domain bobco.example bobco"
			return WriteAnswer(cmd, false, asked, nil)
		},
			"bobco is not ready: the DNS record is not there yet.\n\n" +
				"Add this record to the DNS of bobco.example, where you manage the domain (often the company you bought it from):\n\n" +
				"  Type:   TXT\n  Name:   _awid.bobco.example\n  Value:  awid=v1; controller=did:key:zC;\n\n" +
				"Some of them add the domain to the name themselves; leave it off there.\n" +
				"Once it is there, which can take a while, run:\n\n  aweb org create --root-domain bobco.example bobco\n", false},
		"a founding whose key a holder keeps": {func(cmd *cobra.Command) error {
			asked := dns
			asked.Holder, asked.FounderID, asked.FounderKey = "https://holder.bobco.example", "did:aw:bob", "did:key:zB"
			return WriteAnswer(cmd, false, asked, nil)
		},
			"The key of bobco.example is kept on the server at https://holder.bobco.example. Whoever runs it does two things before you go on.\n\n" +
				"They add this record to the DNS of bobco.example:\n\n" +
				"  Type:   TXT\n  Name:   _awid.bobco.example\n  Value:  awid=v1; controller=did:key:zC;\n\n" +
				"And they name you as its founder, on that server:\n\n  aweb-key-holder found --person did:aw:bob --identity-key did:key:zB\n\n" +
				"Once both are done, run:\n\n  aweb org create --root-domain bobco.example NAME\n\nNAME is what to call your organisation, in lowercase letters, digits and hyphens.\n", false},
		"an organisation whose key a holder keeps": {func(cmd *cobra.Command) error {
			return WriteAnswer(cmd, false, orgcreate.Result{Status: "created", Name: "bobco", Domain: "bobco.example", KeysDirectory: "/home/bob/keys", Holder: "https://holder.bobco.example", Service: "https://dashboard.aweb.ai/api"}, nil)
		}, "bobco is ready, at bobco.example. Its settings are in aweb-org.yaml, in this directory.\nThe keys of its teams are in /home/bob/keys. Back them up, and keep them private: whoever has them controls its teams.\n" +
			"Its own key is kept on the server at https://holder.bobco.example. If the key of one of its people is stolen or lost, whoever runs that server ends that ID there, with: aweb-key-holder revoke-person --person ITS-ID\n" +
			"Its teams are served at https://dashboard.aweb.ai/api.\n\nNext, so your agents can run on this computer:\n\n  aweb machine add\n", false},
		"a failure after the record is there": {func(cmd *cobra.Command) error {
			return WriteAnswer(cmd, false, dns, errors.New("the registry can't be reached"))
		}, "To try again, run:\n\n  aweb org create --root-domain bobco.example NAME\n", true},
		"a refusal after the record is there": {func(cmd *cobra.Command) error {
			return WriteAnswer(cmd, false, dns, &orgcreate.Error{Code: "admin_team_conflict", Message: "another's"})
		}, "", true},
	} {
		t.Run(name, func(t *testing.T) {
			cmd := &cobra.Command{}
			cmd.PersistentFlags().Bool("json", false, "")
			var out bytes.Buffer
			cmd.SetOut(&out)
			if err := c.run(cmd); (err != nil) != c.err || out.String() != c.want {
				t.Fatalf("%v, said:\n%s\nwant:\n%s", err, out.String(), c.want)
			}
		})
	}
}

// The code prompt says what was sent and where to type it; with no code to
// read, it answers founderauth.ErrNoTerminal, which the sign-in turns into
// its sign_in_pending refusal with its exact command (the first-run
// analysis, J3 and J6; founderauth's TestSignInRefusalsInWords).
func TestTheCodePromptInWords(t *testing.T) {
	for name, c := range map[string]struct {
		input string
		code  string
		err   string
	}{
		"a code":  {"68195342\n", "68195342", ""},
		"no code": {"", "", founderauth.ErrNoTerminal.Error()},
	} {
		t.Run(name, func(t *testing.T) {
			cmd := &cobra.Command{}
			var errOut bytes.Buffer
			cmd.SetIn(bytes.NewBufferString(c.input))
			cmd.SetErr(&errOut)
			code, err := codeReader(cmd, "alice@example.com")(t.Context())
			if errOut.String() != "We emailed an 8-digit code to alice@example.com. Type it here: " {
				t.Fatalf("prompted %q", errOut.String())
			}
			if code != c.code || (c.err == "") != (err == nil) || (err != nil && !errors.Is(err, founderauth.ErrNoTerminal)) {
				t.Fatalf("read %q, %v", code, err)
			}
		})
	}
}

// Input that stays open, such as a terminal the person walked away from,
// ends with the command's deadline instead of holding the sign-in past it.
func TestTheCodeReadEndsWithTheDeadline(t *testing.T) {
	open, writer := io.Pipe()
	t.Cleanup(func() { writer.Close() })
	cmd := &cobra.Command{}
	cmd.SetIn(open)
	cmd.SetErr(io.Discard)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	code, err := codeReader(cmd, "alice@example.com")(ctx)
	if code != "" || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("read %q, %v", code, err)
	}
}
