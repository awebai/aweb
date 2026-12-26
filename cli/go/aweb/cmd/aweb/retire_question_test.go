package main

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/awebai/aw/aweb/internal/frameworkbundle/frameworktest"
)

// `aweb retire NAME` ends an agent for good, so a person is asked first,
// with the pause named; of a permanent agent's run it says that the agent
// stays. Nobody there needs --yes, which the framework never sees. What ends
// itself, plans, or names nothing here goes on without a question.
func TestRetireAsksAPersonFirst(t *testing.T) {
	permanent := map[string]any{"instance": "librarian", "capabilityMeta": map[string]any{"aweb.messaging": map[string]any{"kind": "permanent-run"}}}
	useFramework(t, frameworktest.Write(t, removedMachineOats(t, []map[string]any{{"instance": "helper-1"}, permanent})))
	t.Chdir(t.TempDir())
	var asked []string
	answer := func(yes bool, err error) {
		asked = nil
		confirmRetire = func(question string) (bool, error) {
			asked = append(asked, question)
			return yes, err
		}
	}
	t.Cleanup(func() { confirmRetire = confirmAtTerminal })
	const (
		ordinary = "Retire helper-1? This ends the agent permanently. It will no longer receive mail. To pause it instead, run `aweb stop helper-1`. [y/N] "
		run      = "Retire librarian? This ends the run of a permanent agent and removes its files here. The agent keeps its name and its mail. To pause it instead, run `aweb stop librarian`. [y/N] "
	)
	nobody := errors.New("no terminal")
	for _, c := range []struct {
		name          string
		yes           bool
		err           error
		before        string
		args, handed  []string
		question, say string
	}{
		{"yes", true, nil, "", []string{"helper-1", "--force"}, []string{"helper-1", "--force"}, ordinary, ""},
		{"no", false, nil, "", []string{"helper-1"}, nil, ordinary, "helper-1 was not retired."},
		{"nobody there", false, nobody, "", []string{"helper-1"}, nil, ordinary, "helper-1 was not retired. To retire it permanently in a script, run `aweb retire helper-1 --yes`."},
		{"a permanent agent's run", false, nobody, " --identity-home /ids/librarian", []string{"librarian"}, nil, run, "librarian was not retired. To retire it in a script, run `aweb --identity-home /ids/librarian retire librarian --yes`."},
		{"a script", false, nobody, "", []string{"helper-1", "--yes", "--json"}, []string{"helper-1", "--json"}, "", ""},
		{"an agent that ends itself", false, nobody, "", []string{"--self"}, []string{"--self"}, "", ""},
		{"by its name", false, nobody, "", []string{"helper-1", "--self"}, []string{"helper-1", "--self"}, "", ""},
		{"a plan", false, nobody, "", []string{"helper-1", "--plan"}, []string{"helper-1", "--plan"}, "", ""},
		{"a plan carried out", false, nobody, "", []string{"helper-1", "--plan-revision=r1", "--idempotency-key=k"}, []string{"helper-1", "--plan-revision=r1", "--idempotency-key=k"}, "", ""},
		{"a name nobody has", false, nobody, "", []string{"helpr-1"}, []string{"helpr-1"}, "", ""},
	} {
		answer(c.yes, c.err)
		handed, err := retireAnswered(t.Context(), c.before, c.args)
		said := ""
		if err != nil {
			said = err.Error()
		}
		if !slices.Equal(handed, c.handed) || said != c.say || strings.Join(asked, "|") != c.question {
			t.Errorf("%s: handed %q, said %q, asked %q", c.name, handed, said, asked)
		}
	}
}
