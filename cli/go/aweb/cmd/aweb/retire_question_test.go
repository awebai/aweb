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
	agent := func(name, kind string, running any) map[string]any {
		return map[string]any{"instance": name, "running": running, "capabilityMeta": map[string]any{"aweb.messaging": map[string]any{"kind": kind}}}
	}
	twin := t.TempDir()
	lodger := agent("helper-1", "permanent-run", true)
	lodger["home"] = twin
	useFramework(t, frameworktest.Write(t, removedMachineOats(t, []map[string]any{
		agent("helper-1", "", true), agent("helper-2", "", false), agent("helper-3", "", nil),
		agent("librarian", "permanent-run", true), agent("archivist", "permanent-run", false), lodger,
	})))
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
		stopped  = "Retire helper-2? This ends the agent permanently. It will no longer receive mail. [y/N] "
		unknown  = "Retire helper-3? This ends the agent permanently. It will no longer receive mail. To pause it instead, run `aweb stop helper-3`. [y/N] "
		run      = "Retire librarian on this computer? This stops librarian and removes its local notes and files. It keeps its address, team membership and mail. To pause it and keep its files, run `aweb stop librarian`. [y/N] "
		atRest   = "Retire archivist on this computer? This removes its local notes and files. It keeps its address, team membership and mail. [y/N] "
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
		{"a permanent agent's run", false, nobody, " --identity-home /ids/librarian", []string{"librarian"}, nil, run, "librarian was not retired. To retire it on this computer in a script, run `aweb --identity-home /ids/librarian retire librarian --yes`."},
		{"one in another place", false, nobody, "", []string{"helper-2", "--dir", "/an other", "--force"}, nil, stopped, "helper-2 was not retired. To retire it permanently in a script, run `aweb retire helper-2 --dir '/an other' --force --yes`."},
		{"one on another computer", false, nobody, "", []string{"helper-1", "--server", "acme"}, nil, strings.Replace(ordinary, "aweb stop helper-1", "aweb stop helper-1 --server acme", 1), "helper-1 was not retired. To retire it permanently in a script, run `aweb retire helper-1 --server acme --yes`."},
		{"the one at this home", true, nil, "", []string{"helper-1", "--home", twin}, []string{"helper-1", "--home", twin}, strings.NewReplacer("aweb stop librarian", "aweb stop helper-1 --home "+shellQuoteIfNeeded(twin), "librarian", "helper-1").Replace(run), ""},
		{"one that is stopped", true, nil, "", []string{"helper-2"}, []string{"helper-2"}, stopped, ""},
		{"one that nobody can say runs", true, nil, "", []string{"helper-3"}, []string{"helper-3"}, unknown, ""},
		{"a permanent agent that is stopped", true, nil, "", []string{"archivist"}, []string{"archivist"}, atRest, ""},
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
