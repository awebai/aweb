package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/frameworkbundle"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/wake"
	"github.com/spf13/cobra"
)

// A machine asks one service for the acts of its owner
// (docs/machine-act.md). Which one is configuration in the machine's home,
// beside its identity, and no part of what its owner approved: the service
// holds no key, so a wrong one can only fail to carry an act. There is no
// default: a machine with no record asks nobody.

const (
	// machineActsPath is where a service takes a machine's list statement
	// and answers, and gives the acts that wait for it.
	machineActsPath = "/api/v1/machine-acts"

	// machineActCallLimit bounds one call, which the service may hold open
	// for up to a minute while nothing waits.
	machineActCallLimit = 75 * time.Second
	// The service says when to ask again, within these bounds.
	machineActAskSoonest = time.Second
	machineActAskLatest  = 5 * time.Minute
	// A service that fails, or drops the call, is asked again after a wait
	// drawn between the soonest and a bound: machineActRetryFirst after the
	// first failure, twice as long after each one more, up to the latest.
	// Five seconds: a fleet dropped in one instant calls back over four
	// seconds, a quarter of it in each, and one machine's act waits three
	// seconds more, on average, for a single failed call.
	machineActRetryFirst = 5 * time.Second
	// machineActIdle is how often a machine with no act service looks for
	// one.
	machineActIdle = time.Minute

	codeActServiceInvalid   = "act_service_invalid"
	codeActServiceDirectory = "act_service_directory"
	codeActServiceSet       = "act_service_set"
)

// actService is the record: the service's origin, and the organisation's
// directory the machine runs its owner's acts in. A machine nobody has been
// at has a service and no directory yet: it asks and answers, and starts no
// agent.
type actService struct {
	Version    int    `json:"version"`
	ServiceURL string `json:"service_url"`
	Directory  string `json:"directory"`
}

// readActService is the record of the machine whose home is root, or nil
// when there is none. It is kept beside the home (standinghome.BesidePath);
// one an earlier build left in the home is moved there first.
func readActService(root string) (*actService, error) {
	if err := standinghome.MoveBeside(root, standinghome.ActServiceFile, func(data []byte) bool { return actServiceRecord(data) != nil }); err != nil {
		return nil, err
	}
	path := standinghome.BesidePath(root, standinghome.ActServiceFile)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	record := actServiceRecord(data)
	if record == nil {
		return nil, fmt.Errorf("%s is not a record of this machine's act service", path)
	}
	return record, nil
}

// actServiceRecord is the record data holds, or nil when it holds none.
func actServiceRecord(data []byte) *actService {
	var record actService
	if err := json.Unmarshal(data, &record); err != nil || record.Version != 1 || record.ServiceURL == "" {
		return nil
	}
	return &record
}

// writeActService is the one writer of the record. url is an https origin
// (http for a loopback host, as a team's server URL). dir, when given, is in
// an organisation's directory, whose root it records; with none the service
// is recorded alone, and a directory already recorded for it stays. A record
// that names another service, or another directory, is replaced only when
// replace says so.
func writeActService(root, url, dir string, replace bool) (actService, error) {
	canonical, origin, err := awid.CanonicalTeamServerURL(url)
	if err != nil || canonical != origin || canonical != url {
		return actService{}, refuse(codeActServiceInvalid, "the service is an https origin, as https://app.example.org, with no path: %q is not", url)
	}
	record := actService{Version: 1, ServiceURL: origin}
	if dir != "" {
		directory, in := organizationDirectoryOf(dir)
		if _, err := os.Stat(filepath.Join(directory, orgDefinitionFile)); !in || err != nil {
			return actService{}, refuse(codeActServiceDirectory, "%s is not in an organization's directory: run this where its %s is", dir, orgDefinitionFile)
		}
		record.Directory = directory
	}
	existing, err := readActService(root)
	if err != nil && !replace {
		return actService{}, err
	}
	if existing != nil && existing.ServiceURL == record.ServiceURL && (record.Directory == "" || record.Directory == existing.Directory) {
		return *existing, nil
	}
	if existing != nil && !replace && (existing.ServiceURL != record.ServiceURL || existing.Directory != "") {
		where := ""
		if existing.Directory != "" {
			where = ", for the organization in " + existing.Directory
		}
		return actService{}, refuse(codeActServiceSet, "this machine already takes its owner's requests from %s%s; to change that, run again with --replace", existing.ServiceURL, where)
	}
	data, err := json.Marshal(record)
	if err != nil {
		return actService{}, err
	}
	return record, standinghome.WriteBeside(root, standinghome.ActServiceFile, data)
}

// machineActServiceOutput is what a machine add says of the machine's act
// service: the one in effect, and what is left for the person to do.
type machineActServiceOutput struct {
	ActService     string `json:"act_service,omitempty"`
	ActServiceNote string `json:"act_service_note,omitempty"`
}

func (o machineActServiceOutput) lines() string {
	text := ""
	if o.ActService != "" {
		text = "It takes your requests from " + o.ActService + ".\n"
	}
	if o.ActServiceNote != "" {
		text += o.ActServiceNote + "\n"
	}
	return text
}

// recordSignInActService records origin, the service of the sign-in that
// added the machine in root, as its act service, for the organisation's
// directory dir is in when it is in one. It never replaces a record, and it
// says what is left for the person to do.
func recordSignInActService(root, origin, dir string) machineActServiceOutput {
	set := "aweb machine act-service " + origin
	if _, in := organizationDirectoryOf(dir); !in {
		dir = ""
	}
	record, err := writeActService(root, origin, dir, false)
	var refused *refusal
	switch {
	case err == nil && record.Directory == "":
		return machineActServiceOutput{ActService: record.ServiceURL,
			ActServiceNote: "It has no organization's directory yet: it makes one in your home when you first start an agent on it. To use your own instead, in your organization's directory run:\n\n  " + set + "\n"}
	case err == nil:
		return machineActServiceOutput{ActService: record.ServiceURL}
	case errors.As(err, &refused) && refused.code == codeActServiceSet:
		if existing, readErr := readActService(root); readErr == nil && existing != nil {
			return machineActServiceOutput{ActService: existing.ServiceURL,
				ActServiceNote: "It was set to take your requests from there before. To take them from " + origin + " instead, in your organization's directory run:\n\n  " + set + " --replace\n"}
		}
	}
	return machineActServiceOutput{ActServiceNote: "It takes no requests from your dashboard yet (" + err.Error() + "). In your organization's directory, run:\n\n  " + set + "\n"}
}

// newMachineActServiceCommand is `aweb machine act-service URL`: the one
// command that sets which service this machine asks for its owner's acts.
func newMachineActServiceCommand() *cobra.Command {
	var replace bool
	cmd := &cobra.Command{
		Use:   "act-service URL",
		Short: "Set the service this machine takes your requests from, for the organization in this directory",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			root, err := machineHomePath()
			if err != nil {
				return err
			}
			if _, err := os.Lstat(filepath.Join(root, standinghome.InstalledChainFile)); errors.Is(err, fs.ErrNotExist) {
				return refuse("machine_not_added", "this machine is not added. Run:\n\n  aweb machine add")
			} else if err != nil {
				return err
			}
			dir, err := os.Getwd()
			if err != nil {
				return err
			}
			record, err := writeActService(root, args[0], dir, replace)
			if err != nil {
				return err
			}
			return printOutput(cmd, record, func(any) string {
				return "This machine takes your requests from " + record.ServiceURL + ", for the organization in " + record.Directory + ".\n"
			})
		},
	}
	cmd.Flags().BoolVar(&replace, "replace", false, "Replace the service or directory this machine was set to before")
	return cmd
}

// machineActLoop asks the machine's act service for its owner's acts, runs
// them and gives their answers, for as long as the wake service runs.
type machineActLoop struct {
	// home is the machine's home root, and seen where the acts it has seen
	// are kept.
	home      func() (string, error)
	seen      string
	resolver  awid.TXTResolver
	framework frameworkbundle.Framework
	now       func() time.Time
	logf      func(string, ...any)
	// report, when set, is given the loop's state each time it changes.
	report func(wake.MachineActsStatus)

	state wake.MachineActsStatus
	acts  *machineActs
	// logins is the sign-ins of harnesses the machine runs for its owner:
	// in memory, for as long as the loop runs.
	logins *harnessLogins
	// given are the answers of the last call's acts, which the machine
	// gives whether or not it keeps them: each until a call has carried it.
	given []signedAnswer
	// failed is the bound of the loop's wait after the service last failed, and
	// atOnce whether the last call was made without waiting.
	failed time.Duration
	atOnce bool
	// draw, when set, is the uniform draw in [0, 1) for the wait after a
	// failure, in place of the process's own.
	draw func() float64
	// keyAt is when the machine's encryption key is next prepared, keyFailed
	// how long the loop waited after its publication last failed, and
	// keyError why it is not published.
	keyAt     time.Time
	keyFailed time.Duration
	keyError  string
}

// machineKeyChecked is how long a machine's published encryption key goes
// unchecked: its assertion's renewal is tried no more than hourly.
const machineKeyChecked = time.Hour

// machineActBackoff is the wait after one more failure in a row: twice the
// wait before it, from first, and never past the latest the machine asks.
func machineActBackoff(before, first time.Duration) time.Duration {
	return min(max(2*before, first), machineActAskLatest)
}

// prepareKey makes the machine's own encryption key ready, to which its
// owner's page seals a typed line: a machine made before machines had one is
// given it, and it is published at the machine's registry and renewed, by
// the steps of `aweb id encryption-key setup`. A publication that fails
// leaves the key in the home and is tried again, after one second and then
// twice as long each time, up to five minutes; meanwhile every act but an
// input is answered as before.
func (l *machineActLoop) prepareKey(ctx context.Context, home standinghome.Home) {
	now := l.now()
	if now.Before(l.keyAt) {
		return
	}
	err := func() error {
		self, err := loadStandingIdentity(home, l.resolver)
		if err != nil {
			return err
		}
		registry, err := registrysel.Client(l.resolver, self.record.RegistryURL)
		if err != nil {
			return err
		}
		_, err = prepareRegistryEncryptionKey(ctx, home, self.key, self.record.DID, self.record.StableID, registry, self.record.RegistryURL)
		return err
	}()
	if err != nil {
		l.keyFailed = machineActBackoff(l.keyFailed, machineActAskSoonest)
		l.keyAt, l.keyError = now.Add(l.keyFailed), err.Error()
		l.logf("machine acts: this machine's encryption key is not published: %v", err)
		return
	}
	l.keyFailed, l.keyAt, l.keyError = 0, now.Add(machineKeyChecked), ""
}

func (l *machineActLoop) run(ctx context.Context) {
	// No sign-in command the machine started outlives the loop.
	defer func() {
		if l.logins != nil {
			l.logins.stop()
		}
	}()
	for {
		wait := l.round(ctx)
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (l *machineActLoop) say(state wake.MachineActsStatus) {
	if state == l.state {
		return
	}
	l.state = state
	switch {
	case state.None != "":
		l.logf("machine acts: asks no service: %s", state.None)
	case state.LastError != "":
		l.logf("machine acts: %s", state.LastError)
	case state.Directory == "":
		l.logf("machine acts: asks %s, with no organization's directory yet", state.Service)
	default:
		l.logf("machine acts: asks %s, for the organization in %s", state.Service, state.Directory)
	}
	if l.report != nil {
		l.report(state)
	}
}

// round asks the service once, runs what it gives and returns how long to
// wait before the next.
func (l *machineActLoop) round(ctx context.Context) time.Duration {
	none := func(why string) time.Duration {
		l.acts = nil
		l.say(wake.MachineActsStatus{None: why})
		return machineActIdle
	}
	root, err := l.home()
	if err != nil {
		return none(err.Error())
	}
	if _, err := os.Lstat(filepath.Join(root, standinghome.InstalledChainFile)); err != nil {
		return none("this computer is not an added machine. To add it, run: aweb machine add")
	}
	record, err := readActService(root)
	if err != nil {
		return none(err.Error())
	}
	if record == nil {
		return none("no service is set for it. To set one, in your organization's directory run: aweb machine act-service URL")
	}
	failed := func(err error) time.Duration {
		state := wake.MachineActsStatus{Service: record.ServiceURL, Directory: record.Directory, LastError: err.Error(), LastErrorAt: l.state.LastErrorAt, KeyError: l.keyError}
		if state.LastError != l.state.LastError {
			state.LastErrorAt = l.now().UTC()
		}
		l.say(state)
		l.failed = machineActBackoff(l.failed, machineActRetryFirst)
		draw := rand.Float64
		if l.draw != nil {
			draw = l.draw
		}
		return machineActRetryWait(l.failed, draw())
	}
	home, err := standinghome.Resolve(root, &root)
	if err != nil {
		return failed(err)
	}
	if l.logins == nil {
		// A harness's own commands run in the home of the service's user.
		userHome, err := os.UserHomeDir()
		if err != nil {
			return failed(err)
		}
		l.logins = newHarnessLogins(harnessSignIns, userHome, l.now, l.logf)
	}
	if l.acts == nil || l.acts.directory != record.Directory {
		service := record.ServiceURL
		l.acts = &machineActs{home: home, directory: record.Directory, seen: l.seen, resolver: l.resolver, framework: l.framework, now: l.now, logf: l.logf, logins: l.logins,
			record: func(directory string) error { _, err := writeActService(root, service, directory, false); return err }}
	}
	l.prepareKey(ctx, home)
	out, carried, left, more, err := l.ask(ctx, home, record.ServiceURL)
	if err != nil {
		return failed(err)
	}
	l.failed, l.given = 0, left
	l.say(wake.MachineActsStatus{Service: record.ServiceURL, Directory: record.Directory, OwnDefinition: record.Directory != "" && machineMadeDefinition(record.Directory), KeyError: l.keyError})
	if err := l.acts.confirm(out.Confirmed); err != nil {
		l.logf("machine acts: %v", err)
	}
	answered := false
	for _, act := range out.Acts {
		answer, before, err := l.acts.answer(ctx, act)
		if err != nil {
			l.logf("machine acts: an act could not be answered: %v", err)
			continue
		}
		l.given = append(l.given, answer)
		answered = answered || !before
	}
	if err := l.acts.forget(); err != nil {
		l.logf("machine acts: %v", err)
	}
	// A new answer is given at once, in a call of its own; the call after
	// that waits as the service says, whatever it lists.
	if l.atOnce = answered && !l.atOnce; l.atOnce {
		return 0
	}
	// Answers the call's bound left out follow at once while the service
	// confirms what it is given: one that confirms nothing sets the pace.
	if more && slices.ContainsFunc(out.Confirmed, func(id string) bool { return carried[id] }) {
		return 0
	}
	return min(max(time.Duration(out.AskAgainIn)*time.Second, machineActAskSoonest), machineActAskLatest)
}

// machineActsAnswer is the service's answer to a machine's call: the acts
// that wait for it, the request_ids whose answers it holds, and in how many
// seconds to ask again.
type machineActsAnswer struct {
	Acts       []signedMachineAct `json:"acts"`
	Confirmed  []string           `json:"confirmed"`
	AskAgainIn int64              `json:"ask_again_in"`
}

// ask makes one call: a list statement under the machine's key, for this
// service and this moment, with the answers the service has not confirmed,
// oldest first, as many as the call's bound holds and always one. carried
// is the request_ids of those it gave, more whether the bound left any out,
// and left those of them the machine does not keep.
func (l *machineActLoop) ask(ctx context.Context, home standinghome.Home, service string) (out machineActsAnswer, carried map[string]bool, left []signedAnswer, more bool, err error) {
	self, err := loadStandingIdentity(home, l.resolver)
	if err != nil {
		return out, nil, nil, false, err
	}
	nonce, err := awid.GenerateUUID4()
	if err != nil {
		return out, nil, nil, false, err
	}
	statement, signature, err := awid.SignMachineActList(self.key, awid.MachineActList{
		Machine: self.id, ServiceURL: service, MadeAt: awid.OwnerActTime(l.now()), Nonce: nonce,
	})
	if err != nil {
		return out, nil, nil, false, err
	}
	answers, err := l.acts.unconfirmed()
	if err != nil {
		return out, nil, nil, false, err
	}
	kept := map[string]bool{}
	for _, answer := range answers {
		kept[answer.Answer] = true
	}
	unkept := map[string]bool{}
	for _, answer := range l.given {
		if !kept[answer.Answer] {
			answers, unkept[answer.Answer] = append(answers, answer), true
		}
	}
	// Oldest first, by what each answer itself says: when it was made, and
	// the act it answers.
	type said struct {
		AnsweredAt string `json:"answered_at"`
		RequestID  string `json:"request_id"`
	}
	order := map[string]said{}
	for _, answer := range answers {
		var is said
		if err := json.Unmarshal([]byte(answer.Answer), &is); err != nil {
			return out, nil, nil, false, fmt.Errorf("an answer the machine holds does not read: %w", err)
		}
		order[answer.Answer] = is
	}
	slices.SortStableFunc(answers, func(a, b signedAnswer) int {
		return cmp.Or(strings.Compare(order[a.Answer].AnsweredAt, order[b.Answer].AnsweredAt), strings.Compare(order[a.Answer].RequestID, order[b.Answer].RequestID))
	})
	call := func(give []signedAnswer) ([]byte, error) {
		return json.Marshal(map[string]any{"statement": statement, "signature": signature, "answers": give})
	}
	give := min(len(answers), awid.MachineActCallMaxAnswers)
	body, err := call(answers[:give])
	for err == nil && len(body) > awid.MachineActCallMaxBytes && give > 1 {
		give--
		body, err = call(answers[:give])
	}
	if err != nil {
		return out, nil, nil, false, err
	}
	carried = map[string]bool{}
	for _, answer := range answers[:give] {
		carried[order[answer.Answer].RequestID] = true
	}
	for _, answer := range answers[give:] {
		if unkept[answer.Answer] {
			left = append(left, answer)
		}
	}
	if err := postToServiceWithin(ctx, machineActCallLimit, "machine acts", service, machineActsPath, body, &out); err != nil {
		return out, nil, nil, false, err
	}
	return out, carried, left, give < len(answers), nil
}

// machineActsLines is what the running service's machine act loop reports,
// for a person: the service it asks, or why none and the command that sets
// one, and its last error.
func machineActsLines(acts *wake.MachineActsStatus) string {
	switch {
	case acts == nil:
		return "Its machine act loop has reported nothing: this broker predates the report, or the loop has not started.\n"
	case acts.None != "":
		return "It takes no requests for this machine: " + acts.None + ".\n"
	}
	text := "It takes this machine's owner's requests from " + acts.Service + ", for the organization in " + acts.Directory + ".\n"
	if acts.OwnDefinition {
		text += "That organization's definition there is one this machine made itself: it lists the teams its owner started agents in, and nothing else of the organization's.\n"
	}
	if acts.Directory == "" {
		text = "It takes this machine's owner's requests from " + acts.Service + ". It has no organization's directory yet: it makes one in your home when you first start an agent on it. To use your own instead, in your organization's directory run: aweb machine act-service " + acts.Service + "\n"
	}
	if acts.KeyError != "" {
		text += "This machine cannot take a typed line yet: its encryption key is not published: " + acts.KeyError + "\n"
	}
	if acts.LastError != "" {
		text += "Its last error asking for them, at " + acts.LastErrorAt.Format(time.RFC3339) + ": " + acts.LastError + "\n"
	}
	return text
}

// machineActRetryWait is the wait after a failure whose bound is bound:
// drawn evenly from machineActAskSoonest up to it, by draw, a uniform draw in
// [0, 1). The whole range and not, as the event stream's reconnect draws
// (run.StreamTransientDelay), its upper half: machines whose calls a deploy
// drops together land in the first range, and half of it left empty is half
// the spread.
func machineActRetryWait(bound time.Duration, draw float64) time.Duration {
	return machineActAskSoonest + time.Duration(draw*float64(bound-machineActAskSoonest))
}
