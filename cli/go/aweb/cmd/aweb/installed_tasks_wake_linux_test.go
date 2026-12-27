//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/standinghome"
)

const tasksLockWake = "lane-tasks/lock"

// A released Tasks write wakes each of the installed pair's ordinary and
// permanent agents through its own native Claude channel. The stand-in records
// the same MCP notification Claude receives. The permanent agent uses the
// grant minted by its start, and its resident sets its own subscription.
func TestInstalledPairAgentsWakeByTasks(t *testing.T) {
	if os.Getenv("AWEB_PERMANENT_JOURNEY_PAIR") == "" {
		t.Skip("runs on a disposable systemd guest with the installed pair and Docker")
	}
	address := hostAddress(t)
	if !net.ParseIP(address).IsPrivate() {
		t.Fatal("the Tasks witness requires a private address on the guest")
	}
	app := bindFixtureTLS(t, address, address)
	front := bindFixtureTLS(t, "0.0.0.0", teamRegistryHost)
	var connections sync.Map
	p := newInstalledPersonOn(t, 12*time.Minute, func(t *testing.T, ctx context.Context, home string) (foundedWorld, personlocal.Selection, []string) {
		world, owner, env := installedPairStack(t, ctx, home, "AW_COMMAND_SERVER_MOUNT=",
			"AW_COMMAND_SERVER_PUBLIC_ORIGIN="+front.origin, "SSL_CERT_FILE="+filepath.Join(testRegistryTLSDirectory(t), "ca.pem"),
			`AWEB_APP_INTERNAL_ORIGINS=["`+app.origin+`"]`, "AWEB_APP_INTERNAL_CIDR="+address+"/32")
		proxy := httputil.NewSingleHostReverseProxy(tasksWakeURL(t, world.stack.ServerListenerURL))
		proxy.ModifyResponse = func(response *http.Response) error {
			req := response.Request
			if req.URL.Path == "/v1/events/stream" && response.StatusCode == http.StatusOK {
				if grant := req.Header.Get("X-AWEB-Grant-ID"); grant != "" {
					connections.Store("grant:"+grant, true)
				} else if cert, err := awid.DecodeTeamCertificateHeader(req.Header.Get("X-AWID-Team-Certificate")); err == nil {
					connections.Store("certificate:"+cert.CertificateID, true)
				}
			}
			return nil
		}
		front.serve(t, proxy)
		tasksWakeRegistry(t, world.stack, address)
		return world, owner, env
	})
	resolver := p.w.stack.TXTResolver()
	previous := identityPinResolver
	identityPinResolver = resolver
	t.Cleanup(func() { identityPinResolver = previous })

	teamID := awid.BuildTeamID(p.w.domain, "main")
	selection, _ := selectedFounder(t, p.w)
	if _, err := executePersonConnect(p.ctx, noKeychain(t, selection.ID, selection.Domain, &bytes.Buffer{}), p.w.stack.ServerURL, teamID, p.w.stack.TXTResolver()); err != nil {
		t.Fatalf("connect the person: %v", err)
	}
	controller, err := standinghome.LoadTeamKey(p.w.home, p.w.domain, "main")
	if err != nil {
		t.Fatal(err)
	}
	stack := p.w.stack
	stack.RegistryURL = stack.TeamRegistryURL
	registry := awid.NewAWIDRegistryClient(stack.RegistryHTTPClient(t), stack.TXTResolver())
	if err := registry.Resolver.TrustRegistryOrigin(stack.RegistryURL); err != nil {
		t.Fatal(err)
	}
	world := &teamWorld{stack: stack, registry: registry, domain: p.w.domain, team: "main", teamID: teamID, teamKey: controller}
	owner, ownerKey, _ := member(t, p.ctx, world, "tasks-installer")
	tasks, _, _ := member(t, p.ctx, world, "tasks-service")
	grantInstallAdmin(t, stack.Database, teamID, didOf(ownerKey))
	startInstalledTasks(t, p, app, address, teamID, tasks)
	ownerCommand := func(args ...string) []byte {
		t.Helper()
		return p.installed(p.w.directory, append([]string{"--identity-home", owner.Root, "--team", teamID, "--json"}, args...)...)
	}
	var installed pluginInstallOutput
	if err := json.Unmarshal(ownerCommand("plugin", "install", app.origin), &installed); err != nil || installed.Provenance == nil || installed.Provenance.RegisteredInstallationID == "" {
		t.Fatalf("no registered Tasks installation: %v", err)
	}
	p.receipt["tasks_installation"] = installed.Provenance.RegisteredInstallationID
	writeFileMode(t, filepath.Join(p.markers, "stays"), "", 0o600)

	const ordinary, permanent = "ordinary-tasks-wake", "permanent-tasks-wake"
	p.installed(p.w.directory, "spawn", "aweb-agent", "--team", "main", "--harness", "claude", "--name", ordinary, "--json")
	p.retires(t, ordinary)
	p.retires(t, permanent)
	if screen, exit := p.answering(permanent, "y", "--harness", "claude"); exit != 0 {
		t.Fatalf("start the permanent agent: exit %d\n%s", exit, screen)
	}
	type receiver struct {
		name, instance, resource string
		receipt                  tasksWakeReceipt
	}
	var receivers []receiver
	for _, name := range []string{ordinary, permanent} {
		instance := filepath.Join(p.w.directory, "agents", "aweb-agent", "instances", name)
		seat := tasksWakeSeat(t, p, instance)
		resident := seat
		if name == permanent {
			resident, err = awconfig.PathInUserState("permanent-agents", "homes", p.w.domain, permanent)
			if err != nil {
				t.Fatal(err)
			}
		}
		home, err := standinghome.Resolve("", &resident)
		if err != nil {
			t.Fatal(err)
		}
		client, signed, err := signedTeamClient(p.ctx, home, teamID, nil)
		if err != nil {
			t.Fatal(err)
		}
		connection := "certificate:" + signed.Certificate.CertificateID
		if name == permanent {
			grant, err := awconfig.LoadGrantHome(seat)
			if err != nil || grant.Subject.DIDAW != signed.Identity.StableID || grant.TeamID != teamID || grant.GrantID == "" {
				t.Fatalf("the harness does not hold the permanent resident's run grant: %v", err)
			}
			connection = "grant:" + grant.GrantID
		}
		resource := "wake-" + name
		subscriptionID := subscribeToTasksWake(t, p.ctx, client.Client, resource)
		receivers = append(receivers, receiver{
			name: name, instance: instance, resource: resource,
			receipt: tasksWakeReceipt{Subscription: subscriptionID, Stream: connection},
		})
	}

	// Both agents opt in before either write. Each emission must exclude the
	// other agent, which is listening for the same type with a different resource.
	for _, r := range receivers {
		waitTasksWake(t, p.ctx, "the "+r.name+" stream to be accepted", func() bool {
			_, open := connections.Load(r.receipt.Stream)
			return open
		})
	}
	storedEventIDs := func(resource string) string {
		return stackSQL(t, p.ctx, stack, `SELECT event_id FROM aweb.app_events
			WHERE team_id = :'team' AND event_type = :'kind' AND resource_ref = :'resource';`,
			"team="+teamID, "kind="+tasksLockWake, "resource="+resource)
	}
	results := map[string]tasksWakeReceipt{}
	p.receipt["task_wakes"] = results
	for _, r := range receivers {
		ownerCommand("lane-tasks", "lock", "--resource", r.resource)
		var eventID string
		waitTasksWake(t, p.ctx, "Tasks to emit "+r.resource, func() bool {
			eventID = storedEventIDs(r.resource)
			return eventID != ""
		})
		if strings.Contains(eventID, "\n") {
			t.Fatalf("one Tasks write emitted multiple events for %s", r.resource)
		}
		var observed []tasksWakeNotification
		waitTasksWake(t, p.ctx, "the "+r.name+" harness to hear "+eventID, func() bool {
			observed = tasksWakeNotifications(t, p.markers, eventID)
			return len(observed) != 0
		})
		want := tasksLockWake + " — " + r.resource + " — revision=1"
		if len(observed) != 1 || canonicalOrSame(observed[0].Instance) != canonicalOrSame(r.instance) ||
			observed[0].Content != want || observed[0].Meta["resource_ref"] != r.resource ||
			observed[0].Meta["producer_delivery_intent"] != "wake" {
			t.Fatalf("%s heard %+v, want one wake with %q", r.name, observed, want)
		}
		r.receipt.Event, r.receipt.Contents = eventID, want
		results[r.name] = r.receipt
	}

	// Recheck the event rows and harness output after both wakes have arrived,
	// so an emission with a different ID cannot escape the notification count.
	timer := time.NewTimer(3 * time.Second)
	defer timer.Stop()
	select {
	case <-timer.C:
	case <-p.ctx.Done():
		t.Fatal(p.ctx.Err())
	}
	for _, r := range receivers {
		eventID := results[r.name].Event
		if stored := storedEventIDs(r.resource); stored != eventID {
			t.Fatalf("%s: stored event IDs %q, want only %s", r.resource, stored, eventID)
		}
		if count := len(tasksWakeNotifications(t, p.markers, eventID)); count != 1 {
			t.Fatalf("%s: %d harness notifications for event %s", r.name, count, eventID)
		}
	}
}

type tasksWakeReceipt struct {
	Event        string `json:"event"`
	Contents     string `json:"contents"`
	Subscription string `json:"subscription"`
	Stream       string `json:"stream"`
}

type tasksWakeNotification struct {
	Instance string            `json:"instance"`
	Content  string            `json:"content"`
	Meta     map[string]string `json:"meta"`
}

func tasksWakeNotifications(t *testing.T, markers, eventID string) []tasksWakeNotification {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(markers, "heard-claude"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var notifications []tasksWakeNotification
	// Only complete newline-terminated writes are observable notifications.
	lines := bytes.Split(data, []byte{'\n'})
	for _, line := range lines[:len(lines)-1] {
		var wake tasksWakeNotification
		if err := json.Unmarshal(line, &wake); err != nil {
			t.Fatalf("read a harness notification: %v", err)
		}
		if wake.Meta["event_id"] == eventID {
			notifications = append(notifications, wake)
		}
	}
	return notifications
}

func tasksWakeSeat(t *testing.T, p installedPerson, instance string) string {
	t.Helper()
	var seat string
	waitTasksWake(t, p.ctx, "the harness at "+instance+" to start", func() bool {
		markers, err := filepath.Glob(filepath.Join(p.markers, "started-*"))
		if err != nil {
			t.Fatal(err)
		}
		for _, mark := range markers {
			lines := strings.Split(string(mustTasksWakeRead(t, mark)), "\n")
			if len(lines) >= 3 && lines[1] != "" && canonicalOrSame(lines[1]) == canonicalOrSame(instance) {
				seat = lines[2]
				return seat != ""
			}
		}
		return false
	})
	return seat
}

func subscribeToTasksWake(t *testing.T, ctx context.Context, client *awid.Client, resource string) string {
	t.Helper()
	type subscription struct {
		ID       string `json:"subscription_id"`
		Type     string `json:"type"`
		Resource string `json:"resource_ref"`
		Intent   string `json:"delivery_intent"`
	}
	const path = "/v1/events/subscriptions"
	var added subscription
	if err := client.Post(ctx, path, map[string]string{"type": tasksLockWake, "resource_ref": resource, "delivery_intent": "wake"}, &added); err != nil {
		t.Fatalf("subscribe %s as the resident: %v", resource, err)
	}
	var list struct {
		Subscriptions []subscription `json:"subscriptions"`
	}
	if err := client.Get(ctx, path, &list); err != nil {
		t.Fatalf("read back the resident's subscription: %v", err)
	}
	if added.ID == "" || added.Type != tasksLockWake || added.Resource != resource || added.Intent != "wake" ||
		len(list.Subscriptions) != 1 || list.Subscriptions[0] != added {
		t.Fatalf("subscription %s: added %+v, read %+v", resource, added, list.Subscriptions)
	}
	return added.ID
}

func waitTasksWake(t *testing.T, ctx context.Context, what string, observed func() bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	poll := time.NewTicker(200 * time.Millisecond)
	defer poll.Stop()
	for !observed() {
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for %s: %v", what, ctx.Err())
		case <-poll.C:
		}
	}
}
