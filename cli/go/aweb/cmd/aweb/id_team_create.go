package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/orgcreate"
	"github.com/awebai/aw/aweb/internal/personlocal"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/awebai/aw/aweb/internal/standingregistry"
	"github.com/spf13/cobra"
)

// The standing contract's team_create (docs/vectors/standing-integration-
// contract-v1.json, team_create): the namespace controller this home holds
// creates a team. It is aw's controller-owned team create (cmd/aw/id_team.go
// runTeamCreate and ensureLocalTeamRegistered, at 8a93651be7) on the home:
// the controller and the team key live in the home (docs/design/aweb-cli.md
// §3.1), the pin is the controller's (idCreatePin), the namespace's record is
// checked before any registry request, the namespace is ensured through the
// same owner id create uses (ensureStandaloneNamespace), and the team is
// created through the standing registry's create (internal/standingregistry).

type idTeamCreateOutput struct {
	Status      string `json:"status"`
	TeamID      string `json:"team_id"`
	TeamDIDKey  string `json:"team_did_key"`
	TeamKeyPath string `json:"team_key_path"`
	RegistryURL string `json:"registry_url,omitempty"`
	ServiceURL  string `json:"service_url,omitempty"`
}

type idTeamCreateRequest struct {
	Name      string
	Namespace string
	Registry  string
	Resolver  awid.TXTResolver
}

func newTeamCreateCmd() *cobra.Command {
	var request idTeamCreateRequest
	var hosted hostedTeamCreateRequest
	var human, humanDomain, founderHome string
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create a team in a namespace whose controller this home holds",
		Long: "Create a team in your organisation, and be in it:\n\n" +
			"  aweb id team create --name NAME\n\n" +
			"You create it as the person signed in on this machine. The rest of this is for\n" +
			"homes that hold a namespace's own key, and for naming what is found by itself.\n\n" +
			"Create a team in --namespace with the namespace controller this home holds\n" +
			"(prepared with `aweb id namespace prepare-controller`). The namespace is\n" +
			"registered when it is not yet, and the team key is saved in the home before\n" +
			"the registry pins the team to it, so the same command completes an\n" +
			"interrupted create.\n\n" +
			"With --founder-home, an own-domain founding's home is that home: its retained\n" +
			"controller creates the team at the founding's registry, with the founder in it,\n" +
			"and the service of the founding's admin team serves it.\n\n" +
			"Where a service holds your organisation's keys, you (--human, --human-domain name\n" +
			"another person) ask your acting team's\n" +
			"service to create the team in the acting team's namespace, as their member\n" +
			"of the team --team names (the admin team by default), which must hold teams.create. The service holds the\n" +
			"new team's key. The request is kept before it is sent and sent once; a\n" +
			"pending answer is followed up by running the same command again, and a\n" +
			"registered answer is reported only once the registry confirms the team, with\n" +
			"the person in it.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			founder, hostedLane := cmd.Flags().Changed("founder-home"), cmd.Flags().Changed("service") || personRequested(cmd)
			if !founder && !hostedLane && !cmd.Flags().Changed("namespace") && !cmd.Flags().Changed("registry") {
				own, err := signedInCreator(cmd)
				if err != nil {
					return err
				}
				switch {
				case own == nil:
				case own.Kind == "founder":
					founder, founderHome, request.Namespace = true, own.Home, own.Domain
				default:
					hostedLane = true
				}
			}
			if hostedLane {
				if founder {
					return usage("--founder-home creates the team with the founding's own controller; give no --service")
				}
				hosted.Name = request.Name
				return runHostedTeamCreate(cmd, hosted, human, humanDomain)
			}
			for _, name := range []string{"display-name", "visibility"} {
				if cmd.Flags().Changed(name) {
					return usage("--%s is the hosted create's, for a person signed in by email", name)
				}
			}
			var source teamCreatorSource
			if founder {
				if err := founderHomeSelection(cmd); err != nil {
					return err
				}
				source = founderTeamCreator(founderHome, teamServiceResolver)
				request.Resolver = teamServiceResolver
			} else {
				home, err := selectedHome(cmd)
				if err != nil {
					return err
				}
				request.Resolver = &awid.NetTXTResolver{}
				source = homeTeamCreator(home, request.Registry, request.Resolver)
			}
			out, err := createTeam(cmd.Context(), request, source)
			if err != nil {
				return err
			}
			if founder {
				if out.ServiceURL, err = serveFounderTeam(cmd.Context(), founderHome, out.TeamID, request.Resolver, cmd.ErrOrStderr()); err != nil {
					return fmt.Errorf("team %s is made, but could not be connected to its service; run the same command again: %w", out.TeamID, err)
				}
			}
			return printOutput(cmd, out, formatIDTeamCreate)
		},
	}
	cmd.Flags().StringVar(&request.Name, "name", "", "Team name")
	cmd.Flags().StringVar(&request.Namespace, "namespace", "", "Namespace domain whose controller this home holds")
	cmd.Flags().StringVar(&request.Registry, "registry", "", "The controller's pinned registry origin, when you name it")
	cmd.Flags().StringVar(&founderHome, "founder-home", "", "Create the team with the namespace controller an own-domain founding's home retained")
	cmd.Flags().StringVar(&hosted.Service, "service", "", "The acting team's service, when you want to name it")
	cmd.Flags().StringVar(&hosted.DisplayName, "display-name", "", "The new team's display name (its name by default)")
	cmd.Flags().StringVar(&hosted.Visibility, "visibility", "", "private or public (private by default)")
	addPersonFlags(cmd, &human, &humanDomain, "Create the team")
	return cmd
}

// signedInCreator is the person signed in on this machine, who creates the
// team where no home is selected; nil where a home is or nobody is.
func signedInCreator(cmd *cobra.Command) (*personlocal.Selection, error) {
	home, err := resolveHome(cmd)
	if err == nil && home.Source == standinghome.SourceAgentDirectory {
		return nil, agentSelectedHere(cmd, home)
	}
	if err != nil || !noHome(home) {
		return nil, err
	}
	selection, err := personlocal.Selected()
	if errors.Is(err, personlocal.ErrNoSelection) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if selection.Kind == "founder" {
		if marker := agentRuntimeMarker(); marker != "" {
			return nil, usage("an agent runtime cannot use the selected founder to create a team (%s is set)", marker)
		}
	}
	return &selection, nil
}

// teamCreator is one create's authority: the namespace controller and its
// registry pin, and root, the home that keeps the new team's key. locked
// runs a write in root under its lock, once the controller is still the one
// the run read; admit, when the creator is a person, puts them in the new
// team; close releases what was opened.
type teamCreator struct {
	root, domain, pin string
	controllerKey     ed25519.PrivateKey
	controllerDID     string
	locked            func(write func() error) error
	admit             func(ctx context.Context, registry *awid.RegistryClient, name string, teamKey ed25519.PrivateKey) error
	// register, when set, has the organisation's key holder register the
	// team under teamDIDKey: the controller key is then the holder's.
	register func(ctx context.Context, name, teamDIDKey string) error
	close    func()
}

type teamCreatorSource func(ctx context.Context, domain string) (teamCreator, error)

// homeTeamCreator is the standing home's controller and pin, rechecked at
// each local write.
func homeTeamCreator(home standinghome.Home, registry string, resolver awid.TXTResolver) teamCreatorSource {
	return func(ctx context.Context, domain string) (teamCreator, error) {
		key, controllerDID, pin, err := checkedNamespaceController(ctx, home, domain, registry, resolver)
		if err != nil {
			return teamCreator{}, err
		}
		binding := controllerBinding{home: home, domain: domain, registry: registry, controllerDID: controllerDID, pin: pin, operation: "the team create"}
		return teamCreator{root: home.Root, domain: domain, pin: pin, controllerKey: key, controllerDID: controllerDID, locked: binding.locked, close: func() {}}, nil
	}
}

// createTeams is the operation an organisation's record gives the team whose
// members may create teams; without it the admin team holds it.
const createTeams = "teams.create"

// holderAskerFor is the founder asking their organisation's key holder for
// an act its record gives operation's team: with their certificate of that
// team, which is the admin team's unless the record names another.
func holderAskerFor(ctx context.Context, resolver awid.TXTResolver, founder orgcreate.FounderController, operation string) (*orgcreate.HolderAsker, error) {
	client, err := registrysel.Client(resolver, founder.Registry)
	if err != nil {
		return nil, err
	}
	authority, err := registrysel.CheckPin(ctx, resolver, founder.Domain, founder.Registry)
	if err != nil {
		return nil, err
	}
	plan, err := orgRecordAt(ctx, client, authority, founder.Registry, founder.Domain)
	if err != nil {
		return nil, err
	}
	teamID := awid.OrganisationTeamHolding(plan.current, operation)
	if admin, _ := plan.current["admin_team_id"].(string); teamID == admin {
		return founder.Holder, nil
	}
	selected, err := loadHumanParent(founder.Domain, founder.FounderID)
	if err != nil {
		return nil, err
	}
	membership, err := readPersonMembership(selected, teamID)
	if err != nil {
		return nil, err
	}
	return founder.Holder.Presenting(membership.cert), nil
}

// founderTeamCreator is an own-domain founding's controller and pin, which
// the domain's _awid record must name. The founder lock is held for the
// whole run, so nothing it read can change before a write.
func founderTeamCreator(home string, resolver awid.TXTResolver) teamCreatorSource {
	return func(ctx context.Context, domain string) (teamCreator, error) {
		opened, err := orgcreate.OpenFounderController(home, domain)
		if err != nil {
			return teamCreator{}, err
		}
		if err := verifyIDCreateRecord(ctx, resolver, domain, opened.DID, opened.Registry); err != nil {
			opened.Close()
			return teamCreator{}, err
		}
		creator := teamCreator{
			root: home, domain: domain, pin: opened.Registry, controllerKey: opened.Key, controllerDID: opened.DID,
			locked: func(write func() error) error { return write() },
			admit: func(ctx context.Context, registry *awid.RegistryClient, name string, teamKey ed25519.PrivateKey) error {
				return admitFounder(ctx, resolver, opened, registry, name, teamKey)
			},
			close: opened.Close,
		}
		if opened.Holder != nil {
			creator.register = func(ctx context.Context, name, teamDIDKey string) error {
				asker, err := holderAskerFor(ctx, resolver, opened, createTeams)
				if err != nil {
					return err
				}
				return asker.RegisterTeam(ctx, name, name, teamDIDKey)
			}
		}
		return creator, nil
	}
}

// executeIDTeamCreate creates the team req names with home's controller.
func executeIDTeamCreate(ctx context.Context, home standinghome.Home, req idTeamCreateRequest) (idTeamCreateOutput, error) {
	return createTeam(ctx, req, homeTeamCreator(home, req.Registry, req.Resolver))
}

// createTeam creates the team req names with the controller source opens.
func createTeam(ctx context.Context, req idTeamCreateRequest, source teamCreatorSource) (idTeamCreateOutput, error) {
	name := strings.ToLower(strings.TrimSpace(req.Name))
	if name == "" {
		return idTeamCreateOutput{}, usage("--name is required")
	}
	domain, err := normalizeNamespaceDomain(req.Namespace)
	if err != nil {
		return idTeamCreateOutput{}, err
	}

	creator, err := source(ctx, domain)
	if err != nil {
		return idTeamCreateOutput{}, err
	}
	defer creator.close()
	pin := creator.pin
	registry, err := registrysel.Client(req.Resolver, pin)
	if err != nil {
		return idTeamCreateOutput{}, err
	}
	if _, err := ensureStandaloneNamespace(ctx, registry, &idCreatePlan{Domain: domain, RegistryURL: pin, ControllerDID: creator.controllerDID}, creator.controllerKey, nil); err != nil {
		return idTeamCreateOutput{}, fmt.Errorf("ensure namespace at registry: %w", err)
	}
	if err := settleUnconfirmedTeamKey(ctx, creator, registry, name); err != nil {
		return idTeamCreateOutput{}, err
	}

	// The key is in the home before the registry pins the team to it, so an
	// interrupted run is completed by a retry that reuses it.
	var teamKey ed25519.PrivateKey
	var created bool
	if err := creator.locked(func() error {
		var err error
		teamKey, created, err = teamKeyForCreate(creator.root, domain, name)
		return err
	}); err != nil {
		return idTeamCreateOutput{}, err
	}
	teamPub := teamKey.Public().(ed25519.PublicKey)
	teamDIDKey := awid.ComputeDIDKey(teamPub)

	// The standing registry's create_team signs the team key into the act
	// (internal/standingregistry, 546950d831); awid's CreateTeam keeps the
	// frozen registry's pairing.
	if creator.register != nil {
		err = creator.register(ctx, name, teamDIDKey)
	} else {
		_, err = standingregistry.CreateTeam(ctx, req.Resolver, pin, domain, name, "", teamDIDKey, creator.controllerKey)
	}
	if err != nil {
		if err := teamCreateConflict(ctx, creator, registry, name, teamKey, created, err); err != nil {
			return idTeamCreateOutput{}, err
		}
	}
	if creator.admit != nil {
		if err := creator.admit(ctx, registry, name, teamKey); err != nil {
			return idTeamCreateOutput{}, fmt.Errorf("team %s is made, but you are not in it yet; run the same command again: %w", awid.BuildTeamID(domain, name), err)
		}
	}
	return idTeamCreateOutput{
		Status:      "created",
		TeamID:      awid.BuildTeamID(domain, name),
		TeamDIDKey:  teamDIDKey,
		TeamKeyPath: standinghome.TeamKeyPath(creator.root, domain, name),
		RegistryURL: pin,
	}, nil
}

// teamCreateConflict is aw's handling of a refused create: only a 409 whose
// readback shows the registry pins this run's key is success. A private
// team's refusal of the read signed with that key, or a pin to another key,
// is team_name_taken and removes a key this run created; a read that fails
// otherwise is team_name_unconfirmed and sets that key aside.
func teamCreateConflict(ctx context.Context, creator teamCreator, registry *awid.RegistryClient, name string, teamKey ed25519.PrivateKey, created bool, err error) error {
	root, domain, pin := creator.root, creator.domain, creator.pin
	createErr := fmt.Errorf("create team at registry: %w", err)
	if code, ok := awid.HTTPStatusCode(err); !ok || code != http.StatusConflict {
		return createErr
	}
	teamPub := teamKey.Public().(ed25519.PublicKey)
	existing, getErr := registry.GetTeam(ctx, pin, domain, name, teamKey)
	if awid.IsTeamPrivateError(getErr) {
		taken := withErrorClassification("team_name_taken", createErr)
		if created {
			if removeErr := creator.locked(func() error { return standinghome.RemoveTeamKey(root, domain, name, teamPub) }); removeErr != nil {
				return fmt.Errorf("%w. The unregistered team key this run saved was kept: %v", taken, removeErr)
			}
		}
		return taken
	}
	if getErr != nil {
		unconfirmed := withErrorClassification("team_name_unconfirmed", createErr)
		if created {
			if asideErr := creator.locked(func() error {
				_, err := standinghome.SetAsideUnconfirmedTeamKey(root, domain, name, teamPub)
				return err
			}); asideErr != nil {
				return fmt.Errorf("%w. The team key this run saved could not be set aside: %v", unconfirmed, asideErr)
			}
		}
		return unconfirmed
	}
	if strings.TrimSpace(existing.TeamDIDKey) != awid.ComputeDIDKey(teamPub) {
		pinned := teamPinnedElsewhereError(domain, name, existing.TeamDIDKey)
		if created {
			if removeErr := creator.locked(func() error { return standinghome.RemoveTeamKey(root, domain, name, teamPub) }); removeErr != nil {
				return fmt.Errorf("%w. The unregistered team key this run saved was kept: %v", pinned, removeErr)
			}
		}
		return pinned
	}
	return nil
}

// settleUnconfirmedTeamKey is aw's (cmd/aw/id_team.go): a key an earlier run
// set aside is restored when the registry pins exactly that key and removed,
// refusing the name as taken, when it pins another; a read that fails
// otherwise leaves it set aside and refuses team_name_unconfirmed.
func settleUnconfirmedTeamKey(ctx context.Context, creator teamCreator, registry *awid.RegistryClient, name string) error {
	root, domain, pin := creator.root, creator.domain, creator.pin
	key, aside, err := standinghome.LoadUnconfirmedTeamKey(root, domain, name)
	if err != nil || key == nil {
		return err
	}
	pub := key.Public().(ed25519.PublicKey)
	team, err := registry.GetTeam(ctx, pin, domain, name, key)
	if afterUnconfirmedTeamKeyRead != nil {
		if hookErr := afterUnconfirmedTeamKeyRead(); hookErr != nil {
			return hookErr
		}
	}
	var pinned error
	switch {
	case awid.IsTeamPrivateError(err):
		pinned = withErrorClassification("team_name_taken", fmt.Errorf("team %s/%s is private and refuses a read signed with the team key this home set aside, so another key holds it: %w\nRestore this team's controller key to reuse it, or choose another --name.", domain, name, err))
	case err != nil:
		return withErrorClassification("team_name_unconfirmed", fmt.Errorf("team %s/%s already exists at the registry, and reading it to confirm which key holds it failed: %w\nThe team key this home created is set aside at %s and is not used as the team key.\nRun the same command again once the registry answers.", domain, name, err, aside))
	case strings.TrimSpace(team.TeamDIDKey) == awid.ComputeDIDKey(pub):
		// Only the key this read confirmed is restored: another command may
		// have set a different key aside meanwhile.
		return creator.locked(func() error { return standinghome.RestoreUnconfirmedTeamKey(root, domain, name, pub) })
	default:
		pinned = teamPinnedElsewhereError(domain, name, team.TeamDIDKey)
	}
	if err := creator.locked(func() error { return standinghome.RemoveUnconfirmedTeamKey(root, domain, name, pub) }); err != nil {
		return fmt.Errorf("%w. The unconfirmed team key at %s was kept: %v", pinned, aside, err)
	}
	return pinned
}

// afterUnconfirmedTeamKeyRead runs once the registry was read to settle a
// set-aside key; a test sets it to act as a competing command.
var afterUnconfirmedTeamKeyRead func() error

// controllerBinding is the controller and pin a run read from the home and
// verified against the namespace's record. Each local write after a
// registry request rechecks it under the home lock (docs/design/aweb-cli.md
// §3.1, one writer at a time and never across the network), so a run never
// writes for a controller or pin the home no longer holds.
type controllerBinding struct {
	home          standinghome.Home
	domain        string
	registry      string
	controllerDID string
	pin           string
	// operation names the run in a refusal, such as "the team create".
	operation string
}

func (b controllerBinding) locked(write func() error) error {
	return withHomeLock(b.home, func() error {
		if err := b.recheck(); err != nil {
			return err
		}
		return write()
	})
}

func (b controllerBinding) recheck() error {
	key, err := standinghome.LoadControllerKey(b.home.Root, b.domain)
	if err != nil {
		return fmt.Errorf("this home's controller for %s changed during %s: %w; nothing more was written, so run the command again", b.domain, b.operation, err)
	}
	if did := awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)); did != b.controllerDID {
		return fmt.Errorf("this home's controller for %s changed during %s, from %s to %s; nothing more was written, so run the command again", b.domain, b.operation, b.controllerDID, did)
	}
	pin, err := idCreatePin(b.home, b.domain, b.registry)
	if err != nil {
		return fmt.Errorf("this home's registry pin for %s changed during %s: %w; nothing more was written, so run the command again", b.domain, b.operation, err)
	}
	if pin != b.pin {
		return fmt.Errorf("this home's registry pin for %s changed during %s, from %s to %s; nothing more was written, so run the command again", b.domain, b.operation, b.pin, pin)
	}
	return nil
}

// teamPinnedElsewhereError is aw's refusal when the registry pins a team's
// name to another key.
func teamPinnedElsewhereError(domain, name, pinnedDIDKey string) error {
	return withErrorClassification("team_name_taken", fmt.Errorf("team %s/%s is already pinned to %s", domain, name, pinnedDIDKey))
}

// teamKeyForCreate is aw's: the key already saved for the team, or a new key
// saved exclusively in the home before any registry call. created reports
// that this run saved it; when another run saved one first, that key is
// used, so concurrent runs register one key.
func teamKeyForCreate(root, domain, name string) (ed25519.PrivateKey, bool, error) {
	exists, err := standinghome.TeamKeyExists(root, domain, name)
	if err != nil {
		return nil, false, err
	}
	if !exists {
		_, key, err := awid.GenerateKeypair()
		if err != nil {
			return nil, false, err
		}
		err = standinghome.CreateTeamKey(root, domain, name, key)
		if err == nil {
			return key, true, nil
		}
		if !errors.Is(err, os.ErrExist) {
			return nil, false, err
		}
	}
	key, err := standinghome.LoadTeamKey(root, domain, name)
	if err != nil {
		return nil, false, err
	}
	return key, false, nil
}

func formatIDTeamCreate(v any) string {
	out := v.(idTeamCreateOutput)
	text := fmt.Sprintf("Created team %s\nTeam key: %s\nTeam key file: %s\n", out.TeamID, out.TeamDIDKey, out.TeamKeyPath)
	if out.ServiceURL != "" {
		text += fmt.Sprintf("Served at: %s\n", out.ServiceURL)
	}
	return text
}
