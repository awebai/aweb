package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/awebai/aw/aweb/awconfig"
	"github.com/awebai/aw/aweb/awid"
	"github.com/awebai/aw/aweb/internal/registrysel"
	"github.com/awebai/aw/aweb/internal/standinghome"
	"github.com/spf13/cobra"
	"golang.org/x/term"
)

// id create --name N --domain D is aw's addressed create (cli/go/cmd/aw/
// id_create.go and id_create_recovery.go at 8a93651be7) on the standing home,
// in the standing contract's form (id_create_addressed): it registers the
// namespace with the home's controller when it is not yet registered, claims
// the identity's did:aw and address atomically, records the identity, and
// sets up and publishes its encryption key, with aw's retained plan carrying
// a retry across each step. What the standing home changes (aweb 5c24f103 and
// 4c7ce846):
//   - the namespace controller must already be in the selected controller
//     home's controllers/ (prepare-controller); create never makes one;
//   - the registry is the pin prepare-controller recorded with that
//     controller, --registry accepted only for the same origin, never from
//     the environment, and carried into identity.yaml;
//   - before any registry request the namespace's _awid record must name the
//     controller and the pin; on a terminal the record is printed and aw's
//     prompt waits for it, and without one the record is refused with;
//   - aw's parent chain (--human-parent, --root-parent), hosted creation
//     (--org) and --skip-dns-verify are not carried; the unaddressed forms
//     (--local, --no-address) are their own path.

type idCreateOutput struct {
	Status          string `json:"status"`
	Address         string `json:"address"`
	DIDAW           string `json:"did_aw"`
	DIDKey          string `json:"did_key"`
	ControllerDID   string `json:"controller_did"`
	IdentityPath    string `json:"identity_path"`
	SigningKeyPath  string `json:"signing_key_path"`
	EncryptionKeyID string `json:"encryption_key_id,omitempty"`
	RegistryStatus  string `json:"registry_status"`
	RegistryURL     string `json:"registry_url,omitempty"`
	RegistryError   string `json:"registry_error,omitempty"`
	// HumanID is the person who signed for the agent as it was created.
	// Unsigned says, when nobody did, how its owner signs for it.
	HumanID  string `json:"human_id,omitempty"`
	Unsigned string `json:"unsigned,omitempty"`
}

type idCreateRequest struct {
	Name, Domain, Registry string
	ControllerHome         string
	FounderHome            string
	Resolver               awid.TXTResolver
	PromptIn               io.Reader
	PromptOut              io.Writer
}

type idCreatePlan struct {
	Name           string
	Domain         string
	Address        string
	DIDAW          string
	DIDKey         string
	ControllerDID  string
	RegistryURL    string
	DNSRecordName  string
	DNSRecordValue string
	IdentityPath   string
	SigningKeyPath string
	CreatedAt      string
}

// retainedIDCreate is aw's standaloneCreateRecovery, without the fields of
// what is not carried: the plan saved beside its private key before any
// registry write, and how far the registry writes got.
type retainedIDCreate struct {
	Version        int
	Plan           *idCreatePlan
	RegistryChoice string
	ControllerHome string            `json:",omitempty"`
	FounderHome    string            `json:",omitempty"`
	Progress       *idCreateProgress `json:",omitempty"`
}

type idCreateProgress struct {
	Started          bool
	NamespaceCreated bool
	AddressClaimed   bool
	Refused          bool
}

type preparedIDCreate struct {
	Retained    *retainedIDCreate
	Plan        *idCreatePlan
	IdentityKey ed25519.PrivateKey
	Authority   idCreateAuthority
}

const (
	idCreateRecordFile     = "id-create.json"
	idCreateLockFile       = "id-create.lock"
	maxIDCreateRecordBytes = 64 * 1024
)

// afterIDCreateClaim runs once the address claim is recorded; a test sets it
// to interrupt the create there.
var afterIDCreateClaim func() error

func newIDCreateCmd() *cobra.Command {
	var name, domain, registry, expectedBindingFile, controllerHome, founderHome string
	var local, noAddress bool
	cmd := &cobra.Command{
		Use:   "create",
		Short: "Create a global identity with an authorized namespace address",
		Long: "Create a self-custodial global identity in --identity-home by claiming\n" +
			"DOMAIN/NAME with the controller held by the destination, --controller-home\n" +
			"or an existing organisation's --founder-home.\n" +
			"Prepare the controller first with `aweb id namespace prepare-controller`.\n" +
			"This registers the namespace if needed, mints a did:aw, stores the signing\n" +
			"key, and claims the address atomically at the controller's pinned registry. Retry with the same\n" +
			"home and parameters after an interruption.\n" +
			"With --founder-home, the person at the terminal is asked to sign for the agent.\n" +
			"The exit code is 0 whether they do or not: with --json, human_id names who\n" +
			"signed, and unsigned says that nobody did and what to run.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Flags().Changed("founder-home") {
				if marker := agentRuntimeMarker(); marker != "" {
					return usage("an agent runtime cannot act as the namespace controller (%s is set)", marker)
				}
				switch {
				case cmd.Flags().Changed("controller-home"), cmd.Flags().Changed("registry"):
					return usage("--founder-home uses the founding's own controller and registry without --controller-home or --registry")
				case local, noAddress, cmd.Flags().Changed("expected-binding-file"):
					return usage("--founder-home is only for an own-domain addressed create")
				case strings.TrimSpace(founderHome) == "":
					return usage("--founder-home must name the completed founding's absolute protected home")
				}
			}
			if cmd.Flags().Changed("controller-home") {
				if local || noAddress || cmd.Flags().Changed("expected-binding-file") {
					return usage("--controller-home is only for an own-domain addressed create")
				}
				if strings.TrimSpace(controllerHome) == "" {
					return usage("--controller-home must name the prepared controller's absolute standing home")
				}
			}
			// aw's dispatch (cmd/aw/id_create.go:135-138): an unaddressed
			// creation is the --local or --no-address path.
			if cmd.Flags().Changed("expected-binding-file") {
				if !local {
					return usage("--expected-binding-file guards a --local create")
				}
				if err := localFlagsRefusal(cmd, cmd.Flags().Changed("identity-home")); err != nil {
					return err
				}
				return runGuardedLocalCreate(cmd, expectedBindingFile)
			}
			if local || noAddress {
				return runUnaddressedCreate(cmd, local, registry)
			}
			if flag := cmd.Flag("identity-home"); flag == nil || !flag.Changed {
				return usage("identity creation requires an explicit --identity-home: the home that holds the namespace controller")
			}
			home, err := creatableHome(cmd)
			if err != nil {
				return err
			}
			resolver := &awid.NetTXTResolver{}
			create := func(ctx context.Context) (idCreateOutput, error) {
				return executeIDCreate(ctx, home, idCreateRequest{
					Name: name, Domain: domain, Registry: registry, ControllerHome: controllerHome, FounderHome: founderHome, Resolver: resolver,
					PromptIn: cmd.InOrStdin(), PromptOut: cmd.ErrOrStderr(),
				})
			}
			var out idCreateOutput
			if cmd.Flags().Changed("founder-home") {
				out, err = createAndSign(cmd.Context(), home, name, domain, create, creatingPerson(cmd), resolver)
			} else {
				out, err = create(cmd.Context())
			}
			if err != nil {
				return err
			}
			sayHoldsKey(cmd.ErrOrStderr(), home.Root)
			return printOutput(cmd, out, formatIDCreate)
		},
	}
	cmd.Flags().StringVar(&name, "name", "", "Global identity name (address name under --domain)")
	cmd.Flags().StringVar(&domain, "domain", "", "Namespace domain whose prepared controller authorizes the address")
	cmd.Flags().StringVar(&controllerHome, "controller-home", "", "For addressed creation, the separate absolute standing home already holding the namespace controller")
	cmd.Flags().StringVar(&founderHome, "founder-home", "", "For addressed creation, use the existing own-domain founding's protected namespace controller in place")
	cmd.Flags().StringVar(&registry, "registry", "", "The controller's pinned registry origin, when you name it; with --no-address, the registry its did:aw is registered at")
	cmd.Flags().BoolVar(&local, "local", false, "Create a key-only local identity (a did:key registered nowhere) in an explicit fresh --identity-home; resumable, and a rerun returns it")
	cmd.Flags().StringVar(&expectedBindingFile, "expected-binding-file", "", "With --local, create only the seat this expected-binding file names, for its attempt, after before_create's checks (answers as JSON)")
	cmd.Flags().BoolVar(&noAddress, "no-address", false, "Create a registered identity with no address in an explicit fresh --identity-home, registering its own did:aw at --registry; resumable")
	return cmd
}

// executeIDCreate creates the addressed identity req names in home.
func executeIDCreate(ctx context.Context, home standinghome.Home, req idCreateRequest) (out idCreateOutput, resultErr error) {
	name, err := normalizeIDCreateName(req.Name)
	if err != nil {
		return idCreateOutput{}, err
	}
	domain, err := normalizeNamespaceDomain(req.Domain)
	if err != nil {
		return idCreateOutput{}, err
	}
	if home.State == standinghome.StateFresh {
		if err := newKeyPlace(home.Root, "signing.key"); err != nil {
			return idCreateOutput{}, err
		}
	}
	identityPath := filepath.Join(home.Root, "identity.yaml")
	signingKeyPath := filepath.Join(home.Root, "signing.key")
	workspacePath := filepath.Join(home.Root, "workspace.yaml")

	authority, err := selectIDCreateAuthority(home, domain, &req)
	if err != nil {
		return idCreateOutput{}, err
	}
	defer authority.close()
	controllerDID, pin := authority.did, authority.pin
	record := idCreateRecord(home.Root)
	if _, err := record.Path(); err != nil {
		return idCreateOutput{}, err
	}
	recordPath, _ := record.Path()
	if _, err := os.Lstat(recordPath); errors.Is(err, os.ErrNotExist) {
		if err := ensureIDCreateTarget(identityPath, signingKeyPath, workspacePath); err != nil {
			return idCreateOutput{}, err
		}
	}
	founder := req.FounderHome != ""
	if founder {
		if err := verifyIDCreateRecord(ctx, req.Resolver, domain, controllerDID, pin); err != nil {
			return idCreateOutput{}, err
		}
	} else if err := confirmIDCreateRecord(ctx, req, domain, controllerDID, pin); err != nil {
		return idCreateOutput{}, err
	}
	registry, err := registrysel.Client(req.Resolver, pin)
	if err != nil {
		return idCreateOutput{}, err
	}
	if founder {
		if _, err := registeredNamespace(ctx, registry, pin, domain, controllerDID); err != nil {
			return idCreateOutput{}, err
		}
	}
	if home.State == standinghome.StateFresh {
		if err := standinghome.WriteMarker(home.Root); err != nil {
			return idCreateOutput{}, err
		}
	}

	lockPath, err := (awconfig.RecoveryFile{Home: awconfig.IdentityHome{Root: home.Root}, Name: idCreateLockFile}).Path()
	if err != nil {
		return idCreateOutput{}, err
	}
	lock, err := awconfig.LockExclusive(lockPath)
	if err != nil {
		return idCreateOutput{}, fmt.Errorf("lock ID creation home: %w", err)
	}
	defer func() { resultErr = errors.Join(resultErr, lock.Close()) }()

	// Each local phase holds the home lock, and none holds it across a
	// registry request (docs/design/aweb-cli.md section 3.1). First the plan:
	// a retained one is reused, or a new key and plan are written beside it.
	var prepared *preparedIDCreate
	if err := withHomeLock(home, func() error {
		var err error
		if prepared, err = loadRetainedIDCreate(home.Root, name, domain, pin, req, identityPath, signingKeyPath, workspacePath, authority); err != nil {
			return err
		}
		if prepared == nil {
			if err := ensureIDCreateTarget(identityPath, signingKeyPath, workspacePath); err != nil {
				return err
			}
			if prepared, err = newIDCreatePlan(name, domain, identityPath, signingKeyPath, authority); err != nil {
				return err
			}
		}
		return persistIDCreate(home.Root, prepared, req)
	}); err != nil {
		return idCreateOutput{}, err
	}
	plan := prepared.Plan

	if err := prepared.register(ctx, home, registry, founder); err != nil {
		return idCreateOutput{}, err
	}
	if founder || req.ControllerHome != "" {
		if _, err := validateMemberAddressForCertificate(ctx, registry, pin, plan.Address, plan.DIDAW, plan.DIDKey, authority.key); err != nil {
			return idCreateOutput{}, fmt.Errorf("read back the exact address claim: %w. %s", err, prepared.Retained.retryAdvice())
		}
	}

	// The identity and its encryption key, under the home lock again, once
	// the home is rechecked to still hold what the registry accepted. The
	// encryption key is set up as aw's create sets it up
	// (standaloneCreateEncryption, id_create.go:364-400) and as the standing
	// home writes it (cmd/aweb/keys.go): published without the lock, and its
	// publication recorded under the lock again. An earlier attempt's key is
	// kept, so finishing a create cannot rotate a key it may already have
	// published. A publication failure is reported, not fatal, as in aw.
	operatorRegistry := ""
	if strings.TrimSpace(req.Registry) != "" {
		operatorRegistry = pin
	}
	var assertion *awid.EncryptionKeyAssertion
	var published bool
	if err := withHomeLock(home, func() error {
		if err := prepared.recheck(home.Root, authority.recheck); err != nil {
			return fmt.Errorf("%w. %s", err, prepared.Retained.retryAdvice())
		}
		if err := standinghome.WriteIdentity(home, &awconfig.WorktreeIdentity{
			DID:            plan.DIDKey,
			StableID:       plan.DIDAW,
			Address:        plan.Address,
			Custody:        awid.CustodySelf,
			IdentityScope:  awid.IdentityModeGlobal,
			RegistryURL:    plan.RegistryURL,
			RegistryStatus: "registered",
			CreatedAt:      plan.CreatedAt,
		}, operatorRegistry); err != nil {
			return err
		}
		key, err := standinghome.LoadActiveEncryptionKey(home.Root)
		if err == nil {
			assertion = key.Assertion
			return nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		assertion, err = standinghome.AddEncryptionKey(ctx, home.Root, prepared.IdentityKey,
			standinghome.Bound{DIDKey: plan.DIDKey, DIDAW: plan.DIDAW}, time.Now)
		return err
	}); err != nil {
		return idCreateOutput{}, err
	}
	registryErr := ""
	if err := registry.PublishEncryptionKey(ctx, plan.RegistryURL, plan.DIDAW, assertion); err != nil {
		registryErr = fmt.Sprintf("encryption key publish pending: %v", err)
	} else {
		published = true
	}
	if published {
		if err := withHomeLock(home, func() error {
			return standinghome.RecordEncryptionKeyPublished(home.Root, assertion, time.Now())
		}); err != nil {
			return idCreateOutput{}, err
		}
	}
	if err := withHomeLock(home, record.Remove); err != nil {
		return idCreateOutput{}, err
	}
	return idCreateOutput{
		Status:          "created",
		Address:         plan.Address,
		DIDAW:           plan.DIDAW,
		DIDKey:          plan.DIDKey,
		ControllerDID:   plan.ControllerDID,
		IdentityPath:    plan.IdentityPath,
		SigningKeyPath:  plan.SigningKeyPath,
		EncryptionKeyID: assertion.EncryptionKeyID,
		RegistryStatus:  "registered",
		RegistryURL:     plan.RegistryURL,
		RegistryError:   registryErr,
	}, nil
}

func checkSeparateIDCreateHomes(destination, controller string) error {
	for _, pair := range [][2]string{{destination, controller}, {controller, destination}} {
		for path := pair[0]; ; path = filepath.Dir(path) {
			same, err := sameDestination(path, pair[1])
			if err != nil {
				return err
			}
			if same {
				return usage("--identity-home and --controller-home must be separate, non-overlapping standing homes")
			}
			if filepath.Dir(path) == path {
				break
			}
		}
	}
	return nil
}

// idCreatePin is the registry the controller was prepared with: the pin its
// metadata records (aweb 4c7ce846). --registry is accepted only when it names
// that origin.
func idCreatePin(home standinghome.Home, domain, registry string) (string, error) {
	meta, err := standinghome.LoadControllerMeta(home.Root, domain)
	if err != nil {
		return "", fmt.Errorf("read the controller metadata for %s: %w; run prepare-controller again to restore it", domain, err)
	}
	pin, err := recordedControllerPin(home.Root, domain, meta.RegistryURL)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(registry) != "" && !awid.SameRegistryOrigin(registry, pin) {
		return "", fmt.Errorf("--registry names another registry than this controller's pin %s", pin)
	}
	return pin, nil
}

// confirmIDCreateRecord requires, before any registry request, that domain's
// _awid record names the controller and the pin. This is aw's DNS step
// (confirmAndVerifyIDCreateDNS, id_create.go:528-565): on a terminal the
// record is printed and aw's prompt waits for it to be published; without a
// terminal it is refused with the record to publish.
func confirmIDCreateRecord(ctx context.Context, req idCreateRequest, domain, controllerDID, pin string) error {
	verify := func() error { return verifyIDCreateRecord(ctx, req.Resolver, domain, controllerDID, pin) }
	err := verify()
	if err == nil {
		return nil
	}
	name, value := awid.AWIDTXTName(domain), fmt.Sprintf("awid=v1; controller=%s; registry=%s;", controllerDID, pin)
	if !readerIsTerminal(req.PromptIn) {
		return fmt.Errorf("the _awid record for %s does not name this controller and pin (%v). Publish this DNS TXT record, then rerun:\n  Name:  %s\n  Value: %s", domain, err, name, value)
	}
	out := req.PromptOut
	if out == nil {
		out = os.Stderr
	}
	fmt.Fprintf(out, "Create this DNS TXT record before continuing:\n  Name:  %s\n  Value: %s\n%v\n", name, value, err)
	in := bufio.NewReader(req.PromptIn)
	for {
		fmt.Fprintf(out, "Verify this DNS TXT record now? (y/n) [y]: ")
		line, readErr := in.ReadString('\n')
		if readErr != nil {
			return fmt.Errorf("DNS verification needs interactive input; publish this record, then rerun:\n  Name:  %s\n  Value: %s", name, value)
		}
		switch strings.ToLower(strings.TrimSpace(line)) {
		case "", "y", "yes":
		case "n", "no":
			return fmt.Errorf("DNS verification cancelled; rerun after publishing the TXT record")
		default:
			fmt.Fprintln(out, "please answer y or n")
			continue
		}
		if err := verify(); err == nil {
			return nil
		} else {
			fmt.Fprintf(out, "%v\n", err)
		}
	}
}

// verifyIDCreateRecord is aw's verifyIDCreateDomainAuthority (id_create.go:
// 571-600) at the pin: the record must allow the pin (registrysel.CheckPin)
// and its namespace controller must be controllerDID.
func verifyIDCreateRecord(ctx context.Context, resolver awid.TXTResolver, domain, controllerDID, pin string) error {
	authority, err := registrysel.CheckPin(ctx, resolver, domain, pin)
	if err != nil {
		return err
	}
	registry, err := registrysel.Client(resolver, pin)
	if err != nil {
		return err
	}
	controller, err := registry.IDNamespaceController(ctx, domain, pin, authority)
	if err != nil {
		return err
	}
	if strings.TrimSpace(controller) != controllerDID {
		if authority.Inherited {
			return fmt.Errorf("namespace controller %s does not match %s", controller, controllerDID)
		}
		return fmt.Errorf("TXT controller %s does not match %s", controller, controllerDID)
	}
	return nil
}

func readerIsTerminal(in io.Reader) bool {
	f, ok := in.(*os.File)
	return ok && term.IsTerminal(int(f.Fd()))
}

func idCreateRecord(root string) awconfig.RecoveryFile {
	return awconfig.RecoveryFile{Home: awconfig.IdentityHome{Root: root}, Name: idCreateRecordFile}
}

// ensureIDCreateTarget is aw's ensureStandaloneIdentityTarget: a home that
// already has an identity, a workspace or a signing key is not created over.
func ensureIDCreateTarget(identityPath, signingKeyPath, workspacePath string) error {
	for _, check := range []struct{ path, refusal string }{
		{identityPath, "an identity already exists at %s"},
		{workspacePath, "this home already has a workspace at %s"},
		{signingKeyPath, "refusing to overwrite the existing signing key at %s"},
	} {
		if _, err := os.Lstat(check.path); err == nil {
			return fmt.Errorf(check.refusal, check.path)
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

// newIDCreatePlan is aw's (id_create.go:444-507) with the home's controller
// and pin: a fresh identity key and the plan for its claim.
func newIDCreatePlan(name, domain, identityPath, signingKeyPath string, authority idCreateAuthority) (*preparedIDCreate, error) {
	pub, identityKey, err := awid.GenerateKeypair()
	if err != nil {
		return nil, err
	}
	return &preparedIDCreate{
		Plan: &idCreatePlan{
			Name:           name,
			Domain:         domain,
			Address:        domain + "/" + name,
			DIDAW:          awid.ComputeStableID(pub),
			DIDKey:         awid.ComputeDIDKey(pub),
			ControllerDID:  authority.did,
			RegistryURL:    authority.pin,
			DNSRecordName:  awid.AWIDTXTName(domain),
			DNSRecordValue: fmt.Sprintf("awid=v1; controller=%s; registry=%s;", authority.did, authority.pin),
			IdentityPath:   identityPath,
			SigningKeyPath: signingKeyPath,
			CreatedAt:      time.Now().UTC().Format(time.RFC3339),
		},
		IdentityKey: identityKey,
		Authority:   authority,
	}, nil
}

// loadRetainedIDCreate is aw's loadStandaloneCreateRecovery
// (id_create_recovery.go:69-136): absent state is nil; a retained plan is
// reused only for the exact same selection, key and controller; a create
// the registry definitively refused is cleaned up so a new one can start.
func loadRetainedIDCreate(root, name, domain, pin string, req idCreateRequest, identityPath, keyPath, workspacePath string, authority idCreateAuthority) (*preparedIDCreate, error) {
	record := idCreateRecord(root)
	path, _ := record.Path()
	raw, err := record.ReadBounded(maxIDCreateRecordBytes)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var saved retainedIDCreate
	if err := json.Unmarshal(raw, &saved); err != nil {
		return nil, fmt.Errorf("read the retained ID creation at %s: %w; keep it and its signing key for reconciliation", path, err)
	}
	p := saved.Plan
	if saved.Version != 1 || p == nil || p.Address != p.Domain+"/"+p.Name {
		return nil, fmt.Errorf("invalid retained ID creation plan at %s; keep the record and its signing key for reconciliation", path)
	}
	if progress := saved.Progress; progress != nil && !progress.Started && (progress.NamespaceCreated || progress.AddressClaimed || progress.Refused) {
		return nil, fmt.Errorf("invalid retained ID creation progress at %s; keep the record and its signing key for reconciliation", path)
	}
	var changed []string
	for _, field := range []struct {
		name    string
		changed bool
	}{
		{"--name", p.Name != name},
		{"--domain", p.Domain != domain},
		{"--identity-home", p.IdentityPath != identityPath || p.SigningKeyPath != keyPath},
		{"the registry pin", p.RegistryURL != pin},
		{"--registry", saved.RegistryChoice != strings.TrimSpace(req.Registry)},
	} {
		if field.changed {
			changed = append(changed, field.name)
		}
	}
	if saved.ControllerHome != req.ControllerHome {
		return nil, fmt.Errorf("ID creation retry changed --controller-home. %s", saved.retryAdvice())
	}
	if saved.FounderHome != req.FounderHome {
		return nil, fmt.Errorf("ID creation retry changed --founder-home. %s", saved.retryAdvice())
	}
	if saved.Progress != nil && saved.Progress.Refused {
		if p.IdentityPath != identityPath || p.SigningKeyPath != keyPath {
			return nil, fmt.Errorf("a definitively refused ID creation is awaiting local cleanup. %s", saved.retryAdvice())
		}
		if err := saved.clearRefused(root); err != nil {
			return nil, err
		}
		return nil, nil
	}
	if len(changed) != 0 {
		return nil, fmt.Errorf("ID creation retry changed %s. %s", strings.Join(changed, ", "), saved.retryAdvice())
	}
	if _, err := os.Stat(workspacePath); err == nil {
		return nil, fmt.Errorf("ID creation recovery target already has a workspace at %s", workspacePath)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	key, err := awid.LoadSigningKey(keyPath)
	if err != nil {
		return nil, fmt.Errorf("restore the original ID creation signing key at %s: %w", keyPath, err)
	}
	pub := key.Public().(ed25519.PublicKey)
	if p.DIDKey != awid.ComputeDIDKey(pub) || p.DIDAW != awid.ComputeStableID(pub) {
		return nil, fmt.Errorf("the retained ID creation key does not match %s", path)
	}
	if p.ControllerDID != authority.did {
		return nil, fmt.Errorf("the retained ID creation's namespace controller changed")
	}
	if existing, err := awconfig.LoadWorktreeIdentityFrom(identityPath); err == nil {
		if existing.DID != p.DIDKey || existing.StableID != p.DIDAW || existing.Address != p.Address {
			return nil, fmt.Errorf("the retained ID creation's identity changed")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return &preparedIDCreate{Plan: p, IdentityKey: key, Authority: authority, Retained: &saved}, nil
}

func (saved *retainedIDCreate) write(root string) error {
	raw, err := json.Marshal(saved)
	if err != nil {
		return err
	}
	return idCreateRecord(root).Write(raw)
}

// save writes the record under the home lock, between registry requests.
func (saved *retainedIDCreate) save(home standinghome.Home) error {
	return withHomeLock(home, func() error { return saved.write(home.Root) })
}

// recheck is the post-network recheck (docs/design/aweb-cli.md section 3.1),
// made under the home lock before the identity is recorded: the home still
// holds the signing key the registry accepted, this attempt's retained plan
// with the claim recorded, the controller and pin it was claimed with, and
// no other identity or any workspace.
func (p *preparedIDCreate) recheck(root string, controller func(*idCreatePlan) error) error {
	plan := p.Plan
	key, err := awid.LoadSigningKey(plan.SigningKeyPath)
	if err != nil {
		return fmt.Errorf("read the signing key at %s after the registry accepted %s: %w", plan.SigningKeyPath, plan.Address, err)
	}
	if awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)) != plan.DIDKey {
		return fmt.Errorf("the signing key at %s changed after the registry accepted %s for %s; restore the claimed key", plan.SigningKeyPath, plan.Address, plan.DIDKey)
	}
	raw, err := idCreateRecord(root).ReadBounded(maxIDCreateRecordBytes)
	if err != nil {
		return fmt.Errorf("read the retained ID creation after the registry accepted %s: %w", plan.Address, err)
	}
	var saved retainedIDCreate
	if err := json.Unmarshal(raw, &saved); err != nil {
		return fmt.Errorf("read the retained ID creation after the registry accepted %s: %w", plan.Address, err)
	}
	if saved.Plan == nil || *saved.Plan != *plan || saved.ControllerHome != p.Retained.ControllerHome || saved.FounderHome != p.Retained.FounderHome ||
		saved.Progress == nil || !saved.Progress.AddressClaimed {
		return fmt.Errorf("the retained ID creation changed after the registry accepted %s", plan.Address)
	}
	if err := controller(plan); err != nil {
		return err
	}
	if existing, err := awconfig.LoadWorktreeIdentityFrom(plan.IdentityPath); err == nil {
		if existing.DID != plan.DIDKey || existing.StableID != plan.DIDAW || existing.Address != plan.Address {
			return fmt.Errorf("another identity was recorded at %s after the registry accepted %s", plan.IdentityPath, plan.Address)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	workspacePath := filepath.Join(root, "workspace.yaml")
	if _, err := os.Lstat(workspacePath); err == nil {
		return fmt.Errorf("a workspace was recorded at %s after the registry accepted %s", workspacePath, plan.Address)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (plan *idCreatePlan) recheckController(controllerRoot string) error {
	controller, err := standinghome.LoadControllerKey(controllerRoot, plan.Domain)
	if err != nil {
		return fmt.Errorf("read the controller for %s after the registry accepted %s: %w", plan.Domain, plan.Address, err)
	}
	if awid.ComputeDIDKey(controller.Public().(ed25519.PublicKey)) != plan.ControllerDID {
		return fmt.Errorf("the controller for %s changed after the registry accepted %s", plan.Domain, plan.Address)
	}
	meta, err := standinghome.LoadControllerMeta(controllerRoot, plan.Domain)
	if err != nil {
		return fmt.Errorf("read the controller metadata for %s after the registry accepted %s: %w", plan.Domain, plan.Address, err)
	}
	if pin, err := recordedControllerPin(controllerRoot, plan.Domain, meta.RegistryURL); err != nil {
		return err
	} else if pin != plan.RegistryURL {
		return fmt.Errorf("the controller for %s is pinned to %s, not %s, which accepted %s", plan.Domain, pin, plan.RegistryURL, plan.Address)
	}
	return nil
}

// retryAdvice is aw's: what the registry accepted, and the exact command
// that resumes the retained create.
func (saved *retainedIDCreate) retryAdvice() string {
	p := saved.Plan
	var accepted []string
	if saved.Progress != nil {
		if saved.Progress.NamespaceCreated {
			accepted = append(accepted, "namespace registration for "+p.Domain)
		}
		if saved.Progress.AddressClaimed {
			accepted = append(accepted, "identity and address claim for "+p.Address)
		}
	}
	args := []string{"aweb", "--identity-home", filepath.Dir(p.IdentityPath), "id", "create", "--domain", p.Domain, "--name", p.Name}
	if saved.ControllerHome != "" {
		args = append(args, "--controller-home", saved.ControllerHome)
	}
	if saved.FounderHome != "" {
		args = append(args, "--founder-home", saved.FounderHome)
	}
	if saved.RegistryChoice != "" {
		args = append(args, "--registry", saved.RegistryChoice)
	}
	parts := make([]string, 0, len(args))
	for _, arg := range args {
		parts = append(parts, shellQuote(arg))
	}
	outcome := "The previous registry outcome may be unknown."
	if saved.Progress != nil && saved.Progress.Refused {
		outcome = "The registry definitively refused the first write."
	} else if len(accepted) != 0 {
		outcome = "The registry accepted " + strings.Join(accepted, " and ") + "."
	}
	path, _ := idCreateRecord(filepath.Dir(p.IdentityPath)).Path()
	return fmt.Sprintf("%s The original key and creation plan are retained in %s. Retry with `%s`.", outcome, path, strings.Join(parts, " "))
}

// persistIDCreate is aw's persistStandaloneCreate: the key, written
// exclusively, then the plan beside it, before any registry write.
func persistIDCreate(root string, prepared *preparedIDCreate, req idCreateRequest) error {
	if prepared.Retained != nil {
		return nil
	}
	p := prepared.Plan
	if err := awid.SaveSigningKeyExclusive(p.SigningKeyPath, prepared.IdentityKey); err != nil {
		return err
	}
	saved := &retainedIDCreate{Version: 1, Plan: p, RegistryChoice: strings.TrimSpace(req.Registry),
		ControllerHome: req.ControllerHome, FounderHome: req.FounderHome, Progress: &idCreateProgress{}}
	if err := saved.write(root); err != nil {
		return fmt.Errorf("private key retained at %s; no registry write attempted; save the creation plan: %w", p.SigningKeyPath, err)
	}
	prepared.Retained = saved
	return nil
}

// clearRefused is aw's: a create the registry definitively refused before
// accepting anything has its key and plan removed, so a new one can start.
func (saved *retainedIDCreate) clearRefused(root string) error {
	p := saved.Plan
	if saved.Progress == nil || !saved.Progress.Refused || saved.Progress.NamespaceCreated || saved.Progress.AddressClaimed {
		return errors.New("cannot clear a creation plan with possible accepted registry effects")
	}
	for _, path := range []string{p.IdentityPath, filepath.Join(filepath.Dir(p.IdentityPath), "workspace.yaml")} {
		if _, err := os.Lstat(path); err == nil {
			return fmt.Errorf("refused creation home now contains %s; retain it for reconciliation", path)
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	key, err := awid.LoadSigningKey(p.SigningKeyPath)
	if err == nil {
		if awid.ComputeDIDKey(key.Public().(ed25519.PublicKey)) != p.DIDKey {
			return fmt.Errorf("refused creation key at %s changed; retain it for reconciliation", p.SigningKeyPath)
		}
		if err := os.Remove(p.SigningKeyPath); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return idCreateRecord(root).Remove()
}

// register is aw's registerStandaloneCreate (id_create_recovery.go:278-319):
// the namespace, then the atomic did:aw and address claim, each accepted
// step recorded before the next.
func (p *preparedIDCreate) register(ctx context.Context, home standinghome.Home, registry *awid.RegistryClient, founder bool) error {
	saved := p.Retained
	firstAttempt := saved.Progress != nil && !saved.Progress.Started
	if saved.Progress == nil {
		saved.Progress = &idCreateProgress{Started: true}
	}
	progress := saved.Progress
	if progress.AddressClaimed {
		return nil
	}
	beforeWrite := func() error {
		if progress.Started {
			return nil
		}
		progress.Started = true
		if err := saved.save(home); err != nil {
			return fmt.Errorf("record start of ID creation: %w", err)
		}
		return nil
	}
	if founder {
		if _, err := registeredNamespace(ctx, registry, p.Plan.RegistryURL, p.Plan.Domain, p.Plan.ControllerDID); err != nil {
			return err
		}
	} else {
		namespace, err := ensureStandaloneNamespace(ctx, registry, p.Plan, p.Authority.key, beforeWrite)
		if namespace == namespaceCreated {
			progress.NamespaceCreated = true
			if writeErr := saved.save(home); writeErr != nil {
				return fmt.Errorf("record accepted namespace registration: %w. %s", errors.Join(err, writeErr), saved.retryAdvice())
			}
		}
		if err != nil {
			return p.finishFailure(home, idCreateClaimError(p.Plan, err, false), firstAttempt && namespace == namespaceRefused)
		}
	}
	if err := beforeWrite(); err != nil {
		return err
	}
	err := p.Authority.claim(ctx, registry, awid.AtomicAddressClaimParams{
		Domain:             p.Plan.Domain,
		AddressName:        p.Plan.Name,
		DIDAW:              p.Plan.DIDAW,
		CurrentDIDKey:      p.Plan.DIDKey,
		IdentitySigningKey: p.IdentityKey,
		IdentityCustody:    string(awid.AddressClaimCustodySelf),
		NamespaceCustody:   string(awid.AddressClaimCustodySelf),
	})
	if err != nil {
		clear := firstAttempt && !progress.NamespaceCreated && definitiveIDCreateRefusal(err)
		return p.finishFailure(home, idCreateClaimError(p.Plan, err, !clear), clear)
	}
	progress.AddressClaimed = true
	if err := saved.save(home); err != nil {
		return fmt.Errorf("record accepted identity and address claim: %w. %s", err, saved.retryAdvice())
	}
	if afterIDCreateClaim != nil {
		if err := afterIDCreateClaim(); err != nil {
			return fmt.Errorf("%w. %s", err, saved.retryAdvice())
		}
	}
	return nil
}

// finishFailure is aw's finishStandaloneCreateFailure.
func (p *preparedIDCreate) finishFailure(home standinghome.Home, err error, definitiveFirstRefusal bool) error {
	saved := p.Retained
	if !definitiveFirstRefusal || saved.Progress.NamespaceCreated || saved.Progress.AddressClaimed {
		return fmt.Errorf("%w. %s", err, saved.retryAdvice())
	}
	saved.Progress.Refused = true
	var cleared bool
	if lockErr := withHomeLock(home, func() error {
		if writeErr := saved.write(home.Root); writeErr != nil {
			return fmt.Errorf("record definitive ID creation refusal: %w", writeErr)
		}
		if clearErr := saved.clearRefused(home.Root); clearErr != nil {
			return fmt.Errorf("clear definitively refused ID creation: %w. %s", clearErr, saved.retryAdvice())
		}
		cleared = true
		return nil
	}); !cleared {
		return errors.Join(err, lockErr)
	}
	p.Retained = nil
	return err
}

type namespaceOutcome uint8

const (
	namespaceUnchanged namespaceOutcome = iota
	namespaceCreated
	namespaceRefused
)

// ensureStandaloneNamespace is aw's ensureStandaloneNamespaceWithOutcome
// (id_create.go:662-700): a namespace already registered to this controller
// is unchanged, one registered to another controller is refused, and a 409
// is read back.
func ensureStandaloneNamespace(ctx context.Context, registry *awid.RegistryClient, plan *idCreatePlan, controllerKey ed25519.PrivateKey, beforeWrite func() error) (namespaceOutcome, error) {
	namespace, _, err := registry.GetNamespaceAt(ctx, plan.RegistryURL, plan.Domain)
	if err == nil {
		if strings.TrimSpace(namespace.ControllerDID) != plan.ControllerDID {
			return namespaceUnchanged, fmt.Errorf("namespace %s is already controlled by %s", plan.Domain, namespace.ControllerDID)
		}
		return namespaceUnchanged, nil
	}
	if code, ok := awid.HTTPStatusCode(err); !ok || code != http.StatusNotFound {
		return namespaceUnchanged, err
	}
	if beforeWrite != nil {
		if err := beforeWrite(); err != nil {
			return namespaceUnchanged, err
		}
	}
	namespace, err = registry.RegisterNamespaceAt(ctx, plan.RegistryURL, plan.Domain, plan.ControllerDID, controllerKey)
	if err != nil {
		if code, ok := awid.HTTPStatusCode(err); ok && code == http.StatusConflict {
			current, _, lookupErr := registry.GetNamespaceAt(ctx, plan.RegistryURL, plan.Domain)
			if lookupErr != nil {
				return namespaceRefused, errors.Join(err, fmt.Errorf("check namespace after refusal: %w", lookupErr))
			}
			if strings.TrimSpace(current.ControllerDID) != plan.ControllerDID {
				return namespaceRefused, fmt.Errorf("namespace %s is already controlled by %s", plan.Domain, current.ControllerDID)
			}
			return namespaceUnchanged, nil
		}
		if definitiveIDCreateRefusal(err) {
			return namespaceRefused, err
		}
		return namespaceUnchanged, err
	}
	if strings.TrimSpace(namespace.ControllerDID) != plan.ControllerDID {
		return namespaceCreated, fmt.Errorf("namespace %s registered unexpected controller %s", plan.Domain, namespace.ControllerDID)
	}
	return namespaceCreated, nil
}

// definitiveIDCreateRefusal is aw's definitiveStandaloneCreateRefusal.
func definitiveIDCreateRefusal(err error) bool {
	code, ok := awid.HTTPStatusCode(err)
	if !ok {
		var conflict *awid.AtomicAddressClaimConflictError
		if errors.As(err, &conflict) {
			code = conflict.StatusCode
		}
	}
	switch code {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusConflict, http.StatusUnprocessableEntity:
		return true
	default:
		return false
	}
}

// idCreateClaimError is aw's idCreateAtomicClaimRecoveryError (id_create.go:
// 705-743), naming aweb's commands.
func idCreateClaimError(plan *idCreatePlan, err error, retainSelection bool) error {
	if plan == nil || err == nil {
		return err
	}
	var conflict *awid.AtomicAddressClaimConflictError
	if errors.As(err, &conflict) {
		switch conflict.Code {
		case awid.AtomicAddressClaimCodeAddressTakenDifferentOwner:
			if retainSelection {
				return fmt.Errorf("address %s is already claimed by another identity; resolve the namespace address conflict before retrying", plan.Address)
			}
			return fmt.Errorf("address %s is already claimed by another identity; choose a different --name or inspect the namespace address before retrying", plan.Address)
		case awid.AtomicAddressClaimCodeDIDTakenDifferentKey:
			return fmt.Errorf("did:aw %s already exists with a different key; use a fresh home or restore the original signing.key before retrying", plan.DIDAW)
		case awid.AtomicAddressClaimCodeNamespaceAuthorityInvalid:
			return fmt.Errorf("namespace authority for %s is invalid; check its _awid record names this home's controller before retrying", plan.Domain)
		case awid.AtomicAddressClaimCodeNamespaceNotRegistered:
			return fmt.Errorf("namespace %s is not registered at the registry; run `aweb id namespace prepare-controller --domain %s`, publish its record, then retry", plan.Domain, plan.Domain)
		case awid.AtomicAddressClaimCodePrimitiveDisabled, awid.AtomicAddressClaimCodePrimitiveNotSupported:
			return fmt.Errorf("the registry at %s does not support atomic identity/address claims", plan.RegistryURL)
		default:
			return fmt.Errorf("atomic identity/address claim for %s failed with %s: %s", plan.Address, conflict.Code, strings.TrimSpace(conflict.Message))
		}
	}
	if code, ok := awid.HTTPStatusCode(err); ok && code == http.StatusNotFound {
		return fmt.Errorf("the registry at %s does not support atomic identity/address claims", plan.RegistryURL)
	}
	if isRegistryUnavailableError(err) {
		return fmt.Errorf("could not reach the registry at %s for the atomic identity/address claim; no identity.yaml was written: %v", plan.RegistryURL, err)
	}
	return err
}

// isRegistryUnavailableError is aw's (id_create.go:843-857).
func isRegistryUnavailableError(err error) bool {
	var regErr *awid.RegistryError
	if errors.As(err, &regErr) {
		return regErr.StatusCode >= 500
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	var urlErr *url.Error
	return errors.As(err, &urlErr)
}

// normalizeIDCreateName is aw's (id_create.go:817-826).
func normalizeIDCreateName(value string) (string, error) {
	value = strings.ToLower(strings.TrimSpace(value))
	switch {
	case value == "":
		return "", fmt.Errorf("--name is required")
	case strings.Contains(value, "/"):
		return "", fmt.Errorf("--name must not contain '/'")
	}
	return value, nil
}

// formatIDCreate is aw's.
func formatIDCreate(v any) string {
	out := v.(idCreateOutput)
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Status:     %s\n", out.Status))
	sb.WriteString(fmt.Sprintf("Address:    %s\n", out.Address))
	sb.WriteString(fmt.Sprintf("did:aw:     %s\n", out.DIDAW))
	sb.WriteString(fmt.Sprintf("did:key:    %s\n", out.DIDKey))
	sb.WriteString(fmt.Sprintf("Controller: %s\n", out.ControllerDID))
	sb.WriteString(fmt.Sprintf("Identity:   %s\n", out.IdentityPath))
	sb.WriteString(fmt.Sprintf("Registry:   %s (%s)\n", out.RegistryURL, out.RegistryStatus))
	if out.RegistryError != "" {
		sb.WriteString(fmt.Sprintf("Note:       %s\n", out.RegistryError))
	}
	if out.HumanID != "" {
		sb.WriteString(fmt.Sprintf("Answers to: %s\n", out.HumanID))
	}
	if out.Unsigned != "" {
		sb.WriteString("\n" + out.Unsigned + "\n")
	}
	return sb.String()
}
